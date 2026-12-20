"""Unit & integration tests for pure-Python bytecode normalization, nested JARs, weak_v guards, and reachability."""

from __future__ import annotations

import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from sbom_recovery.bytecode import _peephole_normalize, analyze_jar, iter_jar_classes, parse_classfile
from sbom_recovery.emitter import emit_bundle, emit_sarif
from sbom_recovery.matcher import RecoveredComponent
from sbom_recovery.method_evidence import (
    BytecodeMethodEvidenceProvider,
    MethodSignatureForm,
    VexEvidence,
    build_signature_form,
)
from sbom_recovery.reachability import analyze_reachability

ROOT = Path(__file__).resolve().parents[2]


class BytecodeAndReachabilityTests(unittest.TestCase):
    def test_cross_jdk_normalization_recovers_debian_commons_collections(self):
        mvn_v = ROOT / "pilot/work/real_corpus/refs/commons-collections__commons-collections__3.2.1.jar"
        mvn_f = ROOT / "pilot/work/real_corpus/refs/commons-collections__commons-collections__3.2.2.jar"
        deb_pre = ROOT / "pilot/work/real_corpus/jars/deb_libcommons-collections3-java__3.2.1-7.jar"
        deb_post = ROOT / "pilot/work/real_corpus/jars/deb_libcommons-collections3-java__3.2.1-7+deb8u1.jar"
        if not all(p.is_file() for p in (mvn_v, mvn_f, deb_pre, deb_post)):
            self.skipTest("Debian commons-collections fixtures not present locally.")

        # 1) Normalized class fingerprint bridges major 46 -> 48 (>75% overlap vs 0% with raw byte hash!)
        p_mvn = analyze_jar(mvn_v, inspect_nested=False)
        p_pre = analyze_jar(deb_pre, inspect_nested=False)
        overlap = len(p_mvn.norm_hashes & p_pre.norm_hashes) / max(1, len(p_mvn.norm_hashes))
        self.assertGreater(overlap, 0.70, f"Expected >70% normalized overlap on Debian rebuild, got {overlap:.2%}")
        self.assertFalse(p_pre.obfuscated)

        # 2) Method evidence accurately distinguishes Debian pre-DSA vs post-DSA backport
        touched = [{"class": "org/apache/commons/collections/functors/InvokerTransformer", "method": "readObject", "kind": "added"}]
        form = build_signature_form(
            cve="CVE-2015-7501", osv_id="GHSA-fjq5-5j5f-mvxh",
            ga="commons-collections:commons-collections",
            touched_methods=touched, vuln_jars=[mvn_v], fixed_jars=[mvn_f],
        )
        prov = BytecodeMethodEvidenceProvider({form.ga: [form]})
        ev_pre = prov.evaluate_form(deb_pre, form, declared_affected=True)
        ev_post = prov.evaluate_form(deb_post, form, declared_affected=True)
        self.assertEqual(ev_pre.state, "affected")
        self.assertEqual(ev_post.state, "resolved_with_pedigree")

    def test_weak_v_serializable_guard_blocks_non_serializable_false_positive(self):
        # commons-collections4 InvokerTransformer dropped Serializable; ensure weak_v does NOT false-positive!
        # Construct a synthetic test using any non-Serializable class vs Serializable class from local jars
        mvn_v = ROOT / "pilot/work/real_corpus/refs/commons-collections__commons-collections__3.2.1.jar"
        mvn_f = ROOT / "pilot/work/real_corpus/refs/commons-collections__commons-collections__3.2.2.jar"
        if not (mvn_v.is_file() and mvn_f.is_file()):
            self.skipTest("commons-collections reference jars not present locally.")

        # Verify Serializable flag parsed accurately on InvokerTransformer vs FilenameUtils
        with zipfile.ZipFile(mvn_v) as zf:
            ci_inv = parse_classfile(zf.read("org/apache/commons/collections/functors/InvokerTransformer.class"))
        self.assertTrue(ci_inv.is_serializable)

        io_jar = ROOT / "pilot/work/central/commons-io-2.6.jar"
        if io_jar.is_file():
            with zipfile.ZipFile(io_jar) as zf:
                ci_fn = parse_classfile(zf.read("org/apache/commons/io/FilenameUtils.class"))
            self.assertFalse(ci_fn.is_serializable)
            # Build a fake form expecting an added readObject hook on FilenameUtils (NOT Serializable!)
            form = MethodSignatureForm(
                cve="CVE-FAKE-SER", osv_id="CVE-FAKE-SER", ga="commons-io:commons-io",
                touched_methods=[{"class": "org/apache/commons/io/FilenameUtils", "method": "readObject", "kind": "added"}],
                forms={"FilenameUtils#readObject#(LObjectInputStream;)V": {"vuln": [], "fixed": ["deadbeef"]}},
                fix_classes=["FilenameUtils"],
            )
            prov = BytecodeMethodEvidenceProvider({form.ga: [form]})
            ev = prov.evaluate_form(io_jar, form, declared_affected=False)
            # Because FilenameUtils is NOT Serializable, weak_v guard MUST NOT flag affected!
            self.assertNotEqual(ev.state, "affected")

    def test_spring_boot_nested_jar_and_static_reachability(self):
        # Use a real shaded app JAR built in corpus_real (shade_io_2_6_full calls FilenameUtils.normalize directly!)
        used_jar = ROOT / "pilot/work/real_corpus/jars/shade_io_2_6_full.jar"
        unused_jar = ROOT / "pilot/work/real_corpus/jars/shade_io_2_6_min_unused.jar"
        io_jar = ROOT / "pilot/work/central/commons-io-2.6.jar"
        if not (used_jar.is_file() and io_jar.is_file()):
            self.skipTest("Shaded commons-io jars not present locally.")

        touched = [{"class": "org/apache/commons/io/FilenameUtils", "method": "normalize", "kind": "changed"}]

        # 1) Direct shaded app calling FilenameUtils.normalize -> REACHABLE with concrete call chain!
        rr_used = analyze_reachability(used_jar, touched)
        self.assertEqual(rr_used.status, "REACHABLE")
        self.assertTrue(any("Main.main" in step for step in rr_used.call_chain), rr_used.call_chain)
        self.assertTrue(any("FilenameUtils.normalize" in step for step in rr_used.call_chain), rr_used.call_chain)

        # 2) Standalone library JAR -> LIBRARY_API_EXPOSED (never misreported as unreachable!)
        rr_lib = analyze_reachability(io_jar, touched)
        self.assertEqual(rr_lib.status, "LIBRARY_API_EXPOSED")

        # 3) Minimized app without FilenameUtils -> UNREACHABLE_STATIC
        if unused_jar.is_file():
            rr_un = analyze_reachability(unused_jar, touched)
            self.assertEqual(rr_un.status, "UNREACHABLE_STATIC")

        # 4) Synthetic runnable Spring Boot fat JAR wrapping shaded commons-io inside BOOT-INF/lib/
        #    (matching Main.class's exact internal class target — sound typed reachability rejects
        #    non-matching internal names that would fail with NoClassDefFoundError at runtime!)
        with tempfile.TemporaryDirectory(prefix="test-sboot-") as tmp:
            nested_lib = Path(tmp) / "shaded-io.jar"
            with zipfile.ZipFile(used_jar) as szf, zipfile.ZipFile(nested_lib, "w") as lzf:
                for nm in szf.namelist():
                    if nm.endswith(".class") and not nm.startswith("org/example/app/"):
                        lzf.writestr(nm, szf.read(nm))
            sb_jar = Path(tmp) / "demo-boot.jar"
            with zipfile.ZipFile(sb_jar, "w") as zf:
                zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nStart-Class: org.example.app.Main\n")
                zf.writestr("BOOT-INF/lib/shaded-io.jar", nested_lib.read_bytes())
                with zipfile.ZipFile(used_jar) as szf:
                    for nm in szf.namelist():
                        if nm.startswith("org/example/app/") and nm.endswith(".class"):
                            zf.writestr(f"BOOT-INF/classes/{nm}", szf.read(nm))
            prof = analyze_jar(sb_jar, inspect_nested=True, collect_calls=True, keep_classes=True)
            self.assertIn("FilenameUtils", prof.classes_by_simple)
            self.assertIn("Main", prof.classes_by_simple)
            rr_boot = analyze_reachability(sb_jar, touched, profile=prof)
            self.assertEqual(rr_boot.status, "REACHABLE")
            self.assertEqual(rr_boot.reachability_type, "TYPE1_STATIC")

    def test_obfuscation_detector_flags_proguard_obf(self):
        obf = ROOT / "pilot/work/variants/commons-io__proguard_obf.jar"
        if not obf.is_file():
            self.skipTest("proguard_obf variant not present locally.")
        prof = analyze_jar(obf, inspect_nested=False)
        self.assertTrue(prof.obfuscated)
        self.assertIn("class-names", prof.obfuscation_reason)

    def test_osv_toml_safety_guard_and_sarif_210_output(self):
        # Two copies of commons-io in same SBOM (one affected, one fixed) -> MUST NOT emit global [[IgnoredVulns]]!
        comp_multi = RecoveredComponent(
            group="commons-io", artifact="commons-io", ga="commons-io:commons-io",
            candidate_versions=["2.6", "2.7"], matched_classes=100, reference_classes=127,
            containment=0.8, affinity=1.0, certain_in_db=False, sources=["bytecode"],
            equivalence_classes=[
                {"advisories": ["CVE-2021-29425"], "versions": ["2.6"], "representative": "2.6", "advisory_count": 1},
                {"advisories": [], "versions": ["2.7"], "representative": "2.7", "advisory_count": 0},
            ],
        )
        ev_fixed = VexEvidence(
            cve="CVE-2021-29425", osv_id="GHSA-gwrp-pvrq-jmwv", ga="commons-io:commons-io",
            state="resolved_with_pedigree", confidence=0.95, detail="patched",
        )
        ev_aff = VexEvidence(
            cve="CVE-2021-29425", osv_id="GHSA-gwrp-pvrq-jmwv", ga="commons-io:commons-io",
            state="affected", confidence=0.95, detail="second copy still vulnerable",
            reachability="REACHABLE", call_chain=["App.main", "FilenameUtils.normalize"],
        )
        bundle = emit_bundle(
            artifact_name="dual.jar", outer=None, components=[comp_multi],
            vex_items=[ev_fixed, ev_aff], policy="P4_representative_vex",
        )
        self.assertEqual(bundle["osv_toml"], "")

        sarif = emit_sarif(artifact_uri="dual.jar", vex_items=[ev_fixed, ev_aff])
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        suppressed = [r for r in results if r.get("suppressions")]
        errors = [r for r in results if r["level"] == "error"]
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(len(errors), 1)
        self.assertIn("REACHABLE", errors[0]["message"]["text"])

    def test_peephole_n5_n6_n9_n12_and_checkcast_preservation(self):
        # N12: Java 8 StringBuilder chain folds to exact same canonical recipe as Java 11+ makeConcatWithConstants
        j8_concat = [
            b"\xbbC:StringBuilder", b"\x59", b"\xb7StringBuilder.<init>:()V",
            b"LDC:S:Amount: ", b"\xb6StringBuilder.append:(LString;)LStringBuilder;",
            b"\x1b", b"\xb6StringBuilder.append:(I)LStringBuilder;",
            b"LDC:S: Pieces", b"\xb6StringBuilder.append:(LString;)LStringBuilder;",
            b"\xb6StringBuilder.toString:()LString;", b"\xb0",
        ]
        j11_concat = [b"\x1b", b"STR_CONCAT:Amount: \x01 Pieces", b"\xb0"]
        j11_patched = [b"\x1b", b"STR_CONCAT:SAFE: \x01 Pieces", b"\xb0"]
        self.assertEqual(_peephole_normalize(j8_concat), _peephole_normalize(j11_concat))
        # String-literal patch in Java 11+ MUST NOT collide!
        self.assertNotEqual(_peephole_normalize(j11_concat), _peephole_normalize(j11_patched))

        # Step C: Direct `String.valueOf(Object)` feeding STR_CONCAT is stripped (JDK 8 vs JDK 11/17 parity),
        # while a nested `String.valueOf(Object)` inside a method call argument MUST be preserved!
        direct_valof = [
            b"\x2a", b"\xb8String.valueOf:(LObject;)LString;",
            b"STR_CONCAT:File \x01 exists", b"\xb0",
        ]
        without_valof = [b"\x2a", b"STR_CONCAT:File \x01 exists", b"\xb0"]
        self.assertEqual(_peephole_normalize(direct_valof), _peephole_normalize(without_valof))

        nested_valof = [
            b"\x2a", b"\x2b", b"\x2c", b"\xb8String.valueOf:(LObject;)LString;",
            b"\xb9Map.put:(LObject;LObject;)LObject;",
            b"\xb8String.valueOf:(LObject;)LString;",
            b"STR_CONCAT:res=\x01", b"\xb0",
        ]
        nested_no_inner = [
            b"\x2a", b"\x2b", b"\x2c",
            b"\xb9Map.put:(LObject;LObject;)LObject;",
            b"STR_CONCAT:res=\x01", b"\xb0",
        ]
        # Outer compiler-inserted String.valueOf is stripped, inner user-written String.valueOf is kept!
        self.assertNotEqual(_peephole_normalize(nested_valof), _peephole_normalize(nested_no_inner))
        self.assertIn(b"\xb8String.valueOf:(LObject;)LString;", _peephole_normalize(nested_valof))

        # N5: Pure constant StringBuilder chain folds to single constant string LDC
        j7_const = [
            b"\xbbC:StringBuilder", b"\x59", b"\xb7StringBuilder.<init>:()V",
            b"LDC:S:Hello ", b"\xb6StringBuilder.append:(LString;)LStringBuilder;",
            b"LDC:S:World", b"\xb6StringBuilder.append:(LString;)LStringBuilder;",
            b"\xb6StringBuilder.toString:()LString;",
        ]
        self.assertEqual(_peephole_normalize(j7_const), [b"LDC:S:Hello World"])

        # N6/N11: Object.getClass()+pop <-> Objects.requireNonNull()+pop
        self.assertEqual(
            _peephole_normalize([b"\xb6Object.getClass:()LClass;", b"\x57"]),
            _peephole_normalize([b"\xb8Objects.requireNonNull:(LObject;)LObject;", b"\x57"]),
        )
        # Non-discarded getClass() (no pop) is NOT touched
        self.assertNotEqual(
            _peephole_normalize([b"\xb6Object.getClass:()LClass;", b"\xb0"]),
            _peephole_normalize([b"\xb8Objects.requireNonNull:(LObject;)LObject;", b"\xb0"]),
        )

        # N9: Consecutive duplicate checkcast collapses, while single real checkcast is preserved (avoiding N16 risk)
        self.assertEqual(
            _peephole_normalize([b"\xc0C:String", b"\xc0C:String", b"\xb0"]),
            _peephole_normalize([b"\xc0C:String", b"\xb0"]),
        )
        self.assertNotEqual(
            _peephole_normalize([b"\xc0C:String", b"\xb0"]),
            _peephole_normalize([b"\xb0"]),
        )

    def test_cross_jdk8_vs_jdk17_invariance_on_recompiled_real_libraries(self):
        # Verify real Java 8 vs Java 17 recompiled classes in pilot/work/recompile achieve high invariance
        r8_dir = ROOT / "pilot/work/recompile/commons-io/javac8"
        r17_dir = ROOT / "pilot/work/recompile/commons-io/javac17"
        if not (r8_dir.is_dir() and r17_dir.is_dir()):
            self.skipTest("Recompiled commons-io fixtures not present locally.")
        c8 = {p.relative_to(r8_dir).as_posix(): p for p in r8_dir.rglob("*.class")}
        c17 = {p.relative_to(r17_dir).as_posix(): p for p in r17_dir.rglob("*.class")}
        shared = sorted(set(c8) & set(c17))
        self.assertGreater(len(shared), 100)
        matched = 0
        for rel in shared:
            if parse_classfile(c8[rel].read_bytes()).norm_class_hash == parse_classfile(c17[rel].read_bytes()).norm_class_hash:
                matched += 1
        # Must exceed 95% invariance across Java 8 -> Java 17 target level change
        self.assertGreater(matched / len(shared), 0.95, f"Only {matched}/{len(shared)} matched across javac8 vs javac17")

    def test_nested_jar_truncation_is_reported_explicitly(self):
        io_jar = ROOT / "pilot/work/central/commons-io-2.6.jar"
        if not io_jar.is_file():
            self.skipTest("commons-io-2.6.jar not present locally.")
        raw_inner = io_jar.read_bytes()
        with tempfile.TemporaryDirectory(prefix="test-nest-") as tmp:
            fat = Path(tmp) / "many-nested.jar"
            with zipfile.ZipFile(fat, "w") as zf:
                for i in range(5):
                    zf.writestr(f"BOOT-INF/lib/dep-{i}.jar", raw_inner)
            stats: dict[str, int] = {}
            list(iter_jar_classes(fat, inspect_nested=True, max_nested=2, only_simple_names={"FilenameUtils"}, stats_out=stats))
            self.assertEqual(stats["nested_jars_scanned"], 2)
            self.assertEqual(stats["nested_jars_truncated"], 3)

    def test_cfg_markers_distinguish_if_move_try_catch_move_and_loop_direction(self):
        import struct

        def _assemble(cls_name: str, methods: list[tuple[str, str, bytes, list[tuple[int, int, int, str | None]]]]) -> bytes:
            cp: list[bytes] = []
            utfs: dict[str, int] = {}
            clss: dict[str, int] = {}

            def add_utf(s: str) -> int:
                if s not in utfs:
                    b = s.encode("utf-8")
                    cp.append(b"\x01" + struct.pack(">H", len(b)) + b)
                    utfs[s] = len(cp)
                return utfs[s]

            def add_cls(s: str) -> int:
                if s not in clss:
                    u = add_utf(s)
                    cp.append(b"\x07" + struct.pack(">H", u))
                    clss[s] = len(cp)
                return clss[s]

            this_i = add_cls(cls_name)
            sup_i = add_cls("java/lang/Object")
            code_u = add_utf("Code")
            m_blobs: list[bytes] = []
            for mn, md, bc, excs in methods:
                mi, di = add_utf(mn), add_utf(md)
                eb = bytearray()
                for s_, e_, h_, ct in excs:
                    eb += struct.pack(">HHHH", s_, e_, h_, add_cls(ct) if ct else 0)
                cb = struct.pack(">HHI", 4, 4, len(bc)) + bc + struct.pack(">H", len(excs)) + bytes(eb) + struct.pack(">H", 0)
                m_blobs.append(struct.pack(">HHHH", 1, mi, di, 1) + struct.pack(">HI", code_u, len(cb)) + cb)
            out = bytearray(b"\xCA\xFE\xBA\xBE" + struct.pack(">HHH", 0, 52, len(cp) + 1))
            for e in cp:
                out += e
            out += struct.pack(">HHHHH", 0x0021, this_i, sup_i, 0, 0)
            out += struct.pack(">H", len(m_blobs))
            for mb in m_blobs:
                out += mb
            out += struct.pack(">H", 0)
            return bytes(out)

        # 1) Statement moved out of vs into an `if` branch (`TGT` moves from pc 6 to pc 8)
        ci_if = parse_classfile(
            _assemble("p/CfgIf", [
                ("outside", "(I)V", b"\x1b\x99\x00\x05\x04\x57\x05\x57\xb1", []),
                ("inside", "(I)V", b"\x1b\x99\x00\x07\x04\x57\x05\x57\xb1", []),
            ]),
            keep_tokens=True,
        )
        self.assertNotEqual(
            ci_if.methods[("outside", "(I)V")].norm_hash,
            ci_if.methods[("inside", "(I)V")].norm_hash,
        )
        self.assertIn(b"TGT", ci_if.methods[("outside", "(I)V")].norm_tokens)

        # 2) Statement moved out of vs into typed `try-catch` (`TRY_E` moves from pc 2 to pc 4)
        try_bc = b"\x04\x57\x05\x57\xa7\x00\x04\x4c\xb1"
        ci_try = parse_classfile(
            _assemble("p/CfgTry", [
                ("outside", "()V", try_bc, [(0, 2, 7, "java/lang/RuntimeException")]),
                ("inside", "()V", try_bc, [(0, 4, 7, "java/lang/RuntimeException")]),
            ]),
            keep_tokens=True,
        )
        self.assertNotEqual(
            ci_try.methods[("outside", "()V")].norm_hash,
            ci_try.methods[("inside", "()V")].norm_hash,
        )
        self.assertIn(b"TRY_S:C:RuntimeException", ci_try.methods[("outside", "()V")].norm_tokens)

        # 3) Forward jump (`GOTO:F`) vs loop backward jump (`GOTO:B`)
        ci_loop = parse_classfile(
            _assemble("p/CfgLoop", [
                ("fwd", "()V", b"\x04\x57\xa7\x00\x03\xb1", []),
                ("bwd", "()V", b"\x04\x57\xa7\xff\xfe\xb1", []),
            ]),
            keep_tokens=True,
        )
        self.assertNotEqual(
            ci_loop.methods[("fwd", "()V")].norm_hash,
            ci_loop.methods[("bwd", "()V")].norm_hash,
        )
        self.assertIn(b"GOTO:F", ci_loop.methods[("fwd", "()V")].norm_tokens)
        self.assertIn(b"GOTO:B", ci_loop.methods[("bwd", "()V")].norm_tokens)

    def test_lambda_bsm_preservation_multianewarray_and_cp_float_int(self):
        import struct
        from sbom_recovery.bytecode import _semantic_node_label

        def _make_indy_class(pkg_prefix: str, target_method: str, lambda_body: bytes) -> bytes:
            cp: list[bytes] = []
            utfs: dict[str, int] = {}

            def add_cp(b: bytes) -> int:
                cp.append(b)
                return len(cp)

            def add_utf(s: str) -> int:
                if s not in utfs:
                    enc = s.encode("utf-8")
                    utfs[s] = add_cp(b"\x01" + struct.pack(">H", len(enc)) + enc)
                return utfs[s]

            def add_cls(s: str) -> int:
                return add_cp(b"\x07" + struct.pack(">H", add_utf(s)))

            def add_nat(name: str, desc: str) -> int:
                return add_cp(b"\x0c" + struct.pack(">HH", add_utf(name), add_utf(desc)))

            def add_mref(cls_name: str, name: str, desc: str) -> int:
                return add_cp(b"\x0a" + struct.pack(">HH", add_cls(cls_name), add_nat(name, desc)))

            this_i = add_cls(f"{pkg_prefix}/Guard")
            sup_i = add_cls("java/lang/Object")
            code_u = add_utf("Code")
            bsm_u = add_utf("BootstrapMethods")

            bsm_mref = add_mref(
                "java/lang/invoke/LambdaMetafactory",
                "metafactory",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
                "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)"
                "Ljava/lang/invoke/CallSite;",
            )
            bsm_mh = add_cp(b"\x0f\x06" + struct.pack(">H", bsm_mref))
            tgt_mref = add_mref(f"{pkg_prefix}/Auth", target_method, "(Ljava/lang/Object;)Z")
            tgt_mh = add_cp(b"\x0f\x06" + struct.pack(">H", tgt_mref))
            indy_nat = add_nat("test", "()Ljava/util/function/Predicate;")
            indy_cp = add_cp(b"\x12" + struct.pack(">HH", 0, indy_nat))

            arr_cls = add_cls("[[Ljava/lang/String;")
            int_cp = add_cp(b"\x03" + bytes.fromhex("3f800000"))
            flt_cp = add_cp(b"\x04" + bytes.fromhex("3f800000"))

            # Method 1: invokedynamic calling target_method
            bc_run = b"\xba" + struct.pack(">H", indy_cp) + b"\x00\x00\xb0"
            # Method 2: multianewarray 2D
            bc_arr = b"\x04\x05\xc5" + struct.pack(">H", arr_cls) + b"\x02\xb0"
            # Method 3 & 4: int vs float with same 4 raw bytes 0x3f800000
            bc_int = b"\x13" + struct.pack(">H", int_cp) + b"\xac"
            bc_flt = b"\x13" + struct.pack(">H", flt_cp) + b"\xae"

            method_defs = [
                (0x0001, "getPred", "()Ljava/util/function/Predicate;", bc_run),
                (0x0001, "mkArr", "()[[Ljava/lang/String;", bc_arr),
                (0x0001, "retInt", "()I", bc_int),
                (0x0001, "retFlt", "()F", bc_flt),
                (0x100A, "lambda$check$0", "()I", lambda_body),
            ]
            m_blobs = []
            for acc, mn, md, bc in method_defs:
                mi, di = add_utf(mn), add_utf(md)
                cb = struct.pack(">HHI", 4, 4, len(bc)) + bc + struct.pack(">HH", 0, 0)
                m_blobs.append(struct.pack(">HHHH", acc, mi, di, 1) + struct.pack(">HI", code_u, len(cb)) + cb)

            bsm_attr = struct.pack(">HHHH", 1, bsm_mh, 1, tgt_mh)
            out = bytearray(b"\xCA\xFE\xBA\xBE" + struct.pack(">HHH", 0, 52, len(cp) + 1))
            for e in cp:
                out += e
            out += struct.pack(">HHHHH", 0x0021, this_i, sup_i, 0, 0)
            out += struct.pack(">H", len(m_blobs))
            for mb in m_blobs:
                out += mb
            out += struct.pack(">H", 1) + struct.pack(">HI", bsm_u, len(bsm_attr)) + bsm_attr
            return bytes(out)

        c_allow = parse_classfile(_make_indy_class("com/acme", "allowAll", b"\x04\xac"), keep_tokens=True)
        c_allow_reloc = parse_classfile(_make_indy_class("org/shaded/acme", "allowAll", b"\x04\xac"), keep_tokens=True)
        c_verify = parse_classfile(_make_indy_class("com/acme", "verifyToken", b"\x04\xac"), keep_tokens=True)
        c_lam_mod = parse_classfile(_make_indy_class("com/acme", "allowAll", b"\x03\xac"), keep_tokens=True)

        # 1) Relocation-invariant for identical lambda target
        self.assertEqual(c_allow.methods[("getPred", "()LPredicate;")].norm_hash, c_allow_reloc.methods[("getPred", "()LPredicate;")].norm_hash)
        self.assertEqual(c_allow.norm_class_hash, c_allow_reloc.norm_class_hash)
        # 2) Changing BSM target method MUST change norm_hash and norm_class_hash
        self.assertNotEqual(c_allow.methods[("getPred", "()LPredicate;")].norm_hash, c_verify.methods[("getPred", "()LPredicate;")].norm_hash)
        self.assertNotEqual(c_allow.norm_class_hash, c_verify.norm_class_hash)
        # 3) Changing synthetic lambda$ body MUST change norm_class_hash
        self.assertNotEqual(c_allow.norm_class_hash, c_lam_mod.norm_class_hash)
        # 4) multianewarray encodes dims in-token (no bogus standalone 0x02 token) and decodes dims=2
        arr_toks = c_allow.methods[("mkArr", "()[[LString;")].norm_tokens
        c5_toks = [t for t in arr_toks if t and t[0] == 0xC5]
        self.assertEqual(len(c5_toks), 1)
        self.assertNotIn(b"\x02", arr_toks)
        _, pops, pushes = _semantic_node_label(c5_toks[0])
        self.assertEqual((pops, pushes), (2, 1))
        # 5) CP Integer vs Float with identical raw hex MUST NOT collide
        self.assertNotEqual(c_allow.methods[("retInt", "()I")].norm_tokens[0], c_allow.methods[("retFlt", "()F")].norm_tokens[0])


if __name__ == "__main__":
    unittest.main()
