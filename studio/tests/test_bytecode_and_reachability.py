"""Unit & integration tests for pure-Python bytecode normalization, nested JARs, weak_v guards, and reachability."""

from __future__ import annotations

import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from sbom_recovery.bytecode import analyze_jar, parse_classfile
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

        # 4) Synthetic Spring Boot fat JAR wrapping commons-io-2.6.jar inside BOOT-INF/lib/
        with tempfile.TemporaryDirectory(prefix="test-sboot-") as tmp:
            sb_jar = Path(tmp) / "demo-boot.jar"
            with zipfile.ZipFile(sb_jar, "w") as zf:
                zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nStart-Class: org.example.app.Main\n")
                zf.writestr("BOOT-INF/lib/commons-io-2.6.jar", io_jar.read_bytes())
                # Copy Main.class from shade_io_2_6_full into BOOT-INF/classes
                with zipfile.ZipFile(used_jar) as szf:
                    for nm in szf.namelist():
                        if nm.startswith("org/example/app/") and nm.endswith(".class"):
                            zf.writestr(f"BOOT-INF/classes/{nm}", szf.read(nm))
            prof = analyze_jar(sb_jar, inspect_nested=True, collect_calls=True, keep_classes=True)
            self.assertIn("FilenameUtils", prof.classes_by_simple)
            self.assertIn("Main", prof.classes_by_simple)
            rr_boot = analyze_reachability(sb_jar, touched, profile=prof)
            self.assertEqual(rr_boot.status, "REACHABLE")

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


if __name__ == "__main__":
    unittest.main()
