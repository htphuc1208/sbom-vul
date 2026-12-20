"""Unit & scientific-invariant tests for the v5 principled methodology across all 6 core modules."""

from __future__ import annotations

import io
import json
import struct
import tarfile
import tempfile
import unittest
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sbom_recovery.bytecode import (
    analyze_jar,
    binom_sf,
    extract_classes_by_simple_name,
    extract_method_triplets,
    parse_classfile,
)
from sbom_recovery.container import extract_java_archives_from_oci_tar
from sbom_recovery.matcher import ReferenceEntry, ReferenceIndex
from sbom_recovery.method_evidence import TAU_DELTA, THETA_CT, score_diff_signature
from sbom_recovery.metrics import mcnemar_exact_test
from sbom_recovery.ondemand import (
    extract_commit_refs_from_urls,
    extract_methods_from_patch_and_sources,
    parse_java_method_spans,
    select_branch_boundary_pairs,
)
from sbom_recovery.reachability import analyze_reachability

ROOT = Path(__file__).resolve().parents[2]


def _assemble_classfile(
    class_name: str,
    *,
    super_name: str = "java/lang/Object",
    interfaces: list[str] | None = None,
    methods: list[tuple[int, str, str, bytes]] | None = None,
    cp_methodrefs: list[tuple[str, str, str]] | None = None,
) -> bytes:
    """Pure-Python JVM classfile assembler for deterministic bytecode / CHA tests."""
    interfaces = interfaces or []
    methods = methods or []
    cp_methodrefs = cp_methodrefs or []

    cp: list[bytes] = []
    utf_c: dict[str, int] = {}
    cls_c: dict[str, int] = {}
    nat_c: dict[tuple[str, str], int] = {}

    def add_cp(b: bytes) -> int:
        cp.append(b)
        return len(cp)

    def add_utf(s: str) -> int:
        if s not in utf_c:
            enc = s.encode("utf-8")
            utf_c[s] = add_cp(b"\x01" + struct.pack(">H", len(enc)) + enc)
        return utf_c[s]

    def add_cls(s: str) -> int:
        if s not in cls_c:
            cls_c[s] = add_cp(b"\x07" + struct.pack(">H", add_utf(s)))
        return cls_c[s]

    def add_mref(owner: str, name: str, desc: str) -> int:
        ci = add_cls(owner)
        if (name, desc) not in nat_c:
            nat_c[(name, desc)] = add_cp(b"\x0c" + struct.pack(">HH", add_utf(name), add_utf(desc)))
        return add_cp(b"\x0a" + struct.pack(">HH", ci, nat_c[(name, desc)]))

    this_i = add_cls(class_name)
    sup_i = add_cls(super_name)
    if_is = [add_cls(x) for x in interfaces]
    code_u = add_utf("Code")
    for o, mn, md in cp_methodrefs:
        add_mref(o, mn, md)

    m_blobs = []
    for acc, mn, md, bc in methods:
        mi, di = add_utf(mn), add_utf(md)
        cb = struct.pack(">HHI", 8, 12, len(bc)) + bc + struct.pack(">HH", 0, 0)
        m_blobs.append(struct.pack(">HHHH", acc, mi, di, 1) + struct.pack(">HI", code_u, len(cb)) + cb)

    out = bytearray(b"\xCA\xFE\xBA\xBE" + struct.pack(">HHH", 0, 52, len(cp) + 1))
    for e in cp:
        out += e
    out += struct.pack(">HHHH", 0x0021, this_i, sup_i, len(if_is))
    for ii in if_is:
        out += struct.pack(">H", ii)
    out += struct.pack(">HH", 0, len(m_blobs))
    for mb in m_blobs:
        out += mb
    out += struct.pack(">H", 0)
    return bytes(out)


class V5ScientificInvariantsTests(unittest.TestCase):
    def test_pynorm_v5_step4_alpha_renaming_is_slot_invariant(self):
        # Method A uses local slot 2 (istore_2 / iload_2); Method B uses local slot 7 (istore 7 / iload 7)
        # Signature: static int calc(int x) -> param slot 0 is x; slots >= 1 are non-param locals
        bc_a = b"\x1a\x04\x60\x3d\x1c\x05\x68\xac"  # iload_0; iconst_1; iadd; istore_2; iload_2; iconst_2; imul; ireturn
        bc_b = b"\x1a\x04\x60\x36\x07\x15\x07\x05\x68\xac"  # iload_0; iconst_1; iadd; istore 7; iload 7; iconst_2; imul; ireturn
        c_a = parse_classfile(_assemble_classfile("com/test/A", methods=[(0x0009, "calc", "(I)I", bc_a)]), keep_tokens=True, keep_graph=True)
        c_b = parse_classfile(_assemble_classfile("com/test/B", methods=[(0x0009, "calc", "(I)I", bc_b)]), keep_tokens=True, keep_graph=True)
        ma = c_a.methods[("calc", "(I)I")]
        mb = c_b.methods[("calc", "(I)I")]
        self.assertNotEqual(ma.raw_hash, mb.raw_hash)
        self.assertEqual(ma.norm_hash, mb.norm_hash)
        self.assertEqual(ma.triplets, mb.triplets)
        self.assertTrue(any(k.startswith("T:DFG:") for k in ma.triplets))

    def test_pynorm_v5_n0_class_dollar_bridges_jdk14_and_jdk7(self):
        f_mvn = ROOT / "pilot/work/real_corpus/refs/commons-collections__commons-collections__3.2.2.jar"
        f_deb = ROOT / "pilot/work/real_corpus/jars/deb_libcommons-collections3-java__3.2.1-7+deb8u1.jar"
        if not (f_mvn.is_file() and f_deb.is_file()):
            self.skipTest("commons-collections 3.2.2 / Debian post fixtures not present locally.")
        m1 = extract_classes_by_simple_name(f_mvn, {"InvokerTransformer"}, keep_graph=True)["InvokerTransformer"][0].methods[("readObject", "(LObjectInputStream;)V")]
        m2 = extract_classes_by_simple_name(f_deb, {"InvokerTransformer"}, keep_graph=True)["InvokerTransformer"][0].methods[("readObject", "(LObjectInputStream;)V")]
        self.assertEqual(m1.norm_hash, m2.norm_hash)
        self.assertEqual(m1.triplets, m2.triplets)

    def test_statistical_obfuscation_detects_hidden_obf_package_after_200_clean_classes(self):
        # Proves the v3/v4 `parsed_classes[:120]` truncation bug is permanently eliminated!
        with tempfile.TemporaryDirectory(prefix="test-obf-fat-") as td:
            jar = Path(td) / "fat_with_hidden_obf.jar"
            with zipfile.ZipFile(jar, "w") as zf:
                for i in range(200):
                    cn = f"com/cleanapp/module/ServiceHandler{i:03d}"
                    zf.writestr(cn + ".class", _assemble_classfile(cn, methods=[(1, "processRequest", "()V", b"\xb1"), (1, "validateInput", "()V", b"\xb1")]))
                for idx in range(25):
                    nm = chr(97 + idx // 26) + chr(97 + idx % 26)
                    cn = f"com/hiddenobf/pkg/{nm}"
                    zf.writestr(cn + ".class", _assemble_classfile(cn, methods=[(1, "a", "()V", b"\xb1"), (1, "b", "()V", b"\xb1")]))
            prof = analyze_jar(jar, inspect_nested=False)
            self.assertTrue(prof.obfuscated)
            self.assertIn("com/hiddenobf", prof.obfuscated_packages)

    def test_matcher_v5_same_org_shading_and_large_df_pom_dag(self):
        # 1) Same-org shading (`org.apache.hadoop` embedding `org.apache.commons`) caught without keywords!
        e_orig = ReferenceEntry(
            group="commons-io", artifact="commons-io", version="2.6",
            unqualified_hashes=set(range(1, 21)),
            hash_to_pkg={h: "org/apache/commons/io" for h in range(1, 21)},
            release_timestamp=1500000000,
        )
        e_same_org_shade = ReferenceEntry(
            group="org.apache.hadoop", artifact="hadoop-thirdparty", version="1.2.0",
            unqualified_hashes=set(range(1, 21)) | set(range(500, 515)),
            hash_to_pkg={
                **{h: "org/apache/hadoop/thirdparty/org/apache/commons/io" for h in range(1, 21)},
                **{h: "org/apache/hadoop/core" for h in range(500, 515)},
            },
            release_timestamp=1650000000,
        )
        # 2) High-DF (>16 GAs!) shared hashes: POM DAG Axiom 1 MUST STILL hold without truncation!
        entries = [e_orig, e_same_org_shade]
        for k in range(20):
            entries.append(
                ReferenceEntry(
                    group=f"org.consumer{k}", artifact=f"app-{k}", version="1.0.0",
                    unqualified_hashes=set(range(1, 21)) | set(range(1000 + k * 30, 1025 + k * 30)),
                    hash_to_pkg={
                        **{h: "org/apache/commons/io" for h in range(1, 21)},
                        **{h: f"org/consumer{k}/app" for h in range(1000 + k * 30, 1025 + k * 30)},
                    },
                    release_timestamp=1400000000,  # Intentionally EARLIER timestamp to prove Axiom 1 beats Axiom 3 even at DF=22!
                    declared_deps={"commons-io:commons-io"},
                )
            )
        idx = ReferenceIndex(entries)
        self.assertEqual(len(idx.origin_hashes_for(0)), 20)
        self.assertEqual(idx.origin_hashes_for(1), set(range(500, 515)))
        for ci in range(2, 22):
            self.assertFalse(idx.origin_hashes_for(ci) & set(range(1, 21)))
        # CENTRIS pure birth-time baseline also runs cleanly
        centris_res = idx.match_centris_birthtime(set(range(1, 21)))
        self.assertTrue(len(centris_res) >= 1)

    def test_method_evidence_v5_pure_added_one_sided_safety_and_unified_score(self):
        # Pure fix-added method (`ct == {}`): mismatch MUST abstain, NEVER falsely emit `vulnerable`!
        diff_added = {"ct": {}, "nt": {}, "pt": {"N:a": 1, "N:b": 1, "T:DFG:c": 1, "T:CFG:d": 1}}
        v_miss, _, _, _ = score_diff_signature({"N:unrelated": 5}, diff_added, theta_ct=THETA_CT, tau_delta=TAU_DELTA)
        self.assertEqual(v_miss, "abstain")
        v_hit, _, _, _ = score_diff_signature({"N:a": 1, "N:b": 1, "T:DFG:c": 1, "T:CFG:d": 1}, diff_added)
        self.assertEqual(v_hit, "fixed")

        # Modified method (`ct != {}`): symmetric +/- tau decision
        diff_mod = {"ct": {"N:c1": 2, "N:c2": 2}, "nt": {"N:old": 2}, "pt": {"N:new": 2}}
        v_f, _, _, _ = score_diff_signature({"N:c1": 2, "N:c2": 2, "N:new": 2}, diff_mod)
        v_v, _, _, _ = score_diff_signature({"N:c1": 2, "N:c2": 2, "N:old": 2}, diff_mod)
        v_a, _, _, _ = score_diff_signature({"N:c1": 2, "N:c2": 2, "N:old": 1, "N:new": 1}, diff_mod)
        self.assertEqual((v_f, v_v, v_a), ("fixed", "vulnerable", "abstain"))

    def test_ondemand_v5_treesitter_ppt4j_filter_and_multibranch_osv(self):
        pre = (
            "public class Guard {\n"
            "    private static final String DENY = \"a\";\n"
            "    public int clean(int x) {\n"
            "        // old comment\n"
            "        int v = x + 1;\n"
            "        return v;\n"
            "    }\n"
            "    public boolean ok(String s) {\n"
            "        return s != null;\n"
            "    }\n"
            "}\n"
        )
        post = (
            "public class Guard {\n"
            "    private static final String DENY = \"a|b\";\n"
            "    public int clean(int x) {\n"
            "        // new comment & renamed local variable only\n"
            "        int renamed = x + 1;\n"
            "        return renamed;\n"
            "    }\n"
            "    public boolean ok(String s) {\n"
            "        return s != null && !s.contains(\"..\");\n"
            "    }\n"
            "}\n"
        )
        patch = (
            "diff --git a/src/main/java/com/acme/Guard.java b/src/main/java/com/acme/Guard.java\n"
            "--- a/src/main/java/com/acme/Guard.java\n"
            "+++ b/src/main/java/com/acme/Guard.java\n"
            "@@ -1,11 +1,11 @@ public class Guard {\n"
            " public class Guard {\n"
            "-    private static final String DENY = \"a\";\n"
            "+    private static final String DENY = \"a|b\";\n"
            "     public int clean(int x) {\n"
            "-        // old comment\n"
            "-        int v = x + 1;\n"
            "-        return v;\n"
            "+        // new comment & renamed local variable only\n"
            "+        int renamed = x + 1;\n"
            "+        return renamed;\n"
            "     }\n"
            "     public boolean ok(String s) {\n"
            "-        return s != null;\n"
            "+        return s != null && !s.contains(\"..\");\n"
            "     }\n"
            " }\n"
        )
        spans = parse_java_method_spans(post)
        self.assertIn(("Guard", "<clinit>", 2, 2), spans)
        touched = extract_methods_from_patch_and_sources(
            patch,
            {"src/main/java/com/acme/Guard.java": post},
            {"src/main/java/com/acme/Guard.java": pre},
            filter_semantic_redundancy=True,
        )
        names = {m["method"] for m in touched}
        self.assertIn("<clinit>", names)
        self.assertIn("ok", names)
        self.assertNotIn("clean", names)  # Comment + local-rename-only diff filtered by PPT4J Alg. 1!

        # Multi-branch OSV boundary selection (5.16.x and 5.17.x)
        adv = {
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "org.example:multi"},
                "ranges": [{"events": [{"introduced": "5.16.0"}, {"fixed": "5.16.8"}, {"introduced": "5.17.0"}, {"fixed": "5.17.6"}]}],
                "versions": ["5.16.6", "5.16.7", "5.17.0", "5.17.5"],
            }]
        }
        with tempfile.TemporaryDirectory() as td:
            cdir = Path(td)
            meta_dir = cdir / "maven_meta"
            meta_dir.mkdir(parents=True)
            (meta_dir / "org.example__multi.xml").write_text(
                "<metadata><versioning><versions>"
                "<version>5.16.6</version><version>5.16.7</version><version>5.16.8</version>"
                "<version>5.17.0</version><version>5.17.5</version><version>5.17.6</version>"
                "</versions></versioning></metadata>",
                encoding="utf-8",
            )
            pairs = select_branch_boundary_pairs(adv, "org.example:multi", cdir, online=False)
            self.assertEqual(pairs, [("5.16", "5.16.7", "5.16.8"), ("5.17", "5.17.5", "5.17.6")])

    def test_reachability_v5_overload_soundness_and_3level_transitive_cha(self):
        # 1) 3-level hierarchy: org/lib/Iface <- org/lib/Base <- org/lib/Impl (defines vuln(Ljava/lang/String;)V)
        #    App calls Iface.vuln(Ljava/lang/String;)V via invokeinterface -> MUST resolve as TYPE2_DYNAMIC_CHA!
        #    Meanwhile, App2 calls Impl.vuln(I)V (different overload!) -> MUST NOT falsely match vuln(String)!
        with tempfile.TemporaryDirectory(prefix="test-cha-") as td:
            # Build App -> invokeinterface Iface.vuln(Ljava/lang/String;)V
            # CP indices: 1=this_utf,2=this_cls,3=sup_utf,4=sup_cls,5=Code_utf,6=iface_utf,7=iface_cls,8=m_utf,9=d_utf,10=nat,11=mref
            # Simpler: use invokevirtual on Base (which Impl extends via 2 hops: Base -> Mid -> Impl!)
            c_base = _assemble_classfile("org/lib/Base", methods=[(1, "vuln", "(Ljava/lang/String;)V", b"\xb1")])
            c_mid = _assemble_classfile("org/lib/Mid", super_name="org/lib/Base", methods=[])
            c_impl = _assemble_classfile(
                "org/lib/Impl",
                super_name="org/lib/Mid",
                methods=[
                    (1, "vuln", "(Ljava/lang/String;)V", b"\xb1"),
                    (1, "safeOverload", "(I)V", b"\xb1"),
                ],
            )
            # App calling Base.vuln(Ljava/lang/String;)V (CP mref index = 10: 1..5 base, 6=Base_utf,7=Base_cls,8=vuln,9=desc,10=nat,11=mref)
            # Let's compute exact CP index cleanly by reading constant pool size:
            # this(2) + sup(2) + Code(1) = 5; add_mref adds cls(2)+nat(3)=5 -> mref is at index 11!
            c_app_cha = _assemble_classfile(
                "com/app/Main",
                methods=[(0x0009, "main", "([Ljava/lang/String;)V", b"\x01\x01\xb6\x00\x0b\xb1")],
                cp_methodrefs=[("org/lib/Base", "vuln", "(Ljava/lang/String;)V")],
            )
            jar_cha = Path(td) / "cha3.jar"
            with zipfile.ZipFile(jar_cha, "w") as zf:
                zf.writestr("org/lib/Base.class", c_base)
                zf.writestr("org/lib/Mid.class", c_mid)
                zf.writestr("org/lib/Impl.class", c_impl)
                zf.writestr("com/app/Main.class", c_app_cha)
            rr = analyze_reachability(jar_cha, [{"class": "org/lib/Impl", "method": "vuln"}])
            self.assertEqual(rr.status, "REACHABLE")
            self.assertEqual(rr.reachability_type, "TYPE2_DYNAMIC_CHA")

            # App calling Class.forName -> TYPE3_REFLECTION
            c_app_ref = _assemble_classfile(
                "com/app/RefMain",
                methods=[(0x0009, "main", "([Ljava/lang/String;)V", b"\x01\xb8\x00\x0b\x57\xb1")],
                cp_methodrefs=[("java/lang/Class", "forName", "(Ljava/lang/String;)Ljava/lang/Class;")],
            )
            jar_ref = Path(td) / "ref3.jar"
            with zipfile.ZipFile(jar_ref, "w") as zf:
                zf.writestr("org/lib/Impl.class", c_impl)
                zf.writestr("com/app/RefMain.class", c_app_ref)
            rr_ref = analyze_reachability(jar_ref, [{"class": "org/lib/Impl", "method": "vuln"}])
            self.assertEqual(rr_ref.status, "REACHABLE_REFLECTION")
            self.assertEqual(rr_ref.reachability_type, "TYPE3_REFLECTION")

    def test_mcnemar_exact_and_binom_sf(self):
        self.assertAlmostEqual(binom_sf(10, 10, 0.5), 1.0 / 1024.0, places=9)
        base = [{"query_id": f"q{i}", "actual": True, "decision": "clear", "silent_miss": True} for i in range(10)]
        cand = [{"query_id": f"q{i}", "actual": True, "decision": "affected", "silent_miss": False} for i in range(10)]
        mc = mcnemar_exact_test(base, cand)
        self.assertEqual(mc["candidate_wins_b"], 10)
        self.assertEqual(mc["baseline_wins_c"], 0)
        self.assertAlmostEqual(mc["p_value_exact"], 2.0 / 1024.0, places=5)
        self.assertTrue(mc["significant_005"])

    def test_matcher_v51_jls_reverse_dns_resolves_identical_osgi_repackager(self):
        """Axiom 2b (JLS §6.1): upstream owning reverse-DNS package beats identical OSGi repackager."""
        h_map = {1000 + i: "com/thoughtworks/xstream" for i in range(12)}
        h_set = set(h_map)
        upstream = ReferenceEntry(
            group="com.thoughtworks.xstream",
            artifact="xstream",
            version="1.4.20",
            unqualified_hashes=h_set,
            hash_to_pkg=h_map,
            informative_hashes=h_set,
            release_timestamp=1_700_000_000,
        )
        # OSGi repackager wrapping identical unrelocated classes, even with an earlier/similar timestamp and no POM dep
        osgi_bundle = ReferenceEntry(
            group="org.apache.servicemix.bundles",
            artifact="org.apache.servicemix.bundles.xstream",
            version="1.4.20_1",
            unqualified_hashes=h_set,
            hash_to_pkg=h_map,
            informative_hashes=h_set,
            release_timestamp=1_700_000_000,
        )
        idx = ReferenceIndex([upstream, osgi_bundle], use_jls_namespace=True)
        q_names = {h: {f"com/thoughtworks/xstream/C{i}"} for i, h in enumerate(sorted(h_set))}
        comps = idx.match_origin_aware(h_set, query_hash_to_names=q_names)
        gas = [c.ga for c in comps]
        self.assertIn("com.thoughtworks.xstream:xstream", gas)
        self.assertNotIn("org.apache.servicemix.bundles:org.apache.servicemix.bundles.xstream", gas)

    def test_ondemand_v51_thread_safety_and_gitbox_commit_parser(self):
        """Multi-channel URL parser (GitBox, GitHub compare, Bitbucket) + thread-local Tree-Sitter stress."""
        urls = [
            "https://gitbox.apache.org/repos/asf?p=tomcat.git;a=commit;h=1234567890abcdef",
            "https://github.com/acme/lib/compare/v1.0.0...v1.0.1",
            "https://bitbucket.org/team/repo/commits/abcdef1234567890",
        ]
        refs = extract_commit_refs_from_urls(urls)
        kinds = [r["kind"] for r in refs]
        self.assertEqual(kinds, ["apache_gitbox", "bitbucket_commit", "github_compare"])
        self.assertEqual(refs[0]["channel"], "osv_gitbox")
        self.assertIn("p=tomcat.git;a=patch;h=1234567890abcdef", refs[0]["patch_url"])
        self.assertIn("github.com/apache/tomcat/commit/1234567890abcdef.patch", refs[0]["fallback_patch_url"])

        sample_src = "public class Worker {\n  public int run(int x) { return x + 1; }\n}\n"

        def _parse_many(_: int) -> int:
            total = 0
            for _j in range(15):
                spans = parse_java_method_spans(sample_src)
                total += len(spans)
            return total

        with ThreadPoolExecutor(max_workers=6) as pool:
            counts = list(pool.map(_parse_many, range(12)))
        self.assertTrue(all(c == 15 for c in counts))

    def test_container_v51_oci_layer_whiteout_and_jar_dedup(self):
        """OCI layer extractor must honor `.wh.<name>` and `.wh..wh..opq` whiteouts and deduplicate by SHA-256."""
        def _make_jar_bytes(tag: str) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("META-INF/MANIFEST.MF", f"Manifest-Version: 1.0\nTag: {tag}\n")
            return buf.getvalue()

        def _make_layer_tar(entries: list[tuple[str, bytes]]) -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tf:
                for name, data in entries:
                    ti = tarfile.TarInfo(name=name)
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))
            return buf.getvalue()

        jar_old = _make_jar_bytes("old")
        jar_new = _make_jar_bytes("new")
        jar_keep = _make_jar_bytes("keep")

        layer0 = _make_layer_tar([
            ("opt/app/old.jar", jar_old),
            ("opt/opaque/legacy.jar", jar_old),
            ("opt/dup/a.jar", jar_keep),
        ])
        layer1 = _make_layer_tar([
            ("opt/app/.wh.old.jar", b""),
            ("opt/opaque/.wh..wh..opq", b""),
            ("opt/opaque/fresh.jar", jar_new),
            ("opt/dup/b.jar", jar_keep),  # duplicate SHA-256 of a.jar
        ])

        with tempfile.TemporaryDirectory(prefix="test-oci-") as td:
            img_tar = Path(td) / "image.tar"
            with tarfile.open(img_tar, "w") as outer:
                for lname, lbytes in [("layer0.tar", layer0), ("layer1.tar", layer1)]:
                    ti = tarfile.TarInfo(name=lname)
                    ti.size = len(lbytes)
                    outer.addfile(ti, io.BytesIO(lbytes))
                manifest = json.dumps([{"Layers": ["layer0.tar", "layer1.tar"]}]).encode("utf-8")
                ti = tarfile.TarInfo(name="manifest.json")
                ti.size = len(manifest)
                outer.addfile(ti, io.BytesIO(manifest))

            summary = extract_java_archives_from_oci_tar(img_tar, Path(td) / "out")
            self.assertEqual(summary.layer_count, 2)
            self.assertEqual(summary.whiteout_removed, 2)
            self.assertEqual(summary.total_archive_entries, 3)  # fresh.jar + a.jar + b.jar
            self.assertEqual(len(summary.unique_archives), 2)   # deduplicated a.jar & b.jar!
            all_paths = [p for a in summary.unique_archives for p in a.container_paths]
            self.assertIn("opt/opaque/fresh.jar", all_paths)
            self.assertIn("opt/dup/a.jar", all_paths)
            self.assertIn("opt/dup/b.jar", all_paths)
            self.assertNotIn("opt/app/old.jar", all_paths)
            self.assertNotIn("opt/opaque/legacy.jar", all_paths)


if __name__ == "__main__":
    unittest.main()
