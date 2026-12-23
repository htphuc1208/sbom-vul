"""Unit tests for sbom_recovery outer_identity, per-GA scoped origin5 matcher, and method evidence."""

from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from sbom_recovery.matcher import (
    ReferenceEntry,
    ReferenceIndex,
    SQLiteReferenceIndex,
    classify_advisory_equivalence,
    extract_jar_provenance,
)
from sbom_recovery.method_evidence import (
    BytecodeMethodEvidenceProvider,
    MethodSignatureForm,
    build_signature_form,
    extract_semantic_feature_counts,
    score_diff_signature,
)
from sbom_recovery.outer_identity import inspect_outer_identity


class OuterIdentityTests(unittest.TestCase):
    def _make_jar(self, files: dict[str, str | bytes]) -> Path:
        td = tempfile.mkdtemp(prefix="test-jar-")
        jar = Path(td) / "anon.jar"
        with zipfile.ZipFile(jar, "w") as zf:
            for name, content in files.items():
                zf.writestr(name, content)
        return jar

    def test_disambiguates_multiple_poms_with_manifest_and_pom_name(self):
        jar = self._make_jar({
            "META-INF/MANIFEST.MF": (
                "Manifest-Version: 1.0\n"
                "Implementation-Title: Apache Tika application\n"
                "Implementation-Version: 2.9.2\n"
            ),
            "META-INF/maven/org.apache.tika/tika-app/pom.properties": "groupId=org.apache.tika\nartifactId=tika-app\nversion=2.9.2\n",
            "META-INF/maven/org.apache.tika/tika-app/pom.xml": "<project><name>Apache Tika application</name><build><plugins><plugin><artifactId>maven-shade-plugin</artifactId></plugin></plugins></build></project>",
            "META-INF/maven/org.apache.commons/commons-compress/pom.properties": "groupId=org.apache.commons\nartifactId=commons-compress\nversion=1.26.1\n",
        })
        res = inspect_outer_identity(jar, allow_checksum_lookup=False)
        self.assertEqual(res.gav, "org.apache.tika:tika-app:2.9.2")
        self.assertEqual(res.tier, "intrinsic")
        self.assertEqual(res.confidence, "high")
        self.assertTrue(res.is_shaded_build)

    def test_manifest_vendor_title_version_without_pom_properties_is_hint_only(self):
        jar = self._make_jar({
            "META-INF/MANIFEST.MF": (
                "Manifest-Version: 1.0\n"
                "Implementation-Vendor-Id: org.apache\n"
                "Implementation-Title: Commons Collections\n"
                "Implementation-Version: 3.2.1\n"
            ),
        })
        res = inspect_outer_identity(jar, allow_checksum_lookup=False)
        # Must NOT fabricate bogus Maven GAV (org.apache:commons-collections:3.2.1)
        self.assertEqual(res.gav, "")
        self.assertEqual(res.manifest_claims.get("Heuristic-GAV"), "org.apache:commons-collections:3.2.1")

    def test_automatic_module_name_is_hint_only_and_dependencies_file_parsed(self):
        jar = self._make_jar({
            "META-INF/MANIFEST.MF": (
                "Manifest-Version: 1.0\n"
                "Automatic-Module-Name: io.grpc.netty.shaded\n"
                "Implementation-Version: 1.75.0\n"
            ),
            "META-INF/DEPENDENCIES": (
                "// Transitive dependencies\n\n"
                "grpc-netty-shaded\n\n"
                "  - Netty (https://netty.io) io.netty:netty-codec-http2:jar:4.1.124.Final\n"
            ),
        })
        res = inspect_outer_identity(jar, allow_checksum_lookup=False)
        # Must NOT fabricate GAV from Automatic-Module-Name without POM/checksum verification
        self.assertEqual(res.gav, "")
        self.assertEqual(res.manifest_claims.get("Module-Hint"), "io.grpc.netty.shaded@1.75.0")
        self.assertIn("io.netty:netty-codec-http2:4.1.124.Final", res.dependencies_coords)

    def test_foreign_single_pom_in_unrelated_fat_jar_not_promoted(self):
        files = {
            "META-INF/maven/com.example/tiny-lib/pom.properties": "groupId=com.example\nartifactId=tiny-lib\nversion=1.0.0\n",
        }
        for i in range(60):
            files[f"org/otherapp/pkg/Class{i}.class"] = b"dummy"
        jar = self._make_jar(files)
        res = inspect_outer_identity(jar, allow_checksum_lookup=False)
        self.assertEqual(res.gav, "")
        self.assertIn("com.example:tiny-lib:1.0.0", res.pom_properties)


class ScopedMatcherAndEquivalenceTests(unittest.TestCase):
    def test_wrapper_does_not_shadow_embedded_upstream(self):
        # Upstream has hashes 1..10; nearby wrapper embeds upstream (1..10) PLUS its own classes (11..20)
        upstream = ReferenceEntry(
            group="io.netty", artifact="netty-codec-http2", version="4.1.110.Final",
            unqualified_hashes=set(range(1, 11)),
            hash_to_pkg={h: "io/netty/handler/codec/http2" for h in range(1, 11)},
        )
        wrapper = ReferenceEntry(
            group="org.apache.flink", artifact="flink-shaded-netty", version="4.1.110.Final-18.0",
            unqualified_hashes=set(range(1, 21)),
            hash_to_pkg={**{h: "io/netty/handler/codec/http2" for h in range(1, 11)}, **{h: "org/apache/flink/shaded" for h in range(11, 21)}},
        )
        index = ReferenceIndex([upstream, wrapper])
        query = set(range(1, 21))

        # Greedy baseline loses upstream because wrapper consumes hashes 1..20!
        greedy = index.match_greedy_origin5(query)
        self.assertNotIn("io.netty:netty-codec-http2", {c.ga for c in greedy})

        # Per-GA scoped matcher recovers upstream!
        scoped = index.match_scoped_origin5(query)
        self.assertIn("io.netty:netty-codec-http2", {c.ga for c in scoped})

    def test_origin5_suppresses_byte_identical_repackaged_clone(self):
        orig = ReferenceEntry(
            group="commons-io", artifact="commons-io", version="2.6",
            unqualified_hashes=set(range(1, 101)),
            hash_to_pkg={h: "org/apache/commons/io" for h in range(1, 101)},
        )
        clone = ReferenceEntry(
            group="org.casbin", artifact="jcasbin", version="1.4.0",
            unqualified_hashes=set(range(1, 101)),
            hash_to_pkg={h: "org/apache/commons/io" for h in range(1, 101)},
        )
        index = ReferenceIndex([orig, clone])
        scoped = index.match_scoped_origin5(set(range(1, 101)))
        self.assertEqual([c.ga for c in scoped], ["commons-io:commons-io"])

    def test_advisory_equivalence_classification(self):
        e1 = ReferenceEntry(group="commons-io", artifact="commons-io", version="2.5", unqualified_hashes={1, 2, 3, 4})
        e2 = ReferenceEntry(group="commons-io", artifact="commons-io", version="2.6", unqualified_hashes={1, 2, 3, 4})
        e3 = ReferenceEntry(group="commons-io", artifact="commons-io", version="2.7", unqualified_hashes={1, 2, 3, 4})
        index = ReferenceIndex([e1, e2])
        comp = index.match_scoped_origin5({1, 2, 3, 4})[0]
        classify_advisory_equivalence(comp, {"2.5": {"CVE-2021-29425"}, "2.6": {"CVE-2021-29425"}})
        self.assertEqual(comp.advisory_equivalence, "ADVISORY_EQUIVALENT")
        self.assertEqual(comp.disputed_advisories, [])

        index2 = ReferenceIndex([e2, e3])
        comp2 = index2.match_scoped_origin5({1, 2, 3, 4})[0]
        classify_advisory_equivalence(comp2, {"2.6": {"CVE-2021-29425"}, "2.7": set()})
        self.assertEqual(comp2.advisory_equivalence, "ADVISORY_AMBIGUOUS")
        self.assertEqual(comp2.disputed_advisories, ["CVE-2021-29425"])

    def test_method_evidence_abstains_when_absent_conservatively(self):
        td = tempfile.mkdtemp(prefix="test-empty-")
        jar = Path(td) / "clean.jar"
        with zipfile.ZipFile(jar, "w") as zf:
            zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        form = MethodSignatureForm(
            cve="CVE-2022-42003", osv_id="GHSA-jjjh-jjxp-wpff",
            ga="com.fasterxml.jackson.core:jackson-databind",
            touched_methods=[{"class": "com/fasterxml/jackson/databind/deser/std/UntypedObjectDeserializer", "method": "_deserialize", "kind": "changed"}],
            forms={"UntypedObjectDeserializer#_deserialize#()V": {"vuln": ["aaa"], "fixed": ["bbb"]}},
            fix_classes=["UntypedObjectDeserializer"],
        )
        prov = BytecodeMethodEvidenceProvider({form.ga: [form]})
        ev_cons = prov.evaluate(jar, form.ga, allow_class_absence_clear=False)[0]
        self.assertEqual(ev_cons.state, "in_triage")
        # A missing class proves nothing until a vulnerable release is known to contain it
        known = {"allow_class_absence_clear": True, "version_confirmed": True, "installed_versions": ["2.12.1"]}
        ev_unproven = prov.evaluate(jar, form.ga, **known)[0]
        self.assertEqual(ev_unproven.state, "in_triage")
        form.vuln_ref_classes = {"2.12.1": ["UntypedObjectDeserializer"]}
        ev_clear = prov.evaluate(jar, form.ga, **known)[0]
        self.assertEqual(ev_clear.state, "not_affected")
        self.assertEqual(ev_clear.justification, "code_not_present")

        # Obfuscation guard: refuse code_not_present when jar_obfuscated=True!
        ev_obf = prov.evaluate(jar, form.ga, **known, jar_obfuscated=True)[0]
        self.assertEqual(ev_obf.rule, "R4_ABSENT_BUT_OBFUSCATED_ABSTAIN")

    def test_relocation_coherence_kills_cross_library_hallucination(self):
        # 100-class library commons-text; query fat JAR hits 18 hashes scattered across 3 unrelated packages
        # (6 in lang3, 6 in collections4, 6 in log4j -> none reaches 10% coherent containment!)
        ref = ReferenceEntry(
            group="org.apache.commons", artifact="commons-text", version="1.9",
            unqualified_hashes=set(range(1, 101)),
            hash_to_pkg={h: "org/apache/commons/text" for h in range(1, 101)},
        )
        index = ReferenceIndex([ref])
        q_hashes = set(range(1, 19))
        q_names = {}
        for h in range(1, 7):
            q_names[h] = {f"org/apache/commons/lang3/text/C{h}"}
        for h in range(7, 13):
            q_names[h] = {f"org/apache/commons/collections4/seq/C{h}"}
        for h in range(13, 19):
            q_names[h] = {f"org/apache/logging/log4j/lookup/C{h}"}
        self.assertEqual(index.match_scoped_origin5(q_hashes, query_hash_to_names=q_names), [])

        # Same 18 classes coherently relocated under one prefix MUST still match!
        q_reloc = {h: {f"com/acme/shaded/commons/text/C{h}"} for h in range(1, 19)}
        res = index.match_scoped_origin5(q_hashes, query_hash_to_names=q_reloc)
        self.assertEqual([c.ga for c in res], ["org.apache.commons:commons-text"])

    def test_core_vs_relocated_guard_rejects_internal_only_bundle_collision(self):
        # Library has 20 core classes + 30 internal shaded classes; query only matches 25 internal classes
        ref = ReferenceEntry(
            group="org.mutabilitydetector", artifact="MutabilityDetector", version="0.10.6",
            unqualified_hashes=set(range(1, 51)),
            hash_to_pkg={
                **{h: "org/mutabilitydetector/core" for h in range(1, 21)},
                **{h: "org/mutabilitydetector/internal/guava" for h in range(21, 51)},
            },
        )
        index = ReferenceIndex([ref])
        self.assertEqual(index.match_scoped_origin5(set(range(21, 46))), [])

    def test_partial_shaded_container_suppressed_while_atomic_upstream_kept(self):
        atomic = ReferenceEntry(
            group="io.netty", artifact="netty-codec-http2", version="4.1.124.Final",
            unqualified_hashes=set(range(1, 21)),
            hash_to_pkg={h: "io/netty/handler/codec/http2" for h in range(1, 21)},
        )
        sibling_wrapper = ReferenceEntry(
            group="org.apache.flink", artifact="flink-shaded-netty", version="4.1.100.Final-18.0",
            unqualified_hashes=set(range(1, 41)),
            hash_to_pkg={h: "org/apache/flink/shaded/netty4/io/netty" for h in range(1, 41)},
        )
        index = ReferenceIndex([atomic, sibling_wrapper])
        # Query contains atomic (1..20) plus 10 more shared Netty classes (21..30) -> sibling is 75% (<85%)
        res = index.match_scoped_origin5(set(range(1, 31)))
        self.assertEqual([c.ga for c in res], ["io.netty:netty-codec-http2"])

    def test_sqlite_reference_index_roundtrip(self):
        e = ReferenceEntry(
            group="commons-io", artifact="commons-io", version="2.6",
            unqualified_hashes={101, -202, 303},
            hash_to_pkg={101: "org/apache/commons/io", -202: "org/apache/commons/io"},
            jar_sha256="abc",
        )
        idx = ReferenceIndex([e])
        with tempfile.TemporaryDirectory() as tmp:
            dbp = Path(tmp) / "refs.db"
            idx.save_sqlite(dbp, profile="norm")
            loaded = ReferenceIndex.load_sqlite(dbp)
            self.assertEqual(len(loaded.entries), 1)
            self.assertEqual(loaded.entries[0].unqualified_hashes, {101, -202, 303})
            self.assertEqual(loaded.entries[0].hash_to_pkg[101], "org/apache/commons/io")


class OriginAwareMatcherAndSQLiteV2Tests(unittest.TestCase):
    def test_origin_aware_recovers_upstream_and_suppresses_pure_wrapper_with_2_params(self):
        atomic = ReferenceEntry(
            group="io.netty", artifact="netty-codec-http2", version="4.1.124.Final",
            unqualified_hashes=set(range(1, 21)),
            hash_to_pkg={h: "io/netty/handler/codec/http2" for h in range(1, 21)},
        )
        pure_wrapper = ReferenceEntry(
            group="org.apache.flink", artifact="flink-shaded-netty", version="4.1.100.Final-18.0",
            unqualified_hashes=set(range(1, 41)),
            hash_to_pkg={h: "org/apache/flink/shaded/netty4/io/netty/handler/codec/http2" for h in range(1, 41)},
        )
        idx = ReferenceIndex([atomic, pure_wrapper])
        # Pure wrapper has $O_w = \emptyset$ automatically — zero 80%/85%/1.15x magic constants!
        self.assertEqual(len(idx.origin_hashes_for(0)), 20)
        self.assertEqual(len(idx.origin_hashes_for(1)), 0)
        res = idx.match_origin_aware(set(range(1, 31)))
        self.assertEqual([c.ga for c in res], ["io.netty:netty-codec-http2"])

    def test_origin_aware_preserves_native_gson_internal_while_filtering_embedded_tld_bundles(self):
        # Gson keeps native `com/google/gson/internal/*` (where CVE-2022-25647 LinkedTreeMap lives)
        gson = ReferenceEntry(
            group="com.google.code.gson", artifact="gson", version="2.8.8",
            unqualified_hashes=set(range(1, 31)),
            hash_to_pkg={
                **{h: "com/google/gson" for h in range(1, 11)},
                **{h: "com/google/gson/internal" for h in range(11, 31)},
            },
        )
        # MutabilityDetector hosts embedded reverse-DNS subtrees `internal/com/*` + `internal/org/*`
        # so parent-prefix propagation also marks `internal/javassist/*` as borrowed $B_r^{intra}$
        mut = ReferenceEntry(
            group="org.mutabilitydetector", artifact="MutabilityDetector", version="0.10.6",
            unqualified_hashes=set(range(100, 140)),
            hash_to_pkg={
                **{h: "org/mutabilitydetector/checkers" for h in range(100, 110)},
                **{h: "org/mutabilitydetector/internal/com/google/common" for h in range(110, 125)},
                **{h: "org/mutabilitydetector/internal/org/objectweb/asm" for h in range(125, 135)},
                **{h: "org/mutabilitydetector/internal/javassist" for h in range(135, 140)},
            },
        )
        idx = ReferenceIndex([gson, mut])
        # All 30 Gson classes remain in $O_{gson}$
        self.assertEqual(len(idx.origin_hashes_for(0)), 30)
        # Only 10 core MutabilityDetector classes remain in $O_{mut}$
        self.assertEqual(len(idx.origin_hashes_for(1)), 10)

        # Query with ONLY `com/google/gson/internal/*` -> v3 falsely kills Gson, v4 recovers Gson!
        q_gson_int = set(range(11, 31))
        self.assertEqual(idx.match_scoped_origin5(q_gson_int), [])
        self.assertEqual([c.ga for c in idx.match_origin_aware(q_gson_int)], ["com.google.code.gson:gson"])

        # Query matching ONLY MutabilityDetector's embedded bundles -> v4 cleanly rejects!
        self.assertEqual(idx.match_origin_aware(set(range(110, 140))), [])

    def test_origin_aware_pom_and_birthtime_resolves_sibling_fork(self):
        # commons-lang3 (earlier + depended upon by commons-text) shares hashes 1..15 with commons-text
        lang3 = ReferenceEntry(
            group="org.apache.commons", artifact="commons-lang3", version="3.12.0",
            unqualified_hashes=set(range(1, 51)),
            hash_to_pkg={h: "org/apache/commons/lang3/text" for h in range(1, 51)},
            release_timestamp=1400000000,
        )
        text = ReferenceEntry(
            group="org.apache.commons", artifact="commons-text", version="1.9",
            unqualified_hashes=set(range(1, 16)) | set(range(201, 286)),
            hash_to_pkg={h: "org/apache/commons/text" for h in (set(range(1, 16)) | set(range(201, 286)))},
            release_timestamp=1600000000,
            declared_deps={"org.apache.commons:commons-lang3"},
        )
        idx = ReferenceIndex([lang3, text])
        # Shared hashes 1..15 belong to $O_{lang3}$ and $B_{text}$
        self.assertTrue(set(range(1, 16)).issubset(idx.origin_hashes_for(0)))
        self.assertTrue(set(range(1, 16)).isdisjoint(idx.origin_hashes_for(1)))
        # Fat JAR containing ONLY commons-lang3 (relocated or not) must NOT hallucinate commons-text!
        q_names = {h: {f"org/example/shaded/commons/lang3/text/C{h}"} for h in range(1, 51)}
        res = idx.match_origin_aware(set(range(1, 51)), query_hash_to_names=q_names)
        self.assertEqual([c.ga for c in res], ["org.apache.commons:commons-lang3"])

    def test_origin_aware_strict_relocation_drops_unscoped_module_info_and_lossy_merge(self):
        # 20-class library; query only hits `module-info` (unscoped) + 2 unrelated subpackages
        # whose trailing segments do not match -> legacy `_coherent_subset` falsely merged them!
        ref = ReferenceEntry(
            group="org.glassfish.jaxb", artifact="jaxb-jxc", version="4.0.9",
            unqualified_hashes=set(range(1, 21)),
            hash_to_pkg={
                1: "",  # module-info (unscoped)
                2: "com/sun/tools/jxc",
                3: "com/sun/tools/jxc/ap",
                **{h: "com/sun/tools/jxc/model" for h in range(4, 21)},
            },
            informative_hashes=set(range(2, 21)),
        )
        idx = ReferenceIndex([ref])
        q_names = {
            1: {"module-info"},
            2: {"com/sun/xml/bind/util/SecureLoader"},
            3: {"com/sun/xml/bind/v2/model/nav/SecureLoader$1"},
        }
        self.assertEqual(idx.match_origin_aware({1, 2, 3}, query_hash_to_names=q_names), [])

    def test_origin_aware_preserves_true_wrapper_when_own_code_present(self):
        # Wrapper genuinely has its own code (101..120) AND embeds upstream (1..20)
        upstream = ReferenceEntry(
            group="commons-io", artifact="commons-io", version="2.6",
            unqualified_hashes=set(range(1, 21)),
            hash_to_pkg={h: "org/apache/commons/io" for h in range(1, 21)},
        )
        wrapper = ReferenceEntry(
            group="org.casbin", artifact="jcasbin", version="1.4.0",
            unqualified_hashes=set(range(1, 21)) | set(range(101, 121)),
            hash_to_pkg={
                **{h: "org/apache/commons/io" for h in range(1, 21)},
                **{h: "org/casbin/jcasbin" for h in range(101, 121)},
            },
        )
        idx = ReferenceIndex([upstream, wrapper])
        # Query ONLY upstream -> only upstream recovered (wrapper NOT hallucinated)
        self.assertEqual([c.ga for c in idx.match_origin_aware(set(range(1, 21)))], ["commons-io:commons-io"])
        # Query actual wrapper JAR -> BOTH wrapper AND embedded upstream recovered!
        res_both = sorted(c.ga for c in idx.match_origin_aware(set(range(1, 21)) | set(range(101, 121))))
        self.assertEqual(res_both, ["commons-io:commons-io", "org.casbin:jcasbin"])

    def test_sqlite_v2_disk_index_exact_parity_with_ram(self):
        e1 = ReferenceEntry(
            group="commons-io", artifact="commons-io", version="2.6",
            unqualified_hashes=set(range(1, 21)) | {999},
            hash_to_pkg={**{h: "org/apache/commons/io" for h in range(1, 21)}, 999: ""},
            informative_hashes=set(range(1, 21)),
            release_timestamp=1510000000,
        )
        e2 = ReferenceEntry(
            group="org.apache.servicemix.bundles", artifact="org.apache.servicemix.bundles.commons-io", version="2.6_1",
            unqualified_hashes=set(range(1, 21)),
            hash_to_pkg={h: "org/apache/commons/io" for h in range(1, 21)},
            release_timestamp=1520000000,
        )
        idx = ReferenceIndex([e1, e2])
        q = set(range(1, 15))
        q_names = {h: {f"com/acme/custom/io/Cls{h}"} for h in q}
        ram_res = idx.match_origin_aware(q, query_hash_to_names=q_names)

        with tempfile.TemporaryDirectory(prefix="test-sqlite-v2-") as tmp:
            dbp = Path(tmp) / "refs_v2.db"
            idx.save_sqlite(dbp, profile="norm")
            with ReferenceIndex.open_sqlite(dbp) as sidx:
                self.assertIsInstance(sidx, SQLiteReferenceIndex)
                disk_res = sidx.match_origin_aware(q, query_hash_to_names=q_names)
                self.assertEqual([c.to_dict() for c in ram_res], [c.to_dict() for c in disk_res])
                self.assertEqual([c.ga for c in disk_res], ["commons-io:commons-io"])

            # Reloading into RAM via load_sqlite must also preserve informative_hashes & parity
            reloaded = ReferenceIndex.load_sqlite(dbp)
            reloaded_res = reloaded.match_origin_aware(q, query_hash_to_names=q_names)
            self.assertEqual([c.to_dict() for c in ram_res], [c.to_dict() for c in reloaded_res])

    def test_extract_jar_provenance_reads_compile_deps_and_excludes_test_scope(self):
        td = tempfile.mkdtemp(prefix="test-prov-")
        jar = Path(td) / "commons-text.jar"
        pom_xml = (
            "<project xmlns='http://maven.apache.org/POM/4.0.0'>"
            "<dependencies>"
            "<dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId></dependency>"
            "<dependency><groupId>org.junit.jupiter</groupId><artifactId>junit-jupiter</artifactId><scope>test</scope></dependency>"
            "</dependencies></project>"
        )
        with zipfile.ZipFile(jar, "w") as zf:
            zi = zipfile.ZipInfo("org/apache/commons/text/A.class", date_time=(2020, 7, 15, 12, 0, 0))
            zf.writestr(zi, b"\xCA\xFE\xBA\xBE")
            zf.writestr("META-INF/maven/org.apache.commons/commons-text/pom.xml", pom_xml)
        ts, deps = extract_jar_provenance(jar)
        self.assertGreater(ts, 1590000000)
        self.assertEqual(deps, {"org.apache.commons:commons-lang3"})

    def test_origin_aware_multi_copy_preserves_both_unrelocated_and_shaded_versions(self):
        # Fat JAR embeds BOTH unrelocated fixed 4.1.124 (52 classes) AND shaded vulnerable 4.1.100 (50 classes)
        e_vuln = ReferenceEntry(
            group="io.netty", artifact="netty-codec-http2", version="4.1.100.Final",
            unqualified_hashes=set(range(1, 51)),
            hash_to_pkg={h: "io/netty/handler/codec/http2" for h in range(1, 51)},
        )
        e_fixed = ReferenceEntry(
            group="io.netty", artifact="netty-codec-http2", version="4.1.124.Final",
            unqualified_hashes=set(range(1, 41)) | set(range(101, 113)),
            hash_to_pkg={h: "io/netty/handler/codec/http2" for h in (set(range(1, 41)) | set(range(101, 113)))},
        )
        idx = ReferenceIndex([e_vuln, e_fixed])
        q_h = e_vuln.unqualified_hashes | e_fixed.unqualified_hashes
        q_names: dict[int, set[str]] = {}
        for h in e_fixed.unqualified_hashes:
            q_names.setdefault(h, set()).add(f"io/netty/handler/codec/http2/Cls{h}")
        for h in e_vuln.unqualified_hashes:
            q_names.setdefault(h, set()).add(f"io/grpc/netty/shaded/io/netty/handler/codec/http2/Cls{h}")

        ram_res = idx.match_origin_aware(q_h, query_hash_to_names=q_names)
        self.assertEqual(len(ram_res), 1)
        self.assertEqual(ram_res[0].candidate_versions, ["4.1.100.Final", "4.1.124.Final"])
        self.assertIn("unrelocated", ram_res[0].relocation_rule)
        self.assertIn("io/grpc/netty/shaded", ram_res[0].relocation_rule)

        with tempfile.TemporaryDirectory(prefix="test-mc-sqlite-") as tmp:
            dbp = Path(tmp) / "mc.db"
            idx.save_sqlite(dbp)
            with ReferenceIndex.open_sqlite(dbp) as sidx:
                dsk_res = sidx.match_origin_aware(q_h, query_hash_to_names=q_names)
                self.assertEqual([c.to_dict() for c in ram_res], [c.to_dict() for c in dsk_res])

    def test_ser_hooks_identity_guard_blocks_unrelated_serializable_name_collision(self):
        import struct

        # Construct a valid unrelated Serializable class named `InvokerTransformer` with different methods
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

        this_i = add_cls("com/unrelated/app/InvokerTransformer")
        sup_i = add_cls("java/lang/Object")
        ser_i = add_cls("java/io/Serializable")
        code_u = add_utf("Code")
        m_blobs = []
        for mn, md, bc in [("otherMethodA", "()I", b"\x04\xac"), ("otherMethodB", "()I", b"\x05\xac")]:
            mi, di = add_utf(mn), add_utf(md)
            cb = struct.pack(">HHI", 2, 2, len(bc)) + bc + struct.pack(">HH", 0, 0)
            m_blobs.append(struct.pack(">HHHH", 1, mi, di, 1) + struct.pack(">HI", code_u, len(cb)) + cb)
        cls_bytes = bytearray(b"\xCA\xFE\xBA\xBE" + struct.pack(">HHH", 0, 52, len(cp) + 1))
        for e in cp:
            cls_bytes += e
        cls_bytes += struct.pack(">HHHHHH", 0x0021, this_i, sup_i, 1, ser_i, 0)
        cls_bytes += struct.pack(">H", len(m_blobs))
        for mb in m_blobs:
            cls_bytes += mb
        cls_bytes += struct.pack(">H", 0)

        form = MethodSignatureForm(
            cve="CVE-2015-7501", osv_id="CVE-2015-7501", ga="commons-collections:commons-collections",
            touched_methods=[{"class": "org/apache/commons/collections/functors/InvokerTransformer", "method": "readObject", "kind": "added"}],
            forms={"InvokerTransformer#readObject#(LObjectInputStream;)V": {"vuln": [], "fixed": ["deadbeef"]}},
            fix_classes=["InvokerTransformer"],
            known_class_methods={"InvokerTransformer": ["aaaa1111", "bbbb2222"]},
            known_class_sigs={"InvokerTransformer": ["transform#(LObject;)LObject;", "getInstance#(LString;)LTransformer;"]},
            expected_method_counts={"InvokerTransformer": 5},
        )
        with tempfile.TemporaryDirectory(prefix="test-ser-guard-") as tmp:
            jar = Path(tmp) / "unrelated.jar"
            with zipfile.ZipFile(jar, "w") as zf:
                zf.writestr("com/unrelated/app/InvokerTransformer.class", bytes(cls_bytes))
            prov = BytecodeMethodEvidenceProvider({form.ga: [form]})
            ev = prov.evaluate_form(jar, form, declared_affected=False, inspect_nested=False)
            # Must NOT false-positive on unrelated Serializable class sharing simple_name!
            self.assertEqual(ev.state, "in_triage")

    def test_phase2_token_diff_rescues_syntax_divergent_backport_with_zero_fp(self):
        # Context-subtracted CT/NT/PT signature distinguishes vulnerable vs patched even when
        # local-variable slots shift (`aload_1` -> `aload_3`) and an extra log statement is injected
        ctx_toks = (
            b"\x2b", b"\xb6String.length:()I", b"\x99F",
            b"\xb6String.charAt:(I)C", b"\x10\x2f", b"\x9fF",
            b"\xb6String.indexOf:(I)I", b"\x9fF",
            b"\xb6String.substring:(II)LString;",
        )
        vuln_toks = ctx_toks + (b"\x03", b"\xac")  # iconst_0; ireturn
        fixed_toks = ctx_toks + (b"\x02", b"\xb8FilenameUtils.isValid:(LString;)Z", b"\x99F", b"\x02", b"\xac")

        tv = extract_semantic_feature_counts(vuln_toks)
        tf = extract_semantic_feature_counts(fixed_toks)
        ct = {k: min(tv[k], tf[k]) for k in tv.keys() & tf.keys()}
        nt = {k: tv[k] - tf.get(k, 0) for k in tv if tv[k] > tf.get(k, 0)}
        pt = {k: tf[k] - tv.get(k, 0) for k in tf if tf[k] > tv.get(k, 0)}
        diff_sig = {"ct": ct, "nt": nt, "pt": pt}

        # Mutated distro backport: shift local slot `0x2b -> 0x2d` + prepend extra log literal/call
        mut_vuln = (b"LDC:S:distro-trace", b"\xb6Logger.debug:(LString;)V") + tuple(b"\x2d" if t == b"\x2b" else t for t in vuln_toks)
        mut_fixed = (b"LDC:S:distro-trace", b"\xb6Logger.debug:(LString;)V") + tuple(b"\x2d" if t == b"\x2b" else t for t in fixed_toks)
        unrelated = (b"LDC:S:completely-other", b"\xb6Other.run:()V", b"\xb1")

        v_verdict, v_ctx, v_nt, v_pt = score_diff_signature(extract_semantic_feature_counts(mut_vuln), diff_sig)
        f_verdict, f_ctx, f_nt, f_pt = score_diff_signature(extract_semantic_feature_counts(mut_fixed), diff_sig)
        u_verdict, u_ctx, _, _ = score_diff_signature(extract_semantic_feature_counts(unrelated), diff_sig)

        self.assertEqual(v_verdict, "vulnerable")
        self.assertGreaterEqual(v_ctx, 0.90)
        self.assertEqual(v_pt, 0.0)
        self.assertEqual(f_verdict, "fixed")
        self.assertGreaterEqual(f_ctx, 0.90)
        self.assertEqual(f_nt, 0.0)
        self.assertEqual(u_verdict, "abstain")
        self.assertLess(u_ctx, 0.10)

    def test_phase2_fuzzy_diff_cannot_override_missing_serializable_hook(self):
        import struct
        from sbom_recovery.bytecode import parse_classfile

        def build_cls(internal_name: str, serializable: bool, methods: list[tuple[str, str, bytes]]) -> bytes:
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

            this_i = add_cls(internal_name)
            sup_i = add_cls("java/lang/Object")
            ifaces = [add_cls("java/io/Serializable")] if serializable else []
            code_u = add_utf("Code")
            m_blobs = []
            for mn, md, bc in methods:
                mi, di = add_utf(mn), add_utf(md)
                cb = struct.pack(">HHI", 4, 4, len(bc)) + bc + struct.pack(">HH", 0, 0)
                m_blobs.append(struct.pack(">HHHH", 1, mi, di, 1) + struct.pack(">HI", code_u, len(cb)) + cb)
            out = bytearray(b"\xCA\xFE\xBA\xBE" + struct.pack(">HHH", 0, 52, len(cp) + 1))
            for e in cp:
                out += e
            out += struct.pack(">HHHH", 0x0021, this_i, sup_i, len(ifaces))
            for ifi in ifaces:
                out += struct.pack(">H", ifi)
            out += struct.pack(">HH", 0, len(m_blobs))
            for mb in m_blobs:
                out += mb
            out += struct.pack(">H", 0)
            return bytes(out)

        # Vulnerable class copy: verified Serializable identity, missing `readObject` (`weak_v=1`),
        # while a compiler-shifted helper `create()I` fuzzy-matches Phase-2 `fixed` (`diff_f=1`).
        # `create` bytecode: shared context (bipush 10, 11, 12, 13, iadd, iadd, iadd) + fixed tail (iconst_5, iadd, ireturn)
        ctx_bc = b"\x10\x0a\x10\x0b\x60\x10\x0c\x60\x10\x0d\x60"
        vuln_bc = ctx_bc + b"\x04\x60\xac"  # + iconst_1; iadd; ireturn
        fix_bc = ctx_bc + b"\x08\x60\xac"   # + iconst_5; iadd; ireturn
        # Recompiled with an extra nop-like redundant swap/pop or iconst_2+pop so raw/norm hash differs from fix_bc
        shifted_fix_bc = b"\x10\x2a\x57" + fix_bc  # bipush 42; pop; + fix_bc

        cls_v_ref = parse_classfile(build_cls("org/example/FooFactory", True, [("create", "()I", vuln_bc)]), keep_tokens=True)
        cls_f_ref = parse_classfile(build_cls("org/example/FooFactory", True, [("create", "()I", fix_bc)]), keep_tokens=True)
        obs_bytes = build_cls("org/example/FooFactory", True, [("create", "()I", shifted_fix_bc), ("identity", "()I", b"\x05\xac")])
        obs_ci = parse_classfile(obs_bytes, keep_tokens=True)
        self.assertIsNotNone(cls_v_ref)
        self.assertIsNotNone(cls_f_ref)
        self.assertIsNotNone(obs_ci)

        tv = extract_semantic_feature_counts(cls_v_ref.methods[("create", "()I")].norm_tokens)
        tf = extract_semantic_feature_counts(cls_f_ref.methods[("create", "()I")].norm_tokens)
        diff_sig = {
            "ct": {k: min(tv[k], tf[k]) for k in tv.keys() & tf.keys()},
            "nt": {k: tv[k] - tf.get(k, 0) for k in tv if tv[k] > tf.get(k, 0)},
            "pt": {k: tf[k] - tv.get(k, 0) for k in tf if tf[k] > tv.get(k, 0)},
        }
        # Confirm shifted_fix_bc really matches Phase-2 as `fixed` (not Phase-1 exact)
        verdict, _, _, _ = score_diff_signature(
            extract_semantic_feature_counts(obs_ci.methods[("create", "()I")].norm_tokens), diff_sig
        )
        self.assertEqual(verdict, "fixed")

        form = MethodSignatureForm(
            cve="CVE-2015-7501", osv_id="CVE-2015-7501", ga="commons-collections:commons-collections",
            touched_methods=[
                {"class": "org/example/FooFactory", "method": "readObject", "kind": "added"},
                {"class": "org/example/FooFactory", "method": "create", "kind": "changed"},
            ],
            forms={"FooFactory#readObject#(LObjectInputStream;)V": {"vuln": [], "fixed": ["deadbeef"]}},
            norm_forms={
                "FooFactory#create#()I": {
                    "vuln": [cls_v_ref.methods[("create", "()I")].norm_hash],
                    "fixed": [cls_f_ref.methods[("create", "()I")].norm_hash],
                }
            },
            diff_forms={"FooFactory#create#()I": diff_sig},
            fix_classes=["FooFactory"],
            known_class_methods={"FooFactory": [obs_ci.methods[("identity", "()I")].norm_hash]},
            known_class_sigs={"FooFactory": ["identity#()I", "create#()I"]},
            expected_method_counts={"FooFactory": 2},
        )
        with tempfile.TemporaryDirectory(prefix="test-p2-failsafe-") as tmp:
            jar = Path(tmp) / "rebuilt_vuln.jar"
            with zipfile.ZipFile(jar, "w") as zf:
                zf.writestr("org/example/FooFactory.class", obs_bytes)
            prov = BytecodeMethodEvidenceProvider({form.ga: [form]})
            ev = prov.evaluate_form(jar, form, declared_affected=False, inspect_nested=False, use_phase2_diff=True)
            # Fail-safe: verified missing `readObject` (`weak_v=1`) MUST NOT be overridden by fuzzy `diff_f`!
            self.assertEqual(ev.state, "affected")
            self.assertGreaterEqual(ev.weak_vuln_votes, 1)


if __name__ == "__main__":
    unittest.main()
