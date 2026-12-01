"""Unit tests for sbom_recovery outer_identity, per-GA scoped origin5 matcher, and method evidence."""

from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from sbom_recovery.matcher import ReferenceEntry, ReferenceIndex, classify_advisory_equivalence
from sbom_recovery.method_evidence import BytecodeMethodEvidenceProvider, MethodSignatureForm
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
        ev_clear = prov.evaluate(jar, form.ga, allow_class_absence_clear=True)[0]
        self.assertEqual(ev_clear.state, "not_affected")
        self.assertEqual(ev_clear.justification, "code_not_present")

        # Obfuscation guard: refuse code_not_present when jar_obfuscated=True!
        ev_obf = prov.evaluate(jar, form.ga, allow_class_absence_clear=True, jar_obfuscated=True)[0]
        self.assertEqual(ev_obf.state, "in_triage")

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


if __name__ == "__main__":
    unittest.main()
