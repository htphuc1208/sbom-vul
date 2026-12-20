import unittest

from sbom_recovery.emitter import EMISSION_POLICIES
from studio import assessment, domain, recovery


class StudioSemantics(unittest.TestCase):
    def test_all_cyclonedx_schema_versions(self):
        for version in sorted(domain.VERSIONS):
            with self.subTest(version=version):
                document = domain.new_document("Java app", "1")
                document["specVersion"] = version
                self.assertEqual(domain.validate_document(document), [])

    def test_conflicting_purl_and_unknown_dependency_are_visible(self):
        document = domain.new_document("Java app", "1")
        document["components"] = [
            {"type": "library", "name": "test", "version": "1.0", "purl": "pkg:maven/org.example/test@2"}
        ]
        audit = domain.inventory(document)
        self.assertFalse(audit["components"][0]["ready"])
        self.assertIn("PURL_CONFLICT", {issue["code"] for issue in audit["issues"]})
        self.assertIn("DEPENDENCIES_UNKNOWN", {issue["code"] for issue in audit["issues"]})

    def test_normalizing_existing_purl_preserves_qualifiers_and_source(self):
        document = domain.new_document("Java app", "1")
        document["components"] = [
            {"type": "library", "name": "Display name", "purl": "pkg:maven/org.example/test@1?classifier=tests"}
        ]
        audit = domain.inventory(document)
        proposals = recovery.suggest(audit["components"], [], {}, artifact_only=False)
        revision = domain.build_revision(document, proposals, {}, preview=True)
        component = revision["components"][0]
        self.assertEqual(component["version"], "1")
        self.assertEqual(component["name"], "Display name")
        self.assertTrue(component["purl"].endswith("?classifier=tests"))
        self.assertNotIn("version", document["components"][0])

    def test_scan_failure_cannot_clear_an_alert(self):
        before = {"id": "x", "key": "org.example:test", "name": "test", "ready": True, "scan_version": "1"}
        after = {**before, "scan_version": "2"}
        results = {("org.example:test", "1"): [{"id": "OSV-1", "severity": "High"}]}
        result = assessment.make_impact([before], [after], [], {}, results)
        self.assertNotIn("Potential false alert", {f["status"] for f in result["findings"]})
        results[("org.example:test", "2")] = []
        result = assessment.make_impact([before], [after], [], {}, results)
        self.assertEqual(result["findings"][0]["status"], "Potential false alert")

    def test_candidate_matrix_preserves_uncertainty(self):
        coords = [{"key": "org.example:test", "version": version} for version in ("1", "2")]
        proposal = {"id": "x", "name": "test", "candidates": coords}
        common = {"id": "OSV-1"}
        mixed = {"id": "OSV-2"}
        lookup = {("org.example:test", "1"): [common, mixed], ("org.example:test", "2"): [common]}
        result = assessment.make_impact([], [], [proposal], {}, lookup)
        self.assertEqual([r["status"] for r in result["candidates"]], ["All candidates affected", "Uncertain"])
        self.assertEqual(result["totals"], {"before": 0, "after": 0})

    def test_emission_policies_keep_the_reviewed_version(self):
        doc = domain.new_document("Java app", "1")
        versions = [recovery.candidate("example", "lib", ver, "medium", []) for ver in ("1.0", "2.0", "3.0")]
        proposals = recovery.suggest([], versions[:2], {}, artifact_only=True)
        assessment.annotate_advisory_equivalence(proposals, {
            ("example:lib", "1.0"): [{"id": "CVE-2024-0010"}],
            ("example:lib", "2.0"): [],
        })
        proposal_id = proposals[0]["id"]
        for policy in EMISSION_POLICIES:
            with self.subTest(policy=policy):
                preview = domain.build_enriched_bundle(doc, proposals, {}, artifact_name="app.jar", policy=policy, preview=True)
                expected = ["1.0", "2.0"] if policy == "P2_multi_version" else ["1.0"]
                self.assertEqual([c["version"] for c in preview["sbom"]["components"]], expected)
            for action, chosen in zip(("accept", "edit"), versions[1:]):
                for preview in (False, True):
                    with self.subTest(policy=policy, action=action, preview=preview):
                        decisions = {proposal_id: {"action": action, "candidate": chosen}}
                        bundle = domain.build_enriched_bundle(
                            doc, proposals, decisions, artifact_name="app.jar", policy=policy, preview=preview,
                        )
                        component, = bundle["sbom"]["components"]
                        self.assertEqual((component["version"], component["purl"]), (chosen["version"], chosen["purl"]))


if __name__ == "__main__":
    unittest.main()
