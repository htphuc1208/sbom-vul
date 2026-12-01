import unittest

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


if __name__ == "__main__":
    unittest.main()
