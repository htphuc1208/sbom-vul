"""Schema validation tests for CycloneDX 1.6 + evidence.identity + pedigree.patches + VEX + OpenVEX."""

from __future__ import annotations

import unittest

from sbom_recovery.emitter import EMISSION_POLICIES, emit_bundle
from sbom_recovery.matcher import RecoveredComponent
from sbom_recovery.method_evidence import VexEvidence
from sbom_recovery.outer_identity import OuterIdentity
from studio import domain


class EmitterVexTests(unittest.TestCase):
    def setUp(self):
        self.outer = OuterIdentity(
            gav="org.apache.tika:tika-app:2.9.1",
            group="org.apache.tika",
            artifact="tika-app",
            version="2.9.1",
            confidence="high",
            tier="intrinsic",
            digests={"sha256": "a" * 64},
        )
        self.comp = RecoveredComponent(
            group="org.apache.commons",
            artifact="commons-compress",
            ga="org.apache.commons:commons-compress",
            candidate_versions=["1.24.0", "1.26.1"],
            matched_classes=120,
            reference_classes=125,
            containment=0.96,
            affinity=1.0,
            certain_in_db=False,
            sources=["bytecode"],
            advisory_equivalence="ADVISORY_AMBIGUOUS",
            equivalence_classes=[
                {"advisories": ["CVE-2024-25710"], "versions": ["1.24.0"], "representative": "1.24.0", "advisory_count": 1},
                {"advisories": [], "versions": ["1.26.1"], "representative": "1.26.1", "advisory_count": 0},
            ],
            disputed_advisories=["CVE-2024-25710"],
            confidence_score=0.92,
        )
        self.vex_backport = VexEvidence(
            cve="CVE-2024-25710",
            osv_id="GHSA-4g9r-vxhx-9pgx",
            ga="org.apache.commons:commons-compress",
            state="resolved_with_pedigree",
            confidence=0.95,
            fixed_votes=2,
            detail="strong method match (0 vulnerable, 2 fixed) — backport detected",
        )

    def test_all_four_policies_pass_cyclonedx_16_schema(self):
        for policy in EMISSION_POLICIES:
            with self.subTest(policy=policy):
                bundle = emit_bundle(
                    artifact_name="tika-app-2.9.1.jar",
                    outer=self.outer,
                    components=[self.comp],
                    vex_items=[self.vex_backport],
                    policy=policy,
                )
                errors = domain.validate_document(bundle["sbom"])
                self.assertEqual(errors, [], f"Schema errors for {policy}: {errors}")
                inv = domain.inventory(bundle["sbom"])
                blocking = [i for i in inv["issues"] if i["code"] in {"SCHEMA", "DUPLICATE_REF", "UNRESOLVED_REF", "DEPENDENCIES_UNKNOWN"}]
                self.assertEqual(blocking, [], f"Blocking inventory issues for {policy}: {blocking}")

    def test_p4_emits_evidence_pedigree_cyclonedx_vex_openvex_and_osv_toml(self):
        bundle = emit_bundle(
            artifact_name="tika-app-2.9.1.jar",
            outer=self.outer,
            components=[self.comp],
            vex_items=[self.vex_backport],
            policy="P4_representative_vex",
        )
        sbom = bundle["sbom"]
        # Upstream component carries evidence.identity & pedigree.patches
        upstream = next(c for c in sbom["components"] if c["name"] == "commons-compress")
        self.assertEqual(len(upstream["evidence"]["identity"]), 2)
        self.assertEqual(upstream["pedigree"]["patches"][0]["type"], "backport")
        # Standalone CycloneDX VEX validates against CycloneDX 1.6 schema too
        self.assertIsNotNone(bundle["cyclonedx_vex"])
        self.assertEqual(domain.validate_document(bundle["cyclonedx_vex"]), [])
        # OpenVEX v0.2.0 format check (with subcomponents for Grype Maven matching)
        ov = bundle["openvex"]
        self.assertEqual(ov["@context"], "https://openvex.dev/ns/v0.2.0")
        self.assertEqual(ov["statements"][0]["status"], "fixed")  # a verified backport
        self.assertEqual(ov["statements"][0]["vulnerability"]["name"], "CVE-2024-25710")
        self.assertTrue(ov["statements"][0]["products"][0]["subcomponents"])
        # OSV TOML suppression generated
        self.assertIn('id = "CVE-2024-25710"', bundle["osv_toml"])

        # Verify internal "affected" maps to CycloneDX 1.6 enum "exploitable" and OpenVEX "affected"
        vex_aff = VexEvidence(
            cve="CVE-2024-25710", osv_id="GHSA-4g9r-vxhx-9pgx",
            ga="org.apache.commons:commons-compress", state="affected", detail="vulnerable method",
        )
        b_aff = emit_bundle(
            artifact_name="tika-app-2.9.1.jar", outer=self.outer, components=[self.comp],
            vex_items=[vex_aff], policy="P4_representative_vex",
        )
        self.assertEqual(domain.validate_document(b_aff["sbom"]), [])
        self.assertEqual(b_aff["sbom"]["vulnerabilities"][0]["analysis"]["state"], "exploitable")
        # Standalone CycloneDX VEX intentionally omits exploitable-only entries (avoids Trivy v0.76.2 over-suppression)
        self.assertIsNone(b_aff["cyclonedx_vex"])
        self.assertEqual(b_aff["openvex"]["statements"][0]["status"], "affected")

    def test_p2_emits_multiple_equivalence_representatives(self):
        bundle = emit_bundle(
            artifact_name="tika-app-2.9.1.jar",
            outer=self.outer,
            components=[self.comp],
            vex_items=[],
            policy="P2_multi_version",
        )
        versions = [c["version"] for c in bundle["sbom"]["components"] if c["name"] == "commons-compress"]
        self.assertEqual(versions, ["1.24.0", "1.26.1"])

    def test_trivy_adapter_deterministic_with_duplicate_outer_purl_and_vex(self):
        """Regression test: Trivy v0.76.2 must not randomly drop alerts when outer PURL is in components[]."""
        from pathlib import Path
        from sbom_recovery.scanners import TrivyAdapter

        runtime = Path(__file__).resolve().parents[2] / ".studio-data" / "runtime"
        trivy = TrivyAdapter(runtime / "trivy", runtime / "trivy-cache")
        if not trivy.available():
            self.skipTest("Offline Trivy runtime not installed.")

        comp_vuln = RecoveredComponent(
            group="org.apache.commons",
            artifact="commons-compress",
            ga="org.apache.commons:commons-compress",
            candidate_versions=["1.23.0"],
            matched_classes=100,
            reference_classes=100,
            containment=1.0,
            affinity=1.0,
            certain_in_db=True,
            sources=["bytecode"],
            confidence_score=1.0,
        )
        comp_other = RecoveredComponent(
            group="com.fasterxml.jackson.core",
            artifact="jackson-core",
            ga="com.fasterxml.jackson.core:jackson-core",
            candidate_versions=["2.15.0"],
            matched_classes=100,
            reference_classes=100,
            containment=1.0,
            affinity=1.0,
            certain_in_db=True,
            sources=["bytecode"],
            confidence_score=1.0,
        )
        vex_suppress_other = VexEvidence(
            cve="CVE-2025-52999",
            osv_id="GHSA-h46c-h94j-95f3",
            ga="com.fasterxml.jackson.core:jackson-core",
            state="not_affected",
            confidence=1.0,
            fixed_votes=10,
            detail="exact normalized method match (0 vulnerable, 10 fixed)",
        )
        bundle = emit_bundle(
            artifact_name="tika-app-2.8.0.jar",
            outer=OuterIdentity(
                gav="org.apache.tika:tika-app:2.8.0",
                group="org.apache.tika",
                artifact="tika-app",
                version="2.8.0",
                confidence="high",
                tier="intrinsic",
            ),
            components=[comp_vuln, comp_other],
            vex_items=[vex_suppress_other],
            policy="P4_representative_vex",
        )
        for _ in range(5):
            res = trivy.scan_sbom(bundle["sbom"], cyclonedx_vex=bundle["cyclonedx_vex"])
            cves = {f["cve_id"] for f in res["findings"]}
            self.assertIn("CVE-2024-25710", cves)


if __name__ == "__main__":
    unittest.main()
