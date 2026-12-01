"""End-to-end integration tests for SBOM Studio v2 (upload -> recover -> VEX -> multi-scanner -> export)."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from studio import domain, recovery, server


class StudioApiIntegrationTests(unittest.TestCase):
    def test_config_and_research_suites_endpoints(self):
        body = server.config()
        self.assertEqual(body["application"], "SBOM Studio")
        self.assertEqual(body["schema"], 2)
        self.assertIn("P4_representative_vex", body["emission_policies"])
        self.assertIn("trivy", body["scanners"])
        self.assertIn("grype", body["scanners"])

        suites = server.list_research_suites()
        ids = {s["id"] for s in suites["suites"]}
        self.assertIn("pilot-ablation", ids)
        self.assertIn("heldout-e2e", ids)
        self.assertIn("real-e2e", ids)

        ab = server.get_research_suite("pilot-ablation")
        self.assertIn("unshade_osv_only", ab["data"])

    def test_artifact_only_debian_backport_end_to_end_exports_valid_cdx_and_vex(self):
        # Real Debian backport JAR from held-out (q28.jar = jackson-databind 2.12.1-1+deb11u1)
        jar_path = server.ROOT / "pilot" / "work" / "heldout" / "inputs" / "q28.jar"
        if not jar_path.is_file():
            self.skipTest("Held-out q28.jar not present locally.")

        with tempfile.TemporaryDirectory(prefix="studio-test-data-") as tmp:
            test_data = Path(tmp)
            uploads = test_data / "uploads"
            uploads.mkdir(parents=True)
            sha = recovery.digest(jar_path)
            shutil.copyfile(jar_path, uploads / f"{sha}.jar")

            with patch.object(server, "DATA", test_data):
                server.initialize()
                proj = server.create_project(server.Name(name="Debian-Test"))
                rel = server.create_release(proj["id"], server.Name(name="2.12.1-deb11u1"))
                snapshot = server.freeze_snapshot(server.current_snapshot())
                manifest = recovery.reference_manifest(server.RUNTIME, "raw")
                cfg = {
                    "mode": "artifact-only",
                    "workflow": "recover",
                    "engine": "raw",
                    "policy": "auto",
                    "emission_policy": "P4_representative_vex",
                    "scanners": ["osv", "trivy", "grype"],
                    "registry": False,
                    "inputs": {"jar": {"name": "q28.jar", "sha256": sha, "file": f"{sha}.jar", "size": jar_path.stat().st_size}},
                    "snapshot": snapshot,
                    "references": recovery.digest(manifest) if manifest.is_file() else None,
                }
                aid = server.uid()
                with server.db(write=True) as conn:
                    conn.execute(
                        "INSERT INTO analyses (id, release, created, status, config) VALUES (?,?,?,'queued',?)",
                        (aid, rel["id"], server.now(), server.json_string(cfg)),
                    )
                    row = server.decode_row(server.analysis_row(conn, aid))

                payload = server.prepare(row)
                decisions: dict = {}
                events: list = []
                server.automatic(payload, decisions, events)
                server.evaluate(payload, decisions, snapshot, config=cfg)

                with server.db(write=True) as conn:
                    conn.execute(
                        "UPDATE analyses SET payload=?, decisions=?, events=?, revision=?, status='complete' WHERE id=?",
                        (server.json_string(payload), server.json_string(decisions), server.json_string(events), len(events), aid),
                    )

                # 1) Verify outer identity & method-level backport VEX detection!
                self.assertEqual(payload["outer_identity"]["gav"], "com.fasterxml.jackson.core:jackson-databind:2.12.1")
                vex_list = payload["vex_evidence"]
                cve_42003 = next((v for v in vex_list if v["cve"] == "CVE-2022-42003"), None)
                self.assertIsNotNone(cve_42003, f"Expected CVE-2022-42003 VEX evidence, got {vex_list}")
                self.assertEqual(cve_42003["state"], "resolved_with_pedigree")

                # 2) Verify ALL available real scanners (Trivy, Grype, OSV-Scanner) suppressed CVE-2022-42003 via VEX!
                ms = payload["multi_scanner"]["preview"]
                for sc in ("trivy", "grype", "osv"):
                    if ms.get(sc, {}).get("available") and not ms[sc].get("error"):
                        self.assertIn(
                            "CVE-2022-42003",
                            ms[sc]["suppressed_by_vex"],
                            f"{sc} should suppress backported CVE-2022-42003 via VEX; got {ms[sc]}",
                        )

                # 3) Verify all 4 SBOM/VEX exports validate cleanly!
                cdx_resp = server.export(aid, "cyclonedx", target="preview")
                cdx_doc = json.loads(cdx_resp.body)
                self.assertEqual(domain.validate_document(cdx_doc), [])

                vex_resp = server.export(aid, "cyclonedx-vex", target="preview")
                self.assertEqual(domain.validate_document(json.loads(vex_resp.body)), [])

                ov_resp = server.export(aid, "openvex", target="preview")
                self.assertEqual(json.loads(ov_resp.body)["@context"], "https://openvex.dev/ns/v0.2.0")

                toml_resp = server.export(aid, "osv-toml", target="preview")
                self.assertIn("CVE-2022-42003", toml_resp.body.decode("utf-8"))

                sarif_resp = server.export(aid, "sarif", target="preview")
                sarif_doc = json.loads(sarif_resp.body)
                self.assertEqual(sarif_doc["version"], "2.1.0")
                self.assertTrue(any(r["ruleId"] == "CVE-2022-42003" and r.get("suppressions") for r in sarif_doc["runs"][0]["results"]))


if __name__ == "__main__":
    unittest.main()
