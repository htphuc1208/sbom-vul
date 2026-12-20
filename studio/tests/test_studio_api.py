"""Integration tests for the Studio recovery, review, scanner, and export flows."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sbom_recovery.outer_identity import OuterIdentity
from studio import domain, recovery, server


class StudioApiIntegrationTests(unittest.TestCase):
    def test_config_and_research_suites_endpoints(self):
        body = server.config()
        self.assertEqual(body["application"], "SBOM Studio")
        self.assertEqual(body["schema"], 2)
        self.assertEqual(body["core_version"], "v5.1.2")
        self.assertEqual(body["jar_matcher"], "Origin-Aware v5")
        self.assertIn("P4_representative_vex", body["emission_policies"])
        self.assertIn("trivy", body["scanners"])
        self.assertIn("grype", body["scanners"])

        suites = server.list_research_suites()
        ids = {s["id"] for s in suites["suites"]}
        self.assertIn("census-v51", ids)
        self.assertIn("vul4j-sota", ids)
        self.assertIn("blind-v5", ids)
        self.assertIn("pilot-ablation", ids)
        self.assertIn("heldout-e2e", ids)
        self.assertIn("real-e2e", ids)

        ab = server.get_research_suite("pilot-ablation")
        self.assertIn("unshade_osv_only", ab["data"])
        c51 = server.get_research_suite("census-v51")
        self.assertIn("study4", c51["data"])
        v4j = server.get_research_suite("vul4j-sota")
        self.assertIn("summary_by_condition", v4j["data"])

    def test_automatic_review_requires_corroboration_for_bytecode_versions(self):
        fingerprint = recovery.evidence("Bytecode (Pure-Python Norm + Origin-Aware)", "Class fingerprints match")
        checksum = recovery.evidence("SHA-256 tham chiếu", "Exact JAR match")
        sbom = recovery.evidence("SBOM", "Version from PURL")
        cases = [
            ("fingerprint only", [fingerprint], OuterIdentity(), "unconfirmed", False),
            ("metadata match", [fingerprint], OuterIdentity(dependencies_coords=["example:lib:2.0"]), "confirmed", True),
            ("metadata conflict", [fingerprint], OuterIdentity(dependencies_coords=["example:lib:1.0"]), "conflict", False),
            ("multiple declarations", [fingerprint], OuterIdentity(pom_properties=["example:lib:1.0", "example:lib:2.0"]), "conflict", False),
            ("whole JAR match", [fingerprint, checksum], OuterIdentity(), "confirmed", True),
            ("SBOM-only correction", [sbom], None, None, True),
        ]
        for name, sources, outer, version_check, auto in cases:
            with self.subTest(name=name):
                candidate = recovery.candidate("example", "lib", "2.0", "high", sources)
                proposal = {"id": "candidate", "candidates": [candidate]}
                recovery.annotate_version_checks([proposal], outer)
                self.assertEqual(candidate.get("version_check", {}).get("status"), version_check)
                decisions, events = {}, []
                server.automatic({"proposals": [proposal]}, decisions, events)
                self.assertEqual(bool(decisions), auto)
                self.assertEqual(len(events), int(auto))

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

                # 4) Verify Before vs After SBOM & scan diff shows CVE-2022-42003 BEFORE and suppressed AFTER!
                ba = payload["before_after"]
                self.assertEqual(ba["before"]["source"], "jar_metadata_baseline")
                self.assertEqual(ba["before"]["component_count"], 1)
                self.assertEqual(ba["before"]["components"][0]["ga"], "com.fasterxml.jackson.core:jackson-databind")
                for sc in ("osv", "trivy", "grype"):
                    before_sc = ba["before"]["scanners"].get(sc, {})
                    diff_sc = ba["after"]["preview"]["scanner_diff"].get(sc, {})
                    if before_sc.get("available") and not before_sc.get("error"):
                        before_cves = {f["cve_id"] for f in before_sc["findings"]}
                        self.assertIn("CVE-2022-42003", before_cves, f"{sc} should flag CVE-2022-42003 BEFORE VEX")
                        self.assertIn("CVE-2022-42003", diff_sc["removed_or_suppressed"], f"{sc} should suppress CVE-2022-42003 AFTER VEX")

                diff_resp = server.sbom_diff(aid, target="preview")
                self.assertEqual(diff_resp["before_source"], "jar_metadata_baseline")
                self.assertEqual(domain.validate_document(diff_resp["before_sbom"]), [])
                self.assertEqual(domain.validate_document(diff_resp["after_sbom"]), [])

                before_export = server.export(aid, "cyclonedx-before", target="preview")
                self.assertEqual(domain.validate_document(json.loads(before_export.body)), [])

    def test_before_after_shaded_jar_hidden_dependency_and_artifact_assisted(self):
        # Real shaded JAR q07.jar (flink-shaded-netty embedding hidden io.netty:netty-codec-http2@4.1.100.Final)
        jar_path = server.ROOT / "pilot" / "work" / "heldout" / "inputs" / "q07.jar"
        if not jar_path.is_file() or not recovery.engine_available(server.RUNTIME, "norm"):
            self.skipTest("Held-out q07.jar or norm watchlist DB not present locally.")

        with tempfile.TemporaryDirectory(prefix="studio-test-q07-") as tmp:
            test_data = Path(tmp)
            uploads = test_data / "uploads"
            uploads.mkdir(parents=True)
            sha = recovery.digest(jar_path)
            shutil.copyfile(jar_path, uploads / f"{sha}.jar")

            # Also create an input SBOM that only lists the outer shaded wrapper (like Syft does)
            syft_like = domain.new_document("flink-shaded-netty", "4.1.100.Final-19.0")
            syft_like["components"] = [
                {
                    "type": "library",
                    "bom-ref": "pkg:maven/org.apache.flink/flink-shaded-netty@4.1.100.Final-19.0",
                    "group": "org.apache.flink",
                    "name": "flink-shaded-netty",
                    "version": "4.1.100.Final-19.0",
                    "purl": "pkg:maven/org.apache.flink/flink-shaded-netty@4.1.100.Final-19.0",
                }
            ]
            sbom_bytes = json.dumps(syft_like).encode("utf-8")
            sbom_path = uploads / "syft_before.json"
            sbom_path.write_bytes(sbom_bytes)

            with patch.object(server, "DATA", test_data):
                server.initialize()
                proj = server.create_project(server.Name(name="Flink-Shaded-Test"))
                rel = server.create_release(proj["id"], server.Name(name="4.1.100.Final-19.0"))
                snapshot = server.freeze_snapshot(server.current_snapshot())
                manifest = recovery.reference_manifest(server.RUNTIME, "norm")

                # Case A: artifact-only on q07.jar (0 components & 0 CVEs before -> Netty + CVE-2025-55163 after!)
                cfg_jar = {
                    "mode": "artifact-only",
                    "workflow": "recover",
                    "engine": "norm",
                    "policy": "auto",
                    "emission_policy": "P4_representative_vex",
                    "scanners": ["osv", "trivy", "grype"],
                    "registry": False,
                    "inputs": {"jar": {"name": "q07.jar", "sha256": sha, "file": f"{sha}.jar", "size": jar_path.stat().st_size}},
                    "snapshot": snapshot,
                    "references": recovery.digest(manifest),
                }
                aid1 = server.uid()
                with server.db(write=True) as conn:
                    conn.execute(
                        "INSERT INTO analyses (id, release, created, status, config) VALUES (?,?,?,'queued',?)",
                        (aid1, rel["id"], server.now(), server.json_string(cfg_jar)),
                    )
                    row1 = server.decode_row(server.analysis_row(conn, aid1))

                p1 = server.prepare(row1)
                d1, e1 = {}, []
                server.automatic(p1, d1, e1)
                accepted = {d["candidate"]["key"]: d["candidate"]["version"] for d in d1.values()}
                self.assertEqual(accepted["io.netty:netty-codec-http2"], "4.1.100.Final")
                self.assertNotEqual(accepted.get("io.netty:netty-codec-xml"), "4.2.15.Final")
                server.evaluate(p1, d1, snapshot, config=cfg_jar)
                with server.db(write=True) as conn:
                    conn.execute(
                        "UPDATE analyses SET payload=?, decisions=?, events=?, revision=?, status='complete' WHERE id=?",
                        (server.json_string(p1), server.json_string(d1), server.json_string(e1), len(e1), aid1),
                    )

                ba1 = p1["before_after"]
                self.assertEqual(ba1["before"]["source"], "jar_metadata_baseline")
                self.assertEqual(ba1["before"]["component_count"], 0)
                added_gas = {r["ga"] for r in ba1["after"]["preview"]["component_diff"]["rows"] if r["status"] == "added"}
                self.assertIn("io.netty:netty-codec-http2", added_gas)
                for sc in ("osv", "trivy", "grype"):
                    bsc = ba1["before"]["scanners"].get(sc, {})
                    dsc = ba1["after"]["preview"]["scanner_diff"].get(sc, {})
                    if bsc.get("available") and not bsc.get("error"):
                        self.assertEqual(bsc["count"], 0, f"{sc} should see 0 CVEs before recovery on q07.jar")
                        self.assertIn("CVE-2025-55163", dsc["newly_detected"], f"{sc} should detect CVE-2025-55163 after recovery")

                # Ensure GET /api/v1/analyses/{id} strips internal _before_sbom while keeping before_after
                api_row = server.get_analysis(aid1)
                self.assertNotIn("_before_sbom", api_row["payload"])
                self.assertIn("before_after", api_row["payload"])

                # Case B: artifact-assisted with uploaded Syft-like SBOM + q07.jar
                cfg_mix = {
                    **cfg_jar,
                    "mode": "artifact-assisted",
                    "inputs": {
                        "sbom": {"name": "syft_before.json", "sha256": "demo", "file": "syft_before.json", "size": len(sbom_bytes)},
                        "jar": cfg_jar["inputs"]["jar"],
                    },
                }
                aid2 = server.uid()
                with server.db(write=True) as conn:
                    conn.execute(
                        "INSERT INTO analyses (id, release, created, status, config) VALUES (?,?,?,'queued',?)",
                        (aid2, rel["id"], server.now(), server.json_string(cfg_mix)),
                    )
                    row2 = server.decode_row(server.analysis_row(conn, aid2))
                p2 = server.prepare(row2)
                d2, e2 = {}, []
                server.automatic(p2, d2, e2)
                server.evaluate(p2, d2, snapshot, config=cfg_mix)
                ba2 = p2["before_after"]
                self.assertEqual(ba2["before"]["source"], "uploaded_sbom")
                self.assertEqual(ba2["before"]["component_count"], 1)
                self.assertEqual(ba2["before"]["components"][0]["ga"], "org.apache.flink:flink-shaded-netty")
                added_gas2 = {r["ga"] for r in ba2["after"]["preview"]["component_diff"]["rows"] if r["status"] == "added"}
                self.assertIn("io.netty:netty-codec-http2", added_gas2)

                # Case C: Verify JAR tree & entry inspection APIs on q07.jar (0 pom.properties + relocated classes + .class decoding!)
                tree = server.analysis_jar_tree(aid1)
                self.assertEqual(tree["filename"], "q07.jar")
                self.assertEqual(tree["summary"]["pom_properties"], [])
                self.assertGreater(tree["summary"]["class_count"], 100)
                self.assertTrue(any("flink/shaded/netty4" in r["prefix"] for r in tree["summary"]["relocated_prefixes"]))
                self.assertIn("Manifest-Version", tree["summary"]["manifest_preview"])

                manifest_entry = server.analysis_jar_entry(aid1, "META-INF/MANIFEST.MF")
                self.assertEqual(manifest_entry["kind"], "text")
                self.assertIn("Manifest-Version", manifest_entry["content"])

                http2_class = next(p for p, _ in tree["entries"] if "http2/" in p and p.endswith(".class"))
                cls_entry = server.analysis_jar_entry(aid1, http2_class)
                self.assertEqual(cls_entry["kind"], "class")
                self.assertIn("org/apache/flink/shaded/netty4/io/netty", cls_entry["class_info"]["internal_name"])
                self.assertGreater(cls_entry["class_info"]["major_version"], 44)
                self.assertTrue(cls_entry["class_info"]["norm_class_hash"])

                # Guard against path traversal
                with self.assertRaises(server.HTTPException) as ctx:
                    server.analysis_jar_entry(aid1, "../etc/passwd")
                self.assertEqual(ctx.exception.status_code, 422)

    def test_jar_tree_preview_endpoint_and_nested_jar_inspection(self):
        import io
        import zipfile
        from fastapi import UploadFile

        # Build a tiny Spring Boot-like JAR containing a nested JAR + MANIFEST + pom.properties
        inner_buf = io.BytesIO()
        with zipfile.ZipFile(inner_buf, "w") as iz:
            iz.writestr("META-INF/maven/org.example/inner-lib/pom.properties", "groupId=org.example\nartifactId=inner-lib\nversion=1.2.3\n")
            iz.writestr("org/example/Hello.txt", "hello-inner")
        outer_buf = io.BytesIO()
        with zipfile.ZipFile(outer_buf, "w") as oz:
            oz.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nStart-Class: com.demo.App\n")
            oz.writestr("BOOT-INF/lib/inner-lib-1.2.3.jar", inner_buf.getvalue())
        outer_buf.seek(0)

        upload = UploadFile(filename="demo-boot.jar", file=outer_buf)
        preview = server.inspect_jar_preview(upload)
        self.assertEqual(preview["filename"], "demo-boot.jar")
        self.assertEqual(preview["summary"]["nested_jar_count"], 1)
        self.assertIn("Start-Class: com.demo.App", preview["summary"]["manifest_preview"])

        # Also inspect nested jar entry directly
        with tempfile.TemporaryDirectory(prefix="studio-nested-") as tmp:
            jp = Path(tmp) / "demo-boot.jar"
            jp.write_bytes(outer_buf.getvalue())
            nested = recovery.inspect_jar_entry(jp, "BOOT-INF/lib/inner-lib-1.2.3.jar")
            self.assertEqual(nested["kind"], "nested_jar")
            self.assertEqual(nested["inner_file_count"], 2)
            self.assertEqual(len(nested["pom_properties"]), 1)
            self.assertIn("version=1.2.3", nested["pom_properties"][0]["content"])


if __name__ == "__main__":
    unittest.main()
