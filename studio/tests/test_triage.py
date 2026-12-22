"""Rules that keep the alert list honest, plus the decision, quick-upload and re-run endpoints."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException, UploadFile

from sbom_recovery.outer_identity import OuterIdentity
from studio import assessment, domain, recovery, server, triage

BYTECODE = "Bytecode (Pure-Python Norm + Origin-Aware)"


def found(ga: str, version: str, *, matched: int = 0, kind: str = BYTECODE) -> dict:
    group, name = ga.split(":")
    choice = recovery.candidate(group, name, version, "medium", [recovery.evidence(kind, "x")])
    if matched:
        choice.update(matched=matched, reference_classes=matched, containment=1.0)
    return choice


def proposals_for(matches: list[dict], outer: OuterIdentity, *, artifact_only: bool = True) -> dict[str, dict]:
    proposals = recovery.suggest([], matches, {}, artifact_only=artifact_only)
    recovery.annotate_version_checks(proposals, outer)
    recovery.apply_declared_versions(proposals, outer, artifact_only=artifact_only)
    recovery.group_variants(proposals)
    return {p["key"]: p for p in proposals}


def versions(proposal: dict, decisions: dict, *, preview: bool) -> list[str]:
    return [c["version"] for c in domain.chosen_candidates(proposal, decisions, preview=preview)]


class DeclaredVersionTests(unittest.TestCase):
    def test_version_declared_by_the_jar_beats_the_fingerprint_guess(self):
        outer = OuterIdentity(dependencies_coords=["io.netty:netty-common:4.1.100.Final"])
        p = proposals_for([found("io.netty:netty-common", "4.1.117.Final", matched=279)], outer)["io.netty:netty-common"]
        self.assertEqual(versions(p, {}, preview=True), ["4.1.100.Final"])
        self.assertEqual(p["default"]["version"], "4.1.100.Final")
        self.assertIn("4.1.117.Final", [c["version"] for c in p["candidates"]])  # the engine's result stays visible
        # Only a dependency list names it, so a person still confirms it before it is official.
        self.assertEqual(versions(p, {}, preview=False), [])

    def test_exported_evidence_does_not_present_a_declared_version_as_a_bytecode_match(self):
        outer = OuterIdentity(dependencies_coords=["io.netty:netty-common:4.1.100.Final"])
        p = proposals_for([found("io.netty:netty-common", "4.1.117.Final", matched=279)], outer)["io.netty:netty-common"]
        for decisions in ({}, {p["id"]: {"action": "accept", "candidate": p["default"]}}):
            bundle = domain.build_enriched_bundle(domain.new_document("a", "1"), [p], decisions, artifact_name="a.jar", preview=True)
            component, = bundle["sbom"]["components"]
            method, = component["evidence"]["identity"][0]["methods"]
            self.assertEqual((component["version"], method["technique"], method["value"]), ("4.1.100.Final", "other", "META-INF/DEPENDENCIES"))

    def test_confirmed_sbom_never_lists_less_than_the_jar_declares(self):
        outer = OuterIdentity(pom_properties=["g:a:1.0", "g:b:2.0"])
        matches = [found("g:a", "1.0", kind="Maven metadata"), found("g:a", "1.4", matched=9), found("g:b", "2.0", kind="Maven metadata"),
                   found("h:hidden", "3.0", matched=9)]
        by_ga = proposals_for(matches, outer)
        bundle = domain.build_enriched_bundle(domain.new_document("a", "1"), list(by_ga.values()), {}, artifact_name="a.jar", preview=False)
        self.assertEqual({(c["name"], c["version"]) for c in bundle["sbom"]["components"]}, {("a", "1.0"), ("b", "2.0")})
        rejected = {by_ga["g:a"]["id"]: {"action": "reject", "candidate": None}}
        self.assertEqual(versions(by_ga["g:a"], rejected, preview=False), [])

    def test_two_declared_versions_of_one_library_are_both_kept(self):
        outer = OuterIdentity(pom_properties=["g:a:1.0", "g:a:2.0"])
        p = proposals_for([found("g:a", "1.0", kind="Maven metadata"), found("g:a", "2.0", kind="Maven metadata")], outer)["g:a"]
        for preview in (True, False):
            bundle = domain.build_enriched_bundle(domain.new_document("a", "1"), [p], {}, artifact_name="a.jar", preview=preview)
            self.assertEqual([c["version"] for c in bundle["sbom"]["components"]], ["1.0", "2.0"])
            revision = domain.build_revision(domain.new_document("a", "1"), [p], {}, preview=preview)
            self.assertEqual(len({c["bom-ref"] for c in revision["components"]}), 2)

    def test_uploaded_sbom_is_not_changed_without_a_decision(self):
        outer = OuterIdentity(pom_properties=["g:a:1.0"])
        p = proposals_for([found("g:a", "1.0", kind="Maven metadata")], outer, artifact_only=False)["g:a"]
        self.assertEqual(versions(p, {}, preview=False), [])
        self.assertEqual(versions(p, {}, preview=True), ["1.0"])


class VariantTests(unittest.TestCase):
    def test_family_ignores_packaging_but_not_module_names(self):
        same = ["bcprov-jdk18on", "bcprov-jdk14", "bcprov-ext-debug-jdk15to18", "bcprov-lts8on", "bcprov-debug-jdk15on"]
        self.assertEqual({recovery.library_family("org.bouncycastle:" + a) for a in same}, {"org.bouncycastle:bcprov"})
        for a, b in (("poi", "poi-ooxml"), ("netty-codec", "netty-codec-http"), ("log4j-core", "log4j-api"), ("text", "extra")):
            self.assertNotEqual(recovery.library_family("g:" + a), recovery.library_family("g:" + b))

    def test_declared_member_represents_the_family_until_it_is_rejected(self):
        outer = OuterIdentity(dependencies_coords=["org.bouncycastle:bcprov-jdk18on:1.80"])
        by_ga = proposals_for([found("org.bouncycastle:bcprov-jdk14", "1.67", matched=90), found("org.bouncycastle:bcprov-jdk18on", "1.84", matched=45)], outer)
        primary, other = by_ga["org.bouncycastle:bcprov-jdk18on"], by_ga["org.bouncycastle:bcprov-jdk14"]
        self.assertEqual(other["variant_of"], primary["id"])
        self.assertEqual((versions(primary, {}, preview=True), versions(other, {}, preview=True)), (["1.80"], []))
        self.assertEqual(versions(other, {primary["id"]: {"action": "reject", "candidate": None}}, preview=True), ["1.67"])


GA = "g:lib"


def payload_with(verdicts: list[dict], findings: list[str], *, approved: list[str] | None = None, matches=None, outer=None) -> dict:
    outer = outer or OuterIdentity(pom_properties=[GA + ":1.0"])
    proposals = list(proposals_for(matches or [found(GA, "1.0", kind="Maven metadata")], outer).values())
    hits = [{"cve_id": c, "component_ga": GA, "component_version": "1.0", "severity": "HIGH"} for c in findings]
    document = domain.new_document("a", "1")
    variants = {m: domain.inventory(domain.build_revision(document, proposals, {}, preview=m == "preview")) for m in ("preview", "approved")}
    result = {"available": True, "no_vex_findings": hits, "findings": hits}
    return {
        "schema": server.PAYLOAD_SCHEMA, "document": document, "baseline": False, "proposals": proposals, "outer_identity": outer.to_dict(),
        "audit": {"components": [], "issues": []}, "vex_evidence": verdicts, "variants": variants, "impact": {},
        "multi_scanner": {"preview": {"osv": result}, "approved": {"osv": result}},
        "before_after": {"before": {"source": "jar_metadata_baseline", "scanners": {"osv": {"available": True, "findings": hits}}}},
    }


def verdict(cve: str, state: str, **extra) -> dict:
    return {"cve": cve, "osv_id": "GHSA-" + cve, "ga": GA, "state": state, "rule": "R", "evidence_tier": "EXACT_HASH", **extra}


class AlertListTests(unittest.TestCase):
    def groups(self, payload: dict, decisions: dict | None = None) -> dict[str, tuple[str, str]]:
        return {a["cve"]: (a["group"], a["reason_code"]) for a in triage.build_view(payload, decisions or {}, {})["alerts"]}

    def test_every_scanner_alert_is_listed_and_only_cleared_ones_may_be_ignored(self):
        payload = payload_with([
            verdict("CVE-1", "affected"), verdict("CVE-2", "resolved_with_pedigree"),
            verdict("CVE-3", "in_triage", rule="", resolution={"status": "offline_miss"}),
            verdict("CVE-5", "in_triage", rule="R4_ABSENT_UNPROVEN_ABSTAIN"),
        ], ["CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5"])
        self.assertEqual(self.groups(payload), {
            "CVE-1": ("fix", ""), "CVE-2": ("suggested", ""), "CVE-3": ("review", "offline_miss"),
            "CVE-4": ("review", "no_verdict"), "CVE-5": ("review", "unproven_absence"),
        })
        allowed = {a["cve"] for a in triage.build_view(payload, {}, {})["alerts"] if a["can_ignore"]}
        self.assertEqual(allowed, {"CVE-2"})

    def test_ignoring_does_not_outlive_the_verdict_that_allowed_it(self):
        ignored = {triage.alert_id("CVE-1", GA): {"action": "ignore", "note": "patched"}}
        self.assertEqual(self.groups(payload_with([verdict("CVE-1", "not_affected")], ["CVE-1"]), ignored), {"CVE-1": ("ignored", "")})
        for state in ("affected", "in_triage"):
            payload = payload_with([verdict("CVE-1", state)], ["CVE-1"])
            self.assertEqual(self.groups(payload, ignored), {"CVE-1": ("review", "verdict_changed")})
            self.assertEqual([v["state"] for v in triage.confirmed_vex(payload["vex_evidence"], ignored, {GA})], [state])

    def test_clearing_verdict_needs_confirmation_before_it_reaches_the_confirmed_files(self):
        vex = [verdict("CVE-1", "resolved_with_pedigree"), verdict("CVE-2", "affected")]
        self.assertEqual([v["cve"] for v in triage.confirmed_vex(vex, {}, {GA})], ["CVE-2"])
        ignored = {triage.alert_id("CVE-1", GA): {"action": "ignore", "note": "x"}}
        self.assertEqual([v["cve"] for v in triage.confirmed_vex(vex, ignored, {GA})], ["CVE-1", "CVE-2"])
        self.assertEqual(triage.confirmed_vex(vex, ignored, set()), [])  # library itself is not confirmed

    def test_unsettled_version_and_lone_bytecode_match_stay_in_review(self):
        unsettled = payload_with([verdict("CVE-1", "affected"), verdict("CVE-2", "not_affected")], ["CVE-1", "CVE-2"],
                                 matches=[found(GA, "1.0", matched=9), found(GA, "2.0", matched=9)], outer=OuterIdentity())
        self.assertEqual(set(self.groups(unsettled).values()), {("review", "version_unsettled")})
        self.assertEqual(self.groups(payload_with([verdict("CVE-9", "affected")], [])), {"CVE-9": ("review", "bytecode_only")})
        self.assertEqual(self.groups(payload_with([verdict("CVE-9", "not_affected")], [])), {})

    def test_failed_scanners_are_not_reported_as_checked(self):
        payload = payload_with([], [])
        self.assertTrue(triage.build_view(payload, {}, {})["summary"]["checked"])
        payload["multi_scanner"]["preview"]["osv"] = {"available": True, "error": "boom"}
        view = triage.build_view(payload, {}, {})
        self.assertFalse(view["summary"]["checked"])
        self.assertIsNone(view["scanners"][0]["all"])

    def test_uploaded_sbom_libraries_are_listed(self):
        payload = payload_with([verdict("CVE-1", "affected")], ["CVE-1"])
        payload.update(baseline=True, proposals=[])
        view = triage.build_view(payload, {}, {})
        self.assertEqual([(lib["ga"], lib["status"], lib["version_source"]) for lib in view["libraries"]], [(GA, "declared", "sbom")])
        self.assertEqual((view["summary"]["libraries"], view["summary"]["hidden"], view["alerts"][0]["group"]), (1, 0, "fix"))

    def test_nearest_fix_is_the_next_release_and_covers_the_library(self):
        self.assertEqual(triage.nearest_fix("2.12.1", ["2.13.4.2", "2.12.7.1", "2.9.0"]), "2.12.7.1")
        self.assertEqual(triage.nearest_fix("4.1.100.Final", ["4.1.99.Final", "4.1.100.Final"]), "")
        self.assertEqual(triage.nearest_fix("", ["1.0"]), "")
        rows = [{"group": "fix", "ga": GA, "name": "lib", "version": "1.0", "is_outer": False, "hidden": False, "fixed_in": f} for f in ("1.9", "1.10")]
        self.assertEqual(triage.upgrades(rows)[0]["to"], "1.10")
        self.assertEqual(triage.upgrades([*rows, {**rows[0], "fixed_in": ""}])[0]["to"], "")


class DecisionApiTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="studio-triage-")
        self.addCleanup(folder.cleanup)
        for target in (patch.object(server, "DATA", Path(folder.name)), patch.object(server, "current_snapshot", lambda: None)):
            target.start()
            self.addCleanup(target.stop)
        server.initialize()

    def upload(self, name: str, data: bytes = b"x") -> UploadFile:
        return UploadFile(io.BytesIO(data), filename=name)

    def create(self, **files) -> str:
        return server.create_analysis(release="", mode="", workflow="recover", engine="norm", policy="review",
                                      emission_policy="P4_representative_vex", scanners="osv", registry=False,
                                      **{"sbom": None, "jar": None, **files})["id"]

    def store(self, id: str, payload: dict, status: str = "complete") -> None:
        with server.db(write=True) as connection:
            connection.execute("UPDATE analyses SET payload=?, status=? WHERE id=?", (server.json_string(payload), status, id))

    def decide(self, id: str, revision: int, *items: dict, note: str = "") -> dict:
        return server.decide(id, server.Decisions(revision=revision, items=[server.Decision(**i) for i in items], note=note))

    def test_upload_needs_no_project_and_reuses_the_same_entry(self):
        first, second = self.create(jar=self.upload("app.jar")), self.create(jar=self.upload("app.jar"))
        rows = [server.get_analysis(i) for i in (first, second)]
        self.assertEqual({r["project_name"] for r in rows}, {server.QUICK_PROJECT})
        self.assertEqual(len({r["release"] for r in rows}), 1)
        self.assertEqual(server.get_analysis(self.create(jar=self.upload("web.war")))["config"]["mode"], "artifact-only")
        for files, message in (({}, "Chọn một tệp"), ({"jar": self.upload("notes.txt")}, ".jar hoặc .war")):
            with self.assertRaises(HTTPException) as caught:
                self.create(**files)
            self.assertIn(message, caught.exception.detail)

    def test_ignore_requires_a_clearing_verdict_and_a_reason(self):
        id = self.create(jar=self.upload("app.jar"))
        self.store(id, payload_with([verdict("CVE-1", "resolved_with_pedigree"), verdict("CVE-2", "affected")], ["CVE-1", "CVE-2"]))
        ok = {"cve": "CVE-1", "ga": GA, "action": "ignore"}
        for item, note, status in ((ok, "  ", 422), ({**ok, "cve": "CVE-2"}, "why", 422), ({**ok, "cve": "CVE-7"}, "why", 404)):
            with self.assertRaises(HTTPException) as caught:
                self.decide(id, 0, item, note=note)
            self.assertEqual(caught.exception.status_code, status)
        self.assertEqual(self.decide(id, 0, ok, note="patched")["revision"], 1)
        # The list reflects the choice at once, and the next choice does not wait for the scanners.
        row = server.get_analysis(id)
        self.assertTrue(row["view"]["updating"])
        self.assertEqual({a["cve"]: a["group"] for a in row["view"]["alerts"]}, {"CVE-1": "ignored", "CVE-2": "fix"})
        self.decide(id, 1, {**ok, "action": "undo"})
        self.assertEqual(server.get_analysis(id)["view"]["summary"]["suggested"], 1)
        with self.assertRaises(HTTPException) as caught:
            self.decide(id, 0, ok, note="stale page")
        self.assertEqual(caught.exception.status_code, 409)

    def test_batch_is_all_or_nothing(self):
        id = self.create(jar=self.upload("app.jar"))
        payload = payload_with([verdict("CVE-1", "resolved_with_pedigree")], ["CVE-1"])
        self.store(id, payload)
        with self.assertRaises(HTTPException):
            self.decide(id, 0, {"proposal": payload["proposals"][0]["id"], "action": "reject"}, {"proposal": "missing", "action": "accept"})
        self.assertEqual((server.get_analysis(id)["decisions"], server.get_analysis(id)["revision"]), ({}, 0))

    def test_rerun_keeps_the_reviewers_decisions(self):
        id = self.create(jar=self.upload("app.jar"))
        payload = payload_with([], [])
        self.store(id, payload)
        self.decide(id, 0, {"proposal": payload["proposals"][0]["id"], "action": "reject"})
        new = server.get_analysis(server.rerun(id, server.Rerun(online=True))["id"])
        self.assertEqual(list(new["decisions"]), [payload["proposals"][0]["id"]])
        self.assertTrue(new["config"]["registry"])
        self.assertIsNone(new["payload"])

    def test_unreadable_jar_fails_instead_of_showing_no_alerts(self):
        id = self.create(jar=self.upload("broken.jar", b"not a zip"))
        with server.db() as connection:
            row = server.decode_row(server.analysis_row(connection, id))
        with self.assertRaisesRegex(ValueError, "Không đọc được tệp"):
            server.prepare(row)


class CachingTests(unittest.TestCase):
    def test_a_decision_repeats_the_code_comparison_only_for_the_library_it_changes(self):
        payload = payload_with([], [], matches=[found(GA, "1.0", matched=9), found("g:other", "3.0", matched=9)], outer=OuterIdentity())
        payload.pop("before_after")
        calls = []

        def compare(runtime, artifact, gas, **kwargs):
            calls.append(set(gas))
            return [{**verdict("CVE-1", "resolved_with_pedigree"), "ga": ga, "profile_source": "curated"} for ga in sorted(gas)]

        with tempfile.TemporaryDirectory() as folder, patch.object(server, "DATA", Path(folder)), \
                patch.object(recovery, "evaluate_method_vex", compare), \
                patch.object(assessment, "scan_sbom_multi_scanner", lambda *a, **k: {}), \
                patch.object(assessment, "scan_bundle_multi_scanner", lambda *a, **k: {}):
            (Path(folder) / "uploads").mkdir()
            (Path(folder) / "uploads" / "a.jar").write_bytes(b"x")
            config = {"inputs": {"jar": {"file": "a.jar", "name": "a.jar"}}, "scanners": ["osv"]}
            first = next(p for p in payload["proposals"] if p["key"] == GA)

            def run(decisions: dict) -> list[str]:
                nonlocal payload
                server.evaluate(payload, decisions, None, config=config)
                payload = json.loads(server.json_string(payload))  # as it comes back from the database
                return [v["ga"] for v in payload["vex_evidence"]]

            self.assertEqual(run({}), [GA, "g:other"])
            run({triage.alert_id("CVE-1", GA): {"action": "ignore", "note": "x"}})
            run({first["id"]: {"action": "accept", "candidate": first["candidates"][0]}})  # same version as suggested
            self.assertEqual(calls, [{GA, "g:other"}])
            other_version = {**first["candidates"][0], "version": "2.0", "purl": "pkg:maven/g/lib@2.0"}
            self.assertEqual(run({first["id"]: {"action": "edit", "candidate": other_version}}), [GA, "g:other"])
            self.assertEqual(calls[1:], [{GA}])
            self.assertEqual(run({first["id"]: {"action": "reject", "candidate": None}}), ["g:other"])
            self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
