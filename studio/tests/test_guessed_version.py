"""What SBOM Studio does when the version of a library is only a guess.

F-06 in docs/PIPELINE_CORRECTNESS_AUDIT.md, the Studio part: scanners only report what covers the guessed version, so most
CVEs of a real version that is not in the reference database were missing from the page and nothing said so.
"""

from __future__ import annotations

import io
import json
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from fastapi import HTTPException, UploadFile

from sbom_recovery import ondemand
from sbom_recovery.method_evidence import MethodSignatureForm, VexEvidence
from sbom_recovery.ondemand import ResolutionResult
from studio import assessment, domain, recovery, server, triage
from studio.tests.test_clearing_and_vex_export import _Fixture
from studio.tests.test_cve_lookup import GA, _advisory, _osv_zip, library_jar, write_references

# The JAR holds 1.4, the closest reference is 1.6, and the next ones are 1.2 and 1.8.
REAL, NEAR, FAR = "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"
ADVISORIES = [_advisory(FAR, "0", "1.1", summary="Far"), _advisory(NEAR, "1.3", "1.5", summary="Near", database_specific={"severity": "HIGH"}),
              _advisory(REAL, "1.0", "1.7", summary="Real")]


class StudioFixture(_Fixture):
    """Runs the real analysis steps on a small JAR. Only the scanners and the code comparison are replaced."""

    def setUp(self):
        super().setUp()
        self.data = self.dir / "data"
        self.runtime = self.data / "runtime"
        self.asked: list[tuple[str, str]] = []
        self.likely: dict[str, list[str]] = {}
        self.verdicts: dict[str, tuple[str, str]] = {}
        stack = ExitStack()
        self.addCleanup(stack.close)
        for target in (
            mock.patch.object(server, "DATA", self.data), mock.patch.object(server, "RUNTIME", self.runtime),
            mock.patch.object(assessment, "scan", self.scan), mock.patch.object(assessment, "scan_sbom_multi_scanner", lambda *a, **k: self.scanners([])),
            mock.patch.object(assessment, "scan_bundle_multi_scanner", self.scan_bundle),
            mock.patch.object(recovery.OnDemandMethodVerifier, "verify_finding", self.verify),
        ):
            stack.enter_context(target)
        (self.runtime / "references").mkdir(parents=True)
        write_references(self.runtime / "references" / "norm_watchlist_prod.db")
        zipped = _osv_zip(self.dir / "all.zip", ADVISORIES)
        binary = self.dir / "osv-scanner"
        binary.write_bytes(b"binary")
        self.snapshot = {"sha256": recovery.digest(zipped), "scanner_sha256": recovery.digest(binary)}
        folder = self.data / "snapshots" / self.snapshot["sha256"] / "osv-scalibr/Maven"
        folder.mkdir(parents=True)
        zipped.rename(folder / "all.zip")
        (self.data / "scanners" / self.snapshot["scanner_sha256"]).mkdir(parents=True)
        binary.rename(self.data / "scanners" / self.snapshot["scanner_sha256"] / "osv-scanner")
        server.initialize()

    def scan(self, binary, root, coordinates) -> dict:
        """OSV-Scanner on exact versions."""
        return {(ga, version): [assessment.advisory_row(a, ga, a["aliases"][0]) for a in ADVISORIES if ondemand.advisory_affects_version(a, ga, version)]
                for ga, version in coordinates}

    @staticmethod
    def scanners(findings: list[dict]) -> dict:
        return {"osv": {"available": True, "findings": findings, "no_vex_findings": findings}}

    def scan_bundle(self, runtime, bundle, **_) -> dict:
        self.bundles.append(bundle)
        return self.scanners([
            {"cve_id": a["id"], "component_ga": GA, "component_version": c["version"], "severity": "HIGH"}
            for c in bundle["sbom"].get("components") or [] if c["name"] == "library" for a in self.scan(None, None, [(GA, c["version"])])[GA, c["version"]]])

    def verify(self, _artifact, ga, cve, **kw):
        self.asked.append((cve, kw["found_by"]))
        self.likely[cve] = kw["likely_versions"] or []
        state, tier = self.verdicts.get(cve, ("in_triage", "ABSTAIN"))
        return (VexEvidence(cve=cve, osv_id="GHSA-" + cve[-4:], ga=ga, state=state, evidence_tier=tier, detail=state),
                ResolutionResult(ga=ga, cve=cve, osv_id="GHSA-" + cve[-4:], status="offline_miss"))

    def analyze(self, stated: str = "", decisions: dict | None = None, payload: dict | None = None, snapshot: bool = True) -> dict:
        """Returns the stored payload, as it comes back from the database."""
        self.asked, self.bundles = [], []
        (self.data / "uploads").mkdir(exist_ok=True)
        library_jar(self.data / "uploads" / "app.jar", stated)
        self.config = {"inputs": {"jar": {"file": "app.jar", "name": "app.jar"}}, "mode": "artifact-only", "workflow": "recover", "engine": "norm",
                       "registry": False, "references": None, "scanners": ["osv"], "snapshot": self.snapshot if snapshot else None}
        payload = payload or server.prepare({"config": self.config, "project_name": "p", "release_name": "r", "id": "x"})
        server.evaluate(payload, decisions or {}, self.config["snapshot"], config=self.config)
        return json.loads(server.json_string(payload))

    def view(self, payload: dict, decisions: dict | None = None) -> dict:
        return triage.build_view(payload, decisions or {}, {})

    def listed(self, payload: dict, decisions: dict | None = None) -> tuple[dict[str, tuple[str, str]], list[str]]:
        view = self.view(payload, decisions)
        return {a["cve"]: (a["group"], a["reason_code"]) for a in view["alerts"]}, [c["cve"] for o in view["other"] for c in o["cves"]]

    def accept(self, payload: dict, action: str = "accept", version: str = "") -> dict:
        proposal, = payload["proposals"]
        choice = dict(proposal["candidates"][0])
        return {proposal["id"]: {"action": action, "candidate": {**choice, "version": version or choice["version"]}, "note": "from the build file"}}


class LookupTests(StudioFixture):
    def test_every_cve_of_a_guessed_library_is_looked_up(self):
        payload = self.analyze()
        self.assertEqual(payload["proposals"][0]["candidates"][0]["version_bounds"], ["1.2", "1.8"])
        self.assertEqual(self.asked, [(REAL, "version"), (NEAR, "neighbours"), (FAR, "library")])
        self.assertEqual(self.listed(payload), ({REAL: ("review", "offline_miss"), NEAR: ("review", "guessed_version")}, [FAR]))
        view = self.view(payload)
        self.assertEqual({k: view["summary"][k] for k in ("guessed_libraries", "guesses_not_looked_up", "other", "review")},
                         {"guessed_libraries": 1, "guesses_not_looked_up": 0, "other": 1, "review": 2})
        near = next(a for a in view["alerts"] if a["cve"] == NEAR)
        # A person can act on it: what is wrong, which versions would have it, and that looking up the patch may settle it.
        self.assertEqual((near["title"], near["severity"], near["possible_versions"], near["why"], near["can_retry_online"], near["scanners"]),
                         ("Near", "High", [], triage.REASONS["offline_miss"][0], True, []))
        self.assertFalse(near["can_ignore"])

    def test_possible_versions_are_named(self):
        with mock.patch.object(ondemand, "_fetch_maven_versions", return_value=["1.2", "1.3", "1.4", "1.5", "1.6"]):
            view = self.view(self.analyze())
        self.assertEqual(next(a for a in view["alerts"] if a["cve"] == NEAR)["possible_versions"], ["1.3", "1.4"])

    def test_version_stated_by_the_jar_is_not_a_guess(self):
        payload = self.analyze(stated="1.6")
        self.assertEqual(self.asked, [(REAL, "version")])
        self.assertEqual((payload["looked_up"], self.view(payload)["summary"]["guessed_libraries"]), ([], 0))

    def test_proven_flaw_is_an_alert_however_far_it_is(self):
        self.verdicts = {FAR: ("affected", "EXACT_HASH"), NEAR: ("resolved_with_pedigree", "EXACT_HASH")}
        payload = self.analyze()
        # A cleared CVE that no scanner reports needs no action.
        self.assertEqual(self.listed(payload), ({REAL: ("review", "offline_miss"), FAR: ("review", "bytecode_only")}, []))

    def test_unlikely_cves_stay_out_of_the_files(self):
        payload = self.analyze()
        exported = self.bundles[0]["sbom"]["vulnerabilities"]  # the draft, which holds every library that was found
        self.assertEqual({v["id"] for v in exported}, {REAL, NEAR, "GHSA-0001", "GHSA-0002"})
        self.assertEqual([v["cve"] for v in payload["other_cves"]], [FAR])

    def test_limit_leaves_out_the_least_likely_and_says_so(self):
        with mock.patch.object(recovery, "MAX_OTHER_CHECKS", 0):
            payload = self.analyze()
        self.assertEqual(self.asked, [(REAL, "version")])  # what a scanner reports is always compared
        alerts, other = self.listed(payload)
        self.assertEqual((alerts[NEAR], other), (("review", "guessed_version"), [FAR]))
        near = next(a for a in self.view(payload)["alerts"] if a["cve"] == NEAR)
        self.assertEqual((near["why"], near["can_retry_online"]), (triage.REASONS["not_compared"][0], False))
        with mock.patch.object(recovery, "MAX_OTHER_CHECKS", 1):
            self.analyze()
        self.assertEqual(self.asked, [(REAL, "version"), (NEAR, "neighbours")])

    def test_missing_lookup_is_reported(self):
        payload = self.analyze(snapshot=False)
        self.assertEqual((payload["looked_up"], self.view(payload)["summary"]["guesses_not_looked_up"]), ([], 1))
        old = self.analyze()
        old.pop("looked_up")
        self.assertEqual(self.view(old)["summary"]["guesses_not_looked_up"], 1)  # stored before this lookup existed

    def test_hand_checked_signature_follows_the_rules_for_a_guess(self):
        """Without this, code that only resembles the fix would clear a CVE of a version next to the guess."""
        form = MethodSignatureForm(cve=NEAR, osv_id="GHSA-0002", ga=GA, touched_methods=[], forms={})
        (self.runtime / "references" / "method_forms.json").write_text(json.dumps({"count": 1, "forms": [form.to_dict()]}))
        with mock.patch.object(recovery, "evaluate_with_installed_proof") as direct:
            payload = self.analyze()
            direct.assert_not_called()
            self.assertIn((NEAR, "neighbours"), self.asked)
            with mock.patch.object(recovery, "MAX_OTHER_CHECKS", 0):  # its signature is at hand, so the limit does not apply
                self.analyze()
            self.assertIn((NEAR, "neighbours"), self.asked)
        self.assertEqual(self.listed(payload)[0][NEAR], ("review", "guessed_version"))


class ReviewerStatesTheVersionTests(StudioFixture):
    def test_confirming_the_guess_drops_the_cves_of_other_versions(self):
        payload = self.analyze()
        decisions = self.accept(payload)
        self.assertEqual(self.listed(payload, decisions), ({REAL: ("review", "offline_miss")}, []))  # at once, before the scanners ran again
        payload = self.analyze(payload=payload, decisions=decisions)
        self.assertEqual(self.asked, [(REAL, "version"), (NEAR, "library"), (FAR, "library")])
        self.assertEqual(self.listed(payload, decisions), ({REAL: ("review", "offline_miss")}, []))
        self.assertEqual(self.listed(self.analyze(payload=payload))[1], [FAR])  # undone: everything is back
        self.assertIn(NEAR, self.listed(payload)[0])

    def test_cve_of_the_guessed_version_that_the_scanner_misses(self):
        with mock.patch.object(assessment, "scan", lambda _binary, _root, coordinates: {c: [] for c in coordinates}), \
                mock.patch.object(assessment, "scan_bundle_multi_scanner", lambda *a, **k: self.scanners([])):
            payload = self.analyze()
            self.assertEqual(self.listed(payload)[0], {REAL: ("review", "guessed_version"), NEAR: ("review", "guessed_version")})
            self.assertIn("1.6", self.likely[REAL])
            self.assertEqual(self.view(payload)["libraries"][0]["guess_alerts"], 1)  # confirming 1.6 would keep the other one
            decisions = self.accept(payload)
            self.assertEqual(list(self.listed(payload, decisions)[0]), [REAL])
            payload = self.analyze(payload=payload, decisions=decisions)
            self.assertEqual(self.listed(payload, decisions), ({REAL: ("review", "offline_miss")}, []))
            self.assertEqual(self.likely[REAL], [])  # the version is no longer a guess

    def test_naming_the_real_version_moves_its_cves_to_the_scanner_alerts(self):
        payload = self.analyze()
        decisions = self.accept(payload, "edit", "1.4")
        payload = self.analyze(payload=payload, decisions=decisions)
        self.assertEqual(self.listed(payload, decisions), ({REAL: ("review", "offline_miss"), NEAR: ("review", "offline_miss")}, []))

    def test_proven_flaw_survives_the_confirmation(self):
        self.verdicts = {NEAR: ("affected", "EXACT_HASH")}
        payload = self.analyze()
        decisions = self.accept(payload)
        for payload in (payload, self.analyze(payload=payload, decisions=decisions)):
            self.assertEqual(self.listed(payload, decisions)[0][NEAR], ("review", "bytecode_only"))

    def test_rejected_library_is_not_looked_up(self):
        payload = self.analyze()
        decisions = {payload["proposals"][0]["id"]: {"action": "reject", "candidate": None}}
        payload = self.analyze(payload=payload, decisions=decisions)
        self.assertEqual((self.asked, self.listed(payload, decisions)), ([], ({}, [])))

    def test_same_choice_does_not_repeat_the_comparison(self):
        payload = self.analyze()
        kept = self.analyze(payload=payload)
        self.assertEqual((self.asked, [v["cve"] for v in kept["other_cves"]]), ([], [FAR]))

    def test_confirming_a_guess_that_drops_alerts_needs_a_reason(self):
        with mock.patch.object(server, "current_snapshot", lambda: None):
            id = server.create_analysis(release="", mode="", workflow="recover", engine="norm", policy="review", emission_policy="P4_representative_vex",
                                        scanners="osv", registry=False, sbom=None, jar=UploadFile(io.BytesIO(b"x"), filename="app.jar"))["id"]
        payload = self.analyze()
        self.assertEqual(self.view(payload)["libraries"][0]["guess_alerts"], 1)  # the scanner's own alert is not lost
        with server.db(write=True) as connection:
            connection.execute("UPDATE analyses SET payload=?, status='complete' WHERE id=?", (server.json_string(payload), id))
        proposal = payload["proposals"][0]["id"]

        def decide(note: str, **item):
            return server.decide(id, server.Decisions(revision=0, items=[server.Decision(proposal=proposal, **item)], note=note))

        for item in ({"action": "accept"}, {"action": "edit", "version": "1.5"}):
            with self.assertRaises(HTTPException) as caught:
                decide(" ", **item)
            self.assertEqual(caught.exception.status_code, 422)
            self.assertIn("1 cảnh báo", caught.exception.detail)
        self.assertEqual(decide("from the build file", action="accept")["revision"], 1)


class GuessTests(unittest.TestCase):
    def test_only_an_unsupported_bytecode_match_is_a_guess(self):
        def proposal(*candidates: dict) -> dict:
            return {"candidates": list(candidates)}
        match = {"matched": 5, "version_bounds": ("1", "3")}
        self.assertEqual(domain.guess_bounds(proposal(match)), ["1", "3"])
        self.assertEqual(domain.guess_bounds(proposal({**match, "version_check": {"status": "conflict"}})), ["1", "3"])
        self.assertIsNone(domain.guess_bounds(proposal(match, {"version_check": {"status": "confirmed"}})))
        self.assertFalse(domain.is_guess(proposal({"version_check": {}})))  # metadata only
        old = proposal({"matched": 5})
        self.assertEqual((domain.is_guess(old), domain.guess_bounds(old)), (True, None))


if __name__ == "__main__":
    unittest.main()
