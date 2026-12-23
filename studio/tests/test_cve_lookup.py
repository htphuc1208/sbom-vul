"""Which CVEs `scan-image` looks up when the version of a library is only a guess.

F-06 in docs/PIPELINE_CORRECTNESS_AUDIT.md: only the CVEs of the most similar reference were looked up. When the real
version was not among the references, most of its CVEs were never checked and nothing said so.
"""

from __future__ import annotations

import contextlib
import io
import json
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from sbom_recovery import cli, ondemand
from sbom_recovery.bytecode import analyze_jar
from sbom_recovery.matcher import ReferenceEntry, ReferenceIndex
from sbom_recovery.method_evidence import MethodSignatureForm, VexEvidence
from sbom_recovery.ondemand import OnDemandMethodVerifier, ResolutionResult
from studio.tests.test_clearing_and_vex_export import _Fixture, _jar

GA = "org.example:library"
CLASSES = [f"org/example/library/C{i}" for i in range(8)]


def _advisory(cve: str, introduced: str, fixed: str, listed: tuple[str, ...] = (), **extra) -> dict:
    return {"id": f"GHSA-{cve[-4:]}", "aliases": [cve], "references": [], **extra, "affected": [{
        "package": {"ecosystem": "Maven", "name": GA}, "versions": list(listed),
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": introduced}, {"fixed": fixed}]}]}]}


def _osv_zip(path: Path, advisories: list[dict]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for adv in advisories:
            zf.writestr(f"{adv['id']}.json", json.dumps(adv))
    return path


def library_jar(path: Path, stated: str = "") -> Path:
    """A JAR with the library inside, whose own metadata states version `stated`, or none."""
    meta = {"META-INF/maven/org.example/library/pom.properties":
            f"groupId=org.example\nartifactId=library\nversion={stated}\n".encode()} if stated else {}
    return _jar(path, {c: {f"m{i}": 1, "run": 1} for i, c in enumerate(CLASSES)}, meta)


def write_references(db: Path) -> None:
    """A reference database without the version in `library_jar`: 1.6 is the most similar one, 1.2 and 1.8 match worse."""
    entries = []
    for version, changed in {"1.2": 4, "1.6": 1, "1.8": 3}.items():  # how many classes differ from the JAR
        jar = _jar(db.parent / f"ref-{version}.jar", {c: {f"m{i}": 2 if i < changed else 1, "run": 1} for i, c in enumerate(CLASSES)})
        prof = analyze_jar(jar)
        entries.append(ReferenceEntry(group="org.example", artifact="library", version=version, unqualified_hashes=prof.norm_hashes,
                                      hash_to_pkg=prof.hash_to_pkg, jar_sha256=version, informative_hashes=prof.informative_hashes))
    ReferenceIndex(entries).save_sqlite(db)


class VersionBoundsTests(_Fixture):
    """The matcher names the references next to its best match."""

    def bounds(self, matched: set[str]) -> list[tuple[str, str] | None]:
        """`matched` versions hold every class of the JAR, the others only half of them."""
        jar = set(range(100, 120))
        entries = [ReferenceEntry(group="org.example", artifact="library", version=v, hash_to_pkg={},
                                  unqualified_hashes=jar if v in matched else set(range(100, 110)) | {200 + i * 20 + j for j in range(10)})
                   for i, v in enumerate(("1.9", "1.10", "1.2", "2.0"))]
        ReferenceIndex(entries).save_sqlite(self.dir / "refs.db")
        with ReferenceIndex.open_sqlite(self.dir / "refs.db") as disk:
            found = [index.match_origin_aware(jar) for index in (ReferenceIndex(entries), disk)]
        self.assertEqual([c.candidate_versions for r in found for c in r], [sorted(matched)] * 2)
        return [c.version_bounds for r in found for c in r]

    def test_neighbours_are_ordered_by_version_number(self):
        self.assertEqual(self.bounds({"1.9"}), [("1.2", "1.10")] * 2)

    def test_open_ends(self):
        self.assertEqual(self.bounds({"2.0"}), [("1.10", "")] * 2)
        self.assertEqual(self.bounds({"1.2"}), [("", "1.9")] * 2)

    def test_tied_versions_are_all_inside(self):
        self.assertEqual(self.bounds({"1.9", "1.10"}), [("1.2", "2.0")] * 2)


class AdvisoriesToCheckTests(_Fixture):
    RELEASES = ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7"]

    def lookup(self, advisories: list[dict], matched: list[str], bounds, releases: list[str] | None = None):
        verifier = OnDemandMethodVerifier(self.dir / "cache", osv_zip=_osv_zip(self.dir / "all.zip", advisories), online=False)
        with mock.patch.object(ondemand, "_fetch_maven_versions", return_value=self.RELEASES if releases is None else releases):
            rows, likely = verifier.advisories_to_check(GA, matched, bounds)
        return [(cve[-4:], found_by) for cve, _adv, found_by in rows], likely

    def test_every_cve_is_returned_and_the_likeliest_come_first(self):
        advisories = [_advisory("CVE-2099-0001", "0", "1.1"), _advisory("CVE-2099-0002", "1.2", "1.4"), _advisory("CVE-2099-0003", "1.5", "1.7")]
        rows, likely = self.lookup(advisories, ["1.5"], ("1.2", "1.6"))
        self.assertEqual(rows, [("0003", "version"), ("0002", "neighbours"), ("0001", "library")])
        self.assertEqual(likely, ["1.3", "1.4", "1.5"])  # the neighbours match worse, so they are left out

    def test_stated_version_is_not_a_guess(self):
        advisories = [_advisory("CVE-2099-0001", "0", "1.1"), _advisory("CVE-2099-0002", "1.2", "1.4")]
        self.assertEqual(self.lookup(advisories, ["1.3"], None), ([("0002", "version")], ["1.3"]))

    def test_neighbour_fixed_by_the_advisory_leaves_no_affected_release_in_between(self):
        """1.4 is the first fixed release. If nothing was published between 1.3 and 1.4, nothing there is affected."""
        advisories = [_advisory("CVE-2099-0001", "0", "1.4")]
        self.assertEqual(self.lookup(advisories, ["1.4"], ("1.3", "1.5"))[0], [("0001", "library")])
        self.assertEqual(self.lookup(advisories, ["1.4"], ("1.3", "1.5"), [*self.RELEASES, "1.3.1"])[0], [("0001", "neighbours")])

    def test_offline_without_a_release_list_compares_the_ranges(self):
        advisories = [_advisory("CVE-2099-0001", "0", "1.5"), _advisory("CVE-2099-0002", "0", "1.0"), _advisory("CVE-2099-0003", "2.0", "2.5")]
        rows, _ = self.lookup(advisories, ["1.6"], ("1.2", "1.8"), [])
        self.assertEqual(rows, [("0001", "neighbours"), ("0002", "library"), ("0003", "library")])
        self.assertEqual({found_by for _, found_by in self.lookup(advisories, ["1.6"], ("", ""), [])[0]}, {"neighbours"})

    def test_withdrawn_and_repeated_advisories(self):
        twice = {**_advisory("CVE-2099-0002", "1.4", "1.7"), "id": "GHSA-again"}
        advisories = [_advisory("CVE-2099-0001", "0", "1.7", withdrawn="2099-01-01T00:00:00Z"), _advisory("CVE-2099-0002", "0", "1.1"), twice]
        self.assertEqual(self.lookup(advisories, ["1.5"], ("1.2", "1.6"))[0], [("0002", "version")])


class VerdictNeedsSupportFromTheVersionTests(_Fixture):
    """Similar code decides only while the version fits; identical code always does."""

    def verdict(self, state: str, tier: str, found_by: str, advisory: dict | None = None, **kw) -> VexEvidence:
        verifier = OnDemandMethodVerifier(self.dir / "cache", online=False)
        form = MethodSignatureForm(cve="CVE-2099-0001", osv_id="GHSA-0001", ga=GA, touched_methods=[], forms={})
        found = VexEvidence(cve="CVE-2099-0001", osv_id="GHSA-0001", ga=GA, state=state, evidence_tier=tier, confidence=0.9, detail="why")
        with mock.patch.object(verifier, "resolve_form", return_value=ResolutionResult(ga=GA, cve="CVE-2099-0001", osv_id="GHSA-0001", status="resolved", form=form)), \
                mock.patch.object(ondemand, "evaluate_with_installed_proof", return_value=found), \
                mock.patch.object(verifier, "_advisory", return_value=advisory):
            return verifier.verify_finding(self.dir / "a.jar", GA, "CVE-2099-0001", candidate_versions=["1.5"], found_by=found_by, **kw)[0]

    def test_similar_code(self):
        cases = {("affected", "version"): "affected", ("affected", "neighbours"): "affected", ("affected", "library"): "in_triage",
                 ("resolved_with_pedigree", "version"): "resolved_with_pedigree",
                 ("resolved_with_pedigree", "neighbours"): "in_triage", ("resolved_with_pedigree", "library"): "in_triage"}
        for (state, found_by), want in cases.items():
            with self.subTest(state=state, found_by=found_by):
                ev = self.verdict(state, "SEMANTIC_TRIPLET", found_by)
                self.assertEqual(ev.state, want)
                self.assertEqual(ev.rule == "R6_VERSION_UNSUPPORTED_ABSTAIN", want != state)

    def test_identical_code(self):
        for state in ("affected", "resolved_with_pedigree"):
            for found_by in ("version", "neighbours", "library"):
                self.assertEqual(self.verdict(state, "EXACT_HASH", found_by).state, state)

    def test_release_that_is_vulnerable_again_may_be_the_real_one(self):
        advisory = _advisory("CVE-2099-0001", "0", "1.2")
        advisory["affected"][0]["ranges"][0]["events"] += [{"introduced": "1.2.5"}, {"fixed": "1.2.6"}]
        for found_by, likely, want in (("version", ["1.5"], "resolved_with_pedigree"), ("version", ["1.2.5", "1.5"], "in_triage"),
                                       ("library", ["1.5"], "in_triage")):
            with self.subTest(found_by=found_by, likely=likely):
                ev = self.verdict("resolved_with_pedigree", "EXACT_HASH", found_by, advisory, likely_versions=likely)
                self.assertEqual(ev.state, want)


class ScanImageTests(_Fixture):
    """The real version is 1.4, which `write_references` leaves out."""

    REAL, NEAR, FAR = "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"

    def scan(self, *flags: str, verdicts: dict | None = None, files: dict[str, str] | None = None) -> tuple[dict, dict]:
        """`files` maps a JAR to the version its metadata states ("" for none). `verdicts` is keyed by CVE or (JAR, CVE)."""
        root, out = self.dir / "root", self.dir / "out"
        for name, stated in (files or {"app.jar": ""}).items():
            library_jar(root / name, stated)
        write_references(self.dir / "refs.db")
        advisories = _osv_zip(self.dir / "all.zip", [_advisory(self.FAR, "0", "1.1"), _advisory(self.NEAR, "1.3", "1.5"), _advisory(self.REAL, "1.0", "1.7")])
        self.asked: list[tuple[str, str]] = []

        def verify_finding(_self, jar, ga, cve, **kw):
            self.asked.append((cve, kw["found_by"]))
            state = (verdicts or {}).get((jar.name, cve)) or (verdicts or {}).get(cve, "in_triage")
            return (VexEvidence(cve=cve, osv_id="", ga=ga, state=state, detail=state),
                    ResolutionResult(ga=ga, cve=cve, osv_id="", status="resolved"))

        with mock.patch.object(cli.OnDemandMethodVerifier, "verify_finding", verify_finding), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["scan-image", str(root), "--watchlist", str(self.dir / "refs.db"), "--osv-zip", str(advisories), "--cache-dir",
                             str(self.dir / "cache"), "--offline", "--no-reachability", "--emit-dir", str(out), *flags])
        self.assertEqual(code, 0)
        bom = json.loads(next(p for p in out.iterdir() if p.name == "bom.cdx.json").read_text())
        return json.loads((out / "image-audit-report.json").read_text()), {v["id"]: v["analysis"]["state"] for v in bom.get("vulnerabilities", [])}

    def test_cve_of_an_unindexed_version_is_found(self):
        report, vex = self.scan(verdicts={self.NEAR: "affected"})
        self.assertEqual(report["archives"][0]["recovered"][0]["candidate_versions"], ["1.6"])
        self.assertEqual(self.asked, [(self.REAL, "version"), (self.NEAR, "neighbours"), (self.FAR, "library")])
        self.assertEqual([(v["cve"], v["state"]) for v in report["verified_cves"]], [(self.REAL, "in_triage"), (self.NEAR, "affected")])
        self.assertEqual(report["cve_proof_counts"]["affected"], 1)
        self.assertIn(self.NEAR, vex)

    def test_unlikely_cve_is_listed_apart_unless_the_flaw_is_proven(self):
        report, vex = self.scan()
        self.assertEqual([v["cve"] for v in report["unlikely_cves"]], [self.FAR])
        self.assertNotIn(self.FAR, vex)
        report, vex = self.scan(verdicts={self.FAR: "affected"})
        self.assertEqual(report["unlikely_cves"], [])
        self.assertIn(self.FAR, vex)

    def test_limit_cuts_the_least_likely_and_says_so(self):
        report, _ = self.scan("--max-verify-per-jar", "1")
        self.assertEqual([cve for cve, _ in self.asked], [self.REAL])
        self.assertEqual(report["cves_not_checked"], 2)
        listed = {v["cve"]: v["resolution_status"] for v in [*report["verified_cves"], *report["unlikely_cves"]]}
        self.assertEqual(listed, {self.REAL: "resolved", self.NEAR: "not_checked", self.FAR: "not_checked"})

    def test_version_stated_by_the_jar_is_used(self):
        self.scan("--verify-all-cves", files={"app.jar": "1.4"})
        self.assertEqual(sorted(self.asked), [(self.REAL, "version"), (self.NEAR, "version")])

    def test_undecided_unlikely_cve_keeps_the_alert_of_another_jar(self):
        """Both JARs are listed as library 1.6, so a cleared alert would disappear for both."""
        cleared = {("old.jar", self.FAR): "resolved_with_pedigree"}
        _, vex = self.scan("--verify-all-cves", files={"old.jar": "1.0"}, verdicts=cleared)
        self.assertEqual(vex[self.FAR], "resolved_with_pedigree")
        report, vex = self.scan("--verify-all-cves", files={"old.jar": "1.0", "guess.jar": ""}, verdicts=cleared)
        self.assertEqual([(v["cve"], v["state"]) for v in report["unlikely_cves"]], [(self.FAR, "in_triage")])
        self.assertEqual(vex[self.FAR], "in_triage")


if __name__ == "__main__":
    unittest.main()
