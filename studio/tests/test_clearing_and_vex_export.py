"""Regression tests for wrongly cleared JARs and for VEX files that hid a real alert.

Finding numbers refer to docs/PIPELINE_CORRECTNESS_AUDIT.md:

F-01, F-14: a verdict about one JAR also removed the alert of another JAR with the same library and version.
F-02: a class that could not be read was treated as missing.
F-03: a missing class cleared the JAR, although it may have been renamed or the version was only a guess.
F-04: one fixed method cleared a class whose other changed method was still vulnerable, only edited or renamed.
F-15: a verdict about one library was shown on another library with the same CVE.
F-20: Trivy dropped random alerts with any VEX file, because the SBOM listed one purl twice (root and component).
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from sbom_recovery import cli
from sbom_recovery.emitter import emit_bundle
from sbom_recovery.matcher import RecoveredComponent
from sbom_recovery.method_evidence import BytecodeMethodEvidenceProvider, VexEvidence, build_signature_form
from sbom_recovery.ondemand import ResolutionResult
from sbom_recovery.outer_identity import OuterIdentity
from sbom_recovery.scanners import ScannerFinding, _apply_triage_annotation, _vex_state_map
from studio import domain
from studio.tests.test_v5_scientific import _assemble_classfile

GA, CVE = "org.example:library", "CVE-2099-0001"
VULNERABLE, FIXED, EDITED = 1, 2, 0  # `EDITED` is like neither release


def _class(name: str, methods: dict[str, int]) -> bytes:
    """A class whose methods each return a small constant. `run(I)` names another parameter list."""
    out = []
    for method, value in methods.items():
        mname, _, args = method.partition("(")
        out.append((1, mname, f"({args or ')'}I", bytes([3 + value, 0xAC])))
    return _assemble_classfile(name, methods=out)


def _zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _jar(path: Path, classes: dict[str, dict[str, int]], extra: dict[str, bytes] | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_zip({**{f"{c}.class": _class(c, m) for c, m in classes.items()}, **(extra or {})}))
    return path


class _Fixture(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = Path(td.name)


class _RuleFixture(_Fixture):
    """The fix changes `Guard.parse`, `Guard.resolve` and `Helper.cap`."""

    GUARD, HELPER = "org/example/Guard", "org/example/Helper"

    def setUp(self) -> None:
        super().setUp()
        touched = [{"class": c, "method": m, "kind": "changed"}
                   for c, m in ((self.GUARD, "parse"), (self.GUARD, "resolve"), (self.HELPER, "cap"))]
        self.form = build_signature_form(CVE, CVE, GA, touched, [self.jar("ref-v", VULNERABLE, VULNERABLE, VULNERABLE)],
                                         [self.jar("ref-f", FIXED, FIXED, FIXED)], vuln_versions=["1.0"])

    def jar(self, name: str, parse: int, resolve: int, cap: int, extra: dict[str, bytes] | None = None) -> Path:
        return _jar(self.dir / f"{name}.jar", {self.GUARD: {"parse": parse, "resolve": resolve}, self.HELPER: {"cap": cap}}, extra)

    def verdict(self, jar: Path, **kw) -> VexEvidence:
        return BytecodeMethodEvidenceProvider({GA: [self.form]}).evaluate_form(jar, self.form, declared_affected=True, **kw)


class EveryChangedMethodMustBeFixedTests(_RuleFixture):
    def assertReview(self, ev: VexEvidence, *named: str) -> None:
        self.assertEqual((ev.state, ev.rule, ev.confidence), ("in_triage", "R5_AMBIGUOUS_ABSTAIN", 0.0), ev.detail)
        for text in named:
            self.assertIn(text, ev.detail)

    def test_complete_fix_is_still_cleared(self):
        ev = self.verdict(self.jar("a", FIXED, FIXED, FIXED))
        self.assertEqual((ev.state, ev.rule), ("resolved_with_pedigree", "R2_CLEAN_FIXED_EXACT"), ev.detail)

    def test_vulnerable_code_is_still_reported(self):
        self.assertEqual(self.verdict(self.jar("a", FIXED, FIXED, VULNERABLE)).state, "affected")
        self.assertReview(self.verdict(self.jar("b", FIXED, VULNERABLE, FIXED)))  # both sides in one class

    def test_second_method_edited(self):
        self.assertReview(self.verdict(self.jar("a", FIXED, EDITED, FIXED)), "Guard.resolve")

    def test_second_class_edited(self):
        self.assertReview(self.verdict(self.jar("a", FIXED, FIXED, EDITED)), "Helper.cap")

    def test_method_renamed(self):
        jar = _jar(self.dir / "a.jar", {self.GUARD: {"parse": FIXED, "resolve2": VULNERABLE}, self.HELPER: {"cap": FIXED}})
        ev = self.verdict(jar)
        self.assertReview(ev, "Guard.resolve (not found)")
        self.assertEqual([t["method"] for t in ev.method_trace if t["kind"] == "signature_method_absent"], ["resolve"])

    def test_changed_class_missing(self):
        self.assertReview(self.verdict(_jar(self.dir / "a.jar", {self.HELPER: {"cap": FIXED}})), "Guard (class not found)")

    def test_second_copy_only_partly_fixed(self):
        copy = {"shaded/org/example/Guard.class": _class("shaded/org/example/Guard", {"parse": FIXED, "resolve": EDITED})}
        self.assertReview(self.verdict(self.jar("a", FIXED, FIXED, FIXED, copy)), "Guard.resolve")

    def test_method_with_other_parameters_on_another_branch(self):
        # Quarkus 3.20.6 has the fixed method both with and without an extra parameter, depending on the branch
        touched = [{"class": self.GUARD, "method": m, "kind": "changed"} for m in ("parse", "resolve")]
        refs = [[_jar(self.dir / f"{side}{i}.jar", {self.GUARD: {"parse": value, name: value}})
                 for i, name in enumerate(("resolve", "resolve(I)"))] for side, value in (("v", VULNERABLE), ("f", FIXED))]
        self.form = build_signature_form(CVE, CVE, GA, touched, *refs)
        self.assertEqual(self.verdict(refs[1][1]).state, "resolved_with_pedigree")
        self.assertReview(self.verdict(_jar(self.dir / "a.jar", {self.GUARD: {"parse": FIXED, "resolve(I)": EDITED}})))


class MissingClassTests(_RuleFixture):
    STATED = {"allow_class_absence_clear": True, "version_confirmed": True, "installed_versions": ["1.0"], "jar_obfuscated": False}

    def stripped(self, extra: dict[str, bytes] | None = None) -> Path:
        return _jar(self.dir / "app.jar", {"org/example/Other": {"run": 1}}, extra)

    def test_missing_class_clears_only_when_both_facts_are_stated(self):
        jar = self.stripped()
        self.assertEqual(self.verdict(jar, **self.STATED).rule, "R4_CLASS_ABSENCE_VERIFIED")
        for change, rule in (({"allow_class_absence_clear": False}, "R4_ABSENT_ABSTAIN"),
                             ({"version_confirmed": False}, "R4_ABSENT_VERSION_UNCONFIRMED_ABSTAIN"),
                             ({"installed_versions": []}, "R4_ABSENT_VERSION_UNCONFIRMED_ABSTAIN"),
                             ({"installed_versions": [""]}, "R4_ABSENT_VERSION_UNCONFIRMED_ABSTAIN")):
            with self.subTest(**change):
                ev = self.verdict(jar, **{**self.STATED, **change})
                self.assertEqual((ev.state, ev.rule), ("in_triage", rule), ev.detail)
        self.assertEqual(self.verdict(jar).state, "in_triage")

    def unreadable(self) -> dict[str, dict[str, bytes]]:
        """Entries that hide a vulnerable class from the reader."""
        guard = _class(self.GUARD, {"parse": VULNERABLE, "resolve": VULNERABLE})
        library = _zip({"org/example/Guard.class": guard})
        return {
            "damaged class": {"org/example/Guard.class": guard[:10] + b"\x63" + guard[11:]},
            "cut-off nested JAR": {"lib/library.jar": library[: len(library) // 2]},
            "damaged class in a nested JAR": {"lib/library.jar": _zip({"org/example/Guard.class": guard[:30]})},
            "JAR in a JAR in a JAR": {"lib/outer.jar": _zip({"lib/library.jar": library})},
            "nested WAR": {"app.war": _zip({"WEB-INF/lib/library.jar": library})},
            "nested ZIP": {"plugin.zip": library},
            "archive under another name": {"embedded/library.bin": library},
        }

    def test_unread_parts_never_clear(self):
        for name, extra in self.unreadable().items():
            for jar, kw in ((self.stripped(extra), self.STATED),
                            (self.jar("fixed", FIXED, FIXED, FIXED, {f"x/{k}": v for k, v in extra.items()}), {})):
                with self.subTest(name, jar=jar.name):
                    ev = self.verdict(jar, **kw)
                    self.assertEqual((ev.state, ev.rule, ev.confidence), ("in_triage", "R5_UNREAD_ABSTAIN", 0.0), ev.detail)

    def test_wrong_checksum_never_clears(self):
        jar = self.stripped({"org/example/Guard.class": _class(self.GUARD, {"parse": VULNERABLE})})
        with zipfile.ZipFile(jar) as zf:
            info = zf.getinfo("org/example/Guard.class")
        raw = bytearray(jar.read_bytes())
        raw[info.header_offset + 30 + len(info.filename) + 40] ^= 0xFF
        jar.write_bytes(raw)
        self.assertEqual(self.verdict(jar, **self.STATED).rule, "R5_UNREAD_ABSTAIN")

    def test_harmless_content_does_not_block(self):
        extra = {"docs.zip": _zip({"readme.txt": b"text"}), "logo.png": b"\x89PNG", "empty.bin": b"",
                 "lib/other.jar": _zip({"org/other/Thing.class": _class("org/other/Thing", {"run": 1})})}
        self.assertEqual(self.verdict(self.stripped(extra), **self.STATED).rule, "R4_CLASS_ABSENCE_VERIFIED")
        self.assertEqual(self.verdict(self.jar("b", FIXED, FIXED, FIXED, extra)).state, "resolved_with_pedigree")

    def test_vulnerable_code_is_reported_even_if_something_is_unread(self):
        jar = self.jar("a", VULNERABLE, VULNERABLE, VULNERABLE, {"lib/broken.jar": b"PK\x03\x04broken"})
        self.assertEqual(self.verdict(jar).state, "affected")


def _component(*versions: str, ga: str = GA) -> RecoveredComponent:
    group, artifact = ga.split(":")
    return RecoveredComponent(
        group=group, artifact=artifact, ga=ga, candidate_versions=list(versions), matched_classes=1, reference_classes=1,
        containment=1.0, affinity=1.0, certain_in_db=True, sources=["test"], confidence_score=1.0)


def _says(state: str, artifact: str, version: str = "1.0", ga: str = GA, **kw) -> VexEvidence:
    return VexEvidence(**{"cve": CVE, "osv_id": "GHSA-x", "ga": ga, "state": state, "detail": f"seen in {artifact}",
                          "artifact": artifact, "component_versions": [version], **kw})


class VexPerFileTests(unittest.TestCase):
    def emit(self, items: list[VexEvidence], *components: RecoveredComponent, unchecked: list[VexEvidence] | None = None) -> dict:
        bundle = emit_bundle(artifact_name="app", outer=None, components=list(components) or [_component("1.0")],
                             vex_items=items, unchecked=unchecked)
        for doc in (bundle["sbom"], bundle["cyclonedx_vex"]):
            if doc:
                self.assertEqual(domain.validate_document(doc), [])
        return bundle

    def cleared(self, bundle: dict) -> dict[str, set[str]]:
        """The PURLs for which each output tells a scanner to drop the alert."""
        cdx = (bundle["cyclonedx_vex"] or {}).get("vulnerabilities", [])
        openvex = (bundle["openvex"] or {}).get("statements", [])
        return {
            "cyclonedx": {a["ref"].split("#", 1)[1] for v in cdx for a in v["affects"]},
            "openvex": {s["@id"] for v in openvex if v["status"] in ("fixed", "not_affected") for p in v["products"]
                        for s in p.get("subcomponents") or [p]},
            "osv": {line for line in (bundle["osv_toml"] or "").splitlines() if line.startswith("id = ")},
        }

    def assertAlertKept(self, bundle: dict) -> None:
        self.assertEqual(self.cleared(bundle), {"cyclonedx": set(), "openvex": set(), "osv": set()})

    def test_one_fixed_file_is_cleared(self):
        cleared = self.cleared(self.emit([_says("resolved_with_pedigree", "a.jar")]))
        self.assertTrue(all(cleared.values()), cleared)

    def test_worst_file_decides_in_any_order(self):
        for clear in ("resolved_with_pedigree", "not_affected"):
            for other in ("affected", "in_triage"):
                items = [_says(clear, "a.jar"), _says(other, "b.jar")]
                for order in (items, items[::-1]):
                    with self.subTest(clear=clear, other=other, first=order[0].artifact):
                        bundle = self.emit(order)
                        self.assertAlertKept(bundle)
                        vulns = {v["id"]: v["analysis"] for v in bundle["sbom"]["vulnerabilities"]}
                        self.assertEqual(vulns[CVE]["state"], {"affected": "exploitable"}.get(other, other))
                        self.assertIn(f"a.jar: {clear}", vulns[CVE]["detail"])
                        self.assertNotIn("pedigree", bundle["sbom"]["components"][0])

    def test_every_vulnerability_has_one_statement_per_component(self):
        bundle = self.emit([_says("affected", "a.jar"), _says("in_triage", "b.jar"), _says("affected", "c.jar")])
        self.assertEqual(len([v for v in bundle["sbom"]["vulnerabilities"] if v["id"] == CVE]), 1)
        self.assertEqual(len([s for s in bundle["openvex"]["statements"] if s["vulnerability"]["name"] == CVE]), 1)

    def test_same_flaw_under_another_id(self):
        items = [_says("resolved_with_pedigree", "a.jar"), _says("affected", "b.jar", cve="GHSA-x")]
        self.assertAlertKept(self.emit(items))
        self.assertAlertKept(self.emit(items[::-1]))

    def test_unchecked_file_keeps_the_alert_without_a_verdict_of_its_own(self):
        left = _says("in_triage", "b.jar", detail="not checked in b.jar")
        bundle = self.emit([_says("resolved_with_pedigree", "a.jar")], unchecked=[left])
        self.assertAlertKept(bundle)
        self.assertIn("not checked in b.jar", bundle["sbom"]["vulnerabilities"][0]["analysis"]["detail"])
        self.assertFalse(self.emit([], unchecked=[left])["sbom"].get("vulnerabilities"))

    def test_versions_are_judged_separately(self):
        bundle = self.emit([_says("affected", "a.jar", "1.0"), _says("resolved_with_pedigree", "b.jar", "2.0")],
                           _component("1.0"), _component("2.0"))
        only_new = {"pkg:maven/org.example/library@2.0"}
        self.assertEqual(self.cleared(bundle), {"cyclonedx": only_new, "openvex": only_new, "osv": set()})

    def test_osv_ignore_list_covers_every_library(self):
        # osv-scanner.toml names only the vulnerability, so it would hide the alert of `other` as well
        bundle = self.emit([_says("resolved_with_pedigree", "a.jar"), _says("affected", "b.jar", ga="org.example:other")],
                           _component("1.0"), _component("1.0", ga="org.example:other"))
        self.assertEqual(self.cleared(bundle)["osv"], set())
        self.assertEqual(self.cleared(bundle)["openvex"], {"pkg:maven/org.example/library@1.0"})

    def test_no_purl_is_listed_twice(self):
        # Trivy v0.76.2 looks components up by purl. With the root under the same purl it hid commons-text 1.9 in
        # about half of the runs, whatever the VEX file said.
        for gav in (f"{GA}:1.0", "org.example:app:1.0"):
            group, artifact, version = gav.split(":")
            outer = OuterIdentity(gav=gav, group=group, artifact=artifact, version=version, confidence="high", tier="intrinsic")
            bundle = emit_bundle(artifact_name="app.jar", outer=outer, components=[_component("1.0")],
                                 vex_items=[_says("affected", "app.jar")])
            root, parts = bundle["sbom"]["metadata"]["component"], bundle["sbom"]["components"]
            purls = [c["purl"] for c in (root, *parts) if "purl" in c]
            self.assertEqual(len(purls), len(set(purls)))
            self.assertIn(f"pkg:maven/{group}/{artifact}@{version}", purls)
            self.assertEqual((root["group"], root["name"], root["version"]), (group, artifact, version))

    def test_openvex_statements_have_the_required_fields(self):
        for state, status, needed in (("affected", "affected", "action_statement"), ("resolved_with_pedigree", "fixed", None),
                                      ("not_affected", "not_affected", "justification"), ("in_triage", "under_investigation", None)):
            with self.subTest(state=state):
                statement = self.emit([_says(state, "a.jar")])["openvex"]["statements"][0]
                self.assertEqual(statement["status"], status)
                if needed:
                    self.assertTrue(statement[needed])


class ScannerAnnotationTests(unittest.TestCase):
    def finding(self, ga: str) -> ScannerFinding:
        return ScannerFinding("grype", CVE, [CVE, "GHSA-x"], ga, "1.0", f"pkg:maven/{ga.replace(':', '/')}@1.0", "high", "affected")

    def test_verdict_stays_with_its_library(self):
        items = [_says("in_triage", "a.jar").to_dict()]
        same, other = _apply_triage_annotation([self.finding(GA), self.finding("org.example:other")], _vex_state_map(items))
        self.assertEqual((same.status, other.status), ("in_triage", "affected"))

    def test_affected_copy_outweighs_a_copy_under_review(self):
        items = [_says("affected", "a.jar").to_dict(), _says("in_triage", "b.jar").to_dict()]
        for order in (items, items[::-1]):
            self.assertEqual(_apply_triage_annotation([self.finding(GA)], _vex_state_map(order))[0].status, "affected")


class VerifyCommandTests(_Fixture):
    """`verify DIRECTORY` checks one finding against every JAR in it."""

    def run_verify(self, files: dict[str, tuple[str, str]], *specs: str) -> tuple[dict, dict]:
        """`files` maps a path to (the library version its metadata gives, the verdict on its code)."""
        target, out = self.dir / "in", self.dir / "out"
        for name, (version, _state) in files.items():
            props = f"groupId=org.example\nartifactId=library\nversion={version}\n".encode()
            meta = {"META-INF/maven/org.example/library/pom.properties": props} if version else {}
            _jar(target / name, {"org/example/Thing": {"run": 1}}, meta)

        def verify_finding(_self, jar, ga, cve, **_kw):
            state = files[str(jar.relative_to(target))][1]
            rule = {"in_triage": "R4_ABSENT_ABSTAIN", "affected": "R1_ANY_COPY_VULNERABLE_EXACT"}.get(state, "R2_CLEAN_FIXED_EXACT")
            return (VexEvidence(cve=cve, osv_id="GHSA-x", ga=ga, state=state, detail=state, rule=rule),
                    ResolutionResult(ga=ga, cve=cve, osv_id="GHSA-x", status="resolved"))

        with mock.patch.object(cli.OnDemandMethodVerifier, "verify_finding", verify_finding), \
                mock.patch.object(cli, "_default_osv_zip", return_value=None), \
                mock.patch.object(cli, "_default_seed_forms", return_value=None), \
                contextlib.redirect_stdout(io.StringIO()):
            args = ["verify", str(target), "--cache-dir", str(self.dir / "cache"), "--offline", "--no-reachability", "--emit-dir", str(out)]
            self.assertEqual(cli.main([*args, *(x for s in specs or (f"{GA}:1.0:{CVE}",) for x in ("--cve", s))]), 0)
        return {p.name: p for p in out.iterdir()}, json.loads((out / "proof-report.json").read_text())

    def test_unrelated_jar_neither_hides_nor_blurs_the_alert(self):
        for lib, other in (("a.jar", "z.jar"), ("z.jar", "a.jar")):
            with self.subTest(library=lib):
                _files, report = self.run_verify({lib: ("1.0", "affected"), other: ("", "in_triage")})
                self.assertEqual([(r["jar"], r["vex"]["state"]) for r in report["records"]], [(lib, "affected")])
                self.assertEqual([c["jar"] for c in report["library_not_in_jar"]], [other])
                for name in (lib, other):
                    (self.dir / "in" / name).unlink()

    def test_unrelated_jar_does_not_block_a_fixed_one(self):
        files, _ = self.run_verify({"a.jar": ("1.0", "resolved_with_pedigree"), "b.jar": ("", "in_triage")})
        self.assertIn("bom.vex.cdx.json", files)

    def test_vulnerable_code_counts_even_without_metadata(self):
        files, report = self.run_verify({"a.jar": ("1.0", "resolved_with_pedigree"), "b.jar": ("", "affected")})
        self.assertEqual(report["library_not_in_jar"], [])
        self.assertNotIn("bom.vex.cdx.json", files)

    def test_finding_does_not_vanish_when_no_jar_holds_the_library(self):
        _files, report = self.run_verify({"a.jar": ("", "in_triage"), "b.jar": ("", "in_triage")})
        self.assertEqual(len(report["records"]), 2)

    def test_old_vex_files_are_removed(self):
        files, _ = self.run_verify({"a.jar": ("1.0", "resolved_with_pedigree")})
        self.assertIn("bom.vex.cdx.json", files)
        files, _ = self.run_verify({"a.jar": ("1.0", "affected")})
        self.assertNotIn("bom.vex.cdx.json", files)
        self.assertNotIn("\nid = ", files["osv-scanner.toml"].read_text() if "osv-scanner.toml" in files else "")

    def test_missing_class_may_clear_only_with_a_stated_version(self):
        asked = []

        def verify_finding(_self, jar, ga, cve, **kw):
            asked.append((kw["installed_version"], kw["allow_class_absence_clear"], kw["version_confirmed"]))
            return _says("in_triage", "a.jar"), ResolutionResult(ga=ga, cve=cve, osv_id="GHSA-x", status="resolved")

        jar = _jar(self.dir / "a.jar", {"org/example/Thing": {"run": 1}})
        base = ["verify", str(jar), "--cve", f"{GA}:1.0:{CVE}", "--cve", f"{GA}:{CVE}", "--offline", "--cache-dir", str(self.dir / "c")]
        with mock.patch.object(cli.OnDemandMethodVerifier, "verify_finding", verify_finding), contextlib.redirect_stdout(io.StringIO()):
            for flags in ([], ["--no-absence-clear"], ["--allow-absence-clear"]):
                cli.main([*base, *flags])
        self.assertEqual(asked, [("1.0", False, False), ("", False, False)] * 2 + [("1.0", True, True), ("", True, False)])


class UncheckedCopiesTests(unittest.TestCase):
    CLEARED = [_says("resolved_with_pedigree", "a.jar")]

    def copies(self, *present: tuple[str, str, list[str]], items=None, catalog=None) -> list[tuple[str, str, str]]:
        found = cli._unchecked_copies(list(present), items or self.CLEARED, catalog)
        self.assertTrue(all(ev.state == "in_triage" for ev in found))
        return [(ev.artifact, ev.ga, ev.cve) for ev in found]

    def test_file_with_the_same_library(self):
        present = [("a.jar", GA, ["1.0"]), ("b.jar", GA, ["1.0"]), ("c.jar", "org.example:unrelated", ["1.0"])]
        self.assertEqual(self.copies(*present), [("b.jar", GA, CVE)])
        both = [*self.CLEARED, _says("resolved_with_pedigree", "b.jar")]
        self.assertEqual(self.copies(*present, items=both), [])
        self.assertEqual(self.copies(*present, items=[_says("affected", "a.jar")]), [])  # nothing was cleared

    def test_other_library_named_by_the_advisory(self):
        advisory = {"affected": [{"package": {"ecosystem": "Maven", "name": "org.example:other"}, "versions": ["1.0"],
                                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.5"}]}]}]}
        catalog = SimpleNamespace(get_advisory=lambda _id: advisory)
        present = [("b.jar", "org.example:other", ["1.0"]), ("c.jar", "org.example:other", ["2.0"])]
        self.assertEqual(self.copies(*present, catalog=catalog), [("b.jar", "org.example:other", CVE)])

    def test_bundled_versions_come_from_the_jar_itself(self):
        outer = OuterIdentity(gav="g:outer:1", pom_properties=["g:inner:2", "g:inner:3", "broken"],
                              nested_jars=[{"gav": "g:nested:4"}, {"gav": ""}], dependencies_coords=["g:only-declared:5"])
        self.assertEqual(cli._bundled_versions(outer), {"g:outer": {"1"}, "g:inner": {"2", "3"}, "g:nested": {"4"}})
        self.assertEqual(cli._bundled_versions(None), {})


if __name__ == "__main__":
    unittest.main()
