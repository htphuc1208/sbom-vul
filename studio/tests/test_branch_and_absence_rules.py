"""Regression tests for two verdict defects found on Red Hat builds.

D1: an OSV advisory often has one `affected` entry per release branch of the same library, but only
    the first entry was read, so a JAR was compared with the wrong branch.
D2: a missing fix class was reported as `not_affected` even when that release branch never had the
    class, or when the fix itself introduced it (e.g. MariaDB 3.5.3 / CVE-2026-55858).
D2b: the class may also have appeared later on the same branch, so the installed release itself must be
    known to have had it (e.g. netty-common 4.1.111 / CVE-2025-25193).
D3: a build variant of the fixed release (`12.8.2.jre8`) was used as the vulnerable reference.
D4: the Docker study judged a JAR of the alerted library in another version.
D5: a download that was cut off was kept as a complete file.
D6: a release that became vulnerable again after an earlier fix was cleared because that earlier fix
    was found in it (XStream 1.4.10 / CVE-2013-7285).
D7: a fix named `4.1.44` by the advisory was not found, because Maven publishes `4.1.44.Final`.
D8: fix commits that only SAP Project KB records were reported as "no fix commit".
D9: a JAR was cleared because one small class equalled the fixed release, although the class with the flaw
    was there and matched nothing (spring-web 3.2.6 / CVE-2018-11039).
"""

from __future__ import annotations

import importlib.util
import io
import json
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from sbom_recovery import ondemand
from sbom_recovery.method_evidence import (
    BytecodeMethodEvidenceProvider,
    MethodSignatureForm,
    build_signature_form,
)
from sbom_recovery.ondemand import (
    OnDemandMethodVerifier,
    OSVCatalog,
    installed_reference_classes,
    select_boundary_version_pair,
    select_branch_boundary_pairs,
)
from studio.tests.test_v5_scientific import _assemble_classfile

GA = "org.example:driver"
CVE = "CVE-2099-0001"
SHA = "abcdef1234567890"
VERSIONS = ["2.7.12", "2.7.13", "2.7.14", "3.3.4", "3.3.5", "3.5.3", "3.5.8", "3.5.9"]


def _entry(introduced: str, fixed: str, versions: list[str], ga: str = GA) -> dict:
    return {
        "package": {"ecosystem": "Maven", "name": ga},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": introduced}, {"fixed": fixed}]}],
        "versions": versions,
    }


def _advisory() -> dict:
    """Same shape as GHSA-xvr9-35cr-46v9: one entry per maintained branch of one library."""
    return {
        "id": "GHSA-test-test-test",
        "aliases": [CVE],
        "affected": [
            _entry("0", "2.7.14", ["2.7.12", "2.7.13"]),
            _entry("0", "9.9.9", ["9.9.8"], ga="org.example:other"),
            _entry("3.0.0", "3.3.5", ["3.3.4"]),
            _entry("3.5.0", "3.5.9", ["3.5.3", "3.5.8"]),
        ],
        "references": [{"type": "FIX", "url": f"https://github.com/org/repo/commit/{SHA}"}],
    }


def _source(cls: str, value: int) -> str:
    return f"package org.example;\n\npublic class {cls} {{\n    public int run() {{\n        return {value};\n    }}\n}}\n"


def _patch(cls: str) -> str:
    path = f"src/main/java/org/example/{cls}.java"
    return (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
        "@@ -3,5 +3,5 @@\n public class X {\n     public int run() {\n"
        "-        return 1;\n+        return 2;\n     }\n }\n"
    )


def _jar(path: Path, classes: dict[str, int]) -> Path:
    """Write a JAR where each `Class.run()` returns the given small constant (iconst_N; ireturn)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        for cls, value in classes.items():
            name = f"org/example/{cls}"
            zf.writestr(name + ".class", _assemble_classfile(name, methods=[(1, "run", "()I", bytes([3 + value, 0xAC]))]))
    return path


class _Fixture(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = Path(td.name)


class BranchSelectionTests(_Fixture):
    def setUp(self) -> None:
        super().setUp()
        patcher = mock.patch.object(ondemand, "_fetch_maven_versions", return_value=list(VERSIONS))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_every_affected_entry_of_the_library_is_used(self):
        pairs = select_branch_boundary_pairs(_advisory(), GA, self.dir, online=False)
        self.assertEqual(pairs, [("2.7", "2.7.13", "2.7.14"), ("3.3", "3.3.4", "3.3.5"), ("3.5", "3.5.8", "3.5.9")])

    def test_installed_branch_comes_first(self):
        pairs = select_branch_boundary_pairs(_advisory(), GA, self.dir, online=False, installed_version="3.5.3.redhat-00001")
        self.assertEqual(pairs[0], ("3.5", "3.5.8", "3.5.9"))

    def test_installed_version_listed_in_a_later_entry_is_included(self):
        vuln, fixed = select_boundary_version_pair(_advisory(), GA, self.dir, online=False, installed_version="3.5.3")
        self.assertEqual(vuln[0], "3.5.3")
        self.assertIn("3.5.9", fixed)

    def test_advisory_input_is_not_modified(self):
        adv = _advisory()
        select_branch_boundary_pairs(adv, GA, self.dir, online=False)
        self.assertEqual(adv, _advisory())

    def test_advisory_listings_merge_entries_but_not_other_libraries(self):
        osv_zip = self.dir / "all.zip"
        with zipfile.ZipFile(osv_zip, "w") as zf:
            zf.writestr("GHSA-test-test-test.json", json.dumps(_advisory()))
        catalog = OSVCatalog(osv_zip, online=False)
        for rows in (catalog.list_all_maven_fixed_advisories(), catalog.list_advisories_with_commits()):
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["ga"], GA)
            self.assertEqual(rows[0]["fixed_versions"], ["2.7.14", "3.3.5", "3.5.9"])
            self.assertEqual(rows[0]["affected_versions"], ["2.7.12", "2.7.13", "3.3.4", "3.5.3", "3.5.8"])


class ResolverEndToEndTests(_Fixture):
    """Drive the public verifier with local JARs in place of GitHub and Maven Central."""

    def _verifier(self, patched_class: str, releases: dict[str, dict[str, int]], *, online: bool = True) -> OnDemandMethodVerifier:
        def fetch_text(url, cache_file, **_):
            if url.endswith(".patch"):
                return _patch(patched_class)
            return _source(patched_class, 1 if "~1/" in url else 2)

        def download(ga, version, cache_dir, **_):
            return _jar(self.dir / "refs" / f"{version}.jar", releases[version]) if version in releases else None

        for name, repl in (("_fetch_text", fetch_text), ("_download_maven_jar", download),
                           ("_fetch_maven_versions", lambda *a, **k: list(VERSIONS))):
            patcher = mock.patch.object(ondemand, name, repl)
            patcher.start()
            self.addCleanup(patcher.stop)
        verifier = OnDemandMethodVerifier(self.dir / "cache", online=online)
        verifier.catalog = mock.Mock(get_advisory=lambda _id: _advisory())
        return verifier

    # The class exists on every branch, but its code differs between branches.
    SHARED = {"2.7.13": {"Client": 1}, "2.7.14": {"Client": 2}, "3.3.4": {"Client": 1}, "3.3.5": {"Client": 2},
              "3.5.8": {"Client": 3}, "3.5.9": {"Client": 4}}
    # The fix commit patches a 2.7-only class; 3.x has a different layout.
    OLD_LAYOUT = {"2.7.12": {"OldProtocol": 1}, "2.7.13": {"OldProtocol": 1}, "2.7.14": {"OldProtocol": 2}, "3.3.4": {"NewClient": 1},
                  "3.3.5": {"NewClient": 2}, "3.5.8": {"NewClient": 1}, "3.5.9": {"NewClient": 2}}
    # What a user must state before a missing class can clear a JAR
    ABSENCE = {"jar_obfuscated": False, "allow_class_absence_clear": True, "version_confirmed": True}

    def test_jar_is_compared_with_its_own_branch(self):
        verifier = self._verifier("Client", self.SHARED)
        vulnerable = _jar(self.dir / "vulnerable.jar", {"Client": 3})
        patched = _jar(self.dir / "patched.jar", {"Client": 4})
        self.assertEqual(verifier.verify_finding(vulnerable, GA, CVE, installed_version="3.5.3")[0].state, "affected")
        self.assertEqual(verifier.verify_finding(patched, GA, CVE, installed_version="3.5.3")[0].state, "resolved_with_pedigree")

    def test_class_that_never_existed_on_the_branch_is_not_cleared(self):
        verifier = self._verifier("OldProtocol", self.OLD_LAYOUT)
        jar = _jar(self.dir / "app.jar", {"NewClient": 1})
        for version in ("3.5.3", ""):
            with self.subTest(installed_version=version):
                ev, _ = verifier.verify_finding(jar, GA, CVE, installed_version=version, **self.ABSENCE)
                self.assertEqual(ev.state, "in_triage", ev.detail)

    def test_class_stripped_from_its_own_branch_is_cleared_only_on_request(self):
        verifier = self._verifier("OldProtocol", self.OLD_LAYOUT)
        jar = _jar(self.dir / "app.jar", {"Unrelated": 1})
        ev, _ = verifier.verify_finding(jar, GA, CVE, installed_version="2.7.12", **self.ABSENCE)
        self.assertEqual((ev.state, ev.justification), ("not_affected", "code_not_present"), ev.detail)
        for left_out, rule in (("allow_class_absence_clear", "R4_ABSENT_ABSTAIN"),
                               ("version_confirmed", "R4_ABSENT_VERSION_UNCONFIRMED_ABSTAIN")):
            with self.subTest(left_out=left_out):
                stated = {k: v for k, v in self.ABSENCE.items() if k != left_out}
                ev, _ = verifier.verify_finding(jar, GA, CVE, installed_version="2.7.12", **stated)
                self.assertEqual((ev.state, ev.rule), ("in_triage", rule), ev.detail)

    def test_class_added_later_on_the_same_branch_is_not_cleared(self):
        verifier = self._verifier("OldProtocol", {**self.OLD_LAYOUT, "2.7.12": {"Unrelated": 1}})
        jar = _jar(self.dir / "app.jar", {"Unrelated": 1})
        ev, _ = verifier.verify_finding(jar, GA, CVE, installed_version="2.7.12", **self.ABSENCE)
        self.assertEqual(ev.rule, "R4_ABSENT_UNPROVEN_ABSTAIN", ev.detail)

    def test_unavailable_installed_release_is_not_cleared(self):
        verifier = self._verifier("OldProtocol", {k: v for k, v in self.OLD_LAYOUT.items() if k != "2.7.12"})
        jar = _jar(self.dir / "app.jar", {"Unrelated": 1})
        ev, _ = verifier.verify_finding(jar, GA, CVE, installed_version="2.7.12", **self.ABSENCE)
        self.assertEqual(ev.rule, "R4_ABSENT_UNPROVEN_ABSTAIN", ev.detail)

    def test_vendor_rebuild_is_checked_against_its_upstream_release(self):
        verifier = self._verifier("OldProtocol", self.OLD_LAYOUT)
        jar = _jar(self.dir / "app.jar", {"Unrelated": 1})
        ev, _ = verifier.verify_finding(jar, GA, CVE, installed_version="2.7.12.redhat-00001", **self.ABSENCE)
        self.assertEqual(ev.state, "not_affected", ev.detail)

    def test_signatures_cached_before_the_fix_are_rebuilt(self):
        verifier = self._verifier("Client", self.SHARED)
        jar = _jar(self.dir / "app.jar", {"Client": 3})
        stale = MethodSignatureForm(cve=CVE, osv_id="GHSA-test-test-test", ga=GA,
                                    touched_methods=[{"class": "org/example/Client", "method": "run", "kind": "changed"}],
                                    forms={"Client#run#()I": {"vuln": ["old"], "fixed": ["other"]}}, fix_classes=["Client"])
        with sqlite3.connect(verifier.db_path) as conn:
            conn.execute("INSERT INTO resolved_forms VALUES (?, ?, ?, ?, ?, ?, ?)",
                         (GA, CVE, stale.osv_id, "resolved", "", json.dumps({"source_branches": ["2.7"]}), json.dumps(stale.to_dict())))
        conn.close()
        ev, res = verifier.verify_finding(jar, GA, CVE, installed_version="3.5.3")
        self.assertEqual(ev.state, "affected", ev.detail)
        self.assertIn("3.5", res.source_branches)
        self.assertEqual(verifier.resolve_form(GA, CVE, installed_version="3.5.3").status, "cached")


class ClassAbsenceRuleTests(_Fixture):
    CHANGED = [{"class": "org/example/Core", "method": "run", "kind": "changed"}]
    WITH_NEW_CLASS = CHANGED + [{"class": "org/example/Guard", "method": "run", "kind": "added"}]

    def _form(self, vulnerable: dict[str, dict[str, int]], fixed: dict[str, int], touched=None) -> MethodSignatureForm:
        jars = {v: _jar(self.dir / f"ref-{v}.jar", classes) for v, classes in vulnerable.items()}
        return build_signature_form(CVE, CVE, GA, touched or self.CHANGED, list(jars.values()),
                                    [_jar(self.dir / "ref-fixed.jar", fixed)], vuln_versions=list(jars))

    def _verdict(self, form: MethodSignatureForm, versions: list[str]):
        jar = _jar(self.dir / "target.jar", {"Unrelated": 1})
        return BytecodeMethodEvidenceProvider({GA: [form]}).evaluate_form(
            jar, form, declared_affected=True, allow_class_absence_clear=True, version_confirmed=True, jar_obfuscated=False,
            installed_versions=versions)

    def assertUnproven(self, ev) -> None:
        self.assertEqual((ev.state, ev.evidence_tier, ev.rule), ("in_triage", "ABSTAIN", "R4_ABSENT_UNPROVEN_ABSTAIN"), ev.detail)

    def test_other_branch_is_not_evidence(self):
        form = self._form({"1.2.0": {"Core": 1}}, {"Core": 2})
        self.assertEqual(self._verdict(form, ["1.2.0"]).rule, "R4_CLASS_ABSENCE_VERIFIED")
        self.assertUnproven(self._verdict(form, ["2.0.1"]))

    def test_installed_version_needs_its_own_proof(self):
        form = self._form({"1.2.0": {"Core": 1}, "1.2.5": {"Core": 1}}, {"Core": 2})
        self.assertEqual(self._verdict(form, ["1.2.3"]).state, "not_affected")  # both neighbours have the class
        for version in ("1.1.9", "1.2.9"):  # older or newer than every reference
            self.assertUnproven(self._verdict(form, [version]))
        late = self._form({"1.2.0": {"Other": 1}, "1.2.5": {"Core": 1}}, {"Core": 2})
        self.assertUnproven(self._verdict(late, ["1.2.3"]))
        self.assertUnproven(self._verdict(late, ["1.2.5", "1.2.3"]))

    def test_proof_read_from_the_installed_release(self):
        form = self._form({"1.2.5": {"Core": 1}}, {"Core": 2})
        jar = _jar(self.dir / "target.jar", {"Unrelated": 1})
        for present, state in ((["Core"], "not_affected"), ([], "in_triage")):
            ev = BytecodeMethodEvidenceProvider({GA: [form]}).evaluate_form(
                jar, form, allow_class_absence_clear=True, version_confirmed=True, jar_obfuscated=False,
                installed_versions=["1.2.3"], installed_ref_classes={"1.2.3": present})
            self.assertEqual(ev.state, state, ev.detail)

    def test_only_the_outer_candidate_versions_are_downloaded(self):
        form = self._form({"1.2.5": {"Core": 1}}, {"Core": 2})
        asked: list[str] = []

        def download(ga, version, cache_dir, **_):
            asked.append(version)
            return _jar(self.dir / f"official-{version}.jar", {"Core": 1})

        with mock.patch.object(ondemand, "_download_maven_jar", download):
            versions = ["1.2.1", "1.2.2", "1.2.3", "1.2.4"]
            proof = installed_reference_classes(form, versions, self.dir)
        self.assertEqual(asked, ["1.2.1", "1.2.4"])
        self.assertEqual(proof, {"1.2.1": ["Core"], "1.2.4": ["Core"]})

    def test_unknown_or_tied_versions_need_proof_on_every_branch(self):
        form = self._form({"1.2.0": {"Core": 1}, "2.0.0": {"Renamed": 1}}, {"Core": 2})
        self.assertEqual(self._verdict(form, ["1.2.0"]).state, "not_affected")
        self.assertEqual(self._verdict(form, []).rule, "R4_ABSENT_VERSION_UNCONFIRMED_ABSTAIN")
        self.assertUnproven(self._verdict(form, ["1.2.0", "2.0.1"]))

    def test_class_introduced_by_the_fix_is_not_evidence(self):
        only_new = self._form({"1.2.0": {"Other": 1}}, {"Guard": 2}, touched=self.WITH_NEW_CLASS[1:])
        self.assertUnproven(self._verdict(only_new, ["1.2.0"]))
        with_old = self._form({"1.2.0": {"Core": 1}}, {"Core": 2, "Guard": 2}, touched=self.WITH_NEW_CLASS)
        self.assertEqual(self._verdict(with_old, ["1.2.0"]).state, "not_affected")

    def test_partly_different_layout_is_not_evidence(self):
        touched = self.CHANGED + [{"class": "org/example/Helper", "method": "run", "kind": "changed"}]
        form = self._form({"1.2.0": {"Core": 1}}, {"Core": 2}, touched=touched)
        self.assertUnproven(self._verdict(form, ["1.2.0"]))

    def test_saved_signatures_keep_the_proof_and_old_ones_have_none(self):
        data = self._form({"1.2.0": {"Core": 1}}, {"Core": 2}).to_dict()
        reloaded = MethodSignatureForm.from_dict(json.loads(json.dumps(data)))
        self.assertEqual(self._verdict(reloaded, ["1.2.0"]).state, "not_affected")
        data.pop("vuln_ref_classes")
        self.assertUnproven(self._verdict(MethodSignatureForm.from_dict(data), ["1.2.0"]))


class ClassFallbackTests(_Fixture):
    """The fix changes `Filter` (the flaw) and `Wrapper` (a helper)."""

    TOUCHED = [{"class": f"org/example/{c}", "method": "run", "kind": "changed"} for c in ("Filter", "Wrapper")]

    def _form(self, vulnerable: list[dict[str, int]], fixed: list[dict[str, int]], touched=None) -> MethodSignatureForm:
        refs = {k: [_jar(self.dir / f"{k}-{i}.jar", c) for i, c in enumerate(jars)] for k, jars in (("v", vulnerable), ("f", fixed))}
        return build_signature_form(CVE, CVE, GA, touched or self.TOUCHED, refs["v"], refs["f"])

    def _verdict(self, form: MethodSignatureForm, jar: Path, **kw):
        return BytecodeMethodEvidenceProvider({GA: [form]}).evaluate_form(jar, form, declared_affected=True, **kw)

    def test_helper_class_alone_does_not_clear(self):
        form = self._form([{"Filter": 1, "Wrapper": 1}], [{"Filter": 2, "Wrapper": 2}])
        ev = self._verdict(form, _jar(self.dir / "old.jar", {"Filter": 0, "Wrapper": 2}))
        self.assertEqual((ev.state, ev.rule), ("in_triage", "R5_AMBIGUOUS_ABSTAIN"), ev.detail)
        self.assertIn("unproven=1", ev.detail)
        ev = self._verdict(form, _jar(self.dir / "new.jar", {"Filter": 2, "Wrapper": 2}))
        self.assertEqual(ev.state, "resolved_with_pedigree", ev.detail)

    def test_second_unknown_copy_does_not_clear(self):
        form = self._form([{"Filter": 1}], [{"Filter": 2}], touched=self.TOUCHED[:1])
        jar = _jar(self.dir / "fat.jar", {"Filter": 2})
        with zipfile.ZipFile(jar, "a") as zf:
            name = "shaded/org/example/Filter"
            zf.writestr(name + ".class", _assemble_classfile(name, methods=[(1, "run", "()I", bytes([3, 0xAC]))]))
        ev = self._verdict(form, jar)
        self.assertEqual((ev.state, ev.rule), ("in_triage", "R5_AMBIGUOUS_ABSTAIN"), ev.detail)

    def test_class_shared_by_both_sides_does_not_block(self):
        # `Wrapper` 4 is fixed on one branch and vulnerable on the other (jackson-databind 2.12.7.1 / CVE-2022-42003)
        form = self._form([{"Filter": 1, "Wrapper": 3}, {"Filter": 1, "Wrapper": 4}],
                          [{"Filter": 2, "Wrapper": 4}, {"Filter": 2, "Wrapper": 5}])
        jar = _jar(self.dir / "backport.jar", {"Filter": 2, "Wrapper": 4})
        data = json.loads(json.dumps(form.to_dict()))
        self.assertEqual(self._verdict(MethodSignatureForm.from_dict(data), jar).rule, "R2_SAME_AS_FIXED_RELEASE")
        data.pop("fixed_ref_methods")
        ev = self._verdict(MethodSignatureForm.from_dict(data), jar)
        self.assertEqual((ev.state, ev.rule), ("resolved_with_pedigree", "R3_NORMALIZED_CLASS_FALLBACK"), ev.detail)
        data.pop("shared_class_hashes")  # a signature saved by an older version cannot prove this
        self.assertEqual(self._verdict(MethodSignatureForm.from_dict(data), jar).state, "in_triage")

    def test_hash_of_a_renamed_class(self):
        both = self._form([{"Filter": 1, "Wrapper": 1}], [{"Filter": 2, "Wrapper": 2}])
        one = self._form([{"Filter": 1}], [{"Filter": 2}], touched=self.TOUCHED[:1])
        jar = _jar(self.dir / "renamed.jar", {"Other": 0})
        for form, side, state in ((both, "vuln", "affected"), (both, "fixed", "in_triage"), (one, "fixed", "resolved_with_pedigree")):
            for kind, forms in (("norm_class_hashes", form.norm_class_forms), ("class_hashes", form.class_forms)):
                hashes = set(form.norm_class_forms[side][:1])
                forms[side] = sorted(hashes)
                self.assertEqual(self._verdict(form, jar, **{kind: hashes}).state, state, (side, kind))


class BuildVariantTests(_Fixture):
    def _pairs(self, released: list[str], fixed: str, affected: list[str], **kw) -> list[tuple[str, str, str]]:
        adv = {"id": "X", "affected": [_entry("0", fixed, affected)]}
        with mock.patch.object(ondemand, "_fetch_maven_versions", return_value=released):
            return select_branch_boundary_pairs(adv, GA, self.dir, **kw)

    def test_other_variant_of_the_fixed_release_is_not_vulnerable(self):
        released = ["12.8.1.jre8", "12.8.1.jre11", "12.8.2.jre8", "12.8.2.jre11"]
        pairs = self._pairs(released, "12.8.2.jre11", released[:3])  # OSV lists 12.8.2.jre8 as affected
        self.assertEqual(pairs, [("12.8", "12.8.1.jre11", "12.8.2.jre11")])

    def test_each_variant_of_the_fix_gets_its_own_pair(self):
        released = ["31.1-android", "31.1-jre", "32.0.0-android", "32.0.0-jre"]
        pairs = self._pairs(released, "32.0.0-android", released[:2])
        self.assertEqual(pairs, [("32.0", "31.1-android", "32.0.0-android"), ("32.0", "31.1-jre", "32.0.0-jre")])

    def test_plain_release_is_preferred_for_a_plain_fix(self):
        released = ["42.2.7", "42.2.7.jre6", "42.2.8"]
        self.assertEqual(self._pairs(released, "42.2.8", released[:2]), [("42.2", "42.2.7", "42.2.8")])

    def test_other_variant_is_used_when_no_matching_one_exists(self):
        released = ["1.0.0-java7", "1.0.1"]
        self.assertEqual(self._pairs(released, "1.0.1", released[:1]), [("1.0", "1.0.0-java7", "1.0.1")])

    def test_unpublished_plain_fix_does_not_reach_back_to_an_old_plain_release(self):
        released = ["23.0", "33.7.1-android", "33.7.1-jre", "33.7.2-android", "33.7.2-jre"]
        pairs = self._pairs(released, "33.7.2", released[:3])
        self.assertEqual(pairs, [("33.7", "33.7.1-jre", "33.7.2"), ("33.7", "33.7.1-android", "33.7.2-android"),
                                 ("33.7", "33.7.1-jre", "33.7.2-jre")])

    def test_fix_is_looked_up_under_its_published_name(self):
        for suffix in (".Final", ".RELEASE", ".GA"):
            with self.subTest(suffix=suffix):
                released = [f"4.1.{n}{suffix}" for n in (42, 43, 44, 45)]
                self.assertEqual(self._pairs(released, "4.1.44", released[:2]), [("4.1", released[1], released[2])])

    def test_published_name_never_changes_the_release(self):
        released = ["4.1.44.CR1", "4.1.440.Final", "4.1.4.Final"]
        self.assertEqual(ondemand._published_name("4.1.44", released), "4.1.44")
        self.assertEqual(ondemand._published_name("4.1.4", ["4.1.4", "4.1.4.Final"]), "4.1.4")

    def test_branch_limit_counts_branches_not_pairs(self):
        released = ["31.1-android", "31.1-jre", "32.0.0-android", "32.0.0-jre"]
        self.assertEqual(len(self._pairs(released, "32.0.0-android", released[:2], max_branches=1)), 2)


class ReopenedAdvisoryTests(_Fixture):
    """3.5.x is fixed in 3.5.9, affected again in 3.5.11 and fixed for good in 3.5.12."""

    ADVISORY = {**_advisory(), "affected": [*_advisory()["affected"], _entry("3.5.11", "3.5.12", ["3.5.11"])]}

    SHARED, _verifier = ResolverEndToEndTests.SHARED, ResolverEndToEndTests._verifier

    def _answer(self, value: int, **kw) -> tuple[str, str]:
        verifier = self._verifier("Client", self.SHARED)
        verifier.catalog = mock.Mock(get_advisory=lambda _id: self.ADVISORY)
        ev, _ = verifier.verify_finding(_jar(self.dir / "app.jar", {"Client": value}), GA, CVE, **kw)
        return ev.state, ev.rule

    def test_earlier_fix_does_not_clear_a_reopened_release(self):
        for kw in ({"installed_version": "3.5.11"}, {"installed_version": "3.5.11.redhat-00001"},
                   {"installed_version": "3.5.10", "candidate_versions": ["3.5.10", "3.5.11"]}, {}):
            with self.subTest(**kw):
                self.assertEqual(self._answer(4, **kw), ("in_triage", "R6_REOPENED_ABSTAIN"))

    def test_releases_outside_the_reopened_range_keep_their_answer(self):
        for version in ("3.5.9", "3.5.10", "3.5.12", "2.7.14"):
            with self.subTest(version=version):
                self.assertEqual(self._answer(2 if version == "2.7.14" else 4, installed_version=version)[0], "resolved_with_pedigree")

    def test_vulnerable_code_is_still_reported(self):
        self.assertEqual(self._answer(3, installed_version="3.5.11")[0], "affected")

    def test_ordinary_parallel_branches_are_not_reopened(self):
        self.assertEqual(ondemand.reopened_after_fix(_advisory(), GA, None), "")
        self.assertEqual(ondemand.reopened_after_fix(_advisory(), GA, ["3.5.3"]), "")

    def test_pre_release_of_the_fix_is_not_reopened(self):
        for listed in (["2.14.2", "2.15.0-rc1"], []):
            adv = {"affected": [_entry("0", "2.15.0", listed)]}
            for versions in (None, ["2.15.0-rc1"], ["2.15.0"]):
                with self.subTest(listed=listed, versions=versions):
                    self.assertEqual(ondemand.reopened_after_fix(adv, GA, versions), "")

    def test_open_ended_second_range_is_reopened(self):
        again = {**_entry("1.4.10", "x", []), "ranges": [{"events": [{"introduced": "1.4.10"}, {"last_affected": "1.4.12"}]}]}
        adv = {"affected": [_entry("0", "1.4.7", ["1.4.6"]), again]}
        self.assertEqual([bool(ondemand.reopened_after_fix(adv, GA, [v])) for v in ("1.4.6", "1.4.9", "1.4.11", "1.4.13")],
                         [False, False, True, False])


class ProjectKbTests(_Fixture):
    STATEMENT = (
        "vulnerability_id: CVE-2099-0001\nfixes:\n- id: DEFAULT_BRANCH\n  commits:\n"
        f"  - id: {SHA}\n    repository: https://github.com/org/repo\n"
        "  - id: 1234567\n    repository: https://svn.example.org/repo\n"
        f"  - id: {SHA}\n    repository: https://gitbox.apache.org/repos/asf/thing.git\n"
        "artifacts:\n- id: pkg:maven/org.example/driver@1.0\n  reason: Reviewed manually\n  affected: true\n"
    )

    def _discover(self, **answers: str) -> tuple[list[dict], list[str]]:
        asked = []

        def fetch(url, cache_file, **_):
            asked.append(cache_file.name.split("_")[0])
            return answers.get(asked[-1])

        with mock.patch.object(ondemand, "_fetch_text", fetch):
            # one group of commits per source; the next source is read only when the caller goes on
            refs = next((group for group in ondemand._extra_commit_refs("GHSA-test-test-test", CVE, [], self.dir) if group), [])
        return refs, asked

    def test_curated_commits_come_after_the_databases(self):
        refs, asked = self._discover(kb=self.STATEMENT)
        self.assertEqual(asked, ["ghsa", "nvd", "kb"])
        self.assertEqual([(r["kind"], r["repo"], r["sha"], r["channel"]) for r in refs],
                         [("github_commit", "repo", SHA, "project_kb"), ("apache_gitbox", "thing", SHA, "project_kb")])

    def test_curated_commits_are_not_read_when_the_advisory_has_one(self):
        refs, asked = self._discover(ghsa=json.dumps({"references": [f"https://github.com/a/b/commit/{SHA}"]}), kb=self.STATEMENT)
        self.assertEqual((asked, refs[0]["channel"]), (["ghsa"], "ghsa_api"))

    def test_statement_without_commits_finds_nothing(self):
        refs, asked = self._discover(kb="vulnerability_id: CVE-2099-0001\n")
        self.assertEqual((refs, asked), ([], ["ghsa", "nvd", "kb", "debian"]))


class DownloadTests(_Fixture):
    def _serve(self, *bodies: bytes, length: int | None = None):
        """Answer successive requests with `bodies`, each announced as `length` bytes long."""
        calls = iter(bodies)

        def urlopen(req, timeout=0):
            body = io.BytesIO(next(calls))
            body.headers = {"Content-Length": str(length)} if length is not None else {}
            return body

        return mock.patch.object(ondemand.urllib.request, "urlopen", urlopen)

    def setUp(self) -> None:
        super().setUp()
        self.good = _jar(self.dir / "good.jar", {"Core": 1}).read_bytes()
        self.cut = self.good[: len(self.good) // 2]
        self.dest = self.dir / "jars" / "org.example__driver__1.0.jar"

    def test_cut_off_jar_is_never_accepted(self):
        for length in (len(self.good), None):  # with and without an announced size
            with self.subTest(length=length), self._serve(self.cut, self.cut, self.cut, length=length):
                self.assertIsNone(ondemand._download_maven_jar(GA, "1.0", self.dir))
                self.assertEqual(list((self.dir / "jars").iterdir()), [])

    def test_cut_off_download_is_retried(self):
        with self._serve(self.cut, self.good, length=len(self.good)):
            self.assertEqual(ondemand._download_maven_jar(GA, "1.0", self.dir), self.dest)
        self.assertEqual(self.dest.read_bytes(), self.good)

    def test_damaged_cached_jar_is_replaced_online_and_refused_offline(self):
        self.dest.parent.mkdir()
        self.dest.write_bytes(self.cut)
        self.assertIsNone(ondemand._download_maven_jar(GA, "1.0", self.dir, online=False))
        with self._serve(self.good, length=len(self.good)):
            self.assertEqual(ondemand._download_maven_jar(GA, "1.0", self.dir), self.dest)
        self.assertEqual(self.dest.read_bytes(), self.good)

    def test_cut_off_patch_is_not_cached(self):
        target = self.dir / "patches" / "x.patch"
        with self._serve(b"diff --git", b"diff --git a b", length=14):
            self.assertIsNone(ondemand._fetch_text("https://example.org/x", target))
            self.assertFalse(target.exists())
            self.assertEqual(ondemand._fetch_text("https://example.org/x", target), "diff --git a b")
        self.assertTrue(target.exists())


class DockerAlertArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        pilot = Path(__file__).resolve().parents[2] / "pilot"
        with mock.patch.object(sys, "path", [str(pilot), *sys.path]):
            spec = importlib.util.spec_from_file_location("census_study4_under_test", pilot / "census_study4_docker_images.py")
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module  # dataclasses look their module up by name
            spec.loader.exec_module(module)
        cls.locate = staticmethod(module.locate_alert_archive)

    def test_archive_must_hold_the_alerted_version(self):
        old, new, bare = object(), object(), object()
        paths = {"lib/log4j-api-2.25.4.jar": old, "es/log4j-api-2.26.1.jar": new, "app.jar": bare}
        gavs = {"g:log4j-api:2.26.1": [new], "g:log4j-api:2.25.4": [old]}
        self.assertIs(self.locate("g:log4j-api", "2.25.4", "", paths, gavs), old)
        self.assertIs(self.locate("g:log4j-api", "2.25.4", "/es/log4j-api-2.26.1.jar", paths, gavs), old)
        self.assertIsNone(self.locate("g:log4j-api", "2.24.0", "/es/log4j-api-2.26.1.jar", paths, gavs))
        self.assertIs(self.locate("g:log4j-api", "2.24.0", "/app.jar", paths, gavs), bare)  # declares nothing
        self.assertIsNone(self.locate("g:other", "1.0", "", paths, gavs))
        named = {**paths, "lib/protobuf-java-util-3.25.3.jar": bare, "lib/protobuf-java-3.25.3.jar": new}
        self.assertIs(self.locate("g:protobuf-java", "3.25.3", "", named, {"g:protobuf-java:3.7.1": [old]}), new)


if __name__ == "__main__":
    unittest.main()
