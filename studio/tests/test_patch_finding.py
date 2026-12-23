"""Regression tests for finding the fix of a CVE and turning it into a signature.

Each case was seen on a development CVE that had no signature, or a wrong one:

D10: the advisory names only the parent project or a sibling module (CVE-2016-4465 lists `struts2-core`, not `xwork-core`).
D11: only the first commit was tried, even if it changed just tests or gave no signature (CVE-2019-10086).
D12: method names were taken from the section headers of a pull request's patch, which name the method above the
    change (CVE-2021-27568: `extractStringTrim` instead of `extractFloat`).
D13: code inside an anonymous class was looked for in the outer class (CVE-2018-1261).
D14: using another variable, or another primitive type, was treated as a rename (CVE-2021-31684, CVE-2018-1324).
D15: a link comparing two releases was used as if it were the fix (netty-all / CVE-2019-20445).
D16: approximate evidence for both sides was reported as vulnerable (log4j-core 2.24.1 / CVE-2021-44228).

F-05 (docs/PIPELINE_CORRECTNESS_AUDIT.md): the signature came from one fix commit, so a JAR with only that part of the
    fix was cleared (CVE-2021-45046 has three commits; the first covers 5 of 18 methods).
"""

from __future__ import annotations

import json
import sqlite3
import unittest
from pathlib import Path
from unittest import mock

from sbom_recovery import ondemand
from sbom_recovery.method_evidence import BytecodeMethodEvidenceProvider, build_signature_form
from sbom_recovery.ondemand import OnDemandMethodVerifier, advisory_for_library, extract_methods_from_patch_and_sources
from studio.tests.test_branch_and_absence_rules import CVE, GA, _entry, _Fixture, _jar, _patch, _source

A, B, C = "a" * 40, "b" * 40, "c" * 40
GH = "https://github.com/org/repo"


def _changed(before: str, after: str) -> list[str]:
    """Methods found for a commit that turns the body of `X.java` from `before` into `after`."""
    import difflib
    path = "src/main/java/org/example/X.java"
    old, new = (f"package org.example;\npublic class X {{\n{body}\n}}\n" for body in (before, after))
    diff = "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), f"a/{path}", f"b/{path}"))
    found = extract_methods_from_patch_and_sources(f"diff --git a/{path} b/{path}\n{diff}", {path: new}, {path: old})
    return [f"{m['class'].rsplit('/', 1)[-1]}#{m['method']}" for m in found]


class SiblingPackageTests(unittest.TestCase):
    RELEASED = ["1.0", "1.1", "1.2"]

    def _names(self, ga: str, listed: str, fixed: str = "1.1", released: list[str] | None = None) -> list[str]:
        adv = {"id": "X", "affected": [_entry("0", fixed, ["1.0"], ga=listed)]}
        got = advisory_for_library(adv, ga, self.RELEASED if released is None else released)
        self.assertEqual(len(adv["affected"]), 1, "the input must not change")
        return [a["package"]["name"] for a in got["affected"]]

    def test_range_of_a_sibling_module_is_used(self):
        self.assertEqual(self._names("org.a:core", "org.a:parent"), ["org.a:parent", "org.a:core"])

    def test_nested_group_is_the_same_project(self):
        self.assertEqual(self._names("org.apache.struts.xwork:xwork-core", "org.apache.struts:struts2-core")[1:],
                         ["org.apache.struts.xwork:xwork-core"])

    def test_unrelated_groups_are_not_mixed(self):
        for ga, listed in (("org.b:core", "org.a:core"), ("org.apache.kafka:clients", "org.apache:parent"), ("org.apache.strutsx:a", "org.apache.struts:b")):
            with self.subTest(ga=ga, listed=listed):
                self.assertEqual(self._names(ga, listed), [listed])

    def test_library_must_have_been_released_in_the_fixed_version(self):
        self.assertEqual(self._names("org.a:core", "org.a:other", fixed="7.0"), ["org.a:other"])
        self.assertEqual(self._names("org.a:core", "org.a:other", released=[]), ["org.a:other"])
        self.assertEqual(len(self._names("org.a:core", "org.a:other", released=["1.0.Final", "1.1.Final"])), 2)

    def test_listed_library_keeps_its_own_range(self):
        self.assertEqual(self._names("org.a:core", "org.a:core"), ["org.a:core"])


class _ResolverFixture(_Fixture):
    """Drive `resolve_form` with a table of pages in place of the network."""

    REFS = {"1.0": {"Flaw": 1, "Other": 1, "Same": 1}, "1.1": {"Flaw": 2, "Other": 2, "Same": 1}}

    def _resolve(self, urls: list[str], pages: dict[str, str], *, listed: str = GA, online: bool = True):
        self.asked: list[str] = []

        def fetch(url, cache_file, **_):
            self.asked.append(url)
            return pages.get(url)

        for name, repl in (("_fetch_text", fetch), ("_fetch_maven_versions", lambda *a, **k: ["1.0", "1.1"]),
                           ("_download_maven_jar", lambda ga, v, c, **k: _jar(self.dir / f"{v}.jar", self.REFS[v]))):
            patcher = mock.patch.object(ondemand, name, repl)
            patcher.start()
            self.addCleanup(patcher.stop)
        verifier = OnDemandMethodVerifier(self.dir / "cache", online=online)
        adv = {"id": "GHSA-test-test-test", "aliases": [CVE], "affected": [_entry("0", "1.1", ["1.0"], ga=listed)],
               "references": [{"url": u} for u in urls]}
        verifier.catalog = mock.Mock(get_advisory=lambda _id: adv)
        self.verifier = verifier
        return verifier.resolve_form(GA, CVE)

    @staticmethod
    def _commit(sha: str, cls: str, *, test_only: bool = False) -> dict[str, str]:
        path = f"src/main/java/org/example/{cls}.java"
        raw = "https://raw.githubusercontent.com/org/repo"
        patch = _patch(cls)
        if test_only:
            patch = patch.replace("src/main/", "src/test/")
        return {f"{GH}/commit/{sha}.patch": patch, f"{raw}/{sha}/{path}": _source(cls, 2), f"{raw}/{sha}~1/{path}": _source(cls, 1)}

    def _classes(self, res) -> set[str]:
        return {k.split("#")[0] for k in res.form.norm_forms} if res.form else set()


class ResolverTests(_ResolverFixture):
    def test_sibling_range_leads_to_a_signature(self):
        res = self._resolve([f"{GH}/commit/{A}"], self._commit(A, "Flaw"), listed="org.example:parent")
        self.assertEqual((res.status, res.vuln_versions, res.fixed_versions), ("resolved", ["1.0"], ["1.1"]))
        self.assertIn("org.example:parent", res.detail)

    def test_next_commit_is_tried(self):
        for first in (self._commit(A, "Flaw", test_only=True), self._commit(A, "Same"), self._commit(A, "NotInTheJar")):
            with self.subTest(first=next(iter(first.values()))[:60]):
                res = self._resolve([f"{GH}/commit/{A}", f"{GH}/commit/{B}"], {**first, **self._commit(B, "Flaw")})
                self.assertEqual((res.status, self._classes(res)), ("resolved", {"Flaw"}))
                (self.dir / "cache/forms_cache.db").unlink()

    def test_other_sources_are_read_only_when_the_advisory_fails(self):
        self._resolve([f"{GH}/commit/{A}"], self._commit(A, "Flaw"))
        self.assertFalse([u for u in self.asked if "debian" in u or "nvd.nist" in u or "api.github" in u])

    def test_debian_notes_are_the_last_source(self):
        page = (f"<h2>Notes</h2><p>Introduced by: <a href='x'>{GH}/commit/{B}</a><br/>Fixed by: "
                f"<a href='{GH}/commit/{A}'>{GH}/commit/{A}</a> (v1.1)<br/>Test case: {GH}/commit/{C}</p><hr/>{GH}/commit/{C}")
        res = self._resolve([], {**self._commit(A, "Flaw"), **self._commit(B, "Other"), f"{ondemand.DEBIAN_TRACKER}{CVE}": page})
        self.assertEqual((res.status, res.commit_channel, self._classes(res)), ("resolved", "debian_tracker", {"Flaw"}))
        self.assertEqual(ondemand._debian_fix_urls(page), [f"{GH}/commit/{A}"])
        self.assertEqual(ondemand._debian_fix_urls("<html>not found</html>"), [])

    def test_pull_request_is_read_from_its_files(self):
        # The section header names `above`, but the change is in `run`.
        path, raw = "src/main/java/org/example/Flaw.java", "https://raw.githubusercontent.com/org/repo"
        old = _source("Flaw", 1).replace("    public int run", "    public int above() {\n        return 9;\n    }\n    public int run")
        diff = (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -8,1 +8,1 @@ public int above() {{\n"
                "-        return 1;\n+        return 2;\n")
        self.assertEqual(old.splitlines()[7], "        return 1;")
        pages = {f"{GH}/pull/7.patch": f"From {A} Mon Sep 17\n{diff}\nFrom {B} Mon Sep 17\n{diff}", f"{GH}/pull/7.diff": diff,
                 f"{raw}/{B}/{path}": old.replace("return 1;", "return 2;"), f"{raw}/{A}~1/{path}": old}
        res = self._resolve([f"{GH}/pull/7"], pages)
        self.assertEqual((res.status, [m["method"] for m in res.form.touched_methods]), ("resolved", ["run"]))

    def test_release_comparison_is_only_a_last_resort(self):
        whole = f"{GH}/compare/v1.0...v1.1"
        page = {f"{whole}.patch": _patch("Other")}
        # a real fix commit exists, but both releases hold the same code: the version range is wrong, so give no answer
        res = self._resolve([whole, f"{GH}/commit/{A}"], {**page, **self._commit(A, "Same")})
        self.assertEqual(res.status, "no_discriminative_signature")
        (self.dir / "cache/forms_cache.db").unlink()
        res = self._resolve([whole], {f"{whole}.patch": _patch("Other").replace("@@ -3,5 +3,5 @@", "@@ -3,5 +3,5 @@ public int run() {")})
        self.assertEqual((res.status, self._classes(res)), ("resolved", {"Other"}))
        self.assertFalse(ondemand._is_release_diff({"kind": "github_compare", "base": A, "head": B}))

    def test_status_tells_how_far_the_search_got(self):
        self.assertEqual(self._resolve([], {}).status, "no_fix_commit")
        (self.dir / "cache/forms_cache.db").unlink()
        self.assertEqual(self._resolve([f"{GH}/commit/{A}"], self._commit(A, "Flaw", test_only=True)).status, "non_method_patch")

    def test_cache_can_be_created_by_several_processes_at_once(self):
        real = sqlite3.connect

        class Busy(sqlite3.Connection):
            def execute(self, sql, *args):
                if "journal_mode" in sql:
                    raise sqlite3.OperationalError("database is locked")
                return super().execute(sql, *args)

        with mock.patch.object(ondemand.sqlite3, "connect", lambda *a, **k: real(*a, factory=Busy, **k)):
            verifier = OnDemandMethodVerifier(self.dir / "busy")
            self.assertIsNone(verifier._load_cached(GA, CVE))


class SplitFixTests(_ResolverFixture):
    """F-05: the fix is commit A (class `Flaw`) and commit B (class `Other`)."""

    LINKS = [f"{GH}/commit/{A}", f"{GH}/commit/{B}"]

    def setUp(self) -> None:
        super().setUp()
        self.first, self.second = self._commit(A, "Flaw"), self._commit(B, "Other")

    def _rule(self, flaw: int, other: int, more: dict[str, int] | None = None) -> tuple[str, str]:
        jar = _jar(self.dir / "app.jar", {"Flaw": flaw, "Other": other, "Same": 1, **(more or {})})
        ev, _ = self.verifier.verify_finding(jar, GA, CVE, installed_version="1.0", jar_obfuscated=False)
        return ev.state, ev.rule

    def test_half_of_the_fix_is_not_enough(self):
        for links in (self.LINKS, self.LINKS[::-1]):
            with self.subTest(first=links[0][-1]):
                self._resolve(links, {**self.first, **self.second})
                self.assertEqual(self._rule(1, 1), ("affected", "R1_ANY_COPY_VULNERABLE_EXACT"))
                self.assertEqual(self._rule(2, 1), ("in_triage", "R5_PARTLY_FIXED_ABSTAIN"))
                self.assertEqual(self._rule(1, 2), ("in_triage", "R5_PARTLY_FIXED_ABSTAIN"))
                self.assertEqual(self._rule(2, 2), ("resolved_with_pedigree", "R2_CLEAN_FIXED_EXACT"))
                (self.dir / "cache/forms_cache.db").unlink()

    def test_second_vulnerable_copy_still_counts(self):
        self._resolve(self.LINKS, {**self.first, **self.second})
        self.assertEqual(self._rule(2, 1, {"shaded/Flaw": 1}), ("affected", "R1_ANY_COPY_VULNERABLE_EXACT"))

    def test_every_linked_commit_is_read(self):
        shas = [c * 40 for c in "123456"]
        pages = [self._commit(sha, "Same") for sha in shas]
        res = self._resolve([self.LINKS[0], *(f"{GH}/commit/{s}" for s in shas), self.LINKS[1]],
                            {**self.first, **self.second, **{u: t for p in pages for u, t in p.items()}})
        self.assertEqual((self._classes(res), res.form.unread_fix_commits), ({"Flaw", "Other"}, []))

    def test_unread_commit_blocks_clearing_until_it_can_be_read(self):
        res = self._resolve(self.LINKS, self.first)
        self.assertEqual(res.form.unread_fix_commits, [self.LINKS[1]])
        self.assertEqual(self._rule(2, 1), ("in_triage", "R5_FIX_UNREAD_ABSTAIN"))
        self.assertEqual(self._rule(1, 1)[0], "affected")
        self._resolve(self.LINKS, {**self.first, **self.second})  # same cache, the network is back
        self.assertEqual(self._rule(2, 1), ("in_triage", "R5_PARTLY_FIXED_ABSTAIN"))
        self.assertEqual(self._rule(2, 2)[0], "resolved_with_pedigree")

    def test_unread_commit_is_not_forgotten_when_another_source_helps(self):
        page = f"<h2>Notes</h2><p>Fixed by: {GH}/commit/{A}</p><hr/>"
        res = self._resolve(self.LINKS[1:], {**self.first, f"{ondemand.DEBIAN_TRACKER}{CVE}": page})
        self.assertEqual((res.commit_channel, res.form.unread_fix_commits), ("debian_tracker", [self.LINKS[1]]))
        self.assertEqual(self._rule(2, 1)[1], "R5_FIX_UNREAD_ABSTAIN")

    def test_commits_above_the_limit_count_as_unread(self):
        with mock.patch.object(ondemand, "MAX_FIX_COMMITS", 1):
            res = self._resolve(self.LINKS, {**self.first, **self.second})
            self.assertEqual(res.form.unread_fix_commits, [self.LINKS[1]])
            self.assertEqual(self._rule(2, 1)[1], "R5_FIX_UNREAD_ABSTAIN")

    def test_signature_cached_by_an_older_version(self):
        for links, rule in ((self.LINKS, "R5_FIX_UNREAD_ABSTAIN"), (self.LINKS[:1], "R2_CLEAN_FIXED_EXACT")):
            with self.subTest(links=len(links)):
                self._resolve(self.LINKS[:1], self.first)
                with sqlite3.connect(self.dir / "cache/forms_cache.db") as db:
                    meta, form = map(json.loads, db.execute("SELECT meta_json, form_json FROM resolved_forms").fetchone())
                    meta["resolver_version"] = 6
                    for name in ("unread_fix_commits", "fix_commit_methods", "fixed_ref_methods"):
                        del form[name]
                    db.execute("UPDATE resolved_forms SET meta_json=?, form_json=?", (json.dumps(meta), json.dumps(form)))
                self._resolve(links, {}, online=False)
                self.assertEqual(self._rule(2, 1)[1], rule)
                (self.dir / "cache/forms_cache.db").unlink()


class ChangedMethodTests(unittest.TestCase):
    def test_other_variable_or_primitive_type_is_a_change(self):
        loop = "int find(int pos, int len) {{\n for ({t} i = pos; {v} < len; i++)\n  if (i == 3) return 1;\n return 0; }}"
        base = loop.format(t="int", v="pos")
        self.assertEqual(_changed(base, loop.format(t="int", v="i")), ["X#find"])
        self.assertEqual(_changed(base, loop.format(t="long", v="pos")), ["X#find"])

    def test_rename_comment_and_layout_are_no_change(self):
        before = "int sum(int a) {\n int b = a + 1;\n return a * b; }"
        for after in ("int sum(int x) {\n int y = x + 1;\n return x * y; }", "int sum(int a) {\n // why\n int b = a + 1;\n return a * b; }",
                      "int sum(int a) {\n int b =\n   a + 1;\n return a * b; }"):
            with self.subTest(after=after):
                self.assertEqual(_changed(before, after), [])

    def test_anonymous_classes_are_numbered_like_javac(self):
        body = ("Runnable f = new Runnable() { public void run() { one(); } };\n"
                "void m() {\n use(new A(new B() { void b() { two(); } }) {\n  void a() { three(); } }); }\n"
                "static class In {\n Runnable g = new Runnable() { public void run() { four(); } }; }\n"
                "enum E { P { void e() { five(); } }, Q; void e() {} }")
        for call, cls in (("one", "X$1#run"), ("two", "X$2#b"), ("three", "X$3#a"), ("four", "X$In$1#run"), ("five", "X$E$1#e")):
            with self.subTest(call=call):
                self.assertIn(cls, _changed(body, body.replace(f"{call}()", f"{call}(1)")))


class SignatureTests(_Fixture):
    def _form(self, vulnerable: dict[str, int], fixed: dict[str, int]):
        touched = [{"class": f"org/example/{c}", "method": "run", "kind": "changed"} for c in {**vulnerable, **fixed}]
        return build_signature_form(CVE, CVE, GA, touched, [_jar(self.dir / "v.jar", vulnerable)], [_jar(self.dir / "f.jar", fixed)])

    def test_inserted_anonymous_class_is_not_a_difference(self):
        # `$1` moved to `$2` because the fix added a class before it; only the new code is evidence
        form = self._form({"X$1": 1}, {"X$1": 2, "X$2": 1})
        self.assertEqual({k: (len(v["vuln"]), len(v["fixed"])) for k, v in form.norm_forms.items()}, {"X$1#run#()I": (0, 1)})
        self.assertEqual(len(self._form({"X$1": 1}, {"X$1": 2}).norm_forms["X$1#run#()I"]["vuln"]), 1)

    def _verdict(self, votes: dict[str, tuple[int, int]], jar: Path) -> tuple[str, str]:
        """Verdict when each class has the given (vulnerable, fixed) approximate matches."""
        form = self._form({"P": 1, "Q": 1}, {"P": 2, "Q": 2})
        provider = BytecodeMethodEvidenceProvider({GA: [form]})

        def copy(sn, ci, *a, **k):
            tv, tf = votes[ci.internal_name] if ci.internal_name in votes else votes[sn]
            return 0, 0, tv, tf, 0, 1, [], [], []

        with mock.patch.object(provider, "_score_single_class", copy):
            ev = provider.evaluate_form(jar, form, declared_affected=True)
        return ev.state, ev.rule

    def test_approximate_evidence_for_both_sides_is_no_proof(self):
        jar = _jar(self.dir / "app.jar", {"P": 3, "Q": 4})
        self.assertEqual(self._verdict({"P": (1, 0), "Q": (0, 1)}, jar), ("in_triage", "R5_AMBIGUOUS_ABSTAIN"))
        self.assertEqual(self._verdict({"P": (1, 0), "Q": (1, 1)}, jar), ("in_triage", "R5_AMBIGUOUS_ABSTAIN"))
        self.assertEqual(self._verdict({"P": (1, 0), "Q": (0, 0)}, jar)[0], "affected")
        self.assertEqual(self._verdict({"P": (0, 1), "Q": (0, 1)}, jar)[0], "resolved_with_pedigree")

    def test_official_fixed_release_is_recognised_before_resemblance_counts(self):
        # The signature mixes branches: here the fixed release resembles the vulnerable code of another branch.
        jars = {(f, o): _jar(self.dir / f"{f}{o}.jar", {"Flaw": f, "Other": o}) for f in (1, 2) for o in (1, 2)}
        touched = [{"class": f"org/example/{c}", "method": "run", "kind": "changed"} for c in ("Flaw", "Other")]

        def form(vulnerable, fixed):
            return build_signature_form(CVE, CVE, GA, touched, [jars[v] for v in vulnerable], [jars[f] for f in fixed])

        votes = {"Flaw": (0, 1, 0, 0), "Other": (0, 0, 1, 0)}  # exact match with fixed code; resemblance to vulnerable code
        with (mock.patch.object(BytecodeMethodEvidenceProvider, "_score_single_class", lambda _s, sn, *a, **k: (*votes[sn], 0, 1, [0.5], [], [])),
              mock.patch("sbom_recovery.method_evidence._complete_fix_commits", return_value=1)):
            provider, mixed = BytecodeMethodEvidenceProvider({}), form([(1, 1)], [(2, 2)])
            rule = {jar: provider.evaluate_form(path, mixed, declared_affected=True).rule for jar, path in jars.items()}
        self.assertEqual(rule, {(1, 1): "R5_PARTLY_FIXED_ABSTAIN", (1, 2): "R5_PARTLY_FIXED_ABSTAIN",
                                (2, 1): "R5_PARTLY_FIXED_ABSTAIN", (2, 2): "R2_SAME_AS_FIXED_RELEASE"})
        # A "fixed" release with the same code as a vulnerable one proves nothing.
        self.assertEqual(form([(1, 1), (2, 2)], [(2, 2)]).fixed_ref_methods, [])

    def test_second_vulnerable_copy_is_still_reported(self):
        import zipfile
        from studio.tests.test_v5_scientific import _assemble_classfile
        jar = _jar(self.dir / "fat.jar", {"P": 3, "Q": 4})
        with zipfile.ZipFile(jar, "a") as zf:
            zf.writestr("shaded/org/example/P.class", _assemble_classfile("shaded/org/example/P", methods=[(1, "run", "()I", bytes([5, 0xAC]))]))
        self.assertEqual(self._verdict({"org/example/P": (0, 1), "shaded/org/example/P": (1, 0), "Q": (0, 1)}, jar)[0], "affected")


if __name__ == "__main__":
    unittest.main()
