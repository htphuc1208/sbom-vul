"""Unit & integration tests for On-Demand OSV patch parser and `sbom-proof` CLI."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sbom_recovery.cli import main as cli_main
from sbom_recovery.ondemand import (
    extract_commit_refs,
    extract_methods_from_patch_and_sources,
    parse_java_method_spans,
    parse_unified_patch_java_hunks,
)
from studio import domain

ROOT = Path(__file__).resolve().parents[2]


SAMPLE_JAVA_PRE = """package com.example.demo;

import java.io.Serializable;

public class SafeParser implements Serializable {
    private static final int LIMIT = 100;

    @SuppressWarnings("unchecked")
    public String parse(
            String input,
            int depth) throws IllegalArgumentException {
        if (input == null) {
            return "";
        }
        return input.trim();
    }

    static class InnerHelper {
        int helper(int x) {
            return x + 1;
        }
    }
}
"""

SAMPLE_JAVA_POST = """package com.example.demo;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serializable;

public class SafeParser implements Serializable {
    private static final int LIMIT = 100;

    @SuppressWarnings("unchecked")
    public String parse(
            String input,
            int depth) throws IllegalArgumentException {
        if (depth > LIMIT) {
            throw new IllegalArgumentException("too deep");
        }
        if (input == null) {
            return "";
        }
        return input.trim();
    }

    private void readObject(ObjectInputStream in) throws IOException {
        throw new UnsupportedOperationException("blocked");
    }

    static class InnerHelper {
        int helper(int x) {
            return x + 1;
        }
    }
}
"""

SAMPLE_PATCH = """diff --git a/src/main/java/com/example/demo/SafeParser.java b/src/main/java/com/example/demo/SafeParser.java
index 1111111..2222222 100644
--- a/src/main/java/com/example/demo/SafeParser.java
+++ b/src/main/java/com/example/demo/SafeParser.java
@@ -11,6 +11,9 @@ public class SafeParser implements Serializable {
     public String parse(
             String input,
             int depth) throws IllegalArgumentException {
+        if (depth > LIMIT) {
+            throw new IllegalArgumentException("too deep");
+        }
         if (input == null) {
             return "";
         }
@@ -18,6 +21,10 @@ public class SafeParser implements Serializable {
         return input.trim();
     }
 
+    private void readObject(ObjectInputStream in) throws IOException {
+        throw new UnsupportedOperationException("blocked");
+    }
+
     static class InnerHelper {
         int helper(int x) {
             return x + 1;
diff --git a/src/test/java/com/example/demo/SafeParserTest.java b/src/test/java/com/example/demo/SafeParserTest.java
index 3333333..4444444 100644
--- a/src/test/java/com/example/demo/SafeParserTest.java
+++ b/src/test/java/com/example/demo/SafeParserTest.java
@@ -1,3 +1,5 @@
+public class SafeParserTest { void testParse() {} }
"""


class OnDemandAndCliTests(unittest.TestCase):
    def test_java_method_span_parser_and_patch_extraction_filters_tests(self):
        spans = parse_java_method_spans(SAMPLE_JAVA_POST)
        names = {(o, m) for o, m, _, _ in spans}
        self.assertIn(("SafeParser", "parse"), names)
        self.assertIn(("SafeParser", "readObject"), names)
        self.assertIn(("SafeParser$InnerHelper", "helper"), names)

        hunks = parse_unified_patch_java_hunks(SAMPLE_PATCH)
        self.assertEqual(list(hunks.keys()), ["src/main/java/com/example/demo/SafeParser.java"])

        touched = extract_methods_from_patch_and_sources(
            SAMPLE_PATCH,
            post_sources={"src/main/java/com/example/demo/SafeParser.java": SAMPLE_JAVA_POST},
            pre_sources={"src/main/java/com/example/demo/SafeParser.java": SAMPLE_JAVA_PRE},
        )
        by_m = {t["method"]: t for t in touched}
        self.assertIn("parse", by_m)
        self.assertEqual(by_m["parse"]["kind"], "changed")
        self.assertIn("readObject", by_m)
        self.assertEqual(by_m["readObject"]["kind"], "added")
        self.assertNotIn("helper", by_m)

    def test_extract_commit_refs_prefers_direct_commits(self):
        adv = {
            "references": [
                {"type": "WEB", "url": "https://github.com/org/repo/pull/42"},
                {"type": "FIX", "url": "https://github.com/org/repo/commit/abcdef1234567890"},
            ]
        }
        refs = extract_commit_refs(adv)
        self.assertEqual(len(refs), 2)
        self.assertEqual(refs[0]["kind"], "github_commit")
        self.assertTrue(refs[0]["patch_url"].endswith("abcdef1234567890.patch"))

    def test_cli_verify_offline_on_debian_backport_emits_valid_cdx_vex_and_sarif(self):
        jar = ROOT / "pilot/work/heldout/inputs/q28.jar"
        seed = ROOT / ".studio-data/runtime/references/method_forms.json"
        if not (jar.is_file() and seed.is_file()):
            self.skipTest("Local heldout q28.jar or method_forms.json missing.")

        with tempfile.TemporaryDirectory(prefix="cli-verify-") as tmp:
            out_dir = Path(tmp) / "out"
            rc = cli_main([
                "verify", str(jar),
                "--cve", "com.fasterxml.jackson.core:jackson-databind:2.12.1:CVE-2022-42003",
                "--seed-forms", str(seed),
                "--cache-dir", str(Path(tmp) / "cache"),
                "--offline",
                "--emit-dir", str(out_dir),
            ])
            self.assertEqual(rc, 0)
            cdx = json.loads((out_dir / "bom.cdx.json").read_text(encoding="utf-8"))
            self.assertEqual(domain.validate_document(cdx), [])
            sarif = json.loads((out_dir / "results.sarif").read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertTrue(sarif["runs"][0]["results"][0].get("suppressions"))
            proof = json.loads((out_dir / "proof-report.json").read_text(encoding="utf-8"))
            self.assertEqual(proof["counts_by_state"]["resolved_with_pedigree"], 1)


if __name__ == "__main__":
    unittest.main()
