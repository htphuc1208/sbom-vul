"""Regression tests for the step-by-step evidence trace (plan: "Bằng chứng từng bước").

The trace must be an observer: it may record what the pipeline did, never change it. These tests pin
the four properties the plan asks for:
  1. the same input gives the same verdicts with and without tracing;
  2. `in_triage` / a missing patch profile never turns into an exemption;
  3. two class copies of the same library (same PURL) are both recorded and one vulnerable copy wins;
  4. a scanner that is unavailable or fails is reported as such, never as "no alert".
"""

from __future__ import annotations

import dataclasses
import io
import json
import struct
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from sbom_recovery import trace as evtrace
from sbom_recovery.bytecode import parse_classfile
from sbom_recovery.cli import main as cli_main
from sbom_recovery.emitter import emit_bundle
from sbom_recovery.matcher import RecoveredComponent
from sbom_recovery.method_evidence import BytecodeMethodEvidenceProvider, MethodSignatureForm, VexEvidence
from sbom_recovery.outer_identity import OuterIdentity
from sbom_recovery.scanners import _scan_error
from studio import assessment

ROOT = Path(__file__).resolve().parents[2]
GA = "com.acme:parser"
CVE = "CVE-2099-0001"


def _classfile(class_name: str, method: str, desc: str, code: bytes) -> bytes:
    """Minimal valid classfile with one method (enough for the pure-Python parser)."""
    cp: list[bytes] = []

    def add(entry: bytes) -> int:
        cp.append(entry)
        return len(cp)

    def utf(s: str) -> int:
        enc = s.encode()
        return add(b"\x01" + struct.pack(">H", len(enc)) + enc)

    this_i = add(b"\x07" + struct.pack(">H", utf(class_name)))
    super_i = add(b"\x07" + struct.pack(">H", utf("java/lang/Object")))
    code_u, name_u, desc_u = utf("Code"), utf(method), utf(desc)
    body = struct.pack(">HHI", 4, 4, len(code)) + code + struct.pack(">HH", 0, 0)
    out = bytearray(b"\xCA\xFE\xBA\xBE" + struct.pack(">HHH", 0, 52, len(cp) + 1))
    for e in cp:
        out += e
    out += struct.pack(">HHHH", 0x0021, this_i, super_i, 0)
    out += struct.pack(">HH", 0, 1)
    out += struct.pack(">HHHH", 0x0001, name_u, desc_u, 1) + struct.pack(">HI", code_u, len(body)) + body
    out += struct.pack(">H", 0)
    return bytes(out)


VULN_BODY = bytes([0xB1])                     # return
FIXED_BODY = bytes([0x03, 0x57, 0xB1])        # iconst_0; pop; return  (a different method body)


def _hashes(class_bytes: bytes) -> tuple[str, str]:
    ci = parse_classfile(class_bytes)
    m = ci.methods[("parse", "()V")]
    return m.raw_hash, m.norm_hash


def _form() -> MethodSignatureForm:
    v_raw, v_norm = _hashes(_classfile("com/acme/Parser", "parse", "()V", VULN_BODY))
    f_raw, f_norm = _hashes(_classfile("com/acme/Parser", "parse", "()V", FIXED_BODY))
    return MethodSignatureForm(
        cve=CVE, osv_id="GHSA-test-0001", ga=GA,
        touched_methods=[{"class": "com/acme/Parser", "method": "parse", "kind": "changed"}],
        forms={"Parser#parse#()V": {"vuln": [v_raw], "fixed": [f_raw]}},
        norm_forms={"Parser#parse#()V": {"vuln": [v_norm], "fixed": [f_norm]}},
        fix_classes=["Parser"],
    )


def _jar(tmp: Path, name: str, entries: dict[str, bytes]) -> Path:
    path = tmp / name
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        for entry, data in entries.items():
            zf.writestr(entry, data)
    return path


def _strip_volatile(obj):
    if isinstance(obj, dict):
        return {k: _strip_volatile(v) for k, v in obj.items()
                if k not in {"evidence_trace", "elapsed_ms", "generated_utc", "created_utc", "timestamp"}}
    if isinstance(obj, list):
        return [_strip_volatile(v) for v in obj]
    return obj


class TracingDoesNotChangeResults(unittest.TestCase):
    def test_method_verdict_is_identical_with_and_without_trace(self):
        form = _form()
        prov = BytecodeMethodEvidenceProvider({GA: [form]})
        with tempfile.TemporaryDirectory() as td:
            for body in (VULN_BODY, FIXED_BODY):
                jar = _jar(Path(td), f"lib-{len(body)}.jar", {"com/acme/Parser.class": _classfile("com/acme/Parser", "parse", "()V", body)})
                traced = prov.evaluate_form(jar, form)
                plain = prov._evaluate_form_core(jar, form, trace=None)
                a = dataclasses.asdict(traced)
                b = dataclasses.asdict(plain)
                for k in ("rule", "method_trace"):
                    a.pop(k)
                    b.pop(k)
                self.assertEqual(a, b)
                self.assertTrue(traced.rule)
                self.assertTrue(traced.method_trace)

    def test_cli_verify_summary_identical_with_and_without_tracing(self):
        jar = ROOT / "pilot/work/heldout/inputs/q28.jar"
        seed = ROOT / ".studio-data/runtime/references/method_forms.json"
        if not (jar.is_file() and seed.is_file()):
            self.skipTest("Local heldout q28.jar or method_forms.json missing.")
        summaries = []
        with tempfile.TemporaryDirectory(prefix="trace-regress-") as tmp:
            # --json alone runs with tracing off; adding --dump-dir turns tracing on.
            for dump in (False, True):
                args = ["verify", str(jar), "--cve", "com.fasterxml.jackson.core:jackson-databind:2.12.1:CVE-2022-42003",
                        "--seed-forms", str(seed), "--cache-dir", str(Path(tmp) / "cache"), "--offline", "--json"]
                if dump:
                    args += ["--dump-dir", str(Path(tmp) / "dump")]
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(cli_main(args), 0)
                text = buf.getvalue()
                summaries.append(json.JSONDecoder().raw_decode(text[text.index("\n{") + 1:])[0])
            self.assertNotIn("evidence_trace", summaries[0])
            self.assertIn("evidence_trace", summaries[1])
            self.assertEqual(_strip_volatile(summaries[0]), _strip_volatile(summaries[1]))
            trace = json.loads((Path(tmp) / "dump" / "proof-trace.json").read_text(encoding="utf-8"))
            self.assertEqual(trace["schema"], evtrace.SCHEMA)
            self.assertEqual(trace["scanners"]["status"], "not_run")
            v = next(x for x in trace["artifacts"][0]["verdicts"] if x["cve"] == "CVE-2022-42003")
            self.assertEqual(v["state"], "resolved_with_pedigree")
            self.assertEqual(v["rule"], "R2_CLEAN_FIXED_EXACT")
            # Every recorded method carries its descriptor, so overloads stay distinguishable.
            self.assertTrue(v["methods"])
            self.assertTrue(all(m["descriptor"].startswith("(") for m in v["methods"]))
            # Every method counted for CVE-2022-42003 belongs to the CVE-2022-42003 patch profile
            # (no method of the CVE-2022-42004 fix is attributed to it).
            own = {m["key"] for m in v["patch_profile"]["signature_methods"]}
            self.assertTrue({m["signature_key"] for m in v["methods"]} <= own)
            self.assertEqual(v["patch_profile"]["provenance"]["advisory"], "GHSA-jjjh-jjxp-wpff")


class NoExemptionWithoutEvidence(unittest.TestCase):
    def setUp(self):
        self.outer = OuterIdentity(gav="com.acme:app:1.0", group="com.acme", artifact="app", version="1.0",
                                   confidence="high", tier="intrinsic", digests={"sha256": "b" * 64})
        self.comp = RecoveredComponent(group="com.acme", artifact="parser", ga=GA, candidate_versions=["1.0"],
                                       matched_classes=10, reference_classes=10, containment=1.0, affinity=1.0,
                                       certain_in_db=True, sources=["bytecode"])

    def test_in_triage_verdict_is_not_emitted_as_exemption(self):
        form = _form()
        prov = BytecodeMethodEvidenceProvider({GA: [form]})
        with tempfile.TemporaryDirectory() as td:
            jar = _jar(Path(td), "nofix.jar", {"com/acme/Other.class": _classfile("com/acme/Other", "x", "()V", VULN_BODY)})
            ev = prov.evaluate_form(jar, form, allow_class_absence_clear=False)
        self.assertEqual(ev.state, "in_triage")
        self.assertEqual(ev.rule, "R4_ABSENT_ABSTAIN")
        bundle = emit_bundle(artifact_name="app-1.0.jar", outer=self.outer, components=[self.comp],
                             vex_items=[ev], policy="P4_representative_vex")
        self.assertNotIn(CVE, bundle.get("osv_toml") or "")
        for v in (bundle.get("cyclonedx_vex") or {}).get("vulnerabilities", []):
            if v.get("id") == CVE:
                self.assertNotIn(v["analysis"]["state"], {"not_affected", "resolved", "false_positive"})
        for st in (bundle.get("openvex") or {}).get("statements", []):
            if st["vulnerability"]["name"] == CVE:
                self.assertNotIn(st["status"], {"not_affected", "fixed"})

    def test_missing_profile_yields_no_verdict_and_explains_in_triage(self):
        prov = BytecodeMethodEvidenceProvider({})
        with tempfile.TemporaryDirectory() as td:
            jar = _jar(Path(td), "any.jar", {"com/acme/Parser.class": _classfile("com/acme/Parser", "parse", "()V", FIXED_BODY)})
            self.assertEqual(prov.evaluate(jar, GA), [])
        unresolved = VexEvidence(cve=CVE, osv_id="GHSA-test-0001", ga=GA, state="in_triage", detail="no patch profile")
        step3 = evtrace.verdict_evidence(unresolved.to_dict(), resolution={"status": "no_fix_commit"})
        self.assertEqual(step3["group"], "cần rà soát")
        self.assertEqual(step3["rule"], "")
        self.assertIn("cần rà soát", step3["rule_text"])
        self.assertNotIn("chưa ghi luật", step3["rule_text"])

    def test_tool_annotated_in_triage_alert_is_not_counted_as_filtered(self):
        finding = {"cve_id": CVE, "aliases": [], "component_ga": GA, "component_version": "1.0"}
        stages = {"osv": {
            "A": {"available": True, "findings": []},
            "B": {"available": True, "findings": [finding]},
            "C": {"available": True, "findings": [dict(finding, status="in_triage")]},
        }}
        row = evtrace.scanner_changes(stages, [(CVE, GA)])["osv"]
        self.assertEqual(row["targets"][0]["B_to_C"], "vẫn còn")
        self.assertEqual(row["summary"]["filtered_B_to_C"], [])
        self.assertEqual(row["summary"]["tool_annotated_in_triage_C"], [CVE])


class TwoCopiesSamePurl(unittest.TestCase):
    def test_one_vulnerable_copy_makes_the_jar_affected_and_both_copies_are_recorded(self):
        form = _form()
        prov = BytecodeMethodEvidenceProvider({GA: [form]})
        entries = {
            "com/acme/Parser.class": _classfile("com/acme/Parser", "parse", "()V", FIXED_BODY),
            "shaded/com/acme/Parser.class": _classfile("shaded/com/acme/Parser", "parse", "()V", VULN_BODY),
        }
        with tempfile.TemporaryDirectory() as td:
            ev = prov.evaluate_form(_jar(Path(td), "fat.jar", entries), form)
            # Order of entries in the archive must not matter.
            ev_rev = prov.evaluate_form(_jar(Path(td), "fat-rev.jar", dict(reversed(list(entries.items())))), form)
        for e in (ev, ev_rev):
            self.assertEqual(e.state, "affected")
            self.assertEqual(e.rule, "R1_ANY_COPY_VULNERABLE_EXACT")
            copies = {c["copy"]: c["counts"] for c in e.method_trace if c["kind"] == "copy"}
            self.assertEqual(set(copies), {"com/acme/Parser", "shaded/com/acme/Parser"})
            self.assertEqual(copies["com/acme/Parser"]["exact_fixed"], 1)
            self.assertEqual(copies["shaded/com/acme/Parser"]["exact_vulnerable"], 1)
            step3 = evtrace.verdict_evidence(e.to_dict())
            self.assertEqual(len(step3["copies"]), 2)
            self.assertEqual({m["result"] for m in step3["methods"]}, {"vulnerable", "fixed"})


class ScannerUnavailableOrFailing(unittest.TestCase):
    def test_four_states_stay_separate(self):
        hit = {"cve_id": CVE, "aliases": [], "component_ga": GA, "component_version": "1.0"}
        stages = {
            "missing": {"A": {"available": False, "error": "grype chưa được cài đặt."}, "B": None, "C": None},
            "broken": {"A": {"available": True, "findings": [hit]}, "B": {"available": True, "findings": [hit]},
                       "C": {"available": True, "error": "exit 2"}},
            "clean": {"A": {"available": True, "findings": []}, "B": {"available": True, "findings": []},
                      "C": {"available": True, "findings": []}},
            "filtered": {"A": {"available": True, "findings": [hit]}, "B": {"available": True, "findings": [hit]},
                         "C": {"available": True, "findings": []}},
        }
        out = evtrace.scanner_changes(stages, [(CVE, GA)])
        t = {name: out[name]["targets"][0] for name in stages}
        self.assertEqual(t["missing"]["A"]["status"], "not_run")
        self.assertEqual(t["missing"]["B"]["status"], "not_run")
        self.assertIn("không so được", t["missing"]["A_to_B"])
        self.assertEqual(t["broken"]["C"]["status"], "run_error")
        self.assertIn("không so được", t["broken"]["B_to_C"])
        self.assertEqual(t["clean"]["C"]["status"], "target_absent")
        self.assertNotEqual(t["clean"]["B_to_C"], "bị lọc bởi VEX/config")
        self.assertEqual(t["filtered"]["B_to_C"], "bị lọc bởi VEX/config")
        self.assertNotIn("filtered_B_to_C", out["broken"]["summary"])

    def test_multi_scanner_marks_missing_binary_unavailable_and_keeps_failed_run(self):
        sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
        with tempfile.TemporaryDirectory() as td:
            res = assessment.scan_sbom_multi_scanner(Path(td), sbom, selected_scanners=["osv", "trivy", "grype"])
        for name in ("osv", "trivy", "grype"):
            self.assertFalse(res[name]["available"])
            self.assertNotIn("findings", res[name])

        run = {"command": ["trivy", "sbom"], "exit_code": 2, "stderr_tail": "boom"}
        with patch("studio.assessment.TrivyAdapter.available", return_value=True), \
             patch("studio.assessment.TrivyAdapter.scan_sbom", side_effect=_scan_error("trivy exit 2", run)):
            with tempfile.TemporaryDirectory() as td:
                res = assessment.scan_sbom_multi_scanner(Path(td), sbom, selected_scanners=["trivy"])
        self.assertTrue(res["trivy"]["available"])
        self.assertIn("exit 2", res["trivy"]["error"])
        self.assertEqual(res["trivy"]["run"], run)
        self.assertEqual(evtrace.scanner_changes({"trivy": {"A": res["trivy"], "B": res["trivy"], "C": res["trivy"]}},
                                                 [(CVE, GA)])["trivy"]["targets"][0]["A"]["status"], "run_error")


if __name__ == "__main__":
    unittest.main()
