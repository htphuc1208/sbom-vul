"""Unit tests for Risk-Coverage, AURC, Matched-Coverage, and Advisory-Equivalence metrics."""

from __future__ import annotations

import unittest

from sbom_recovery.metrics import (
    advisory_equivalence_summary,
    classification_metrics,
    compare_at_matched_coverage,
    risk_coverage_curve,
    wilson_ci,
)


class MetricsTests(unittest.TestCase):
    def test_risk_coverage_and_matched_coverage(self):
        baseline = [
            {"actual": True, "decision": "affected", "confidence": 0.9},
            {"actual": False, "decision": "affected", "confidence": 0.9},  # FP
            {"actual": True, "decision": "affected", "confidence": 0.8},
            {"actual": False, "decision": "clear", "confidence": 0.8},
            {"actual": False, "decision": "in_triage", "confidence": 0.2},
        ]
        candidate = [
            {"actual": True, "decision": "affected", "confidence": 0.95},
            {"actual": False, "decision": "clear", "confidence": 0.95},    # Fixed FP
            {"actual": True, "decision": "affected", "confidence": 0.90},
            {"actual": False, "decision": "clear", "confidence": 0.85},
            {"actual": False, "decision": "in_triage", "confidence": 0.2},
        ]
        b_rc = risk_coverage_curve(baseline)
        c_rc = risk_coverage_curve(candidate)
        self.assertGreater(b_rc["aurc"], c_rc["aurc"])
        self.assertEqual(c_rc["aurc"], 0.0)

        mc = compare_at_matched_coverage(baseline, candidate)
        self.assertEqual(mc["matched_decisions"], 4)
        self.assertEqual(mc["error_reduction"], 1.0)
        self.assertEqual(mc["risk_reduction"], 0.25)

    def test_classification_and_wilson(self):
        rows = [
            {"actual": True, "decision": "affected", "confidence": 0.9},
            {"actual": True, "decision": "affected", "confidence": 0.9},
            {"actual": False, "decision": "clear", "confidence": 0.9},
            {"actual": False, "decision": "in_triage", "confidence": 0.2},
        ]
        m = classification_metrics(rows)
        self.assertEqual((m["tp"], m["fp"], m["fn"], m["tn"], m["in_triage"]), (2, 0, 0, 1, 1))
        self.assertEqual(m["precision"], 1.0)
        self.assertEqual(m["recall"], 1.0)
        self.assertEqual(m["coverage"], 0.75)
        lo, hi = wilson_ci(11, 11)
        self.assertAlmostEqual(lo, 0.7412, places=3)
        self.assertEqual(hi, 1.0)

    def test_advisory_equivalence_summary(self):
        comps = [
            {"advisory_equivalence": "SINGLETON", "candidate_versions": ["1.0"]},
            {"advisory_equivalence": "ADVISORY_EQUIVALENT", "candidate_versions": ["1.0", "1.1"]},
            {"advisory_equivalence": "ADVISORY_AMBIGUOUS", "candidate_versions": ["1.1", "1.2"]},
        ]
        s = advisory_equivalence_summary(comps)
        self.assertAlmostEqual(s["scan_ready_rate"], 2 / 3, places=3)
        self.assertAlmostEqual(s["avg_candidate_set"], 5 / 3, places=2)


if __name__ == "__main__":
    unittest.main()
