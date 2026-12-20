"""Evaluation metrics: Strict Zero-Oracle E2E, Full-SBOM Spurious Rate, Risk-Coverage, and Paired Intersection.

Provides:
  1. Standard selective classification metrics (TP, FP, FN, TN, In-triage, Precision, Recall, F1, Wilson 95% CI).
  2. Strict Zero-Oracle E2E metrics (`strict_e2e_metrics`): treats missing target components in the SBOM
     as SILENT FALSE NEGATIVES (when actual=True) rather than hiding them as `in_triage`, matching real-world
     downstream scanner behavior, alongside Full-SBOM spurious component & spurious CVE accounting.
  3. Selective-prediction Risk-Coverage curve & AURC + Matched-Coverage + Paired-Intersection comparisons.
  4. Advisory-Equivalence summary metrics.
"""

from __future__ import annotations

import math
from typing import Any

from .bytecode import binom_sf


def wilson_ci(successes: int, total: int, z: float = 1.959964) -> tuple[float, float]:
    """Return 95% Wilson score confidence interval (lower, upper)."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + z * z / total
    center = (p + z * z / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def rule_of_three_upper(total: int) -> float:
    """Upper 95% confidence bound when 0 errors are observed in `total` trials."""
    if total <= 0:
        return 1.0
    return round(min(1.0, 3.0 / total), 4)


def classification_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute selective classification metrics from normalized (JAR, CVE) prediction records."""
    tp = fp = fn = tn = abstain = 0
    abstain_pos = abstain_neg = 0
    for r in rows:
        actual = bool(r["actual"])
        dec = r["decision"]
        if dec == "in_triage":
            abstain += 1
            if actual:
                abstain_pos += 1
            else:
                abstain_neg += 1
        elif dec == "affected":
            if actual:
                tp += 1
            else:
                fp += 1
        else:  # clear / not_affected
            if actual:
                fn += 1
            else:
                tn += 1

    total = len(rows)
    decided = tp + fp + fn + tn
    pos_total = tp + fn + abstain_pos
    precision = tp / (tp + fp) if (tp + fp) else None
    recall_all = tp / pos_total if pos_total else None
    recall_decided = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall_all / (precision + recall_all)) if (precision and recall_all) else (0.0 if precision == 0 or recall_all == 0 else None)
    selective_risk = (fp + fn) / decided if decided else None
    coverage = decided / total if total else 0.0

    return {
        "total": total,
        "decided": decided,
        "coverage": round(coverage, 4),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "in_triage": abstain,
        "in_triage_pos": abstain_pos,
        "in_triage_neg": abstain_neg,
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall_all, 4) if recall_all is not None else None,
        "recall_decided": round(recall_decided, 4) if recall_decided is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
        "selective_risk": round(selective_risk, 4) if selective_risk is not None else None,
        "recall_wilson_95": list(wilson_ci(tp, pos_total)) if pos_total else [0.0, 0.0],
        "fn_upper_95_if_zero": rule_of_three_upper(pos_total) if fn == 0 and pos_total else None,
    }


def strict_e2e_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Zero-Oracle End-to-End metrics reflecting real downstream scanner output.

    Unlike selective-oracle scoring, if a component is absent from the SBOM (`silent_miss=True`),
    a real scanner produces NO alert (silent clear -> FN if actual=True, TN if actual=False).
    Only EXPLICIT VEX `in_triage` entries (where the tool actually warns the user to review)
    remain abstained.
    """
    tp = fp = fn = tn = explicit_triage = silent_fn = 0
    explicit_triage_pos = 0
    spurious_comps_total = 0
    spurious_comp_queries = 0
    control_any_alert_queries = 0

    for r in rows:
        actual = bool(r["actual"])
        dec = r["decision"]
        is_silent = bool(r.get("silent_miss")) or (
            dec == "in_triage" and "absent from SBOM" in str(r.get("detail", ""))
        )
        sp_c = int(r.get("spurious_components", 0) or 0)
        if sp_c > 0:
            spurious_comps_total += sp_c
            spurious_comp_queries += 1
        if r.get("state_label") in ("control", "absent") and int(r.get("total_scanner_alerts", 0) or 0) > 0:
            control_any_alert_queries += 1

        if dec == "affected":
            if actual:
                tp += 1
            else:
                fp += 1
        elif dec == "in_triage" and not is_silent:
            explicit_triage += 1
            if actual:
                explicit_triage_pos += 1
        else:
            # Either explicit clear OR silent miss (scanner outputted 0 alerts)
            if actual:
                fn += 1
                if is_silent:
                    silent_fn += 1
            else:
                tn += 1

    total = len(rows)
    decided = tp + fp + fn + tn
    pos_total = tp + fn + explicit_triage_pos
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / pos_total if pos_total else None
    f1 = (2 * precision * recall / (precision + recall)) if (precision and recall) else (0.0 if precision == 0 or recall == 0 else None)
    error_rate = (fp + fn) / decided if decided else None

    return {
        "total": total,
        "decided": decided,
        "coverage": round(decided / total, 4) if total else 0.0,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "silent_fn": silent_fn,
        "tn": tn,
        "explicit_in_triage": explicit_triage,
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
        "error_rate": round(error_rate, 4) if error_rate is not None else None,
        "recall_wilson_95": list(wilson_ci(tp, pos_total)) if pos_total else [0.0, 0.0],
        "spurious_components_total": spurious_comps_total,
        "spurious_component_queries": spurious_comp_queries,
        "control_any_alert_queries": control_any_alert_queries,
    }


def risk_coverage_curve(
    rows: list[dict[str, Any]],
    *,
    fn_weight: float = 1.0,
    treat_silent_miss_as_clear: bool = False,
) -> dict[str, Any]:
    """Compute Risk-Coverage curve & AURC (Area Under Risk-Coverage Curve).

    Sorts decided predictions by descending confidence, breaking ties conservatively
    via expected error within each confidence tier so comparisons are deterministic.
    """
    total = len(rows)
    if total == 0:
        return {"points": [], "aurc": 0.0, "max_coverage": 0.0, "weighted_aurc": 0.0}

    decided = []
    for r in rows:
        is_silent = bool(r.get("silent_miss")) or (
            r["decision"] == "in_triage" and "absent from SBOM" in str(r.get("detail", ""))
        )
        if r["decision"] != "in_triage":
            decided.append(r)
        elif treat_silent_miss_as_clear and is_silent:
            decided.append({**r, "decision": "clear", "confidence": float(r.get("confidence", 0.2))})

    if not decided:
        return {"points": [], "aurc": 0.0, "max_coverage": 0.0, "weighted_aurc": 0.0}

    tiers: dict[float, list[dict[str, Any]]] = {}
    for r in decided:
        c = round(float(r.get("confidence", 0.5)), 6)
        tiers.setdefault(c, []).append(r)

    points: list[dict[str, Any]] = []
    cum_decided = 0
    cum_err = 0.0
    cum_w_err = 0.0
    cum_fp = 0
    cum_fn = 0

    for conf in sorted(tiers.keys(), reverse=True):
        group = tiers[conf]
        g_fp = sum(1 for r in group if r["decision"] == "affected" and not r["actual"])
        g_fn = sum(1 for r in group if r["decision"] != "affected" and r["actual"])
        g_err = g_fp + g_fn
        g_w_err = g_fp + fn_weight * g_fn
        cum_decided += len(group)
        cum_fp += g_fp
        cum_fn += g_fn
        cum_err += g_err
        cum_w_err += g_w_err
        cov = cum_decided / total
        risk = cum_err / cum_decided
        w_risk = cum_w_err / cum_decided
        points.append(
            {
                "threshold": conf,
                "decided": cum_decided,
                "coverage": round(cov, 4),
                "risk": round(risk, 4),
                "weighted_risk": round(w_risk, 4),
                "fp": cum_fp,
                "fn": cum_fn,
            }
        )

    aurc = 0.0
    w_aurc = 0.0
    prev_cov = 0.0
    prev_risk = points[0]["risk"]
    prev_wr = points[0]["weighted_risk"]
    for pt in points:
        dc = pt["coverage"] - prev_cov
        aurc += 0.5 * (prev_risk + pt["risk"]) * dc
        w_aurc += 0.5 * (prev_wr + pt["weighted_risk"]) * dc
        prev_cov = pt["coverage"]
        prev_risk = pt["risk"]
        prev_wr = pt["weighted_risk"]

    max_cov = points[-1]["coverage"]
    return {
        "points": points,
        "max_coverage": max_cov,
        "final_risk": points[-1]["risk"],
        "aurc": round(aurc, 5),
        "normalized_aurc": round(aurc / max_cov, 5) if max_cov > 0 else 0.0,
        "weighted_aurc": round(w_aurc, 5),
        "confidence_scale": "ordinal_evidence_tier",
    }


def risk_at_coverage(rows: list[dict[str, Any]], target_decisions: int) -> dict[str, Any]:
    """Compute expected FP/FN/risk at an exact matched decision count `target_decisions`."""
    decided = [r for r in rows if r["decision"] != "in_triage"]
    n = min(target_decisions, len(decided))
    if n <= 0:
        return {"decisions": 0, "fp": 0.0, "fn": 0.0, "errors": 0.0, "risk": 0.0}

    tiers: dict[float, list[dict[str, Any]]] = {}
    for r in decided:
        tiers.setdefault(round(float(r.get("confidence", 0.5)), 6), []).append(r)

    taken = 0
    fp = fn = 0.0
    for conf in sorted(tiers.keys(), reverse=True):
        group = tiers[conf]
        need = n - taken
        if need <= 0:
            break
        frac = 1.0 if len(group) <= need else need / len(group)
        fp += frac * sum(1 for r in group if r["decision"] == "affected" and not r["actual"])
        fn += frac * sum(1 for r in group if r["decision"] != "affected" and r["actual"])
        taken += min(len(group), need)

    return {
        "decisions": taken,
        "fp": round(fp, 4),
        "fn": round(fn, 4),
        "errors": round(fp + fn, 4),
        "risk": round((fp + fn) / taken, 4) if taken else 0.0,
    }


def compare_at_matched_coverage(
    baseline_rows: list[dict[str, Any]],
    candidate_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Fair comparison between baseline and candidate at their shared minimum decision count."""
    b_dec = sum(1 for r in baseline_rows if r["decision"] != "in_triage")
    c_dec = sum(1 for r in candidate_rows if r["decision"] != "in_triage")
    matched_n = min(b_dec, c_dec)
    b_at = risk_at_coverage(baseline_rows, matched_n)
    c_at = risk_at_coverage(candidate_rows, matched_n)
    return {
        "matched_decisions": matched_n,
        "baseline_decisions": b_dec,
        "candidate_decisions": c_dec,
        "baseline": b_at,
        "candidate": c_at,
        "error_reduction": round(b_at["errors"] - c_at["errors"], 4),
        "risk_reduction": round(b_at["risk"] - c_at["risk"], 4),
    }


def paired_intersection_comparison(
    baseline_rows: list[dict[str, Any]],
    candidate_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compare baseline and candidate on the exact intersection of query_ids where BOTH decided."""
    b_by_id = {r.get("query_id", idx): r for idx, r in enumerate(baseline_rows)}
    c_by_id = {r.get("query_id", idx): r for idx, r in enumerate(candidate_rows)}
    shared_ids = [
        qid
        for qid in b_by_id
        if qid in c_by_id and b_by_id[qid]["decision"] != "in_triage" and c_by_id[qid]["decision"] != "in_triage"
    ]
    n = len(shared_ids)
    if n == 0:
        return {"shared_decisions": 0, "baseline_errors": 0, "candidate_errors": 0, "baseline_fp": 0, "baseline_fn": 0, "candidate_fp": 0, "candidate_fn": 0, "risk_reduction": 0.0}

    b_fp = sum(1 for q in shared_ids if b_by_id[q]["decision"] == "affected" and not b_by_id[q]["actual"])
    b_fn = sum(1 for q in shared_ids if b_by_id[q]["decision"] != "affected" and b_by_id[q]["actual"])
    c_fp = sum(1 for q in shared_ids if c_by_id[q]["decision"] == "affected" and not c_by_id[q]["actual"])
    c_fn = sum(1 for q in shared_ids if c_by_id[q]["decision"] != "affected" and c_by_id[q]["actual"])
    b_err = b_fp + b_fn
    c_err = c_fp + c_fn
    return {
        "shared_decisions": n,
        "baseline_fp": b_fp,
        "baseline_fn": b_fn,
        "baseline_errors": b_err,
        "baseline_risk": round(b_err / n, 4),
        "candidate_fp": c_fp,
        "candidate_fn": c_fn,
        "candidate_errors": c_err,
        "candidate_risk": round(c_err / n, 4),
        "error_reduction": b_err - c_err,
        "risk_reduction": round((b_err - c_err) / n, 4),
    }


def mcnemar_exact_test(
    baseline_rows: list[dict[str, Any]],
    candidate_rows: list[dict[str, Any]],
    *,
    treat_silent_miss_as_clear: bool = True,
) -> dict[str, Any]:
    """Exact two-sided McNemar binomial test on paired binary correctness across identical query IDs.

    Counts discordant pairs:
      - `b`: baseline WRONG & candidate RIGHT (candidate wins)
      - `c`: baseline RIGHT & candidate WRONG (baseline wins)
    Under H0 (`P(b) = P(c) = 0.5`), exact two-sided p-value is `min(1.0, 2 * P(X >= max(b, c) | b+c, 0.5))`.
    """
    b_by_id = {r.get("query_id", idx): r for idx, r in enumerate(baseline_rows)}
    c_by_id = {r.get("query_id", idx): r for idx, r in enumerate(candidate_rows)}

    def _is_correct(row: dict[str, Any]) -> bool | None:
        actual = bool(row["actual"])
        dec = row["decision"]
        is_silent = bool(row.get("silent_miss")) or (
            dec == "in_triage" and "absent from SBOM" in str(row.get("detail", ""))
        )
        if dec == "in_triage":
            if treat_silent_miss_as_clear and is_silent:
                return not actual  # Silent miss = scanner emitted 0 alerts -> clear
            return None  # Explicit abstention
        pred = dec == "affected"
        return pred == actual

    both_right = both_wrong = b_cand_wins = c_base_wins = abstained = 0
    for qid in b_by_id:
        if qid not in c_by_id:
            continue
        rb = _is_correct(b_by_id[qid])
        rc = _is_correct(c_by_id[qid])
        if rb is None or rc is None:
            abstained += 1
            continue
        if rb and rc:
            both_right += 1
        elif (not rb) and (not rc):
            both_wrong += 1
        elif (not rb) and rc:
            b_cand_wins += 1
        else:
            c_base_wins += 1

    disc = b_cand_wins + c_base_wins
    if disc == 0:
        p_val = 1.0
    else:
        k = max(b_cand_wins, c_base_wins)
        p_val = min(1.0, 2.0 * binom_sf(k, disc, 0.5))

    return {
        "paired_n": both_right + both_wrong + disc,
        "abstained_excluded": abstained,
        "both_right": both_right,
        "both_wrong": both_wrong,
        "candidate_wins_b": b_cand_wins,
        "baseline_wins_c": c_base_wins,
        "discordant": disc,
        "p_value_exact": round(p_val, 6) if p_val >= 1e-6 else float(f"{p_val:.3e}"),
        "significant_005": p_val < 0.05,
    }


def advisory_equivalence_summary(components: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize advisory-equivalence quality across recovered components."""
    total = len(components)
    if total == 0:
        return {"total": 0, "singleton": 0, "advisory_equivalent": 0, "advisory_ambiguous": 0, "unassessed": 0, "scan_ready_rate": 0.0, "avg_candidate_set": 0.0}
    counts = {"SINGLETON": 0, "ADVISORY_EQUIVALENT": 0, "ADVISORY_AMBIGUOUS": 0, "UNASSESSED": 0}
    sizes = []
    for c in components:
        eq = c.get("advisory_equivalence", "UNASSESSED")
        counts[eq] = counts.get(eq, 0) + 1
        sizes.append(len(c.get("candidate_versions", [])))
    scan_ready = counts["SINGLETON"] + counts["ADVISORY_EQUIVALENT"]
    return {
        "total": total,
        "singleton": counts["SINGLETON"],
        "advisory_equivalent": counts["ADVISORY_EQUIVALENT"],
        "advisory_ambiguous": counts["ADVISORY_AMBIGUOUS"],
        "unassessed": counts["UNASSESSED"],
        "scan_ready_rate": round(scan_ready / total, 4),
        "avg_candidate_set": round(sum(sizes) / total, 3),
    }
