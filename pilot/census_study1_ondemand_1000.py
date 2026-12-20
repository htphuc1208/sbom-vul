#!/usr/bin/env python3
"""Study 1: 1,000-CVE Strictly Unseen OSV Maven On-Demand Census (v5.1 Frozen).

Samples 1,000 strictly unseen Maven advisories (disjoint from Dev 120 `ondemand_scale.csv` AND
Blind-C 120 `blind_v5_ondemand.csv`) stratified across ALL 6,107 fixed-version Maven advisories
in local OSV `all.zip` (NOT pre-filtered to GitHub-commit-only!), measuring:
  1. True End-to-End Resolution Funnel across the real OSV Maven ecosystem
  2. Multi-Channel Commit Discovery Lift (`osv_direct` vs `osv_gitbox` vs `ghsa_api` vs `nvd_api`)
  3. Temporal stratification (`<=2021`, `2022`, `2023`, `2024`, `2025-2026`)
  4. Generalization Accuracy on UNSEEN adjacent older vulnerable & newer fixed Maven releases + Wilson 95% CIs

Outputs:
  - pilot/results/census_s1_ondemand_1000.json
  - pilot/results/census_s1_ondemand_1000.csv
"""
from __future__ import annotations

import argparse
import collections
import csv
import json
import random
import statistics
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sbom_recovery.method_evidence import BytecodeMethodEvidenceProvider  # noqa: E402
from sbom_recovery.metrics import wilson_ci  # noqa: E402
from sbom_recovery.ondemand import (  # noqa: E402
    OSVCatalog,
    OnDemandMethodVerifier,
    _download_maven_jar,
    _fetch_maven_versions,
)

RUNTIME = ROOT / ".studio-data" / "runtime"
RESULTS = ROOT / "pilot" / "results"
WORK = ROOT / "pilot" / "work" / "census_s1"
OSV_ZIP = RUNTIME / "osv" / "osv-scalibr" / "Maven" / "all.zip"


def verify_v51_freeze() -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "pilot" / "freeze_v5.py"), "--tag", "v5.1", "--verify"],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"v5.1 freeze verification failed:\n{proc.stdout}\n{proc.stderr}")
    return json.loads((RESULTS / "v5.1_freeze_manifest.json").read_text(encoding="utf-8"))


def _pub_bucket(pub: str) -> str:
    yr = pub[:4] if len(pub) >= 4 and pub[:4].isdigit() else "unknown"
    if yr == "unknown":
        return "unknown"
    y = int(yr)
    if y <= 2021:
        return "<=2021"
    if y in (2022, 2023, 2024):
        return str(y)
    return "2025-2026"


def _load_exclusions() -> tuple[set[str], set[str]]:
    ex_osv: set[str] = set()
    ex_cve: set[str] = set()
    for fname in ("ondemand_scale.csv", "blind_v5_ondemand.csv"):
        p = RESULTS / fname
        if p.is_file():
            with p.open(encoding="utf-8") as fp:
                for row in csv.DictReader(fp):
                    if row.get("osv_id"):
                        ex_osv.add(row["osv_id"])
                    if row.get("cve"):
                        ex_cve.add(row["cve"])
    return ex_osv, ex_cve


def _evaluate_one(item: dict[str, Any], cache_dir: Path) -> dict[str, Any]:
    ga = item["ga"]
    cve = item["cve"]
    osv_id = item["osv_id"]
    has_direct_commit = bool(item.get("commits"))
    pub_bucket = _pub_bucket(item.get("published", ""))
    verifier = OnDemandMethodVerifier(cache_dir=cache_dir, osv_zip=OSV_ZIP, seed_forms_path=None, online=True)

    t0 = time.perf_counter()
    res = verifier.resolve_form(ga, osv_id, use_cache=True)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    rec: dict[str, Any] = {
        "osv_id": osv_id,
        "cve": cve,
        "ga": ga,
        "pub_bucket": pub_bucket,
        "had_direct_osv_commit": has_direct_commit,
        "commit_channel": res.commit_channel or "",
        "status": res.status,
        "touched_methods": res.touched_methods_count,
        "branch_count": len(res.source_branches),
        "vuln_versions": ";".join(res.vuln_versions),
        "fixed_versions": ";".join(res.fixed_versions),
        "sig_count": len(res.form.norm_forms) if res.form else 0,
        "boundary_vuln_ok": "",
        "boundary_fixed_ok": "",
        "unseen_vuln_ver": "",
        "unseen_vuln_state": "",
        "unseen_fixed_ver": "",
        "unseen_fixed_state": "",
        "elapsed_ms": elapsed_ms,
        "detail": res.detail,
    }

    if res.form is not None:
        prov = BytecodeMethodEvidenceProvider({ga: [res.form]})
        if res.vuln_versions:
            vj = _download_maven_jar(ga, res.vuln_versions[0], cache_dir, online=False)
            if vj and vj.is_file():
                ev_v = prov.evaluate_form(vj, res.form, declared_affected=True, allow_class_absence_clear=False)
                rec["boundary_vuln_ok"] = str(ev_v.state == "affected")
        if res.fixed_versions:
            fj = _download_maven_jar(ga, res.fixed_versions[0], cache_dir, online=False)
            if fj and fj.is_file():
                ev_f = prov.evaluate_form(fj, res.form, declared_affected=True, allow_class_absence_clear=False)
                rec["boundary_fixed_ok"] = str(ev_f.state in ("resolved_with_pedigree", "not_affected"))

        all_meta = _fetch_maven_versions(ga, cache_dir, online=False)
        aff_set = set(item.get("affected_versions") or [])
        used_v = set(res.vuln_versions)
        used_f = set(res.fixed_versions)
        if all_meta and res.vuln_versions and res.vuln_versions[0] in all_meta:
            v_idx = all_meta.index(res.vuln_versions[0])
            for j in range(v_idx - 1, max(-1, v_idx - 5), -1):
                cand = all_meta[j]
                if cand not in used_v and (not aff_set or cand in aff_set):
                    uj = _download_maven_jar(ga, cand, cache_dir, online=True, timeout=20)
                    if uj and uj.is_file():
                        ev_uv = prov.evaluate_form(uj, res.form, declared_affected=True, allow_class_absence_clear=False)
                        rec["unseen_vuln_ver"] = cand
                        rec["unseen_vuln_state"] = ev_uv.state
                        break
        if all_meta and res.fixed_versions and res.fixed_versions[0] in all_meta:
            f_idx = all_meta.index(res.fixed_versions[0])
            for j in range(f_idx + 1, min(len(all_meta), f_idx + 5)):
                cand = all_meta[j]
                if cand not in used_f and cand not in aff_set:
                    uj = _download_maven_jar(ga, cand, cache_dir, online=True, timeout=20)
                    if uj and uj.is_file():
                        ev_uf = prov.evaluate_form(uj, res.form, declared_affected=True, allow_class_absence_clear=False)
                        rec["unseen_fixed_ver"] = cand
                        rec["unseen_fixed_state"] = ev_uf.state
                        break
    return rec


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=20261210)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    t_start = time.perf_counter()
    freeze = verify_v51_freeze()
    WORK.mkdir(parents=True, exist_ok=True)
    cache_dir = WORK / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    ckpt = WORK / "results.jsonl"

    ex_osv, ex_cve = _load_exclusions()
    cat = OSVCatalog(OSV_ZIP, online=False)
    all_fixed = cat.list_all_maven_fixed_advisories(limit=0)
    unseen_pool = [
        it for it in all_fixed
        if it["osv_id"] not in ex_osv and it["cve"] not in ex_cve
    ]

    # Stratified sampling across publication buckets preserving natural commit/no-commit proportions (max 3 per GA)
    rng = random.Random(args.seed)
    by_bucket: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for it in unseen_pool:
        by_bucket[_pub_bucket(it.get("published", ""))].append(it)

    sampled: list[dict[str, Any]] = []
    ga_counts: collections.Counter[str] = collections.Counter()
    total_pool = len(unseen_pool)
    for bkt in sorted(by_bucket.keys()):
        items = list(by_bucket[bkt])
        rng.shuffle(items)
        quota = max(1, round(args.sample * (len(items) / total_pool)))
        taken = 0
        for it in items:
            if taken >= quota:
                break
            if ga_counts[it["ga"]] >= 3:
                continue
            ga_counts[it["ga"]] += 1
            sampled.append(it)
            taken += 1
    # Top up or trim to exact args.sample
    if len(sampled) < args.sample:
        chosen_ids = {it["osv_id"] for it in sampled}
        rem = [it for it in unseen_pool if it["osv_id"] not in chosen_ids]
        rng.shuffle(rem)
        for it in rem:
            if len(sampled) >= args.sample:
                break
            if ga_counts[it["ga"]] < 3:
                ga_counts[it["ga"]] += 1
                sampled.append(it)
    sampled = sampled[: args.sample]

    done: dict[str, dict[str, Any]] = {}
    if ckpt.is_file():
        for line in ckpt.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    r = json.loads(line)
                    done[r["osv_id"]] = r
                except Exception:
                    pass

    todo = [it for it in sampled if it["osv_id"] not in done]
    print(
        f"[study1] pool={len(all_fixed)} fixed-ver Maven OSV ({len(unseen_pool)} unseen), "
        f"sampled={len(sampled)} ({len({x['ga'] for x in sampled})} GAs), "
        f"resumed={len(done)}, todo={len(todo)}",
        flush=True,
    )

    completed = len(done)
    with ckpt.open("a", encoding="utf-8") as fp, ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(_evaluate_one, it, cache_dir): it for it in todo}
        for fut in as_completed(futs):
            it = futs[fut]
            try:
                rec = fut.result()
            except Exception as err:
                rec = {
                    "osv_id": it["osv_id"], "cve": it["cve"], "ga": it["ga"],
                    "pub_bucket": _pub_bucket(it.get("published", "")),
                    "had_direct_osv_commit": bool(it.get("commits")),
                    "commit_channel": "", "status": "error", "touched_methods": 0,
                    "branch_count": 0, "vuln_versions": "", "fixed_versions": "",
                    "sig_count": 0, "boundary_vuln_ok": "", "boundary_fixed_ok": "",
                    "unseen_vuln_ver": "", "unseen_vuln_state": "", "unseen_fixed_ver": "",
                    "unseen_fixed_state": "", "elapsed_ms": 0.0, "detail": str(err)[:200],
                }
            done[rec["osv_id"]] = rec
            fp.write(json.dumps(rec) + "\n")
            fp.flush()
            completed += 1
            if completed % 50 == 0 or completed == len(sampled):
                n_res = sum(1 for r in done.values() if r["status"] in ("resolved", "cached") and r["sig_count"] > 0)
                print(
                    f"  [study1] {completed}/{len(sampled)} done | resolved={n_res} | "
                    f"elapsed={time.perf_counter() - t_start:.1f}s",
                    flush=True,
                )

    rows = [done[it["osv_id"]] for it in sampled if it["osv_id"] in done]
    csv_path = RESULTS / "census_s1_ondemand_1000.csv"
    if rows:
        with csv_path.open("w", newline="", encoding="utf-8") as fp:
            w = csv.DictWriter(fp, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    # Aggregate statistics
    n = len(rows)
    status_counts = collections.Counter(r["status"] for r in rows)
    resolved_rows = [r for r in rows if r["status"] in ("resolved", "cached") and r["sig_count"] > 0]
    with_commit_rows = [r for r in rows if r["status"] != "no_fix_commit"]
    direct_commit_rows = [r for r in rows if r["had_direct_osv_commit"]]
    channel_counts = collections.Counter(r["commit_channel"] or "none" for r in rows)
    channel_resolved = collections.Counter(r["commit_channel"] or "none" for r in resolved_rows)

    # Unseen adjacent releases accuracy
    uv_tested = [r for r in resolved_rows if r["unseen_vuln_ver"]]
    uv_tp = sum(1 for r in uv_tested if r["unseen_vuln_state"] == "affected")
    uv_fn = sum(1 for r in uv_tested if r["unseen_vuln_state"] in ("not_affected", "resolved_with_pedigree"))
    uv_abs = sum(1 for r in uv_tested if r["unseen_vuln_state"] == "in_triage")

    uf_tested = [r for r in resolved_rows if r["unseen_fixed_ver"]]
    uf_tn = sum(1 for r in uf_tested if r["unseen_fixed_state"] in ("not_affected", "resolved_with_pedigree"))
    uf_fp = sum(1 for r in uf_tested if r["unseen_fixed_state"] == "affected")
    uf_abs = sum(1 for r in uf_tested if r["unseen_fixed_state"] == "in_triage")

    dec_prec_den = uv_tp + uf_fp
    dec_rec_den = uv_tp + uv_fn
    dec_prec = uv_tp / dec_prec_den if dec_prec_den else 0.0
    dec_rec = uv_tp / dec_rec_den if dec_rec_den else 0.0
    dec_f1 = (2 * dec_prec * dec_rec / (dec_prec + dec_rec)) if (dec_prec + dec_rec) else 0.0
    all_tested = len(uv_tested) + len(uf_tested)
    all_decided = uv_tp + uv_fn + uf_tn + uf_fp
    all_correct = uv_tp + uf_tn

    by_year: dict[str, Any] = {}
    for bkt in ("<=2021", "2022", "2023", "2024", "2025-2026"):
        sub = [r for r in rows if r["pub_bucket"] == bkt]
        sub_c = [r for r in sub if r["status"] != "no_fix_commit"]
        sub_r = [r for r in sub if r["status"] in ("resolved", "cached") and r["sig_count"] > 0]
        by_year[bkt] = {
            "total": len(sub),
            "with_commit": len(sub_c),
            "resolved": len(sub_r),
            "e2e_rate": round(len(sub_r) / max(1, len(sub)), 4),
            "cond_commit_rate": round(len(sub_r) / max(1, len(sub_c)), 4),
        }

    latencies = sorted(r["elapsed_ms"] for r in rows if r["elapsed_ms"] > 0)
    summary = {
        "v51_freeze_bundle": freeze["core_sha256_bundle"],
        "v51_frozen_utc": freeze["frozen_utc"],
        "osv_maven_total_fixed_advisories": len(all_fixed),
        "osv_maven_unseen_pool": len(unseen_pool),
        "excluded_dev_plus_blind_c": len(ex_osv),
        "sample_size": n,
        "distinct_gas": len({r["ga"] for r in rows}),
        "seed": args.seed,
        "status_counts": dict(status_counts),
        "commit_channels_all": dict(channel_counts),
        "commit_channels_resolved": dict(channel_resolved),
        "funnel": {
            "total_sampled": n,
            "direct_osv_commit": len(direct_commit_rows),
            "any_channel_commit": len(with_commit_rows),
            "extra_channel_commits_gained": len(with_commit_rows) - len(direct_commit_rows),
            "resolved_total": len(resolved_rows),
            "e2e_resolution_rate": round(len(resolved_rows) / max(1, n), 4),
            "e2e_resolution_wilson_95": [round(x, 4) for x in wilson_ci(len(resolved_rows), n)],
            "conditional_resolution_given_commit": round(len(resolved_rows) / max(1, len(with_commit_rows)), 4),
            "conditional_resolution_wilson_95": [round(x, 4) for x in wilson_ci(len(resolved_rows), len(with_commit_rows))],
        },
        "boundary_sanity": {
            "vuln_ok": sum(1 for r in resolved_rows if r["boundary_vuln_ok"] == "True"),
            "fixed_ok": sum(1 for r in resolved_rows if r["boundary_fixed_ok"] == "True"),
            "total": len(resolved_rows),
        },
        "unseen_adjacent_releases": {
            "unseen_vuln_tested": len(uv_tested),
            "unseen_vuln_tp": uv_tp,
            "unseen_vuln_fn": uv_fn,
            "unseen_vuln_in_triage": uv_abs,
            "unseen_fixed_tested": len(uf_tested),
            "unseen_fixed_tn": uf_tn,
            "unseen_fixed_fp": uf_fp,
            "unseen_fixed_in_triage": uf_abs,
            "total_unseen_jars_tested": all_tested,
            "decided_coverage": round(all_decided / max(1, all_tested), 4),
            "decided_accuracy": round(all_correct / max(1, all_decided), 4),
            "decided_accuracy_wilson_95": [round(x, 4) for x in wilson_ci(all_correct, all_decided)],
            "precision_decided": round(dec_prec, 4),
            "precision_decided_wilson_95": [round(x, 4) for x in wilson_ci(uv_tp, dec_prec_den)],
            "recall_decided": round(dec_rec, 4),
            "recall_decided_wilson_95": [round(x, 4) for x in wilson_ci(uv_tp, dec_rec_den)],
            "f1_decided": round(dec_f1, 4),
            "recall_overall": round(uv_tp / max(1, len(uv_tested)), 4),
        },
        "by_publication_year": by_year,
        "latency_ms": {
            "median": round(statistics.median(latencies), 1) if latencies else 0.0,
            "p90": round(latencies[min(len(latencies) - 1, int(0.90 * len(latencies)))], 1) if latencies else 0.0,
            "p95": round(latencies[min(len(latencies) - 1, int(0.95 * len(latencies)))], 1) if latencies else 0.0,
            "mean": round(statistics.mean(latencies), 1) if latencies else 0.0,
        },
        "total_wall_sec": round(time.perf_counter() - t_start, 2),
    }

    out_json = RESULTS / "census_s1_ondemand_1000.json"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"[ok] Study 1 complete -> {out_json}", flush=True)
    print(json.dumps(summary["funnel"], indent=2), flush=True)
    print(json.dumps(summary["unseen_adjacent_releases"], indent=2), flush=True)


if __name__ == "__main__":
    main()
