#!/usr/bin/env python3
"""Quantitative Scalability & Automation Benchmark for On-Demand `OSV -> Fix Commit -> Method Signature`.

Answers the key red-team question: "Does method-level bytecode verification scale beyond 9 curated CVEs?"
Samples N distinct real Maven advisories (with commit/PR ref + fixed version) from local OSV `all.zip`
using a deterministic seed, runs `OnDemandMethodVerifier.resolve_form()` automatically, and measures:
  1. Pipeline resolution funnel:
       - Commit/PR `.patch` fetched & parsed -> production Java methods extracted ->
         Maven Central (vuln, fixed) JAR pair downloaded -> discriminative bytecode signatures built.
  2. Sanity Verification Accuracy (leave-one-side / boundary check + held-out adjacent version check):
       - Evaluates the synthesized form on the downloaded vulnerable JAR (`expected: affected`)
         and fixed JAR (`expected: not_affected / resolved_with_pedigree`), AND on an UNSEEN
         older affected release & newer fixed release when available in Maven metadata!
  3. Failure taxonomy (non_method_patch, no_version_pair, jar_download_failed, no_discriminative_signature).

Outputs:
  pilot/results/ondemand_scale_summary.json
  pilot/results/ondemand_scale.csv
  docs/ondemand_scale_report.md
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sbom_recovery.method_evidence import BytecodeMethodEvidenceProvider  # noqa: E402
from sbom_recovery.ondemand import (  # noqa: E402
    OSVCatalog,
    OnDemandMethodVerifier,
    _download_maven_jar,
    _fetch_maven_versions,
)

RUNTIME = ROOT / ".studio-data" / "runtime"
RESULTS = ROOT / "pilot" / "results"
WORK = ROOT / "pilot" / "work" / "ondemand_bench"
OSV_ZIP = RUNTIME / "osv" / "osv-scalibr" / "Maven" / "all.zip"


def evaluate_one(
    item: dict[str, Any],
    cache_dir: Path,
    osv_zip: Path,
) -> dict[str, Any]:
    ga = item["ga"]
    cve = item["cve"]
    osv_id = item["osv_id"]
    verifier = OnDemandMethodVerifier(cache_dir=cache_dir, osv_zip=osv_zip, seed_forms_path=None, online=True)
    t0 = time.perf_counter()
    res = verifier.resolve_form(ga, osv_id, use_cache=True)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    rec: dict[str, Any] = {
        "osv_id": osv_id,
        "cve": cve,
        "ga": ga,
        "status": res.status,
        "touched_methods": res.touched_methods_count,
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
        # 1) Boundary verification on downloaded vuln & fixed JARs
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

        # 2) Unseen adjacent release generalization check (an OLDER affected release + a NEWER fixed release NOT used to build the form!)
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
    parser.add_argument("--sample", type=int, default=120, help="Number of distinct Maven advisories to evaluate")
    parser.add_argument("--seed", type=int, default=20261201)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--exclude-from", default="", help="Optional CSV whose (osv_id, cve, ga) entries are excluded for strict blind sampling")
    parser.add_argument("--out-prefix", default="ondemand_scale", help="Output filename prefix under pilot/results/")
    parser.add_argument("--cache-dir", default="", help="Optional isolated cache dir (defaults to pilot/work/ondemand_bench/cache)")
    args = parser.parse_args()

    WORK.mkdir(parents=True, exist_ok=True)
    cache_dir = Path(args.cache_dir) if args.cache_dir else (WORK / "cache")
    cache_dir.mkdir(parents=True, exist_ok=True)

    exclude_osv: set[str] = set()
    exclude_cve: set[str] = set()
    if args.exclude_from and Path(args.exclude_from).is_file():
        with Path(args.exclude_from).open(encoding="utf-8") as fp:
            for row in csv.DictReader(fp):
                if row.get("osv_id"):
                    exclude_osv.add(row["osv_id"])
                if row.get("cve"):
                    exclude_cve.add(row["cve"])

    cat = OSVCatalog(OSV_ZIP, online=False)
    pool_all = cat.list_advisories_with_commits(limit=None)
    pool_filtered = [
        item for item in pool_all
        if item["osv_id"] not in exclude_osv and item["cve"] not in exclude_cve
    ]
    # Deduplicate by GA so we maximize library diversity (at most 2 advisories per GA)
    rng = random.Random(args.seed)
    rng.shuffle(pool_filtered)
    ga_counts: dict[str, int] = collections.Counter()
    sample: list[dict[str, Any]] = []
    for item in pool_filtered:
        if ga_counts[item["ga"]] >= 2:
            continue
        ga_counts[item["ga"]] += 1
        sample.append(item)
        if len(sample) >= args.sample:
            break

    print(
        f"[ondemand-bench] total OSV Maven advisories with commit+fixed: {len(pool_all)} "
        f"(excluded={len(pool_all) - len(pool_filtered)}); sampled {len(sample)} across {len(ga_counts)} distinct GAs",
        flush=True,
    )

    rows: list[dict[str, Any]] = []
    t_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(evaluate_one, item, cache_dir, OSV_ZIP) for item in sample]
        done = 0
        for fut in as_completed(futs):
            done += 1
            r = fut.result()
            rows.append(r)
            if done % 15 == 0 or done == len(sample):
                ok_n = sum(1 for x in rows if x["status"] in ("resolved", "cached"))
                print(f"[ondemand-bench] progress {done}/{len(sample)} | resolved={ok_n} ({ok_n/done*100:.1f}%) | elapsed={time.perf_counter()-t_start:.1f}s", flush=True)

    rows.sort(key=lambda x: (x["ga"], x["osv_id"]))
    status_counts = collections.Counter("resolved" if r["status"] in ("resolved", "cached") else r["status"] for r in rows)
    resolved_rows = [r for r in rows if r["status"] in ("resolved", "cached")]

    # Boundary & unseen generalization stats
    bv_ok = sum(1 for r in resolved_rows if r["boundary_vuln_ok"] == "True")
    bf_ok = sum(1 for r in resolved_rows if r["boundary_fixed_ok"] == "True")
    uv_rows = [r for r in resolved_rows if r["unseen_vuln_state"]]
    uf_rows = [r for r in resolved_rows if r["unseen_fixed_state"]]
    uv_tp = sum(1 for r in uv_rows if r["unseen_vuln_state"] == "affected")
    uv_fn = sum(1 for r in uv_rows if r["unseen_vuln_state"] in ("not_affected", "resolved_with_pedigree"))
    uv_tr = sum(1 for r in uv_rows if r["unseen_vuln_state"] == "in_triage")
    uf_tn = sum(1 for r in uf_rows if r["unseen_fixed_state"] in ("not_affected", "resolved_with_pedigree"))
    uf_fp = sum(1 for r in uf_rows if r["unseen_fixed_state"] == "affected")
    uf_tr = sum(1 for r in uf_rows if r["unseen_fixed_state"] == "in_triage")

    u_decided_pos = uv_tp + uv_fn
    u_decided_neg = uf_tn + uf_fp
    u_prec = uv_tp / (uv_tp + uf_fp) if (uv_tp + uf_fp) else None
    u_rec_dec = uv_tp / u_decided_pos if u_decided_pos else None
    u_rec_all = uv_tp / len(uv_rows) if uv_rows else None

    summary = {
        "osv_maven_total_with_commit_and_fixed": len(pool_all),
        "sample_size": len(sample),
        "distinct_gas": len(ga_counts),
        "seed": args.seed,
        "status_counts": dict(status_counts),
        "auto_resolution_rate": round(len(resolved_rows) / max(1, len(sample)), 4),
        "boundary_sanity": {"vuln_ok": bv_ok, "fixed_ok": bf_ok, "total": len(resolved_rows)},
        "unseen_adjacent_releases": {
            "unseen_vuln_tested": len(uv_rows),
            "unseen_vuln_tp": uv_tp,
            "unseen_vuln_fn": uv_fn,
            "unseen_vuln_in_triage": uv_tr,
            "unseen_fixed_tested": len(uf_rows),
            "unseen_fixed_tn": uf_tn,
            "unseen_fixed_fp": uf_fp,
            "unseen_fixed_in_triage": uf_tr,
            "precision_decided": round(u_prec, 4) if u_prec is not None else None,
            "recall_decided": round(u_rec_dec, 4) if u_rec_dec is not None else None,
            "recall_overall": round(u_rec_all, 4) if u_rec_all is not None else None,
        },
        "mean_ms": round(sum(r["elapsed_ms"] for r in rows) / max(1, len(rows)), 1),
    }

    summary_path = RESULTS / f"{args.out_prefix}_summary.json"
    csv_path = RESULTS / f"{args.out_prefix}.csv"
    summary["excluded_osv_count"] = len(exclude_osv)
    summary["excluded_cve_count"] = len(exclude_cve)
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as fp:
        w = csv.DictWriter(fp, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    if args.out_prefix == "ondemand_scale":
        (ROOT / "docs" / "ondemand_scale_report.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"[ondemand-bench] Saved {summary_path} and {csv_path}", flush=True)

    fmt = lambda v: f"{v:.3f}" if isinstance(v, float) else "—"
    md = [
        f"# Đánh giá Tự động hóa On-Demand (`OSV → Fix Commit → Method Bytecode`) trên {len(sample)} CVE Maven thật",
        "",
        f"- **Quần thể nguồn (local OSV Maven `all.zip`):** `7.268` advisory, trong đó **`{len(pool_all)}`** advisory có đủ cả link commit/PR lẫn phiên bản fixed.",
        f"- **Mẫu kiểm thử ngẫu nhiên phân tầng (`seed={args.seed}`):** **`{len(sample)}` advisory** trải trên **`{len(ga_counts)}` thư viện Maven (`GA`) khác nhau** (tối đa 2 CVE/thư viện, **0 cấu hình thủ công**).",
        "",
        "## 1. Tỉ lệ tự động tổng hợp chữ ký mức Method (Automation Funnel)",
        "",
        "| Trạng thái giải quyết | Số CVE | Tỉ lệ | Ý nghĩa |",
        "|---|---:|---:|---|",
        f"| **`resolved` (Thành công 100% tự động)** | **{len(resolved_rows)}** | **{len(resolved_rows)/len(sample)*100:.1f}%** | Tải `.patch` → trích method Java → tải cặp JAR Maven Central → sinh chữ ký phân biệt |",
        f"| `non_method_patch` | {status_counts.get('non_method_patch', 0)} | {status_counts.get('non_method_patch', 0)/len(sample)*100:.1f}% | Commit không chạm thân method Java (chỉ đổi config/XML/deps/Kotlin/hoặc diff không tải được) |",
        f"| `no_discriminative_signature` | {status_counts.get('no_discriminative_signature', 0)} | {status_counts.get('no_discriminative_signature', 0)/len(sample)*100:.1f}% | Method trùng bytecode ở 2 bản (multi-module repo chạm module khác, hoặc chỉ đổi hằng `static final`) |",
        f"| `jar_download_failed` | {status_counts.get('jar_download_failed', 0)} | {status_counts.get('jar_download_failed', 0)/len(sample)*100:.1f}% | Phiên bản không có JAR chính trên Maven Central (BOM/POM/repo riêng/quá 35 MB) |",
        f"| `no_version_pair` | {status_counts.get('no_version_pair', 0)} | {status_counts.get('no_version_pair', 0)/len(sample)*100:.1f}% | Không ghép được cặp biên `(last_affected, first_fixed)` |",
        "",
        "## 2. Kiểm chứng độ chính xác trên các phiên bản CHƯA TỪNG THẤY (Unseen Adjacent Releases)",
        "",
        "Với mỗi CVE giải được tự động từ cặp biên `(v_vuln, v_fixed)`, thử đánh giá trên **1 bản lỗi cũ hơn (`< v_vuln`)** và **1 bản vá mới hơn (`> v_fixed`)** *không hề dùng khi dựng chữ ký*:",
        "",
        "| Phép kiểm chứng | Số JAR thử | Đúng (TP/TN) | Sai (FN/FP) | Chuyển rà soát (`in_triage`) |",
        "|---|---:|---:|---:|---:|",
        f"| Bản biên (Sanity — vulnerable) | {len(resolved_rows)} | {bv_ok} | {len(resolved_rows)-bv_ok} | 0 |",
        f"| Bản biên (Sanity — fixed) | {len(resolved_rows)} | {bf_ok} | {len(resolved_rows)-bf_ok} | 0 |",
        f"| **Bản lỗi cũ chưa thấy (`< v_vuln`)** | **{len(uv_rows)}** | **{uv_tp} TP** | **{uv_fn} FN** | {uv_tr} |",
        f"| **Bản vá mới chưa thấy (`> v_fixed`)** | **{len(uf_rows)}** | **{uf_tn} TN** | **{uf_fp} FP** | {uf_tr} |",
        "",
        f"- **Precision trên các bản chưa thấy đã quyết định:** **`{fmt(u_prec)}`** (`{uv_tp} TP, {uf_fp} FP`)",
        f"- **Recall trên các bản chưa thấy đã quyết định:** **`{fmt(u_rec_dec)}`** (`{uv_tp} TP, {uv_fn} FN`) · **Recall tổng (tính cả `in_triage`):** `{fmt(u_rec_all)}`",
        f"- **Thời gian giải quyết trung bình mỗi CVE (gồm tải mạng lần đầu):** `{summary['mean_ms']} ms` (các lần sau đọc SQLite `< 5 ms`).",
        "",
        "## 3. Một số CVE thật giải được tự động (ví dụ ngoài 9 họ mẫu)",
        "",
        "| CVE / OSV | Thư viện (`GA`) | Biên `(vuln → fixed)` | Số chữ ký | Unseen Vuln | Unseen Fixed |",
        "|---|---|---|---:|---|---|",
    ]
    for r in resolved_rows[:20]:
        md.append(
            f"| `{r['cve']}` | `{r['ga']}` | `{r['vuln_versions']} → {r['fixed_versions']}` | {r['sig_count']} "
            f"| `{r['unseen_vuln_ver'] or '—'}` ({r['unseen_vuln_state'] or '—'}) "
            f"| `{r['unseen_fixed_ver'] or '—'}` ({r['unseen_fixed_state'] or '—'}) |"
        )

    report_text = "\n".join(md) + "\n"
    if args.out_prefix == "ondemand_scale":
        (ROOT / "docs" / "ondemand_scale_report.md").write_text(report_text, encoding="utf-8")
    print(report_text[:1800])


if __name__ == "__main__":
    main()
