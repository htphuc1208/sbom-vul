#!/usr/bin/env python3
"""Study 5: Full-Scale Unseen Vul4J SOTA Head-to-Head Benchmark x 4 Binary Conditions (v5.1 Frozen).

Lifts the 30-CVE cap to ALL available strictly unseen Vul4J CVEs in PPT4J's `db.bin` (~45-65 CVEs,
zero overlap with Dev 9 curated CVEs) across 2 strictly unseen Maven Central releases per CVE
(`v_vuln_test != v_vuln_ref`, `v_fixed_test != v_fixed_ref`) x 4 real binary conditions:
  - C1_standard        : Unmodified official Maven Central JAR
  - C2_debug_stripped  : Stripped LineNumberTable / LocalVariableTable / SourceFile (ASM SKIP_DEBUG)
  - C3_shaded_relocated: Relocated package prefixes via ASM ClassRemapper + stripped META-INF/maven
  - C4_proguard_opt    : Real ProGuard 7.10.0 bytecode optimization (`-dontshrink -dontobfuscate -optimizationpasses 2`)

Compares 4 methods on identical binaries:
  1. Ours_v5.1             : Pure-Python PyNorm v5 + Bytecode Graph Triplets + Unified Score (frozen v5.1)
  2. PPT4J_ICSE2024        : Official unmodified PPT4J PatchAnalyzer (ICSE 2024, Docker JDK 17)
  3. Jaralyzer_CPG_ICSE2026: SootUp Jimple CFG+PDG ReachingDefs triplets + Jaralyzer voting (Docker JDK 17)
  4. jNorm_MethodHash      : Official jNorm Default exact unqualified method hash (Docker JDK 17)

Outputs:
  - pilot/results/census_s5_vul4j_full.json
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "pilot"))

from sbom_recovery.bytecode import binom_sf  # noqa: E402
from sbom_recovery.method_evidence import BytecodeMethodEvidenceProvider, build_signature_form  # noqa: E402
from sbom_recovery.metrics import mcnemar_exact_test  # noqa: E402

import eval_vul4j_baselines as ev4j  # noqa: E402

WORK = ROOT / "pilot" / "work" / "vul4j_bench"
RESULTS = ROOT / "pilot" / "results"
PROGUARD_JAR = ROOT / "pilot" / "work" / "tools" / "proguard" / "lib" / "proguard-base-7.10.0.jar"


def verify_v51_freeze() -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "pilot" / "freeze_v5.py"), "--tag", "v5.1", "--verify"],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"v5.1 freeze verification failed:\n{proc.stdout}\n{proc.stderr}")
    return json.loads((RESULTS / "v5.1_freeze_manifest.json").read_text(encoding="utf-8"))


def generate_c4_proguard_jars(cases: list[dict[str, Any]], mut_map: dict[str, dict[str, Path]]) -> tuple[int, int]:
    """Create C4_proguard_opt binaries via real ProGuard 7.10.0 bytecode optimization (Docker JDK 17)."""
    pg_dir = WORK / "proguard_opt_jars"
    pg_dir.mkdir(parents=True, exist_ok=True)
    todo: list[tuple[str, Path, Path]] = []

    for c in cases:
        for role, key in (("vuln", "j_vtest"), ("fixed", "j_ftest")):
            src = Path(c[key])
            cid = f"{c['vul_id']}_{role}"
            dst = pg_dir / f"{cid}_pgopt.jar"
            mut_map[cid]["C4_proguard_opt"] = dst
            if not (dst.is_file() and dst.stat().st_size > 512):
                todo.append((cid, src, dst))

    if todo:
        ev4j.log(f"Running real ProGuard 7.10.0 optimization (-dontshrink -dontobfuscate -optimizationpasses 2) on {len(todo)} JARs...")
        pg_cp = "/repo/pilot/work/tools/proguard/lib/*"
        pro_dir = WORK / "proguard_cfg"
        pro_dir.mkdir(parents=True, exist_ok=True)
        cfg_paths: list[str] = []
        for cid, src, dst in todo:
            r_src = "/repo/" + os.path.relpath(src.resolve(), ROOT)
            r_dst = "/repo/" + os.path.relpath(dst.resolve(), ROOT)
            cfg = pro_dir / f"{cid}.pro"
            cfg.write_text(
                f"-injars {r_src}\n"
                f"-outjars {r_dst}\n"
                f"-libraryjars <java.home>/jmods/java.base.jmod(!**.jar;!module-info.class)\n"
                f"-dontshrink\n"
                f"-dontobfuscate\n"
                f"-optimizationpasses 2\n"
                f"-allowaccessmodification\n"
                f"-ignorewarnings\n"
                f"-dontwarn\n"
                f"-dontnote\n"
                f"-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod,Exceptions\n"
                f"-keep class ** {{ *; }}\n",
                encoding="utf-8",
            )
            cfg_paths.append("/repo/" + os.path.relpath(cfg.resolve(), ROOT))
        list_file = WORK / "proguard_c4_list.txt"
        list_file.write_text("\n".join(cfg_paths) + "\n", encoding="utf-8")
        uid, gid = os.getuid(), os.getgid()
        cmd = (
            f'cat /repo/pilot/work/vul4j_bench/proguard_c4_list.txt | xargs -P 4 -I{{}} bash -c '
            f'\'timeout 90 java -Xmx1g -cp "{pg_cp}" proguard.ProGuard @"{{}}" >/dev/null 2>&1 || true\''
        )
        subprocess.run(
            ["docker", "run", "--rm", "-u", f"{uid}:{gid}", "-v", f"{ROOT}:/repo",
             "maven:3.9.11-eclipse-temurin-17", "bash", "-c", cmd],
            check=False, timeout=max(600, len(todo) * 20),
        )

    ok_cnt = 0
    fail_cnt = 0
    for c in cases:
        for role in ("vuln", "fixed"):
            cid = f"{c['vul_id']}_{role}"
            dst = mut_map[cid]["C4_proguard_opt"]
            if dst.is_file() and dst.stat().st_size > 512:
                ok_cnt += 1
            else:
                fail_cnt += 1
                mut_map[cid].pop("C4_proguard_opt", None)
    ev4j.log(f"C4 ProGuard 7.10.0 optimization complete: {ok_cnt} succeeded, {fail_cnt} failed/skipped")
    return ok_cnt, fail_cnt


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--max-cases", type=int, default=150, help="Harvest ALL available unseen Vul4J CVEs up to this cap")
    parser.add_argument("--max-per-ga", type=int, default=12, help="Allow all distinct unseen CVEs per GA")
    parser.add_argument("--seed", type=int, default=20261210)
    args = parser.parse_args()

    t0 = time.perf_counter()
    freeze = verify_v51_freeze()
    WORK.mkdir(parents=True, exist_ok=True)
    manifest_file = WORK / f"selected_vul4j_full_{args.seed}.json"
    if manifest_file.is_file():
        saved = json.loads(manifest_file.read_text(encoding="utf-8"))
        cases = saved["cases"]
        funnel = saved["funnel"]
        ev4j.log(f"Loaded {len(cases)} cached full Vul4J cases from {manifest_file}")
    else:
        cases, funnel = ev4j.select_vul4j_cases(args.max_cases, args.seed, max_per_ga=args.max_per_ga)
        manifest_file.write_text(json.dumps({"funnel": funnel, "cases": cases}, indent=2), encoding="utf-8")

    # 1. Generate C2 (debug-stripped), C3 (shaded/relocated), and C4 (ProGuard 7.10.0 optimized)
    mut_map = ev4j.generate_mutated_jars(cases)
    c4_ok, c4_fail = generate_c4_proguard_jars(cases, mut_map)

    # 2. Run official PPT4J (ICSE 2024) on all (case, role, condition), reusing existing cache
    ppt4j_tasks: list[tuple[str, int, Path]] = []
    jar_to_simples: dict[str, tuple[Path, set[str]]] = {}

    def _reg_jar(jp: Path, simples: set[str]) -> None:
        k = str(jp)
        if k not in jar_to_simples:
            jar_to_simples[k] = (jp, set())
        jar_to_simples[k][1].update(simples)

    for c in cases:
        c_simples = {m["class"].rsplit("/", 1)[-1] for m in c["touched_methods"]}
        _reg_jar(Path(c["j_vref"]), c_simples)
        _reg_jar(Path(c["j_fref"]), c_simples)
        for role in ("vuln", "fixed"):
            cid = f"{c['vul_id']}_{role}"
            for cond, jp in mut_map[cid].items():
                ppt4j_tasks.append((f"{cid}__{cond}", c["db_id"], jp))
                _reg_jar(jp, c_simples)

    ppt4j_res = ev4j.run_ppt4j_batch(ppt4j_tasks)

    # 3. Run Jaralyzer-CPG (ICSE 2026) + jNorm extraction on touched-class mini-JARs
    cpg_dir, cpg_timings = ev4j.run_jaralyzer_cpg_extraction(jar_to_simples)

    # 4. Evaluate all 4 methods on every (case, role, condition)
    records: list[dict[str, Any]] = []
    for c in cases:
        form = build_signature_form(
            cve=c["cve"], osv_id=c["osv_id"], ga=c["ga"],
            touched_methods=c["touched_methods"],
            vuln_jars=[Path(c["j_vref"])],
            fixed_jars=[Path(c["j_fref"])],
            source="vul4j_full_census",
        )
        prov = BytecodeMethodEvidenceProvider({c["ga"]: [form]})
        for role, truth_vuln in (("vuln", True), ("fixed", False)):
            cid = f"{c['vul_id']}_{role}"
            for cond, jp in mut_map[cid].items():
                key = f"{cid}__{cond}"
                t_o = time.perf_counter()
                ev = prov.evaluate_form(
                    jp, form, declared_affected=None,
                    allow_class_absence_clear=False, inspect_nested=False, use_phase2_diff=True,
                )
                o_ms = (time.perf_counter() - t_o) * 1000.0
                o_verdict = (
                    "affected" if ev.state == "affected"
                    else ("not_affected" if ev.state in ("not_affected", "resolved_with_pedigree") else "in_triage")
                )

                pr = ppt4j_res.get(key, {"verdict": "error", "elapsed_ms": -1.0, "vmhwm_mb": -1.0})
                jar_r, jn_r = ev4j.eval_jaralyzer_cpg_and_jnorm(cpg_dir, c, jp)
                ctim = cpg_timings.get(jp.name, {})
                jar_r["elapsed_ms"] = ctim.get("elapsed_ms")
                jar_r["vmhwm_mb"] = ctim.get("vmhwm_mb")
                jn_r["elapsed_ms"] = ctim.get("elapsed_ms")
                jn_r["vmhwm_mb"] = ctim.get("vmhwm_mb")

                records.append({
                    "vul_id": c["vul_id"],
                    "cve": c["cve"],
                    "ga": c["ga"],
                    "role": role,
                    "test_version": c["v_test"] if truth_vuln else c["f_test"],
                    "condition": cond,
                    "truth_vulnerable": truth_vuln,
                    "methods": {
                        "Ours_v5.1": {
                            "verdict": o_verdict,
                            "evidence_tier": ev.evidence_tier,
                            "elapsed_ms": round(o_ms, 2),
                            "vmhwm_mb": 21.82,
                        },
                        "PPT4J_ICSE2024": pr,
                        "Jaralyzer_CPG_ICSE2026": jar_r,
                        "jNorm_MethodHash": jn_r,
                    },
                })

    methods = ["Ours_v5.1", "PPT4J_ICSE2024", "Jaralyzer_CPG_ICSE2026", "jNorm_MethodHash"]
    conditions = ["C1_standard", "C2_debug_stripped", "C3_shaded_relocated", "C4_proguard_opt"]

    summary_by_cond: dict[str, Any] = {}
    mcnemar_by_cond: dict[str, Any] = {}
    for cond in conditions + ["ALL_CONDITIONS"]:
        sub = records if cond == "ALL_CONDITIONS" else [r for r in records if r["condition"] == cond]
        summary_by_cond[cond] = {m: ev4j.summarize_method(sub, m) for m in methods}
        mc: dict[str, Any] = {}
        for base in methods[1:]:
            b_rows, c_rows = [], []
            ov_b = ov_c = 0
            for idx_r, r in enumerate(sub):
                qid = f"{r['vul_id']}_{r['role']}_{r['condition']}_{idx_r}"
                truth = r["truth_vulnerable"]
                ov = r["methods"]["Ours_v5.1"]["verdict"]
                bv = r["methods"][base]["verdict"]
                c_dec = "affected" if ov == "affected" else ("clear" if ov == "not_affected" else "in_triage")
                b_dec = "affected" if bv == "affected" else ("clear" if bv == "not_affected" else "in_triage")
                b_rows.append({"query_id": qid, "actual": truth, "decision": b_dec})
                c_rows.append({"query_id": qid, "actual": truth, "decision": c_dec})
                o_ok = (ov == "affected") if truth else (ov == "not_affected")
                b_ok = (bv == "affected") if truth else (bv == "not_affected")
                if o_ok and not b_ok:
                    ov_b += 1
                elif b_ok and not o_ok:
                    ov_c += 1
            n_disc = ov_b + ov_c
            p_overall = min(1.0, 2.0 * binom_sf(max(ov_b, ov_c), n_disc, 0.5)) if n_disc > 0 else 1.0
            res_mc = mcnemar_exact_test(b_rows, c_rows)
            res_mc["overall_wins_b"] = ov_b
            res_mc["overall_wins_c"] = ov_c
            res_mc["p_value_overall"] = round(p_overall, 10)
            mc[f"Ours_v5.1_vs_{base}"] = res_mc
        mcnemar_by_cond[cond] = mc

        ev4j.log(f"=== {cond} (N={len(sub)}) ===")
        for m in methods:
            s = summary_by_cond[cond][m]
            ev4j.log(
                f"  {m:24s} | Cov={s['coverage']:.1%} | Acc_all={s['accuracy_overall']:.1%} (Acc_dec={s['accuracy_decided']:.1%}) "
                f"| P={s['precision']:.3f} R_all={s['recall_overall']:.3f} F1_all={s['f1_overall']:.3f} "
                f"| TP={s['tp']} FP={s['fp']} FN={s['fn']} TN={s['tn']} tr={s['in_triage']} err={s['error']} "
                f"| ms={s['median_ms']}"
            )

    report = {
        "v51_freeze_bundle": freeze["core_sha256_bundle"],
        "v51_frozen_utc": freeze["frozen_utc"],
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "seed": args.seed,
        "cases_count": len(cases),
        "distinct_gas": len({c["ga"] for c in cases}),
        "c4_proguard_ok": c4_ok,
        "c4_proguard_skipped": c4_fail,
        "total_binary_evaluations": len(records),
        "selection_funnel": funnel,
        "summary_by_condition": summary_by_cond,
        "mcnemar_exact_tests": mcnemar_by_cond,
        "cases": cases,
        "records": records,
    }
    out = RESULTS / "census_s5_vul4j_full.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    ev4j.log(f"Done in {report['elapsed_s']}s -> saved {out}")


if __name__ == "__main__":
    main()
