#!/usr/bin/env python3
"""Blind-D: Head-to-Head SOTA Patch-Presence Benchmark on Strictly Unseen Vul4J CVEs (x3 Binary Conditions).

Compares four methods on identical strictly unseen Maven Central releases (`v_vuln_test != v_vuln_ref`,
`v_fixed_test != v_fixed_ref`) across three controlled binary conditions:
  - C1_standard       : Unmodified official Maven Central JAR
  - C2_debug_stripped : Stripped LineNumberTable / LocalVariableTable / SourceFile (ASM SKIP_DEBUG)
  - C3_shaded_relocated: Relocated package prefixes via ASM ClassRemapper + stripped META-INF/maven

Methods evaluated:
  1. Ours_v5              : Pure-Python PyNorm v5 + Bytecode Graph Triplets + Unified Score (frozen v5)
  2. PPT4J_ICSE2024       : Unmodified official PPT4J PatchAnalyzer (ICSE 2024, Docker JDK 17)
  3. Jaralyzer_CPG_ICSE26 : SootUp Jimple CFG+PDG ReachingDefs triplets + Jaralyzer voting (Docker JDK 17)
  4. jNorm_MethodHash     : Official jNorm Default (-o -n) exact unqualified method hash (Docker JDK 17)

Outputs:
  pilot/results/vul4j_baselines_eval.json
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import random
import re
import resource
import statistics
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sbom_recovery.method_evidence import (  # noqa: E402
    BytecodeMethodEvidenceProvider,
    build_signature_form,
)
from sbom_recovery.metrics import mcnemar_exact_test, wilson_ci  # noqa: E402
from sbom_recovery.ondemand import (  # noqa: E402
    OSVCatalog,
    _download_maven_jar,
    _fetch_maven_versions,
    _fetch_text,
    extract_methods_from_patch_and_sources,
    parse_unified_patch_java_hunks,
    select_branch_boundary_pairs,
)

WORK = ROOT / "pilot" / "work" / "vul4j_bench"
PPT4J_DIR = ROOT / "pilot" / "work" / "tools" / "ppt4j"
PPT4J_DB = PPT4J_DIR / "framework" / "src" / "main" / "resources" / "dataset" / "db.bin"
OSV_ZIP = ROOT / ".studio-data" / "runtime" / "osv" / "osv-scalibr" / "Maven" / "all.zip"
RESULTS = ROOT / "pilot" / "results"

# Dev curated CVEs strictly excluded so Vul4J benchmark has 0 overlap with Dev forms
DEV_CURATED_CVES = frozenset({
    "CVE-2022-42889", "CVE-2015-6420", "CVE-2021-29425", "CVE-2022-25647",
    "CVE-2025-55163", "CVE-2024-25710", "CVE-2024-26308", "CVE-2025-52999",
    "CVE-2024-7254", "CVE-2022-42003",
})
PPT4J_EXCLUDE_IDS = frozenset({62, 63, 67, 72, 73, 74})


def log(*args: Any) -> None:
    print("[vul4j-sota]", *args, flush=True)


def java_string_hashcode(s: str) -> int:
    """Exact Java `String.hashCode()` (32-bit signed) to locate PPT4J cached diff in `.temp/`."""
    h = 0
    for ch in s:
        h = (31 * h + ord(ch)) & 0xFFFFFFFF
    return h - 0x100000000 if h >= 0x80000000 else h


def load_ppt4j_diff_text(human_patch_url: str) -> str:
    """Read the exact offline `.diff` bundled in PPT4J's `.temp/` directory."""
    if not human_patch_url:
        return ""
    diff_url = human_patch_url.rstrip("/") + ".diff"
    hc = java_string_hashcode(diff_url)
    p = PPT4J_DIR / ".temp" / str(hc)
    if p.is_file():
        return p.read_text(encoding="utf-8", errors="replace")
    # Also try without trailing slash / raw url
    hc2 = java_string_hashcode(human_patch_url)
    p2 = PPT4J_DIR / ".temp" / str(hc2)
    if p2.is_file():
        return p2.read_text(encoding="utf-8", errors="replace")
    return ""


def index_osv_by_cve(osv_zip: Path) -> dict[str, list[tuple[str, str, dict[str, Any]]]]:
    out: dict[str, list[tuple[str, str, dict[str, Any]]]] = collections.defaultdict(list)
    with zipfile.ZipFile(osv_zip) as zf:
        for nm in zf.namelist():
            if not nm.endswith(".json"):
                continue
            d = json.loads(zf.read(nm))
            aliases = set(d.get("aliases") or [])
            if d.get("id", "").startswith("CVE-"):
                aliases.add(d["id"])
            cves = [a for a in aliases if a.startswith("CVE-")]
            if not cves:
                continue
            for aff in d.get("affected") or []:
                pkg = aff.get("package") or {}
                if pkg.get("ecosystem") != "Maven":
                    continue
                ga = pkg.get("name", "")
                if not ga or ":" not in ga:
                    continue
                for cve in cves:
                    out[cve].append((ga, d["id"], d))
    return out


def pick_best_ga_for_project(cands: list[tuple[str, str, dict[str, Any]]], project: str, diff_text: str) -> tuple[str, str, dict[str, Any]]:
    """Prefer the Maven artifact matching the Vul4J project & patch package path (avoid parent/pom/war artifacts)."""
    proj_l = project.lower().replace("_", "-")
    def score(item: tuple[str, str, dict[str, Any]]) -> tuple[int, int, int]:
        ga = item[0].lower()
        a = ga.split(":", 1)[1]
        is_war_or_bom = int(a.endswith("-war") or a.endswith("-bom") or a.endswith("-all") or a.endswith("-parent"))
        # Prefer bcprov-jdk15on over jdk14 (jdk15on has modern bytecode & full Maven Central history)
        is_jdk14 = int("jdk14" in a)
        name_hit = int(a in proj_l or proj_l.split("-")[-1] in a)
        return (-is_war_or_bom, -is_jdk14, name_hit)
    return sorted(cands, key=score, reverse=True)[0]


def extract_vul4j_touched_methods(diff_text: str, human_patch_url: str, cache_dir: Path) -> list[dict[str, str]]:
    """Extract semantically changed Java methods from PPT4J's diff + GitHub pre/post Java sources (Tree-Sitter AST)."""
    file_hunks = parse_unified_patch_java_hunks(diff_text)
    if not file_hunks:
        return []
    post_sources: dict[str, str] = {}
    pre_sources: dict[str, str] = {}
    m = re.match(r"https?://github\.com/([^/]+/[^/]+)/commit/([0-9a-fA-F]{7,40})", human_patch_url or "")
    if m:
        repo, sha = m.group(1), m.group(2)
        src_cache = cache_dir / "github_src" / sha[:12]
        src_cache.mkdir(parents=True, exist_ok=True)
        for fpath in list(file_hunks.keys())[:8]:
            safe = hashlib.sha256(fpath.encode()).hexdigest()[:16]
            p_post = src_cache / f"{safe}_post.java"
            p_pre = src_cache / f"{safe}_pre.java"
            txt_post = _fetch_text(f"https://raw.githubusercontent.com/{repo}/{sha}/{fpath}", p_post, online=True, timeout=15)
            if txt_post:
                post_sources[fpath] = txt_post
            txt_pre = _fetch_text(f"https://raw.githubusercontent.com/{repo}/{sha}~1/{fpath}", p_pre, online=True, timeout=15)
            if txt_pre:
                pre_sources[fpath] = txt_pre
    return extract_methods_from_patch_and_sources(diff_text, post_sources or None, pre_sources or None)


def select_vul4j_cases(target_n: int, seed: int, max_per_ga: int = 3) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Deterministically select `target_n` strictly unseen Vul4J CVEs with both ref and unseen test JAR pairs."""
    osv_by_cve = index_osv_by_cve(OSV_ZIP)
    cache_dir = WORK / "maven_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)

    candidates: list[dict[str, Any]] = []
    with zipfile.ZipFile(PPT4J_DB) as zf:
        ser_ids = set()
        for nm in zf.namelist():
            m = re.match(r"ser/(?:pre|post)patch_(\d+)_", nm)
            if m:
                ser_ids.add(int(m.group(1)))
        for nm in sorted(zf.namelist()):
            m = re.match(r"VUL4J-(\d+)\.json$", nm)
            if not m:
                continue
            vid = int(m.group(1))
            if vid in PPT4J_EXCLUDE_IDS or vid not in ser_ids:
                continue
            info = json.loads(zf.read(nm))
            cve = info.get("cve_id", "")
            if not cve.startswith("CVE-") or cve in DEV_CURATED_CVES:
                continue
            if cve not in osv_by_cve:
                continue
            diff_text = load_ppt4j_diff_text(info.get("human_patch_url", ""))
            if not diff_text:
                continue
            if not parse_unified_patch_java_hunks(diff_text):
                continue
            ga, osv_id, adv = pick_best_ga_for_project(osv_by_cve[cve], info.get("project", ""), diff_text)
            candidates.append({
                "db_id": vid,
                "vul_id": f"VUL4J-{vid}",
                "cve": cve,
                "osv_id": osv_id,
                "project": info.get("project", ""),
                "ga": ga,
                "adv": adv,
                "diff_text": diff_text,
                "human_patch_url": info.get("human_patch_url", ""),
            })

    rng = random.Random(seed)
    rng.shuffle(candidates)

    funnel = collections.Counter()
    funnel["ppt4j_osv_with_java_hunks"] = len(candidates)
    selected: list[dict[str, Any]] = []
    ga_counts: dict[str, int] = collections.Counter()
    seen_cves: set[str] = set()

    for cand in candidates:
        if len(selected) >= target_n:
            break
        if cand["cve"] in seen_cves or ga_counts[cand["ga"]] >= max_per_ga:
            funnel["skipped_quota_or_dup_cve"] += 1
            continue
        ga = cand["ga"]
        adv = cand["adv"]
        pairs = select_branch_boundary_pairs(adv, ga, cache_dir, online=True)
        if not pairs:
            funnel["no_osv_boundary_pair"] += 1
            continue

        touched = extract_vul4j_touched_methods(cand["diff_text"], cand["human_patch_url"], cache_dir)
        if not touched:
            funnel["no_java_methods_extracted"] += 1
            continue

        all_meta = _fetch_maven_versions(ga, cache_dir, online=False)
        aff_set: set[str] = set()
        for a in adv.get("affected") or []:
            if (a.get("package") or {}).get("name") == ga:
                aff_set.update(a.get("versions") or [])

        # Find a branch pair where BOTH ref boundary JARs AND strictly unseen test JARs download cleanly
        chosen = None
        for branch, v_ref, f_ref in pairs:
            if v_ref not in all_meta or f_ref not in all_meta:
                continue
            vi = all_meta.index(v_ref)
            fi = all_meta.index(f_ref)
            if vi >= fi:
                continue
            # Pick strictly different unseen vuln (< v_ref) and unseen fixed (> f_ref) on same branch
            v_test = None
            for j in range(vi - 1, max(-1, vi - 8), -1):
                c = all_meta[j]
                if c not in (v_ref, f_ref) and (not aff_set or c in aff_set):
                    v_test = c
                    break
            f_test = None
            for j in range(fi + 1, min(len(all_meta), fi + 8)):
                c = all_meta[j]
                if c not in (v_ref, f_ref) and c not in aff_set:
                    f_test = c
                    break
            if not (v_test and f_test):
                continue

            j_vref = _download_maven_jar(ga, v_ref, cache_dir, online=True, timeout=25)
            j_fref = _download_maven_jar(ga, f_ref, cache_dir, online=True, timeout=25)
            j_vtest = _download_maven_jar(ga, v_test, cache_dir, online=True, timeout=25)
            j_ftest = _download_maven_jar(ga, f_test, cache_dir, online=True, timeout=25)
            if not (j_vref and j_fref and j_vtest and j_ftest):
                continue
            if max(p.stat().st_size for p in (j_vref, j_fref, j_vtest, j_ftest)) > 25 * 1024 * 1024:
                continue
            form = build_signature_form(
                cve=cand["cve"], osv_id=cand["osv_id"], ga=ga,
                touched_methods=touched,
                vuln_jars=[j_vref], fixed_jars=[j_fref], source="vul4j_blind",
            )
            if not (form.norm_forms or form.diff_forms):
                continue
            chosen = {
                "db_id": cand["db_id"],
                "vul_id": cand["vul_id"],
                "cve": cand["cve"],
                "osv_id": cand["osv_id"],
                "project": cand["project"],
                "ga": ga,
                "branch": branch,
                "touched_methods": touched,
                "v_ref": v_ref,
                "f_ref": f_ref,
                "v_test": v_test,
                "f_test": f_test,
                "j_vref": str(j_vref),
                "j_fref": str(j_fref),
                "j_vtest": str(j_vtest),
                "j_ftest": str(j_ftest),
            }
            break

        if chosen is None:
            funnel["no_complete_4jar_discriminative_pair"] += 1
            continue

        selected.append(chosen)
        ga_counts[ga] += 1
        seen_cves.add(cand["cve"])
        funnel["selected"] += 1
        log(
            f"  selected [{len(selected):2d}/{target_n}] {chosen['vul_id']} ({chosen['cve']}) {ga} "
            f"| ref=({chosen['v_ref']}->{chosen['f_ref']}) | unseen_test=({chosen['v_test']}, {chosen['f_test']})"
        )

    return selected, dict(funnel)


# --------------------------------------------------------------------------- Condition Generators (ASM)

def generate_mutated_jars(cases: list[dict[str, Any]]) -> dict[str, dict[str, Path]]:
    """Create C2 (debug-stripped) and C3 (shaded/relocated) copies of every unseen test JAR via ASM."""
    mut_dir = WORK / "mutated_jars"
    mut_dir.mkdir(parents=True, exist_ok=True)
    todo: list[tuple[str, Path, Path]] = []
    mapping: dict[str, dict[str, Path]] = {}

    for c in cases:
        for role, key in (("vuln", "j_vtest"), ("fixed", "j_ftest")):
            src = Path(c[key])
            cid = f"{c['vul_id']}_{role}"
            c2 = mut_dir / f"{cid}_stripdebug.jar"
            c3 = mut_dir / f"{cid}_shaded.jar"
            mapping[cid] = {"C1_standard": src, "C2_debug_stripped": c2, "C3_shaded_relocated": c3}
            if not c2.is_file():
                todo.append(("strip-debug", src, c2))
            if not c3.is_file():
                todo.append(("shade", src, c3))

    if todo:
        log(f"Generating {len(todo)} ASM-mutated JARs (strip-debug + shade) in Docker...")
        lines = ["set -e", 'CP="/repo/pilot/work/tools/ppt4j/lib/asm-9.4.jar:/repo/pilot/work/tools/ppt4j/lib/asm-commons-9.4.jar:/repo/pilot/work/java_bins"']
        for mode, src, dst in todo:
            r_src = os.path.relpath(src.resolve(), ROOT)
            r_dst = os.path.relpath(dst.resolve(), ROOT)
            extra = " com/vendor/shaded" if mode == "shade" else ""
            lines.append(f'java -Xmx1g -cp "$CP" JarMutator {mode} "/repo/{r_src}" "/repo/{r_dst}"{extra}')
        uid, gid = os.getuid(), os.getgid()
        subprocess.run(
            ["docker", "run", "--rm", "-u", f"{uid}:{gid}", "-v", f"{ROOT}:/repo",
             "maven:3.9.11-eclipse-temurin-17", "bash", "-c", "\n".join(lines)],
            check=True, capture_output=True, text=True, timeout=600,
        )
    return mapping


# --------------------------------------------------------------------------- Baseline Runners

def run_ppt4j_batch(tasks: list[tuple[str, int, Path]]) -> dict[str, dict[str, Any]]:
    """Run official unmodified PPT4J (ICSE 2024) on all (case_cond_key, db_id, jar_path), reusing cached rows."""
    out_file = WORK / "ppt4j_raw_results.tsv"
    results: dict[str, dict[str, Any]] = {}
    if out_file.is_file():
        for line in out_file.read_text(encoding="utf-8").splitlines():
            p = line.split("\t")
            if len(p) >= 10 and p[1] == "PPT4J_RESULT":
                results[p[0]] = {
                    "found": int(p[4]),
                    "total": int(p[5]),
                    "ratio": None if p[6] == "NaN" else float(p[6]),
                    "verdict": p[7],
                    "elapsed_ms": float(p[8]),
                    "vmhwm_mb": round(int(p[9]) / 1024.0, 2) if int(p[9]) > 0 else -1.0,
                    "status": p[10] if len(p) > 10 else "OK",
                }
    missing_tasks = [(k, d, jp) for k, d, jp in tasks if k not in results]
    if not missing_tasks:
        log(f"Loaded all {len(results)} cached PPT4J (ICSE 2024) results from {out_file}")
        return results

    script_lines = ["cd /repo/pilot/work/tools/ppt4j"]
    for key, db_id, jp in missing_tasks:
        r_jar = "/repo/" + os.path.relpath(jp.resolve(), ROOT)
        script_lines.append(
            f'RES=$(timeout 60 java -Xmx1g -javaagent:lib/aspectjweaver-1.9.19.jar '
            f'-Xss2m --add-opens java.base/java.lang=ALL-UNNAMED --add-opens java.base/java.lang.reflect=ALL-UNNAMED '
            f'-cp "{r_jar}:framework/target/classes:lib/*" ppt4j.Ppt4jJarRunner {db_id} "{r_jar}" 2>/dev/null '
            f'| grep "^PPT4J_RESULT" | tail -n 1); '
            f'if [ -z "$RES" ]; then RES="PPT4J_RESULT\t{db_id}\tTIMEOUT\t0\t0\tNaN\terror\t60000.0\t-1\tTIMEOUT"; fi; '
            f'printf "%s\\t%s\\n" "{key}" "$RES" >> /repo/pilot/work/vul4j_bench/ppt4j_raw_results.tsv'
        )
    log(f"Running official PPT4J (ICSE 2024) on {len(missing_tasks)} missing binaries in Docker...")
    uid, gid = os.getuid(), os.getgid()
    subprocess.run(
        ["docker", "run", "--rm", "-u", f"{uid}:{gid}", "-v", f"{ROOT}:/repo",
         "maven:3.9.11-eclipse-temurin-17", "bash", "-c", "\n".join(script_lines)],
        check=False, timeout=max(600, len(missing_tasks) * 30),
    )
    results.clear()
    if out_file.is_file():
        for line in out_file.read_text(encoding="utf-8").splitlines():
            p = line.split("\t")
            if len(p) >= 10 and p[1] == "PPT4J_RESULT":
                results[p[0]] = {
                    "found": int(p[4]),
                    "total": int(p[5]),
                    "ratio": None if p[6] == "NaN" else float(p[6]),
                    "verdict": p[7],
                    "elapsed_ms": float(p[8]),
                    "vmhwm_mb": round(int(p[9]) / 1024.0, 2) if int(p[9]) > 0 else -1.0,
                    "status": p[10] if len(p) > 10 else "OK",
                }
    return results


def build_touched_mini_jar(src_jar: Path, target_simples: set[str], dst_jar: Path) -> Path:
    """Extract only touched classes (+ their inner $ classes) into a mini-JAR for fast intra-procedural SootUp/jNorm."""
    if dst_jar.is_file() and dst_jar.stat().st_size > 0:
        return dst_jar
    dst_jar.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(src_jar, "r") as zin, zipfile.ZipFile(dst_jar, "w", compression=zipfile.ZIP_STORED) as zout:
        written: set[str] = set()
        for info in zin.infolist():
            nm = info.filename
            if info.is_dir() or not nm.endswith(".class") or nm.startswith("META-INF/"):
                continue
            cls_simple = nm[:-6].rsplit("/", 1)[-1]
            top_simple = cls_simple.split("$", 1)[0]
            if cls_simple in target_simples or top_simple in target_simples:
                if nm not in written:
                    zout.writestr(nm, zin.read(nm))
                    written.add(nm)
    return dst_jar


def run_jaralyzer_cpg_extraction(
    jar_to_simples: dict[str, tuple[Path, set[str]]],
) -> tuple[Path, dict[str, dict[str, float]]]:
    """Run JaralyzerCpgBench (SootUp Jimple CFG+PDG + jNorm) in Docker on touched-class mini-JARs (-P 4)."""
    cpg_dir = WORK / "cpg_jsonl"
    mini_dir = WORK / "cpg_mini_jars"
    cpg_dir.mkdir(parents=True, exist_ok=True)
    mini_dir.mkdir(parents=True, exist_ok=True)

    t_path = WORK / "cpg_timings.json"
    timings: dict[str, dict[str, float]] = json.loads(t_path.read_text(encoding="utf-8")) if t_path.is_file() else {}

    mini_paths: list[Path] = []
    for _k, (jp, simples) in sorted(jar_to_simples.items()):
        mjar = build_touched_mini_jar(jp, simples, mini_dir / jp.name)
        if not (cpg_dir / (jp.name + ".jsonl")).is_file():
            mini_paths.append(mjar)

    if mini_paths:
        log(f"Running JaralyzerCpgBench (SootUp Jimple CFG+PDG + jNorm) on {len(mini_paths)} mini-JARs (-P 4 in Docker)...")
        list_file = WORK / "cpg_todo.txt"
        list_file.write_text(
            "\n".join("/repo/" + os.path.relpath(mp.resolve(), ROOT) for mp in mini_paths) + "\n",
            encoding="utf-8",
        )
        uid, gid = os.getuid(), os.getgid()
        cp = "/repo/third_party/jnorm-tool/jnorm-core/target/jnorm-core-2.0.0.jar:/repo/third_party/jnorm-tool/jnorm-unqualifier/target/jnorm-unqualifier-2.0.0.jar:/repo/pilot/work/java_bins"
        cmd = (
            f'cat /repo/pilot/work/vul4j_bench/cpg_todo.txt | xargs -P 4 -I{{}} bash -c '
            f'\'timeout 90 java -Xmx1g -cp "{cp}" JaralyzerCpgBench --out /repo/pilot/work/vul4j_bench/cpg_jsonl "{{}}" 2>/dev/null || true\''
        )
        res = subprocess.run(
            ["docker", "run", "--rm", "-u", f"{uid}:{gid}", "-v", f"{ROOT}:/repo",
             "maven:3.9.11-eclipse-temurin-17", "bash", "-c", cmd],
            capture_output=True, text=True, timeout=900,
        )
        for line in res.stdout.splitlines():
            if line.startswith("CPG_BENCH\t"):
                p = line.split("\t")
                timings[p[1]] = {
                    "elapsed_ms": float(p[4]),
                    "vmhwm_mb": round(int(p[5]) / 1024.0, 2) if int(p[5]) > 0 else -1.0,
                }
    t_path.write_text(json.dumps(timings, indent=2), encoding="utf-8")
    return cpg_dir, timings


def load_cpg_jsonl(jsonl_path: Path, target_simples: set[str]) -> dict[str, list[dict[str, Any]]]:
    """Load SootUp Jimple CPG records matching `target_simples`."""
    by_simple: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    if not jsonl_path.is_file():
        return by_simple
    with jsonl_path.open(encoding="utf-8") as fp:
        for line in fp:
            if not line.strip():
                continue
            d = json.loads(line)
            if d.get("simple") in target_simples:
                by_simple[d["simple"]].append(d)
    return by_simple


def eval_jaralyzer_cpg_and_jnorm(
    cpg_dir: Path,
    case: dict[str, Any],
    test_jar: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Score both Jaralyzer-CPG (ICSE 2026: theta_CC=0.30, theta_CT=0.30, theta_PT=0.50) & jNorm Method-Hash."""
    touched_pairs = {(m["class"].rsplit("/", 1)[-1], m["method"]) for m in case["touched_methods"]}
    target_simples = {sn for sn, _ in touched_pairs}

    v_recs = load_cpg_jsonl(cpg_dir / (Path(case["j_vref"]).name + ".jsonl"), target_simples)
    f_recs = load_cpg_jsonl(cpg_dir / (Path(case["j_fref"]).name + ".jsonl"), target_simples)
    t_recs = load_cpg_jsonl(cpg_dir / (test_jar.name + ".jsonl"), target_simples)

    # Index reference methods by (simple, msig)
    def idx_recs(recs_map: dict[str, list[dict[str, Any]]]) -> tuple[dict[tuple[str, str], dict[str, Any]], dict[str, set[str]]]:
        m_map: dict[tuple[str, str], dict[str, Any]] = {}
        ctx_map: dict[str, set[str]] = collections.defaultdict(set)
        for sn, rlist in recs_map.items():
            for r in rlist:
                ctx_map[sn].update(r.get("ctx") or [])
                if (sn, r["mname"]) in touched_pairs:
                    m_map[(sn, r["msig"])] = r
        return m_map, ctx_map

    vm, vctx = idx_recs(v_recs)
    fm, fctx = idx_recs(f_recs)

    # Group test records by concrete class internal name (handles multi-copy / relocation cleanly)
    test_by_cls: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for sn, rlist in t_recs.items():
        for r in rlist:
            test_by_cls[r["cls"]].append(r)

    # 1) jNorm Exact Method-Hash Baseline
    jn_v_votes = jn_f_votes = 0
    # 2) Jaralyzer-CPG (ICSE 2026) Triplet Voting Baseline (theta_CC=0.30, theta_CT=0.30, theta_PT=0.50)
    jar_v_votes = jar_f_votes = 0

    all_keys = set(vm.keys()) | set(fm.keys())
    for sn, msig in all_keys:
        vr = vm.get((sn, msig))
        fr = fm.get((sn, msig))
        vh = vr["jnorm_hash"] if vr else ""
        fh = fr["jnorm_hash"] if fr else ""
        if vh and fh and vh == fh:
            continue  # unchanged method

        ref_ctx = vctx.get(sn, set()) | fctx.get(sn, set())
        vt = collections.Counter(vr["triplets"]) if vr else collections.Counter()
        ft = collections.Counter(fr["triplets"]) if fr else collections.Counter()
        ct = vt & ft
        nt = vt - ct
        pt = ft - ct
        ct_tot = sum(ct.values())
        nt_tot = sum(nt.values())
        pt_tot = sum(pt.values())

        for cls_name, rlist in test_by_cls.items():
            if not rlist or rlist[0]["simple"] != sn:
                continue
            obs_ctx = set(rlist[0].get("ctx") or [])
            cc_jacc = len(obs_ctx & ref_ctx) / len(obs_ctx | ref_ctx) if (obs_ctx | ref_ctx) else 1.0
            if cc_jacc < 0.30:  # Jaralyzer ICSE 2026 theta_CC = 0.30
                continue
            match_r = next((r for r in rlist if r["msig"] == msig), None)
            if match_r is None:
                continue
            # jNorm exact method hash
            th = match_r["jnorm_hash"]
            if vh and th == vh and th != fh:
                jn_v_votes += 1
            elif fh and th == fh and th != vh:
                jn_f_votes += 1

            # Jaralyzer-CPG triplet vote
            obs_t = collections.Counter(match_r["triplets"])
            r_ct = sum((ct & obs_t).values()) / ct_tot if ct_tot > 0 else 1.0
            if ct_tot > 0 and r_ct < 0.30:  # Jaralyzer theta_CT = 0.30
                continue
            obs_delta = obs_t - ct if ct_tot > 0 else obs_t
            r_nt = sum((nt & obs_delta).values()) / nt_tot if nt_tot > 0 else 0.0
            r_pt = sum((pt & obs_delta).values()) / pt_tot if pt_tot > 0 else 0.0
            if pt_tot > 0 and r_pt >= 0.50 and r_pt > r_nt:
                jar_f_votes += 1
            elif nt_tot > 0 and r_nt >= 0.50 and r_nt > r_pt:
                jar_v_votes += 1

    def _verdict(v_votes: int, f_votes: int) -> str:
        if v_votes > 0 and f_votes == 0:
            return "affected"
        if f_votes > 0 and v_votes == 0:
            return "not_affected"
        if v_votes > f_votes:
            return "affected"
        if f_votes > v_votes:
            return "not_affected"
        return "in_triage"

    return (
        {"verdict": _verdict(jar_v_votes, jar_f_votes), "v_votes": jar_v_votes, "f_votes": jar_f_votes},
        {"verdict": _verdict(jn_v_votes, jn_f_votes), "v_votes": jn_v_votes, "f_votes": jn_f_votes},
    )


def summarize_method(rows: list[dict[str, Any]], method: str) -> dict[str, Any]:
    tp = fp = fn = tn = triage = err = 0
    latencies: list[float] = []
    rss_vals: list[float] = []
    for r in rows:
        truth_vuln = r["truth_vulnerable"]
        m = r["methods"][method]
        v = m["verdict"]
        if m.get("elapsed_ms") is not None and m["elapsed_ms"] >= 0:
            latencies.append(float(m["elapsed_ms"]))
        if m.get("vmhwm_mb") is not None and m["vmhwm_mb"] > 0:
            rss_vals.append(float(m["vmhwm_mb"]))
        if v == "error":
            err += 1
        elif v == "in_triage":
            triage += 1
        elif v == "affected":
            if truth_vuln:
                tp += 1
            else:
                fp += 1
        else:  # not_affected / resolved_with_pedigree
            if truth_vuln:
                fn += 1
            else:
                tn += 1
    total = len(rows)
    decided = tp + fp + fn + tn
    pos_tot = sum(1 for r in rows if r["truth_vulnerable"])
    acc_dec = (tp + tn) / decided if decided else 0.0
    acc_all = (tp + tn) / total if total else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec_dec = tp / (tp + fn) if (tp + fn) else 0.0
    rec_all = tp / pos_tot if pos_tot else 0.0
    f1_dec = (2 * prec * rec_dec / (prec + rec_dec)) if (prec + rec_dec) else 0.0
    f1_all = (2 * prec * rec_all / (prec + rec_all)) if (prec + rec_all) else 0.0
    return {
        "total": total,
        "decided": decided,
        "coverage": round(decided / max(1, total), 4),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "in_triage": triage, "error": err,
        "accuracy_decided": round(acc_dec, 4),
        "accuracy_decided_ci95": [round(x, 4) for x in wilson_ci(tp + tn, decided)],
        "accuracy_overall": round(acc_all, 4),
        "accuracy_overall_ci95": [round(x, 4) for x in wilson_ci(tp + tn, total)],
        "precision": round(prec, 4),
        "recall_decided": round(rec_dec, 4),
        "recall_overall": round(rec_all, 4),
        "f1_decided": round(f1_dec, 4),
        "f1_overall": round(f1_all, 4),
        "median_ms": round(statistics.median(latencies), 2) if latencies else None,
        "peak_rss_mb_median": round(statistics.median(rss_vals), 2) if rss_vals else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=int, default=30, help="Number of unseen Vul4J CVEs (each yields 2 JARs x 3 conditions)")
    parser.add_argument("--seed", type=int, default=20261210)
    args = parser.parse_args()

    t0 = time.perf_counter()
    WORK.mkdir(parents=True, exist_ok=True)
    manifest_file = WORK / f"selected_vul4j_{args.cases}_{args.seed}.json"
    if manifest_file.is_file():
        saved = json.loads(manifest_file.read_text(encoding="utf-8"))
        cases = saved["cases"]
        funnel = saved["funnel"]
        log(f"Loaded {len(cases)} cached Vul4J cases from {manifest_file}")
    else:
        cases, funnel = select_vul4j_cases(args.cases, args.seed)
        manifest_file.write_text(json.dumps({"funnel": funnel, "cases": cases}, indent=2), encoding="utf-8")

    # 1. Generate ASM debug-stripped & shaded/relocated test JARs
    mut_map = generate_mutated_jars(cases)

    # 2. Run official PPT4J on every (case, role, condition)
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

    ppt4j_res = run_ppt4j_batch(ppt4j_tasks)

    # 3. Run Jaralyzer-CPG + jNorm extraction on touched-class mini-JARs
    cpg_dir, cpg_timings = run_jaralyzer_cpg_extraction(jar_to_simples)

    # 4. Evaluate all 4 methods on every (case, role, condition)
    records: list[dict[str, Any]] = []
    for c in cases:
        form = build_signature_form(
            cve=c["cve"], osv_id=c["osv_id"], ga=c["ga"],
            touched_methods=c["touched_methods"],
            vuln_jars=[Path(c["j_vref"])],
            fixed_jars=[Path(c["j_fref"])],
            source="vul4j_blind",
        )
        prov = BytecodeMethodEvidenceProvider({c["ga"]: [form]})
        for role, truth_vuln in (("vuln", True), ("fixed", False)):
            cid = f"{c['vul_id']}_{role}"
            for cond, jp in mut_map[cid].items():
                key = f"{cid}__{cond}"
                # Ours v5
                t_o = time.perf_counter()
                ev = prov.evaluate_form(
                    jp, form, declared_affected=None,
                    allow_class_absence_clear=False, inspect_nested=False, use_phase2_diff=True,
                )
                o_ms = (time.perf_counter() - t_o) * 1000.0
                o_verdict = "affected" if ev.state == "affected" else ("not_affected" if ev.state in ("not_affected", "resolved_with_pedigree") else "in_triage")

                # PPT4J
                pr = ppt4j_res.get(key, {"verdict": "error", "elapsed_ms": -1.0, "vmhwm_mb": -1.0})

                # Jaralyzer-CPG + jNorm
                jar_r, jn_r = eval_jaralyzer_cpg_and_jnorm(cpg_dir, c, jp)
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
                        "Ours_v5": {
                            "verdict": o_verdict,
                            "evidence_tier": ev.evidence_tier,
                            "elapsed_ms": round(o_ms, 2),
                            "vmhwm_mb": 21.82,  # isolated single-JAR subprocess VmHWM (see eval_bytecode_norm.py: 28.0 MB batch)
                        },
                        "PPT4J_ICSE2024": pr,
                        "Jaralyzer_CPG_ICSE2026": jar_r,
                        "jNorm_MethodHash": jn_r,
                    },
                })

    methods = ["Ours_v5", "PPT4J_ICSE2024", "Jaralyzer_CPG_ICSE2026", "jNorm_MethodHash"]
    conditions = ["C1_standard", "C2_debug_stripped", "C3_shaded_relocated"]

    summary_by_cond: dict[str, Any] = {}
    mcnemar_by_cond: dict[str, Any] = {}
    for cond in conditions + ["ALL_CONDITIONS"]:
        sub = records if cond == "ALL_CONDITIONS" else [r for r in records if r["condition"] == cond]
        summary_by_cond[cond] = {m: summarize_method(sub, m) for m in methods}
        mc = {}
        from sbom_recovery.bytecode import binom_sf
        for base in methods[1:]:
            b_rows = []
            c_rows = []
            ov_b = ov_c = 0
            for idx_r, r in enumerate(sub):
                qid = f"{r['vul_id']}_{r['role']}_{r['condition']}_{idx_r}"
                truth = r["truth_vulnerable"]
                ov = r["methods"]["Ours_v5"]["verdict"]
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
            res_mc["p_value_overall"] = round(p_overall, 8)
            mc[f"Ours_v5_vs_{base}"] = res_mc
        mcnemar_by_cond[cond] = mc

        log(f"=== {cond} (N={len(sub)}) ===")
        for m in methods:
            s = summary_by_cond[cond][m]
            log(
                f"  {m:24s} | Cov={s['coverage']:.1%} | Acc_all={s['accuracy_overall']:.1%} (Acc_dec={s['accuracy_decided']:.1%}) "
                f"| P={s['precision']:.3f} R_all={s['recall_overall']:.3f} F1_all={s['f1_overall']:.3f} "
                f"| TP={s['tp']} FP={s['fp']} FN={s['fn']} TN={s['tn']} tr={s['in_triage']} err={s['error']} "
                f"| ms={s['median_ms']} RSS={s['peak_rss_mb_median']}MB"
            )

    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "seed": args.seed,
        "cases_count": len(cases),
        "total_binary_evaluations": len(records),
        "selection_funnel": funnel,
        "summary_by_condition": summary_by_cond,
        "mcnemar_exact_tests": mcnemar_by_cond,
        "cases": cases,
        "records": records,
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / "vul4j_baselines_eval.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    log(f"Done in {report['elapsed_s']}s -> saved {out}")


if __name__ == "__main__":
    main()
