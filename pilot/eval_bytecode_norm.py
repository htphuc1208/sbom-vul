#!/usr/bin/env python3
"""Controlled 4-Metric Benchmark: Raw Unqualified vs PyNorm v3 vs PyNorm v4 vs jNorm (Default & Aggressive).

Measures cleanly without confounding:
  Metric 1 (Speed):
    - Cold-start (1 JAR per fresh process): full process wall-clock & in-process ms/JAR (median/mean/p95)
    - Warm/Batch (all K JARs in 1 process): total ms, ms/JAR, classes/sec (3 repeats -> median)
    - Docker daemon overhead is EXCLUDED from jNorm timings (timed strictly inside container).
  Metric 2 (Peak RAM & Footprint):
    - Kernel VmHWM (Peak RSS in MB) for single-JAR and batch runs, plus crash/FAIL rate.
  Metric 3 (Cross-JDK / Cross-Compiler / Relocation Invariance %):
    - Class-level & Method-level exact invariance across 15 real libraries x 5 pairs:
      javac8<->javac11, javac8<->javac17, javac11<->javac17, javac8<->ecj8, javac8<->reloc8.
  Metric 4 (Patch Collision Rate % & Unconfounded 107-Variant Ablation):
    - 4a: Real-world CVE patch collision on 48 real CVEs (43 on-demand OSV + 5 pilot CVEs):
          both CVE-touched methods AND all raw-changed methods across boundary (vuln, fixed) JARs.
    - 4b: 4 controlled JDK 17 security micro-probes (SQL concat literal, checkcast guard N16,
          nested String.valueOf, multi-arg concat literal).
    - 4c: Unconfounded 107-variant ablation (Full DB S1, identical match_scoped_origin5 with
          both Coherence OFF and Coherence ON for Raw, PyNorm v3, PyNorm v4, jNorm).

Outputs:
  pilot/results/bytecode_norm_eval.json
"""
from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import os
import sqlite3
import statistics
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

BENCH = ROOT / "pilot" / "work" / "norm_bench"
JARS_DIR = BENCH / "jars"
PROBES_DIR = BENCH / "probes"
JNORM_OUT = BENCH / "jnorm_out"
RESULTS = ROOT / "pilot" / "results"
V3_BACKUP = Path("/home/phucht/.gemini/antigravity/brain/0d2f1dcd-b57c-4352-ad06-454a6f2f6fdf/scratch/bytecode_v3_backup.py")


def read_vmhwm_kb() -> int:
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1])
    except Exception:
        pass
    return -1


def load_pynorm_v3():
    spec = importlib.util.spec_from_file_location("bc_v3_eval", str(V3_BACKUP))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["bc_v3_eval"] = mod
    spec.loader.exec_module(mod)
    return mod


def jvm_desc_to_jimple_sig(mname: str, unq_desc: str) -> str:
    """Convert unqualified JVM descriptor '(LMap;LString;[BI)LString;' -> 'mname(Map,String,byte[],int)'."""
    if not unq_desc.startswith("(") or ")" not in unq_desc:
        return f"{mname}()"
    prim = {
        "I": "int", "J": "long", "D": "double", "F": "float",
        "Z": "boolean", "B": "byte", "C": "char", "S": "short",
    }
    params_part = unq_desc[1 : unq_desc.index(")")]
    out: list[str] = []
    i = 0
    n = len(params_part)
    while i < n:
        arr = 0
        while i < n and params_part[i] == "[":
            arr += 1
            i += 1
        if i >= n:
            break
        ch = params_part[i]
        if ch == "L":
            semi = params_part.find(";", i)
            if semi < 0:
                break
            tname = params_part[i + 1 : semi]
            i = semi + 1
        else:
            tname = prim.get(ch, ch)
            i += 1
        out.append(tname + "[]" * arr)
    return f"{mname}({','.join(out)})"


def extract_py_jar_fingerprints(jar_path: Path, mod: Any) -> dict[str, Any]:
    """Extract raw bytes, Raw Unqualified, and PyNorm (v3 or v4) class & method hashes from a JAR."""
    classes: dict[str, dict[str, Any]] = {}
    with zipfile.ZipFile(jar_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if info.is_dir() or not name.endswith(".class"):
                continue
            if name.startswith("META-INF/") or name.endswith(("package-info.class", "module-info.class")):
                continue
            raw = zf.read(name)
            try:
                ci = mod.parse_classfile(raw)
            except Exception:
                continue
            internal = name[:-6]
            raw_file_sha = hashlib.sha256(raw).hexdigest()[:16]
            # Unshade-style Raw Unqualified class hash (sorted non-synthetic methods using raw_hash)
            raw_sig_parts = []
            meth_raw: dict[tuple[str, str], str] = {}
            meth_norm: dict[tuple[str, str], str] = {}
            for (mn, md), minfo in sorted(ci.methods.items()):
                if minfo.is_synthetic:
                    continue
                if minfo.has_code:
                    raw_sig_parts.append(f"M:{mn}{md}={minfo.raw_hash}")
                    meth_raw[(mn, md)] = minfo.raw_hash
                    meth_norm[(mn, md)] = minfo.norm_hash
                else:
                    raw_sig_parts.append(f"A:{mn}{md}")
            for fn, fd in sorted(ci.fields):
                raw_sig_parts.append(f"F:{fn}:{fd}")
            raw_unq_cls = hashlib.sha256("\n".join(raw_sig_parts).encode()).hexdigest()[:16]
            classes[internal] = {
                "raw_sha": raw_file_sha,
                "raw_unq_cls": raw_unq_cls,
                "norm_cls": str(ci.norm_class_hash),
                "meth_raw": meth_raw,
                "meth_norm": meth_norm,
            }
    return classes


def run_worker_mode(mode: str, jars: list[str]) -> None:
    """Subprocess entrypoint for clean Python cold-start and batch speed + VmHWM measurement."""
    if mode == "py_v3":
        mod = load_pynorm_v3()
    elif mode == "py_v4":
        from sbom_recovery import bytecode as mod
    else:
        raise ValueError(f"Unknown worker mode {mode}")

    total_t0 = time.perf_counter()
    for jp_s in jars:
        jp = Path(jp_s)
        t0 = time.perf_counter()
        n_cls = 0
        n_meth = 0
        with zipfile.ZipFile(jp, "r") as zf:
            for info in zf.infolist():
                nm = info.filename
                if info.is_dir() or not nm.endswith(".class"):
                    continue
                if nm.startswith("META-INF/") or nm.endswith(("package-info.class", "module-info.class")):
                    continue
                ci = mod.parse_classfile(zf.read(nm))
                n_cls += 1
                n_meth += sum(1 for m in ci.methods.values() if m.has_code and not m.is_synthetic)
        ms = (time.perf_counter() - t0) * 1000.0
        print(f"BENCH_JAR\t{jp}\t{n_cls}\t0\t{n_meth}\t{ms:.2f}")
    total_ms = (time.perf_counter() - total_t0) * 1000.0
    print(f"BENCH_TOTAL\t{len(jars)}\t{total_ms:.2f}\t{read_vmhwm_kb()}")


def docker_run_bash(script_body: str, timeout_s: int = 900) -> str:
    uid, gid = os.getuid(), os.getgid()
    cmd = [
        "docker", "run", "--rm",
        "-u", f"{uid}:{gid}",
        "-v", f"{ROOT}:/repo",
        "maven:3.9.11-eclipse-temurin-17",
        "bash", "-c", script_body,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
    if res.returncode != 0:
        print("Docker stderr:", res.stderr[-2000:], file=sys.stderr)
        raise RuntimeError(f"Docker command failed rc={res.returncode}")
    return res.stdout


def parse_bench_lines(stdout: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    per_jar: list[dict[str, Any]] = []
    tot: dict[str, Any] = {}
    for line in stdout.splitlines():
        if line.startswith("BENCH_JAR\t"):
            p = line.split("\t")
            per_jar.append({
                "jar": p[1],
                "ok_classes": int(p[2]),
                "fail_classes": int(p[3]),
                "ok_methods": int(p[4]),
                "inproc_ms": float(p[5]),
            })
        elif line.startswith("BENCH_TOTAL\t"):
            p = line.split("\t")
            tot = {
                "n_jars": int(p[1]),
                "inproc_ms": float(p[2]),
                "peak_rss_kb": int(p[3]),
            }
    return per_jar, tot


def measure_speed_and_ram(libs: list[dict[str, Any]]) -> dict[str, Any]:
    """Metric 1 & 2: Cold-start & Warm/Batch speed + Peak RSS for PyNorm v3, PyNorm v4, jNorm Default & Aggressive."""
    javac8_jars = [JARS_DIR / lib["key"] / "javac8.jar" for lib in libs]
    py_exe = sys.executable
    this_script = str(Path(__file__).resolve())
    out: dict[str, Any] = {}

    # 1. Python (v3 & v4): Warm/Batch (3 repeats -> median) + Cold-start (3 repeats per JAR -> median)
    for mode in ("py_v3", "py_v4"):
        batch_runs = []
        for _ in range(3):
            t0 = time.perf_counter()
            r = subprocess.run(
                [py_exe, this_script, "--worker", mode, *[str(j) for j in javac8_jars]],
                capture_output=True, text=True, check=True,
            )
            wall_ms = (time.perf_counter() - t0) * 1000.0
            per_j, tot = parse_bench_lines(r.stdout)
            tot["wall_ms"] = wall_ms
            tot["total_classes"] = sum(x["ok_classes"] for x in per_j)
            tot["total_methods"] = sum(x["ok_methods"] for x in per_j)
            tot["per_jar"] = per_j
            batch_runs.append(tot)
        batch_runs.sort(key=lambda x: x["inproc_ms"])
        med_batch = batch_runs[1]

        cold_jars = []
        for jp in javac8_jars:
            reps = []
            for _ in range(3):
                t0 = time.perf_counter()
                r = subprocess.run(
                    [py_exe, this_script, "--worker", mode, str(jp)],
                    capture_output=True, text=True, check=True,
                )
                wall_ms = (time.perf_counter() - t0) * 1000.0
                per_j, tot = parse_bench_lines(r.stdout)
                reps.append({
                    "lib": jp.parent.name,
                    "wall_ms": wall_ms,
                    "inproc_ms": per_j[0]["inproc_ms"],
                    "ok_classes": per_j[0]["ok_classes"],
                    "peak_rss_kb": tot["peak_rss_kb"],
                })
            reps.sort(key=lambda x: x["wall_ms"])
            cold_jars.append(reps[1])

        wall_list = [x["wall_ms"] for x in cold_jars]
        inproc_list = [x["inproc_ms"] for x in cold_jars]
        rss_cold = [x["peak_rss_kb"] for x in cold_jars]
        total_cls = med_batch["total_classes"]
        out[mode] = {
            "warm_batch": {
                "n_jars": len(javac8_jars),
                "total_classes": total_cls,
                "total_methods": med_batch["total_methods"],
                "inproc_total_ms": round(med_batch["inproc_ms"], 2),
                "wall_total_ms": round(med_batch["wall_ms"], 2),
                "ms_per_jar": round(med_batch["inproc_ms"] / len(javac8_jars), 2),
                "classes_per_sec": round(total_cls / (med_batch["inproc_ms"] / 1000.0), 1),
                "peak_rss_mb": round(med_batch["peak_rss_kb"] / 1024.0, 2),
            },
            "cold_start": {
                "wall_mean_ms": round(statistics.mean(wall_list), 2),
                "wall_median_ms": round(statistics.median(wall_list), 2),
                "wall_p95_ms": round(sorted(wall_list)[int(0.95 * (len(wall_list) - 1))], 2),
                "inproc_mean_ms": round(statistics.mean(inproc_list), 2),
                "inproc_median_ms": round(statistics.median(inproc_list), 2),
                "wall_total_sum_ms": round(sum(wall_list), 2),
                "classes_per_sec_wall": round(total_cls / (sum(wall_list) / 1000.0), 1),
                "peak_rss_median_mb": round(statistics.median(rss_cold) / 1024.0, 2),
                "peak_rss_max_mb": round(max(rss_cold) / 1024.0, 2),
                "per_lib": cold_jars,
            },
        }
        print(
            f"[Speed] {mode:14s} | Warm: {out[mode]['warm_batch']['inproc_total_ms']:7.1f} ms "
            f"({out[mode]['warm_batch']['classes_per_sec']:7.1f} cls/s, {out[mode]['warm_batch']['peak_rss_mb']:.1f} MB) | "
            f"Cold median: {out[mode]['cold_start']['wall_median_ms']:6.1f} ms/JAR",
            flush=True,
        )

    # 2. jNorm (default & aggressive) inside ONE Docker container (excluding Docker overhead!)
    cp = (
        "/repo/third_party/jnorm-tool/jnorm-core/target/jnorm-core-2.0.0.jar:"
        "/repo/third_party/jnorm-tool/jnorm-unqualifier/target/jnorm-unqualifier-2.0.0.jar:"
        "/repo/pilot/work/jnormbench"
    )
    docker_jars = [str(j).replace(str(ROOT), "/repo") for j in javac8_jars]
    docker_jars_arg = " ".join(docker_jars)

    for jmode in ("default", "aggressive"):
        key = f"jnorm_{jmode}"
        # Warm batch: 3 repeats inside single container
        warm_script = f"""
set -e
CP={cp}
for rep in 1 2 3; do
  echo "=== REP $rep ==="
  T0=$(date +%s%N)
  java -cp "$CP" JNormBench --mode {jmode} --no-write {docker_jars_arg} 2>/dev/null
  T1=$(date +%s%N)
  echo "WALL_NS\t$((T1 - T0))"
done
"""
        warm_out = docker_run_bash(warm_script, timeout_s=600)
        batch_runs = []
        chunks = warm_out.split("=== REP ")[1:]
        for ch in chunks:
            per_j, tot = parse_bench_lines(ch)
            wns = 0
            for ln in ch.splitlines():
                if ln.startswith("WALL_NS"):
                    wns = int(ln.split()[-1])
            tot["wall_ms"] = wns / 1_000_000.0
            tot["total_classes"] = sum(x["ok_classes"] for x in per_j)
            tot["fail_classes"] = sum(x["fail_classes"] for x in per_j)
            tot["total_methods"] = sum(x["ok_methods"] for x in per_j)
            batch_runs.append(tot)
        batch_runs.sort(key=lambda x: x["inproc_ms"])
        med_batch = batch_runs[1]

        # Cold-start: 1 fresh JVM per JAR (inside same container -> pure JVM startup, 0 Docker overhead)
        cold_lines = ["set -e", f"CP={cp}"]
        for dj in docker_jars:
            cold_lines.append(f'echo "=== COLD {dj} ==="')
            cold_lines.append("T0=$(date +%s%N)")
            cold_lines.append(f'java -cp "$CP" JNormBench --mode {jmode} --no-write {dj} 2>/dev/null')
            cold_lines.append("T1=$(date +%s%N)")
            cold_lines.append('echo -e "WALL_NS\t$((T1 - T0))"')
        cold_out = docker_run_bash("\n".join(cold_lines), timeout_s=600)
        cold_jars = []
        for ch in cold_out.split("=== COLD ")[1:]:
            per_j, tot = parse_bench_lines(ch)
            wns = 0
            for ln in ch.splitlines():
                if ln.startswith("WALL_NS"):
                    wns = int(ln.split()[-1])
            jp_str = per_j[0]["jar"]
            lib_name = Path(jp_str).parent.name
            cold_jars.append({
                "lib": lib_name,
                "wall_ms": round(wns / 1_000_000.0, 2),
                "inproc_ms": per_j[0]["inproc_ms"],
                "ok_classes": per_j[0]["ok_classes"],
                "fail_classes": per_j[0]["fail_classes"],
                "peak_rss_kb": tot["peak_rss_kb"],
            })

        wall_list = [x["wall_ms"] for x in cold_jars]
        inproc_list = [x["inproc_ms"] for x in cold_jars]
        rss_cold = [x["peak_rss_kb"] for x in cold_jars]
        total_cls_warm = med_batch["total_classes"]
        total_cls_cold = sum(x["ok_classes"] for x in cold_jars)
        out[key] = {
            "warm_batch": {
                "n_jars": len(javac8_jars),
                "total_classes_ok": total_cls_warm,
                "total_classes_fail": med_batch["fail_classes"],
                "total_methods_ok": med_batch["total_methods"],
                "inproc_total_ms": round(med_batch["inproc_ms"], 2),
                "wall_total_ms": round(med_batch["wall_ms"], 2),
                "ms_per_jar": round(med_batch["inproc_ms"] / len(javac8_jars), 2),
                "classes_per_sec": round(total_cls_warm / (med_batch["inproc_ms"] / 1000.0), 1) if med_batch["inproc_ms"] > 0 else 0.0,
                "peak_rss_mb": round(med_batch["peak_rss_kb"] / 1024.0, 2),
            },
            "cold_start": {
                "wall_mean_ms": round(statistics.mean(wall_list), 2),
                "wall_median_ms": round(statistics.median(wall_list), 2),
                "wall_p95_ms": round(sorted(wall_list)[int(0.95 * (len(wall_list) - 1))], 2),
                "inproc_mean_ms": round(statistics.mean(inproc_list), 2),
                "inproc_median_ms": round(statistics.median(inproc_list), 2),
                "wall_total_sum_ms": round(sum(wall_list), 2),
                "classes_per_sec_wall": round(total_cls_cold / (sum(wall_list) / 1000.0), 1),
                "peak_rss_median_mb": round(statistics.median(rss_cold) / 1024.0, 2),
                "peak_rss_max_mb": round(max(rss_cold) / 1024.0, 2),
                "per_lib": cold_jars,
            },
        }
        print(
            f"[Speed] {key:14s} | Warm: {out[key]['warm_batch']['inproc_total_ms']:7.1f} ms "
            f"({out[key]['warm_batch']['classes_per_sec']:7.1f} cls/s, {out[key]['warm_batch']['peak_rss_mb']:.1f} MB) | "
            f"Cold median: {out[key]['cold_start']['wall_median_ms']:6.1f} ms/JAR "
            f"(RSS max {out[key]['cold_start']['peak_rss_max_mb']:.1f} MB)",
            flush=True,
        )

    return out


def extract_jnorm_hashes_parallel(jar_paths: list[Path], out_sub: str, mode: str) -> Path:
    """Run JNormBench 1-fresh-JVM-per-JAR (4-way parallel) into JNORM_OUT/<out_sub>/<mode>/."""
    dest = JNORM_OUT / out_sub / mode
    dest.mkdir(parents=True, exist_ok=True)
    todo = []
    for jp in jar_paths:
        stem = f"{jp.parent.name}__{jp.name}"
        if not (dest / f"{stem}.classes.tsv").is_file() or not (dest / f"{stem}.methods.tsv").is_file():
            todo.append(str(jp).replace(str(ROOT), "/repo"))
    if not todo:
        print(f"[jNorm cache hit] {out_sub}/{mode}: {len(jar_paths)} JARs already extracted", flush=True)
        return dest

    print(f"[jNorm extract] {out_sub}/{mode}: running {len(todo)}/{len(jar_paths)} JARs (1 fresh JVM/JAR, -P 4)...", flush=True)
    list_file = dest / "_todo.txt"
    list_file.write_text("\n".join(todo) + "\n", encoding="utf-8")
    cp = (
        "/repo/third_party/jnorm-tool/jnorm-core/target/jnorm-core-2.0.0.jar:"
        "/repo/third_party/jnorm-tool/jnorm-unqualifier/target/jnorm-unqualifier-2.0.0.jar:"
        "/repo/pilot/work/jnormbench"
    )
    dest_docker = str(dest).replace(str(ROOT), "/repo")
    list_docker = str(list_file).replace(str(ROOT), "/repo")
    script = f"""
set +e
CP={cp}
xargs -a {list_docker} -P 4 -I {{}} timeout 90 java -cp "$CP" JNormBench --mode {mode} --out {dest_docker} {{}} >/dev/null 2>&1
exit 0
"""
    docker_run_bash(script, timeout_s=900)
    return dest


def load_jnorm_tsv(out_dir: Path, jar_path: Path) -> tuple[dict[str, str], dict[tuple[str, str], str]]:
    """Return (classes_map: internal -> hash|'FAIL', methods_map: (internal, sigKey) -> hash)."""
    stem = f"{jar_path.parent.name}__{jar_path.name}"
    cfile = out_dir / f"{stem}.classes.tsv"
    mfile = out_dir / f"{stem}.methods.tsv"
    cmap: dict[str, str] = {}
    mmap: dict[tuple[str, str], str] = {}
    if cfile.is_file():
        for line in cfile.read_text(encoding="utf-8").splitlines():
            p = line.split("\t")
            if len(p) == 3:
                cmap[p[0]] = p[2]
    if mfile.is_file():
        for line in mfile.read_text(encoding="utf-8").splitlines():
            p = line.split("\t")
            if len(p) == 4:
                mmap[(p[0], p[2])] = p[3]
    return cmap, mmap


def measure_invariance(libs: list[dict[str, Any]]) -> dict[str, Any]:
    """Metric 3: Cross-JDK, Cross-Compiler (ECJ), and Relocation Invariance across 15 libraries."""
    bc_v3 = load_pynorm_v3()
    from sbom_recovery import bytecode as bc_v4

    variants = ("javac8", "javac11", "javac17", "ecj8", "reloc8")
    all_jars = [JARS_DIR / lib["key"] / f"{v}.jar" for lib in libs for v in variants]
    jn_def_dir = extract_jnorm_hashes_parallel(all_jars, "invariance", "default")
    jn_agg_dir = extract_jnorm_hashes_parallel(all_jars, "invariance", "aggressive")

    pairs = [
        ("javac8_vs_javac11", "javac8", "javac11", False),
        ("javac8_vs_javac17", "javac8", "javac17", False),
        ("javac11_vs_javac17", "javac11", "javac17", False),
        ("javac8_vs_ecj8", "javac8", "ecj8", False),
        ("javac8_vs_reloc8", "javac8", "reloc8", True),
    ]

    methods_list = ["raw_sha", "raw_unq", "py_v3", "py_v4", "jnorm_default", "jnorm_aggressive"]
    agg: dict[str, dict[str, dict[str, int]]] = {
        pname: {
            m: {"cls_shared": 0, "cls_match": 0, "cls_fail": 0, "meth_shared": 0, "meth_match": 0}
            for m in methods_list
        }
        for pname, _, _, _ in pairs
    }
    per_lib_summary: dict[str, dict[str, Any]] = {}

    for lib in libs:
        k = lib["key"]
        pkg_slash = lib["pkg"].replace(".", "/")
        reloc_slash = "com/acme/shaded/" + lib["pkg"].rsplit(".", 1)[-1]

        def norm_rel_path(internal: str, is_reloc: bool) -> str:
            if is_reloc and internal.startswith(reloc_slash + "/"):
                return pkg_slash + internal[len(reloc_slash):]
            return internal

        # Parse all 5 variants once per library
        v3_data, v4_data, jd_cls, jd_mth, ja_cls, ja_mth = {}, {}, {}, {}, {}, {}
        for v in variants:
            jp = JARS_DIR / k / f"{v}.jar"
            is_rel = (v == "reloc8")
            raw3 = extract_py_jar_fingerprints(jp, bc_v3)
            raw4 = extract_py_jar_fingerprints(jp, bc_v4)
            v3_data[v] = {norm_rel_path(c, is_rel): d for c, d in raw3.items()}
            v4_data[v] = {norm_rel_path(c, is_rel): d for c, d in raw4.items()}
            jc_d, jm_d = load_jnorm_tsv(jn_def_dir, jp)
            jc_a, jm_a = load_jnorm_tsv(jn_agg_dir, jp)
            jd_cls[v] = {norm_rel_path(c, is_rel): h for c, h in jc_d.items()}
            jd_mth[v] = {(norm_rel_path(c, is_rel), s): h for (c, s), h in jm_d.items()}
            ja_cls[v] = {norm_rel_path(c, is_rel): h for c, h in jc_a.items()}
            ja_mth[v] = {(norm_rel_path(c, is_rel), s): h for (c, s), h in jm_a.items()}

        per_lib_summary[k] = {"classes_javac8": len(v4_data["javac8"])}

        for pname, va, vb, _is_rel in pairs:
            shared_c = sorted(set(v4_data[va]) & set(v4_data[vb]))
            # Python-based methods: raw_sha, raw_unq, py_v3, py_v4
            for c in shared_c:
                a4, b4 = v4_data[va][c], v4_data[vb][c]
                a3, b3 = v3_data[va].get(c), v3_data[vb].get(c)

                agg[pname]["raw_sha"]["cls_shared"] += 1
                if a4["raw_sha"] == b4["raw_sha"]:
                    agg[pname]["raw_sha"]["cls_match"] += 1

                agg[pname]["raw_unq"]["cls_shared"] += 1
                if a4["raw_unq_cls"] == b4["raw_unq_cls"]:
                    agg[pname]["raw_unq"]["cls_match"] += 1

                agg[pname]["py_v3"]["cls_shared"] += 1
                if a3 and b3 and a3["norm_cls"] == b3["norm_cls"]:
                    agg[pname]["py_v3"]["cls_match"] += 1

                agg[pname]["py_v4"]["cls_shared"] += 1
                if a4["norm_cls"] == b4["norm_cls"]:
                    agg[pname]["py_v4"]["cls_match"] += 1

                shared_m = set(a4["meth_norm"]) & set(b4["meth_norm"])
                for mk in shared_m:
                    agg[pname]["raw_unq"]["meth_shared"] += 1
                    if a4["meth_raw"][mk] == b4["meth_raw"][mk]:
                        agg[pname]["raw_unq"]["meth_match"] += 1

                    agg[pname]["py_v3"]["meth_shared"] += 1
                    if a3 and b3 and mk in a3["meth_norm"] and mk in b3["meth_norm"] and a3["meth_norm"][mk] == b3["meth_norm"][mk]:
                        agg[pname]["py_v3"]["meth_match"] += 1

                    agg[pname]["py_v4"]["meth_shared"] += 1
                    if a4["meth_norm"][mk] == b4["meth_norm"][mk]:
                        agg[pname]["py_v4"]["meth_match"] += 1

            # jNorm Default & Aggressive (over the exact same shared_c universe so FAIL counts fairly!)
            for jname, jcls, jmth in (("jnorm_default", jd_cls, jd_mth), ("jnorm_aggressive", ja_cls, ja_mth)):
                for c in shared_c:
                    agg[pname][jname]["cls_shared"] += 1
                    ha = jcls[va].get(c, "FAIL")
                    hb = jcls[vb].get(c, "FAIL")
                    if ha == "FAIL" or hb == "FAIL":
                        agg[pname][jname]["cls_fail"] += 1
                    elif ha == hb:
                        agg[pname][jname]["cls_match"] += 1
                # Method level on shared classes where both parsed
                ma_by_c: dict[str, dict[str, str]] = {}
                mb_by_c: dict[str, dict[str, str]] = {}
                for (c, sig), h in jmth[va].items():
                    ma_by_c.setdefault(c, {})[sig] = h
                for (c, sig), h in jmth[vb].items():
                    mb_by_c.setdefault(c, {})[sig] = h
                for c in shared_c:
                    ma = ma_by_c.get(c, {})
                    mb = mb_by_c.get(c, {})
                    for sig in set(ma) & set(mb):
                        agg[pname][jname]["meth_shared"] += 1
                        if ma[sig] == mb[sig]:
                            agg[pname][jname]["meth_match"] += 1

            # Record per-lib javac8 vs javac17 & ecj8 highlights
            if pname in ("javac8_vs_javac17", "javac8_vs_ecj8"):
                c4 = sum(1 for c in shared_c if v4_data[va][c]["norm_cls"] == v4_data[vb][c]["norm_cls"])
                c3 = sum(1 for c in shared_c if c in v3_data[va] and c in v3_data[vb] and v3_data[va][c]["norm_cls"] == v3_data[vb][c]["norm_cls"])
                cjd = sum(1 for c in shared_c if jd_cls[va].get(c, "FAIL") != "FAIL" and jd_cls[va].get(c) == jd_cls[vb].get(c))
                cja = sum(1 for c in shared_c if ja_cls[va].get(c, "FAIL") != "FAIL" and ja_cls[va].get(c) == ja_cls[vb].get(c))
                per_lib_summary[k][pname] = {
                    "shared_classes": len(shared_c),
                    "py_v3_pct": round(100.0 * c3 / len(shared_c), 1) if shared_c else 0.0,
                    "py_v4_pct": round(100.0 * c4 / len(shared_c), 1) if shared_c else 0.0,
                    "jnorm_def_pct": round(100.0 * cjd / len(shared_c), 1) if shared_c else 0.0,
                    "jnorm_agg_pct": round(100.0 * cja / len(shared_c), 1) if shared_c else 0.0,
                }

    # Format percentages
    formatted: dict[str, Any] = {"pairs": {}, "per_lib": per_lib_summary}
    for pname, mdict in agg.items():
        formatted["pairs"][pname] = {}
        print(f"\n[Invariance] === {pname} ===", flush=True)
        for mname, st in mdict.items():
            cs = st["cls_shared"]
            cm = st["cls_match"]
            cf = st["cls_fail"]
            ms = st["meth_shared"]
            mm = st["meth_match"]
            nonfail_c = cs - cf
            rec = {
                **st,
                "cls_pct_all": round(100.0 * cm / cs, 2) if cs else 0.0,
                "cls_pct_nonfail": round(100.0 * cm / nonfail_c, 2) if nonfail_c else 0.0,
                "meth_pct": round(100.0 * mm / ms, 2) if ms else None,
            }
            formatted["pairs"][pname][mname] = rec
            mstr = f"{rec['meth_pct']:6.2f}% ({mm}/{ms})" if rec["meth_pct"] is not None else "   N/A"
            fstr = f" [fail={cf}]" if cf else ""
            print(
                f"  {mname:17s} | Class: {rec['cls_pct_all']:6.2f}% ({cm:4d}/{cs}){fstr:12s} | Method: {mstr}",
                flush=True,
            )
    return formatted


def measure_patch_collisions() -> dict[str, Any]:
    """Metric 4a & 4b: Real-world CVE patch collisions (48 CVEs) + 4 JDK 17 Security Micro-Probes."""
    bc_v3 = load_pynorm_v3()
    from sbom_recovery import bytecode as bc_v4

    # Collect 48 real CVE boundary (vuln_jar, fixed_jar, touched_methods)
    cve_pairs: list[dict[str, Any]] = []
    # 1. 43 resolved CVEs from ondemand_bench
    db_path = ROOT / "pilot/work/ondemand_bench/cache/forms_cache.db"
    jars_cache = ROOT / "pilot/work/ondemand_bench/cache/jars"
    conn = sqlite3.connect(str(db_path))
    for ga, cve, meta_s, form_s in conn.execute(
        "SELECT ga, cve, meta_json, form_json FROM resolved_forms WHERE status='resolved' ORDER BY cve"
    ):
        meta = json.loads(meta_s or "{}")
        form = json.loads(form_s or "{}")
        vvers = meta.get("vuln_versions") or []
        fvers = meta.get("fixed_versions") or []
        if not vvers or not fvers:
            continue
        g, a = ga.split(":", 1)
        vj = jars_cache / f"{g}__{a}__{vvers[0]}.jar"
        fj = jars_cache / f"{g}__{a}__{fvers[0]}.jar"
        if vj.is_file() and fj.is_file():
            touched = {(tm["class"], tm["method"]) for tm in (form.get("touched_methods") or [])}
            cve_pairs.append({"cve": cve, "ga": ga, "vuln_jar": vj, "fixed_jar": fj, "touched": touched})
    conn.close()

    # 2. 5 pilot CVEs from pilot/libraries.json + pilot/results/fix_methods.json
    libs_pilot = json.loads((ROOT / "pilot/libraries.json").read_text())["libraries"]
    fix_methods = json.loads((ROOT / "pilot/results/fix_methods.json").read_text())
    for lp in libs_pilot:
        k = lp["key"]
        a = lp["artifact"]
        fix_idx = lp["reference"].index(lp["fixed"])
        vver = lp["reference"][fix_idx - 1]
        fver = lp["fixed"]
        vj = ROOT / "pilot/work/central" / f"{a}-{vver}.jar"
        fj = ROOT / "pilot/work/central" / f"{a}-{fver}.jar"
        if vj.is_file() and fj.is_file():
            fm = fix_methods.get(k, {})
            touched = {(m["class"], m["method"]) for m in (fm.get("methods") or [])}
            cve_pairs.append({
                "cve": fm.get("cve", lp.get("cve", k)),
                "ga": f"{lp['group']}:{a}",
                "vuln_jar": vj,
                "fixed_jar": fj,
                "touched": touched,
            })

    # First parse ALL 96 full CVE JARs with PyNorm v3 & v4 (takes only a few seconds total!),
    # identify all raw-changed classes per (vuln_jar, fixed_jar), and build focused mini-JARs
    # containing those classes + their nest siblings (Outer / Outer$*) so jNorm finishes all
    # 48 real CVEs (including 28 MB graylog2-server JARs) without SootUp 900s OOM/timeouts.
    py3_cache: dict[Path, dict] = {}
    py4_cache: dict[Path, dict] = {}
    t_py_cve0 = time.perf_counter()
    unique_full_jars = sorted({p["vuln_jar"] for p in cve_pairs} | {p["fixed_jar"] for p in cve_pairs})
    for jp in unique_full_jars:
        py3_cache[jp] = extract_py_jar_fingerprints(jp, bc_v3)
        py4_cache[jp] = extract_py_jar_fingerprints(jp, bc_v4)
    py_full_cve_scan_sec = round(time.perf_counter() - t_py_cve0, 2)
    print(f"[Patch Collision] PyNorm v3+v4 scanned ALL {len(unique_full_jars)} full CVE JARs in {py_full_cve_scan_sec}s", flush=True)

    mini_dir = BENCH / "cve_mini_jars"
    mini_dir.mkdir(parents=True, exist_ok=True)
    mini_map: dict[tuple[Path, Path], tuple[Path, Path]] = {}
    mini_jars_to_run: list[Path] = [PROBES_DIR / "probes_vuln.jar", PROBES_DIR / "probes_fixed.jar"]

    def build_mini_jar(src_jar: Path, dst_jar: Path, target_nests: set[str]) -> None:
        if dst_jar.is_file():
            return
        with zipfile.ZipFile(src_jar, "r") as zin, zipfile.ZipFile(dst_jar, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                nm = info.filename
                if info.is_dir() or not nm.endswith(".class"):
                    continue
                if nm.startswith("META-INF/"):
                    continue
                nest = nm[:-6].split("$", 1)[0]
                if nest in target_nests:
                    zout.writestr(nm, zin.read(nm))

    for idx, item in enumerate(cve_pairs):
        vj, fj = item["vuln_jar"], item["fixed_jar"]
        if (vj, fj) in mini_map:
            continue
        v4, f4 = py4_cache[vj], py4_cache[fj]
        # Collect nests of any class with a raw-changed method or in touched_methods
        nests: set[str] = {cls.split("$", 1)[0] for cls, _ in item["touched"]}
        for cls in set(v4) & set(f4):
            vm, fm = v4[cls]["meth_raw"], f4[cls]["meth_raw"]
            if any(vm[mk] != fm[mk] for mk in set(vm) & set(fm)):
                nests.add(cls.split("$", 1)[0])
        mv = mini_dir / f"p{idx:02d}_vuln__{vj.name}"
        mf = mini_dir / f"p{idx:02d}_fixed__{fj.name}"
        build_mini_jar(vj, mv, nests)
        build_mini_jar(fj, mf, nests)
        mini_map[(vj, fj)] = (mv, mf)
        mini_jars_to_run.extend([mv, mf])

    jn_def_dir = extract_jnorm_hashes_parallel(mini_jars_to_run, "cve_patches_mini", "default")
    jn_agg_dir = extract_jnorm_hashes_parallel(mini_jars_to_run, "cve_patches_mini", "aggressive")

    jnd_cache: dict[Path, tuple] = {}
    jna_cache: dict[Path, tuple] = {}

    def get_jnorm_pair(mini_jar: Path):
        if mini_jar not in jnd_cache:
            jnd_cache[mini_jar] = load_jnorm_tsv(jn_def_dir, mini_jar)
            jna_cache[mini_jar] = load_jnorm_tsv(jn_agg_dir, mini_jar)
        return jnd_cache[mini_jar], jna_cache[mini_jar]

    # Evaluate Set T (CVE-touched raw-changed methods) & Set A (all raw-changed methods)
    stats = {
        bucket: {m: {"total": 0, "collisions": 0, "examples": []} for m in ("py_v3", "py_v4", "jnorm_default", "jnorm_aggressive")}
        for bucket in ("cve_touched", "all_changed")
    }
    seen_jar_pairs: set[tuple[Path, Path]] = set()
    seen_touched_keys: set[tuple[str, str, str, str]] = set()

    for item in cve_pairs:
        vj, fj = item["vuln_jar"], item["fixed_jar"]
        mv, mf = mini_map[(vj, fj)]
        v3, v4 = py3_cache[vj], py4_cache[vj]
        f3, f4 = py3_cache[fj], py4_cache[fj]
        (_, jmd_v), (_, jma_v) = get_jnorm_pair(mv)
        (_, jmd_f), (_, jma_f) = get_jnorm_pair(mf)
        do_all_bucket = (vj, fj) not in seen_jar_pairs
        seen_jar_pairs.add((vj, fj))

        for cls in sorted(set(v4) & set(f4)):
            vm4, fm4 = v4[cls]["meth_raw"], f4[cls]["meth_raw"]
            vn4, fn4 = v4[cls]["meth_norm"], f4[cls]["meth_norm"]
            vn3 = v3[cls]["meth_norm"] if cls in v3 else {}
            fn3 = f3[cls]["meth_norm"] if cls in f3 else {}

            for (mn, md) in sorted(set(vm4) & set(fm4)):
                if vm4[(mn, md)] == fm4[(mn, md)]:
                    continue  # raw bytecode unchanged
                is_touched = (cls, mn) in item["touched"]
                buckets = []
                if is_touched and (item["cve"], cls, mn, md) not in seen_touched_keys:
                    seen_touched_keys.add((item["cve"], cls, mn, md))
                    buckets.append("cve_touched")
                if do_all_bucket:
                    buckets.append("all_changed")
                if not buckets:
                    continue

                jsig = jvm_desc_to_jimple_sig(mn, md)
                label = f"{item['cve']}::{cls}.{mn}{md}"

                for b in buckets:
                    # PyNorm v3
                    if (mn, md) in vn3 and (mn, md) in fn3:
                        stats[b]["py_v3"]["total"] += 1
                        if vn3[(mn, md)] == fn3[(mn, md)]:
                            stats[b]["py_v3"]["collisions"] += 1
                            if len(stats[b]["py_v3"]["examples"]) < 15:
                                stats[b]["py_v3"]["examples"].append(label)
                    # PyNorm v4
                    stats[b]["py_v4"]["total"] += 1
                    if vn4[(mn, md)] == fn4[(mn, md)]:
                        stats[b]["py_v4"]["collisions"] += 1
                        if len(stats[b]["py_v4"]["examples"]) < 15:
                            stats[b]["py_v4"]["examples"].append(label)
                    # jNorm Default
                    if (cls, jsig) in jmd_v and (cls, jsig) in jmd_f:
                        stats[b]["jnorm_default"]["total"] += 1
                        if jmd_v[(cls, jsig)] == jmd_f[(cls, jsig)]:
                            stats[b]["jnorm_default"]["collisions"] += 1
                            if len(stats[b]["jnorm_default"]["examples"]) < 15:
                                stats[b]["jnorm_default"]["examples"].append(label)
                    # jNorm Aggressive
                    if (cls, jsig) in jma_v and (cls, jsig) in jma_f:
                        stats[b]["jnorm_aggressive"]["total"] += 1
                        if jma_v[(cls, jsig)] == jma_f[(cls, jsig)]:
                            stats[b]["jnorm_aggressive"]["collisions"] += 1
                            if len(stats[b]["jnorm_aggressive"]["examples"]) < 15:
                                stats[b]["jnorm_aggressive"]["examples"].append(label)

    # 4b. Controlled JDK 17 Security Micro-Probes
    pv_jar = PROBES_DIR / "probes_vuln.jar"
    pf_jar = PROBES_DIR / "probes_fixed.jar"
    pv3, pv4 = extract_py_jar_fingerprints(pv_jar, bc_v3), extract_py_jar_fingerprints(pv_jar, bc_v4)
    pf3, pf4 = extract_py_jar_fingerprints(pf_jar, bc_v3), extract_py_jar_fingerprints(pf_jar, bc_v4)
    (_, jpd_v), (_, jpa_v) = get_jnorm_pair(pv_jar)
    (_, jpd_f), (_, jpa_f) = get_jnorm_pair(pf_jar)
    pcls = "probe/SecurityProbes"
    probe_results: dict[str, dict[str, str]] = {}
    for (mn, md) in sorted(pv4[pcls]["meth_raw"]):
        if mn == "<init>":
            continue
        jsig = jvm_desc_to_jimple_sig(mn, md)
        probe_results[mn] = {
            "raw_unq": "DISTINGUISHED" if pv4[pcls]["meth_raw"][(mn, md)] != pf4[pcls]["meth_raw"][(mn, md)] else "COLLISION",
            "py_v3": "DISTINGUISHED" if pv3[pcls]["meth_norm"][(mn, md)] != pf3[pcls]["meth_norm"][(mn, md)] else "COLLISION",
            "py_v4": "DISTINGUISHED" if pv4[pcls]["meth_norm"][(mn, md)] != pf4[pcls]["meth_norm"][(mn, md)] else "COLLISION",
            "jnorm_default": "DISTINGUISHED" if jpd_v[(pcls, jsig)] != jpd_f[(pcls, jsig)] else "COLLISION",
            "jnorm_aggressive": "DISTINGUISHED" if jpa_v[(pcls, jsig)] != jpa_f[(pcls, jsig)] else "COLLISION",
        }

    # Format & print summary
    out_real: dict[str, Any] = {
        "n_cves": len(cve_pairs),
        "n_unique_jar_pairs": len(seen_jar_pairs),
        "py_v3_v4_full_96_jars_sec": py_full_cve_scan_sec,
    }
    for b, md in stats.items():
        out_real[b] = {}
        print(f"\n[Patch Collision] === Real CVEs ({b}) ===", flush=True)
        for m, st in md.items():
            pct = round(100.0 * st["collisions"] / st["total"], 2) if st["total"] else 0.0
            out_real[b][m] = {**st, "collision_rate_pct": pct}
            print(f"  {m:17s}: {st['collisions']:3d} / {st['total']:4d} ({pct:5.2f}%)  examples={st['examples'][:3]}", flush=True)

    print("\n[Patch Collision] === JDK 17 Security Micro-Probes ===", flush=True)
    for pn, res in probe_results.items():
        print(f"  {pn:16s}: {res}", flush=True)

    return {"real_cves": out_real, "security_probes": probe_results}


def run_unconfounded_ablation() -> dict[str, Any]:
    """Metric 4c: 107-variant ablation holding Full DB S1 and match_scoped_origin5 100% identical."""
    bc_v3 = load_pynorm_v3()
    from sbom_recovery import bytecode as bc_v4
    from sbom_recovery.matcher import ReferenceEntry, ReferenceIndex
    from sbom_recovery.metrics import classification_metrics

    work = ROOT / "pilot" / "work"
    libs = json.loads((ROOT / "pilot" / "libraries.json").read_text())["libraries"]
    lib_by_key = {l["key"]: l for l in libs}
    variant_rows = [
        r for r in csv.DictReader((RESULTS / "variants.csv").open(encoding="utf-8"))
        if r["library"] != "snakeyaml"
    ]
    ve_map: dict[tuple[str, str], dict] = {}
    for r in csv.DictReader((RESULTS / "vulnevidence.csv").open(encoding="utf-8")):
        k = (r["library"], r["query"])
        if r["set"].startswith("pilot variants (truth = source)"):
            ve_map.setdefault(k, {})["truth_source"] = r["truth"]
        elif r["set"].startswith("pilot variants (truth = binary"):
            ve_map.setdefault(k, {})["truth_binary"] = r["truth"]

    def read_tsv_full(path: Path) -> tuple[set[int], dict[int, str], dict[int, set[str]]]:
        unq: set[int] = set()
        pkgs: dict[int, str] = {}
        hnames: dict[int, set[str]] = {}
        if not path.is_file():
            return unq, pkgs, hnames
        for line in path.read_text(encoding="utf-8").splitlines():
            p = line.split("\t")
            if len(p) != 4 or not p[3].lstrip("-").isdigit():
                continue
            h = int(p[3])
            unq.add(h)
            hnames.setdefault(h, set()).add(p[0])
            if "/" in p[0] and h not in pkgs:
                pkgs[h] = p[0].rsplit("/", 1)[0]
        return unq, pkgs, hnames

    # Build Full DB (S1) indexes for all 4 normalizers
    aff_by_ga: dict[str, set[str]] = {}
    def build_tsv_idx(hdir: Path) -> ReferenceIndex:
        entries = []
        for lib in libs:
            g, a = lib["group"], lib["artifact"]
            ga = f"{g}:{a}"
            fix_idx = lib["reference"].index(lib["fixed"])
            aff_by_ga[ga] = set(lib["reference"][:fix_idx])
            for v in lib["reference"]:
                unq, pkgs, _ = read_tsv_full(hdir / f"{a}-{v}.jar.tsv")
                if unq:
                    entries.append(ReferenceEntry(group=g, artifact=a, version=v, unqualified_hashes=unq, hash_to_pkg=pkgs))
        return ReferenceIndex(entries)

    def build_py_idx(mod) -> ReferenceIndex:
        entries = []
        for lib in libs:
            g, a = lib["group"], lib["artifact"]
            for v in lib["reference"]:
                jp = work / "central" / f"{a}-{v}.jar"
                if not jp.is_file():
                    continue
                prof = mod.analyze_jar(jp, inspect_nested=False)
                if prof.norm_hashes:
                    entries.append(ReferenceEntry(group=g, artifact=a, version=v, unqualified_hashes=prof.norm_hashes, hash_to_pkg=prof.hash_to_pkg))
        return ReferenceIndex(entries)

    idx_raw = build_tsv_idx(work / "hashes")
    idx_jn = build_tsv_idx(work / "jnorm_hashes3")
    idx_v3 = build_py_idx(bc_v3)
    idx_v4 = build_py_idx(bc_v4)

    # Precompute query hashes + hash_to_names for ALL 4 normalizers identically
    q_cache: dict[str, dict[str, tuple[set[int], dict[int, set[str]]]]] = {
        "raw_unq": {}, "py_v3": {}, "py_v4": {}, "jnorm_agg": {},
    }
    for row in variant_rows:
        qk = f"{row['library']}__{row['variant']}"
        unq_r, _, hn_r = read_tsv_full(work / "hashes" / f"{qk}.jar.tsv")
        q_cache["raw_unq"][qk] = (unq_r, hn_r)
        unq_j, _, hn_j = read_tsv_full(work / "jnorm_hashes3" / f"{qk}.jar.tsv")
        q_cache["jnorm_agg"][qk] = (unq_j, hn_j)
        jp = work / "variants" / f"{qk}.jar"
        if jp.is_file():
            p3 = bc_v3.analyze_jar(jp, inspect_nested=False)
            p4 = bc_v4.analyze_jar(jp, inspect_nested=False)
            q_cache["py_v3"][qk] = (p3.norm_hashes, p3.hash_to_names)
            q_cache["py_v4"][qk] = (p4.norm_hashes, p4.hash_to_names)
        else:
            q_cache["py_v3"][qk] = (set(), {})
            q_cache["py_v4"][qk] = (set(), {})

    indexes = {"raw_unq": idx_raw, "py_v3": idx_v3, "py_v4": idx_v4, "jnorm_agg": idx_jn}
    out: dict[str, Any] = {}
    for truth_mode in ("binary", "source"):
        out[truth_mode] = {}
        print(f"\n[Unconfounded 107-Variant Ablation] === truth={truth_mode} (Full DB S1) ===", flush=True)
        for coh in (False, True):
            coh_key = "coherence_on" if coh else "coherence_off"
            out[truth_mode][coh_key] = {}
            for norm_key in ("raw_unq", "py_v3", "py_v4", "jnorm_agg"):
                idx = indexes[norm_key]
                rows = []
                for row in variant_rows:
                    key, var = row["library"], row["variant"]
                    lib = lib_by_key[key]
                    ga = f"{lib['group']}:{lib['artifact']}"
                    ve = ve_map.get((key, var))
                    if truth_mode == "binary":
                        actual = (ve["truth_binary"] == "True") if (ve and "truth_binary" in ve) else (row["vulnerable_code_present"] == "True")
                    else:
                        actual = (ve["truth_source"] == "True") if (ve and "truth_source" in ve) else (row["vulnerable_code_present"] == "True")
                    unq, hnames = q_cache[norm_key][f"{key}__{var}"]
                    matches = idx.match_scoped_origin5(unq, query_hash_to_names=(hnames if coh else None))
                    hit = next((m for m in matches if m.ga == ga), None)
                    if hit and any(v in aff_by_ga[ga] for v in hit.candidate_versions):
                        decision = "affected"
                        conf = hit.confidence_score
                    else:
                        decision = "clear"
                        conf = hit.confidence_score if hit else 0.50
                    rows.append({"query_id": f"{key}__{var}", "actual": actual, "decision": decision, "confidence": conf})
                m = classification_metrics(rows)
                out[truth_mode][coh_key][norm_key] = m
                print(
                    f"  {coh_key:13s} | {norm_key:10s} | P={m['precision']:.3f}  R={m['recall']:.3f}  F1={m['f1']:.3f}  TP={m['tp']} FP={m['fp']} FN={m['fn']}",
                    flush=True,
                )
    return out


def main() -> None:
    if len(sys.argv) >= 3 and sys.argv[1] == "--worker":
        run_worker_mode(sys.argv[2], sys.argv[3:])
        return

    manifest = json.loads((BENCH / "manifest.json").read_text(encoding="utf-8"))
    # Filter to libraries that built all 5 variants cleanly
    complete_libs = [
        lib for lib in manifest
        if all((JARS_DIR / lib["key"] / f"{v}.jar").is_file() for v in ("javac8", "javac11", "javac17", "ecj8", "reloc8"))
    ]
    print(f"Loaded {len(complete_libs)}/{len(manifest)} complete 5-variant libraries.", flush=True)

    t0 = time.perf_counter()
    speed_cache_path = BENCH / "speed_ram_cache.json"
    skip_speed = "--skip-speed" in sys.argv
    if skip_speed and speed_cache_path.is_file():
        speed_ram = json.loads(speed_cache_path.read_text(encoding="utf-8"))
        print(f"Loaded cached speed_ram from {speed_cache_path}", flush=True)
    elif skip_speed:
        speed_ram = {}
        print("Skipping speed_ram (--skip-speed)", flush=True)
    else:
        speed_ram = measure_speed_and_ram(complete_libs)
        speed_cache_path.write_text(json.dumps(speed_ram, indent=2), encoding="utf-8")

    invariance = measure_invariance(complete_libs)
    patch_coll = measure_patch_collisions()
    ablation = run_unconfounded_ablation()

    result = {
        "corpus": {
            "n_libraries": len(complete_libs),
            "libraries": [{"key": l["key"], "ga": l["ga"], "version": l["version"]} for l in complete_libs],
        },
        "metric_1_2_speed_ram": speed_ram,
        "metric_3_invariance": invariance,
        "metric_4_patch_collision": patch_coll,
        "metric_4c_unconfounded_ablation_107": ablation,
        "total_eval_wall_sec": round(time.perf_counter() - t0, 1),
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    out_path = RESULTS / "bytecode_norm_eval.json"
    out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"\nSaved complete evaluation results to {out_path} ({result['total_eval_wall_sec']}s)", flush=True)


if __name__ == "__main__":
    main()
