#!/usr/bin/env python3
"""Controlled Reachability Evaluation: Ours v5 (Typed Transitive CHA) vs Rasheed CP PoC vs SootUp CHA.

Evaluates on two complementary benchmarks:
  1) 8 Real javac-17 Micro-Benchmarks covering the Rasheed et al. (arXiv:2604.21278) Reachability Taxonomy:
       M1: Type-1 Static Direct Call (main -> direct -> sink)              [truth: REACHABLE]
       M2: Type-1 Unreachable Dead Method (main -> safe; dead -> sink)     [truth: UNREACHABLE]
       M3: Type-1 Overload Trap (main -> sink(int); vuln = sink(String))   [truth: UNREACHABLE]
       M4: Type-2 Transitive 3-Level CHA (main -> Base -> Mid -> Leaf)     [truth: REACHABLE]
       M5: Type-2 Interface Dispatch (main -> Handler -> VulnHandler)      [truth: REACHABLE]
       M6: Type-2 LambdaMetafactory (main -> Runnable r = () -> sink())    [truth: REACHABLE]
       M7: Type-3 Reflection (Class.forName + getMethod + invoke)          [truth: TYPE3_REFLECTION]
       M8: Framework Entry-Point (@RestController controller -> sink)      [truth: REACHABLE]
  2) Real-World JARs (commons-io, flink-shaded-netty q07, real_corpus Spring Boot / fat JAR):
       Compares Ours v5 (pure-Python) vs Real SootUp CHA (Docker JVM) on verdict agreement,
       graph size, wall-clock latency, and peak RSS.

Outputs:
  pilot/results/reachability_eval.json
"""
from __future__ import annotations

import json
import os
import resource
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sbom_recovery.bytecode import analyze_jar  # noqa: E402
from sbom_recovery.reachability import analyze_reachability  # noqa: E402

WORK = ROOT / "pilot" / "work"
RESULTS = ROOT / "pilot" / "results"


# --------------------------------------------------------------------------- Rasheed Constant-Pool PoC Baseline

def rasheed_cp_baseline(jar_path: Path, target_class_simple: str, target_method: str) -> dict[str, Any]:
    """Naive Constant-Pool PoC baseline (class/method reference scan without call graph or descriptor typing)."""
    t0 = time.perf_counter()
    prof = analyze_jar(jar_path, inspect_nested=True, collect_calls=True, keep_classes=True)
    hit_caller = None
    for ci in prof.classes:
        if ci.simple_name == target_class_simple:
            continue
        for m in ci.methods.values():
            for _op, callee_cls, callee_m, _desc in m.full_calls:
                callee_sn = callee_cls.rsplit("/", 1)[-1]
                if callee_sn == target_class_simple and callee_m == target_method:
                    hit_caller = f"{ci.internal_name}.{m.name}"
                    break
            if hit_caller:
                break
        if hit_caller:
            break
    ms = (time.perf_counter() - t0) * 1000.0
    return {
        "reachable": hit_caller is not None,
        "caller": hit_caller or "",
        "elapsed_ms": round(ms, 2),
    }


# --------------------------------------------------------------------------- Real SootUp CHA Baseline (Docker)

def run_sootup_cha(
    jar_path: Path,
    targets: list[str],
    entries: list[str] | None = None,
) -> dict[str, Any]:
    uid, gid = os.getuid(), os.getgid()
    rel_jar = os.path.relpath(jar_path.resolve(), ROOT)
    cmd = [
        "docker", "run", "--rm", "-u", f"{uid}:{gid}",
        "-v", f"{ROOT}:/repo",
        "maven:3.9.11-eclipse-temurin-17",
        "java", "-Xmx1536m",
        "-cp", "/repo/third_party/jnorm-tool/jnorm-core/target/jnorm-core-2.0.0.jar:/repo/pilot/work/java_bins",
        "SootUpCallGraphBench",
        "--jar", f"/repo/{rel_jar}",
    ]
    for e in (entries or []):
        cmd.extend(["--entry", e])
    for t in targets:
        cmd.extend(["--target", t])
    t0 = time.perf_counter()
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    wall_ms = (time.perf_counter() - t0) * 1000.0
    for line in res.stdout.splitlines():
        if line.startswith("SOOTUP_CG\t"):
            data = json.loads(line.split("\t", 1)[1])
            data["docker_wall_ms"] = round(wall_ms, 2)
            return data
    raise RuntimeError(f"SootUpCallGraphBench failed rc={res.returncode}: {res.stderr[-600:]}")


# --------------------------------------------------------------------------- 8 Real javac-17 Micro-Benchmarks

SINK_SRC = "package vulnlib; public class Sink { public static void vuln(String s) { System.out.println(s); } }"
SINK_OVERLOAD_SRC = (
    "package vulnlib; public class Sink { "
    "public static void vuln(int x) { System.out.println(x); } "
    "public static void vuln(String s) { System.out.println(s); } }"
)

MICRO_CASES: list[dict[str, Any]] = [
    {
        "id": "M1_type1_static_direct",
        "taxonomy": "TYPE1_STATIC",
        "truth_reachable": True,
        "truth_reflection": False,
        "target_class": "vulnlib/Sink",
        "target_method": "vuln",
        "target_desc": "(Ljava/lang/String;)V",
        "sootup_target": "vulnlib/Sink#vuln(String)",
        "sources": {
            "vulnlib/Sink.java": SINK_SRC,
            "app/App.java": "package app; import vulnlib.Sink; public class App { public static void main(String[] a) { Sink.vuln(\"hi\"); } }",
        },
    },
    {
        "id": "M2_type1_unreachable_dead",
        "taxonomy": "UNREACHABLE",
        "truth_reachable": False,
        "truth_reflection": False,
        "target_class": "vulnlib/Sink",
        "target_method": "vuln",
        "target_desc": "(Ljava/lang/String;)V",
        "sootup_target": "vulnlib/Sink#vuln(String)",
        "sources": {
            "vulnlib/Sink.java": SINK_SRC,
            "app/App.java": (
                "package app; import vulnlib.Sink; public class App { "
                "public static void main(String[] a) { safe(); } "
                "private static void safe() { System.out.println(\"ok\"); } "
                "private static void deadHelper() { Sink.vuln(\"never\"); } }"
            ),
        },
    },
    {
        "id": "M3_type1_overload_trap",
        "taxonomy": "UNREACHABLE",
        "truth_reachable": False,
        "truth_reflection": False,
        "target_class": "vulnlib/Sink",
        "target_method": "vuln",
        "target_desc": "(Ljava/lang/String;)V",
        "sootup_target": "vulnlib/Sink#vuln(String)",
        "sources": {
            "vulnlib/Sink.java": SINK_OVERLOAD_SRC,
            "app/App.java": "package app; import vulnlib.Sink; public class App { public static void main(String[] a) { Sink.vuln(42); } }",
        },
    },
    {
        "id": "M4_type2_cha_3level_transitive",
        "taxonomy": "TYPE2_DYNAMIC_CHA",
        "truth_reachable": True,
        "truth_reflection": False,
        "target_class": "vulnlib/Sink",
        "target_method": "vuln",
        "target_desc": "(Ljava/lang/String;)V",
        "sootup_target": "vulnlib/Sink#vuln(String)",
        "sources": {
            "vulnlib/Sink.java": SINK_SRC,
            "app/Base.java": "package app; public abstract class Base { public abstract void run(String s); }",
            "app/Mid.java": "package app; public abstract class Mid extends Base {}",
            "app/Leaf.java": "package app; import vulnlib.Sink; public class Leaf extends Mid { @Override public void run(String s) { Sink.vuln(s); } }",
            "app/App.java": (
                "package app; public class App { "
                "public static void main(String[] a) { invoke(new Leaf(), \"x\"); } "
                "static void invoke(Base b, String s) { b.run(s); } }"
            ),
        },
    },
    {
        "id": "M5_type2_interface_dispatch",
        "taxonomy": "TYPE2_DYNAMIC_CHA",
        "truth_reachable": True,
        "truth_reflection": False,
        "target_class": "vulnlib/Sink",
        "target_method": "vuln",
        "target_desc": "(Ljava/lang/String;)V",
        "sootup_target": "vulnlib/Sink#vuln(String)",
        "sources": {
            "vulnlib/Sink.java": SINK_SRC,
            "app/Handler.java": "package app; public interface Handler { void handle(String s); }",
            "app/VulnHandler.java": "package app; import vulnlib.Sink; public class VulnHandler implements Handler { public void handle(String s) { Sink.vuln(s); } }",
            "app/App.java": (
                "package app; public class App { "
                "public static void main(String[] a) { dispatch(new VulnHandler(), \"p\"); } "
                "static void dispatch(Handler h, String s) { h.handle(s); } }"
            ),
        },
    },
    {
        "id": "M6_type2_lambda_metafactory",
        "taxonomy": "TYPE2_DYNAMIC_CHA",
        "truth_reachable": True,
        "truth_reflection": False,
        "target_class": "vulnlib/Sink",
        "target_method": "vuln",
        "target_desc": "(Ljava/lang/String;)V",
        "sootup_target": "vulnlib/Sink#vuln(String)",
        "sources": {
            "vulnlib/Sink.java": SINK_SRC,
            "app/App.java": (
                "package app; import vulnlib.Sink; public class App { "
                "public static void main(String[] a) { Runnable r = () -> Sink.vuln(\"lam\"); r.run(); } }"
            ),
        },
    },
    {
        "id": "M7_type3_reflection",
        "taxonomy": "TYPE3_REFLECTION",
        "truth_reachable": False,
        "truth_reflection": True,
        "target_class": "vulnlib/Sink",
        "target_method": "vuln",
        "target_desc": "(Ljava/lang/String;)V",
        "sootup_target": "vulnlib/Sink#vuln(String)",
        "sources": {
            "vulnlib/Sink.java": SINK_SRC,
            "app/App.java": (
                "package app; public class App { "
                "public static void main(String[] a) throws Exception { "
                "Class<?> c = Class.forName(\"vulnlib.Sink\"); "
                "c.getMethod(\"vuln\", String.class).invoke(null, \"ref\"); } }"
            ),
        },
    },
    {
        "id": "M8_framework_annotation_entry",
        "taxonomy": "TYPE1_STATIC",
        "truth_reachable": True,
        "truth_reflection": False,
        "target_class": "vulnlib/Sink",
        "target_method": "vuln",
        "target_desc": "(Ljava/lang/String;)V",
        "sootup_target": "vulnlib/Sink#vuln(String)",
        "sources": {
            "org/springframework/web/bind/annotation/RestController.java": (
                "package org.springframework.web.bind.annotation; "
                "import java.lang.annotation.*; "
                "@Retention(RetentionPolicy.RUNTIME) public @interface RestController {}"
            ),
            "vulnlib/Sink.java": SINK_SRC,
            "app/ApiController.java": (
                "package app; import org.springframework.web.bind.annotation.RestController; import vulnlib.Sink; "
                "@RestController public class ApiController { public void handle(String s) { Sink.vuln(s); } }"
            ),
        },
    },
]


def compile_micro_jars(out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    src_root = out_dir / "src"
    for case in MICRO_CASES:
        cid = case["id"]
        c_src = src_root / cid
        if c_src.exists():
            import shutil
            shutil.rmtree(c_src)
        c_src.mkdir(parents=True, exist_ok=True)
        for rel, content in case["sources"].items():
            p = c_src / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")

    uid, gid = os.getuid(), os.getgid()
    rel_out = os.path.relpath(out_dir.resolve(), ROOT)
    script = f"""
set -e
cd /repo/{rel_out}
for d in src/*; do
  cid=$(basename "$d")
  rm -rf "cls/$cid" && mkdir -p "cls/$cid"
  find "$d" -name "*.java" > "/tmp/srcs_$cid.txt"
  javac -d "cls/$cid" @"/tmp/srcs_$cid.txt"
  jar cf "$cid.jar" -C "cls/$cid" .
done
"""
    subprocess.run(
        ["docker", "run", "--rm", "-u", f"{uid}:{gid}", "-v", f"{ROOT}:/repo", "maven:3.9.11-eclipse-temurin-17", "bash", "-c", script],
        capture_output=True, text=True, check=True, timeout=180,
    )
    return {case["id"]: out_dir / f"{case['id']}.jar" for case in MICRO_CASES}


def main() -> None:
    t0 = time.perf_counter()
    micro_dir = WORK / "reachability_bench"
    jars = compile_micro_jars(micro_dir)

    micro_rows: list[dict[str, Any]] = []
    ours_correct = rasheed_correct = sootup_correct = 0

    for case in MICRO_CASES:
        cid = case["id"]
        jp = jars[cid]
        t_cls = case["target_class"]
        t_meth = case["target_method"]
        t_desc = case["target_desc"]
        t_sn = t_cls.rsplit("/", 1)[-1]

        # 1. Ours v5
        t1 = time.perf_counter()
        prof = analyze_jar(jp, inspect_nested=True, collect_calls=True, keep_classes=True)
        r_ours = analyze_reachability(
            jp,
            [{"class": t_cls, "method": t_meth, "desc": t_desc}],
            profile=prof,
        )
        ours_ms = (time.perf_counter() - t1) * 1000.0
        ours_reach = r_ours.status == "REACHABLE"
        ours_refl = r_ours.status == "REACHABLE_REFLECTION" and r_ours.reachability_type == "TYPE3_REFLECTION"

        # 2. Rasheed Constant-Pool PoC
        r_rash = rasheed_cp_baseline(jp, t_sn, t_meth)

        # 3. Real SootUp CHA
        r_soot = run_sootup_cha(jp, targets=[case["sootup_target"]])
        soot_reach = bool(r_soot["targets"][0]["reachable"])

        if case["truth_reflection"]:
            o_ok = ours_refl and not ours_reach
            r_ok = False
            s_ok = False
        else:
            o_ok = (ours_reach == case["truth_reachable"])
            r_ok = (r_rash["reachable"] == case["truth_reachable"])
            s_ok = (soot_reach == case["truth_reachable"])

        ours_correct += int(o_ok)
        rasheed_correct += int(r_ok)
        sootup_correct += int(s_ok)

        row = {
            "id": cid,
            "taxonomy": case["taxonomy"],
            "truth_reachable": case["truth_reachable"],
            "truth_reflection": case["truth_reflection"],
            "ours_v5": {
                "status": r_ours.status,
                "reachability_type": r_ours.reachability_type,
                "reachable": ours_reach,
                "call_chain": r_ours.call_chain,
                "elapsed_ms": round(ours_ms, 2),
                "correct": o_ok,
            },
            "rasheed_cp_poc": {
                **r_rash,
                "correct": r_ok,
            },
            "sootup_cha": {
                "reachable": soot_reach,
                "path": r_soot["targets"][0]["path"],
                "inproc_ms": r_soot["elapsed_ms"],
                "vmhwm_mb": round(r_soot["vmhwm_kb"] / 1024.0, 2) if r_soot["vmhwm_kb"] > 0 else -1.0,
                "correct": s_ok,
            },
        }
        micro_rows.append(row)
        print(
            f"[reach] {cid:32s} | Ours={r_ours.status:20s}({r_ours.reachability_type:17s}) ok={o_ok!s:5s} "
            f"| Rasheed={str(r_rash['reachable']):5s} ok={r_ok!s:5s} "
            f"| SootUp={str(soot_reach):5s} ok={s_ok!s:5s}",
            flush=True,
        )

    # Real-world JAR parity + latency/RAM comparison (Ours v5 vs SootUp CHA)
    real_jar_specs = [
        {
            "name": "commons-io-2.6.jar",
            "jar": WORK / "central" / "commons-io-2.6.jar",
            "entry": "org/apache/commons/io/FilenameUtils#normalize",
            "target_cls": "org/apache/commons/io/FilenameUtils",
            "target_m": "getPrefixLength",
            "sootup_target": "org/apache/commons/io/FilenameUtils#getPrefixLength",
        },
        {
            "name": "flink-shaded-netty-q07.jar",
            "jar": WORK / "heldout" / "inputs" / "q07.jar",
            "entry": None,
            "target_cls": "io/netty/handler/codec/http2/DefaultHttp2ConnectionDecoder",
            "target_m": "decodeFrame",
            "sootup_target": "DefaultHttp2ConnectionDecoder#decodeFrame",
        },
    ]
    for cand in sorted((WORK / "real_corpus" / "jars").glob("*.jar")):
        try:
            with zipfile.ZipFile(cand) as zf:
                if any(n.startswith("BOOT-INF/lib/") for n in zf.namelist()):
                    real_jar_specs.append({
                        "name": cand.name,
                        "jar": cand,
                        "entry": None,
                        "target_cls": "com/fasterxml/jackson/databind/deser/BeanDeserializer",
                        "target_m": "deserialize",
                        "sootup_target": "BeanDeserializer#deserialize",
                    })
                    break
        except Exception:
            pass

    real_rows: list[dict[str, Any]] = []
    for spec in real_jar_specs:
        jp = spec["jar"]
        if not jp.is_file():
            continue
        t_py = time.perf_counter()
        prof = analyze_jar(jp, inspect_nested=True, collect_calls=True, keep_classes=True)
        extra_ep = [tuple(spec["entry"].split("#", 1))] if spec.get("entry") else None
        r_py = analyze_reachability(
            jp,
            [{"class": spec["target_cls"], "method": spec["target_m"]}],
            profile=prof,
            extra_entries=extra_ep,
        )
        py_ms = (time.perf_counter() - t_py) * 1000.0
        r_su = run_sootup_cha(
            jp,
            targets=[spec["sootup_target"]],
            entries=[spec["entry"]] if spec.get("entry") else None,
        )
        real_rows.append({
            "name": spec["name"],
            "classes": len(prof.classes),
            "ours_v5": {
                "status": r_py.status,
                "reachability_type": r_py.reachability_type,
                "entry_count": r_py.entry_points_checked,
                "nodes": r_py.graph_nodes,
                "edges": r_py.graph_edges,
                "elapsed_ms": round(py_ms, 2),
                "call_chain_len": len(r_py.call_chain),
            },
            "sootup_cha": {
                "reachable": bool(r_su["targets"][0]["reachable"]),
                "entry_count": r_su["entry_count"],
                "nodes": r_su["nodes"],
                "edges": r_su["edges"],
                "inproc_ms": r_su["elapsed_ms"],
                "vmhwm_mb": round(r_su["vmhwm_kb"] / 1024.0, 2) if r_su["vmhwm_kb"] > 0 else -1.0,
            },
        })
        print(
            f"[reach/real] {spec['name']:30s} | Ours={r_py.status} ({py_ms:.0f}ms, {r_py.graph_nodes}n/{r_py.graph_edges}e) "
            f"| SootUp=reach:{r_su['targets'][0]['reachable']} ({r_su['elapsed_ms']:.0f}ms, {r_su['nodes']}n/{r_su['edges']}e, {r_su['vmhwm_kb']/1024:.0f}MB)",
            flush=True,
        )

    py_rss_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)
    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "python_peak_rss_mb": py_rss_mb,
        "micro_summary": {
            "total_cases": len(MICRO_CASES),
            "ours_v5_correct": ours_correct,
            "rasheed_cp_poc_correct": rasheed_correct,
            "sootup_cha_correct": sootup_correct,
            "sootup_cha_static_7_correct": sum(1 for r in micro_rows if not r["truth_reflection"] and r["sootup_cha"]["correct"]),
            "ours_v5_static_7_correct": sum(1 for r in micro_rows if not r["truth_reflection"] and r["ours_v5"]["correct"]),
        },
        "micro_cases": micro_rows,
        "real_jars": real_rows,
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / "reachability_eval.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[reach] Done in {report['elapsed_s']}s -> saved {out}", flush=True)


if __name__ == "__main__":
    main()
