#!/usr/bin/env python3
"""Score the AUTHORS' Jaralyzer (ICSE 2026, release v0.0.1) on development CVEs, next to this project's verifier.

    JAVA_HOME=<jdk 17> .venv/bin/python pilot/eval_jaralyzer_official.py          # scan (cached) and score
    .venv/bin/python pilot/eval_jaralyzer_official.py --score-only

Needs pilot/work/tools/jaralyzer/{jaralyzer-cli-0.0.1.jar, kb/jaralyzer-knowledge-base.db} from
https://github.com/stschott/jaralyzer/releases/tag/v0.0.1 (SHA-256 checked below) and the JARs already cached by
census_study5_vul4j_full.py and eval_exploit_cases.py. The JVM runs without network access.

Development data only: CVEs in exploit_labels_lock.json are deleted from the working copy of the knowledge base.

Reading Jaralyzer's answer, as in its own report merge: the default scan decides; its repackaging mode is used
only for a CVE the default scan did not report. No report, or UNDECIDED = no answer.
Unit of analysis = CVE. Score of a tool on a CVE = share of that CVE's cases answered correctly.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from math import comb
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "pilot")]
RESULTS, TOOL, V4 = ROOT / "pilot/results", ROOT / "pilot/work/tools/jaralyzer", ROOT / "pilot/work/vul4j_bench"
CLI, KB, OUT = TOOL / "jaralyzer-cli-0.0.1.jar", TOOL / "kb/jaralyzer-knowledge-base.db", TOOL / "scan"
SHA256 = {CLI: "d4c8aadb8ae5b32d30eede69a1266b77a19def1a851575e42e80f52a180b3baa",
          KB: "aec3e836ce7e834ada9653a8c508a25657ff516d975adeb9827ecba6c6e3fa54"}
SUFFIX = {"C2_debug_stripped": "stripdebug", "C3_shaded_relocated": "shaded", "C4_proguard_opt": "pgopt"}
CONDITIONS = ["C1_standard", *SUFFIX]


def kb_cves(db: Path) -> set[str]:
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        return {r[0] for r in con.execute("select cve from vulnerabilities")}
    finally:
        con.close()


# ------------------------------------------------------------------ cases
def our_verdicts(case: dict) -> list[dict]:
    """This project's current engine on one Vul4J CVE, called as in census_study5_vul4j_full.py."""
    from sbom_recovery.method_evidence import BytecodeMethodEvidenceProvider, build_signature_form
    form = build_signature_form(cve=case["cve"], osv_id=case["osv_id"], ga=case["ga"], touched_methods=case["touched_methods"],
                                vuln_jars=[Path(case["j_vref"])], fixed_jars=[Path(case["j_fref"])], source="vul4j_full_census")
    prov, rows = BytecodeMethodEvidenceProvider({case["ga"]: [form]}), []
    for role, key in (("vuln", "j_vtest"), ("fixed", "j_ftest")):
        for cond in CONDITIONS:
            s = SUFFIX.get(cond)
            jar = Path(case[key]) if not s else V4 / ("proguard_opt_jars" if s == "pgopt" else "mutated_jars") / f"{case['vul_id']}_{role}_{s}.jar"
            if not jar.is_file():
                continue
            ev = prov.evaluate_form(jar, form, declared_affected=None, allow_class_absence_clear=False, inspect_nested=False, use_phase2_diff=True)
            ours = "vulnerable" if ev.state == "affected" else "safe" if ev.state in ("not_affected", "resolved_with_pedigree") else "review"
            rows.append({"set": "vul4j", "id": f"{case['vul_id']}_{role}_{s or 'standard'}", "cve": case["cve"], "library": case["ga"],
                         "version": case["v_test" if role == "vuln" else "f_test"], "condition": cond, "jar": str(jar),
                         "truth": "vulnerable" if role == "vuln" else "safe", "ours": ours})
    return rows


def load_cases() -> list[dict]:
    saved = json.loads((RESULTS / "census_s5_vul4j_full.json").read_text())
    by_id = {(r["vul_id"], r["role"], r["condition"]): r["methods"]["Jaralyzer_CPG_ICSE2026"]["verdict"] for r in saved["records"]}
    word = {"affected": "vulnerable", "not_affected": "safe"}
    with ProcessPoolExecutor(3) as ex:
        rows = [r for rs in ex.map(our_verdicts, saved["cases"]) for r in rs]
    for r in rows:
        vid, role, _ = r["id"].rsplit("_", 2)
        if (vid, role, r["condition"]) in by_id:
            r["reimplementation"] = word.get(by_id[(vid, role, r["condition"])], "review")
    rows = [r for r in rows if "reimplementation" in r]
    # exploit-backed labels; `reference` releases built this project's signatures, so only the sensitivity check counts them
    for r in csv.DictReader((RESULTS / "exploit_eval_dev.csv").open(encoding="utf-8")):
        if r["role"] == "disputed":
            continue
        jar = ROOT / "pilot/work/exploit_eval/jars" / f"{r['jar_sha1']}.jar"
        if jar.is_file():
            rows.append({"set": "exploit", "id": r["jar_sha1"], "cve": r["cve"], "library": f"{r['group']}:{r['artifact']}", "version": r["version"],
                         "condition": "C1_standard", "jar": str(jar), "truth": "vulnerable" if r["label"] == "vulnerable" else "safe",
                         "ours": r["answer"], "reference": r["relation"] == "reference"})
    locked = set(json.loads((RESULTS / "exploit_labels_lock.json").read_text())["test_cves"])
    assert not locked & {r["cve"] for r in rows}, "a locked test CVE is among the cases"
    return rows


# ------------------------------------------------------------------ the authors' tool
def scan(rows: list[dict], workers: int) -> None:
    for p, want in SHA256.items():
        got = hashlib.sha256(p.read_bytes()).hexdigest()
        assert got == want, f"{p.name}: SHA-256 {got}"
    java = Path(os.environ["JAVA_HOME"]) / "bin"
    app, OUT_ = TOOL / "app", OUT
    OUT_.mkdir(exist_ok=True)
    if not (app / "BOOT-INF").is_dir():
        subprocess.run(["unzip", "-qo", str(CLI), "BOOT-INF/*", "-d", str(app)], check=True)
    cp = f"{app}/BOOT-INF/classes:{app}/BOOT-INF/lib/*"
    subprocess.run([java / "javac", "-proc:none", "-cp", cp, "-d", TOOL / "bin", ROOT / "pilot/java/JaralyzerOfficialRunner.java"], check=True)
    work_kb = OUT_ / "kb_without_locked_cves.db"
    if not work_kb.exists():
        shutil.copyfile(KB, work_kb)
        con = sqlite3.connect(work_kb)
        con.executemany("delete from vulnerabilities where cve=?",
                        [(c,) for c in json.loads((RESULTS / "exploit_labels_lock.json").read_text())["test_cves"]])
        con.commit()
        con.close()
    done = scanned()
    jars = sorted({r["jar"]: r["id"] for r in rows if r["jar"] not in done}.items(), key=lambda j: -Path(j[0]).stat().st_size)
    procs, first = [], len(list(OUT_.glob("list*.tsv")))
    for w in range(first, first + workers if jars else first):
        lst, db = OUT_ / f"list{w}.tsv", OUT_ / f"kb{w}.db"
        shutil.copyfile(work_kb, db)
        lst.write_text("".join(f"{i}\t{j}\n" for j, i in jars[w - first::workers]))
        procs.append(subprocess.Popen(
            ["nice", "-n", "10", "unshare", "-rn", java / "java", "-Xmx1200m", "-XX:ActiveProcessorCount=2", "-cp", f"{TOOL / 'bin'}:{cp}",
             "JaralyzerOfficialRunner", db, lst, OUT_ / f"out{w}.jsonl"], cwd=OUT_, stdout=(OUT_ / f"log{w}.txt").open("w"), stderr=subprocess.STDOUT))
    assert not any(p.wait() for p in procs), f"scan failed, see {OUT_}/log*.txt"


def scanned() -> dict[str, dict]:
    """Saved results by JAR, because one release can serve several CVEs."""
    seen = {}
    for p in OUT.glob("list*.tsv"):
        jar_of, out = dict(line.split("\t") for line in p.read_text().splitlines()), p.with_name(p.name.replace("list", "out")).with_suffix(".jsonl")
        for line in out.read_text().splitlines() if out.exists() else []:
            d = json.loads(line)
            seen[jar_of[d["id"]]] = d
    return seen


def read_scan(rows: list[dict]) -> None:
    seen = scanned()
    word = {"VULNERABLE": "vulnerable", "VULNERABLE_REFACTORED": "vulnerable", "FIXED": "safe", "FIXED_REFACTORED": "safe"}
    for r in rows:
        d = seen[r["jar"]]
        mine = {c["mode"]: c for c in reversed(d["cves"]) if c["cve"] == r["cve"]}
        pick = mine.get("default") or mine.get("repackaging")
        r["jaralyzer"] = word.get(pick["indication"], "review") if pick else "review"
        r["jaralyzer_why"] = f"{pick['mode']}: {pick['indication']}" if pick else "error" if any(k.startswith("error") for k in d) else "not reported"
        r["jaralyzer_default_mode"] = word.get(mine["default"]["indication"], "review") if "default" in mine else "review"
        # the released program stops at the first UNDECIDED branch of ANY CVE, so the JAR then gets no report at all
        r["jaralyzer_as_released"] = "review" if any(c["released_version_crashes"] for c in d["cves"]) else r["jaralyzer"]
        r["jaralyzer_ms"] = d.get("ms_default", 0) + d.get("ms_repackaging", 0)


# ------------------------------------------------------------------ scoring
def tally(rows: list[dict], tool: str) -> dict:
    dec = [r for r in rows if r[tool] != "review"]
    ok = sum(r[tool] == r["truth"] for r in dec)
    return {"cases": len(rows), "answered": len(dec), "correct": ok, "wrongly_safe": sum(r[tool] == "safe" != r["truth"] for r in dec),
            "false_alarm": sum(r[tool] == "vulnerable" != r["truth"] for r in dec),
            "answered_pct": round(100 * len(dec) / len(rows), 1), "correct_when_answered_pct": round(100 * ok / len(dec), 1) if dec else None,
            "correct_overall_pct": round(100 * ok / len(rows), 1)}


def paired(rows: list[dict], a: str, b: str, wrong: bool = False) -> dict:
    """Per-CVE wins (or, with `wrong`, CVEs where `a` gives more wrong answers), exact two-sided sign test, and a 95% interval that resamples whole libraries."""
    s: dict[str, list] = defaultdict(lambda: [0, 0, 0, ""])
    for r in rows:
        x = s[r["cve"]]
        good = (lambda v: v not in ("review", r["truth"])) if wrong else (lambda v: v == r["truth"])
        x[0] += good(r[a]); x[1] += good(r[b]); x[2] += 1; x[3] = r["library"]
    diff = {c: (x[0] - x[1]) / x[2] for c, x in s.items()}
    w, l = sum(d > 0 for d in diff.values()), sum(d < 0 for d in diff.values())
    p = min(1.0, 2 * sum(comb(w + l, k) for k in range(max(w, l), w + l + 1)) / 2 ** (w + l)) if w + l else 1.0
    libs = defaultdict(list)
    for c, d in diff.items():
        libs[s[c][3]].append(d)
    rng, names, boot = random.Random(20261222), sorted(libs), []
    for _ in range(4000):
        v = [d for n in rng.choices(names, k=len(names)) for d in libs[n]]
        boot.append(sum(v) / len(v))
    boot.sort()
    return {"cves": len(s), "libraries": len(libs), "wins": w, "losses": l, "ties": len(s) - w - l, "p_sign_test": round(p, 4),
            "mean_difference_points": round(100 * sum(diff.values()) / len(diff), 1), "ci95_by_library": [round(100 * boot[99], 1), round(100 * boot[3899], 1)]}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--score-only", action="store_true")
    ap.add_argument("--workers", type=int, default=2)
    args = ap.parse_args()
    rows, kb = load_cases(), kb_cves(KB)
    every = Counter((r["set"], r["cve"] in kb) for r in {(r["set"], r["cve"]): r for r in rows}.values())
    for r in rows:
        r["shared"] = r["cve"] in kb
    shared = [r for r in rows if r["shared"]]
    if not args.score_only:
        scan(shared, args.workers)
    read_scan(shared)
    for r in rows:
        if not r["shared"]:
            r.update(jaralyzer="review", jaralyzer_default_mode="review", jaralyzer_as_released="review", jaralyzer_why="CVE not in its knowledge base")
    tools = ["ours", "jaralyzer", "jaralyzer_as_released", "jaralyzer_default_mode"]
    reported = {r["cve"] for r in shared if r["set"] == "vul4j" and r["jaralyzer_why"] != "not reported"}
    groups = {"vul4j, shared CVEs, all 4 conditions": [r for r in shared if r["set"] == "vul4j"],
              **{f"vul4j, shared CVEs, {c}": [r for r in shared if r["set"] == "vul4j" and r["condition"] == c] for c in CONDITIONS},
              # e.g. three Struts CVEs whose patched class ships in xwork-core, not in the struts2-core JAR tested here
              "vul4j, shared CVEs that Jaralyzer reports in at least one JAR": [r for r in shared if r["set"] == "vul4j" and r["cve"] in reported],
              "exploit labels, shared CVEs": [r for r in shared if r["set"] == "exploit" and not r["reference"]],
              "exploit labels, shared CVEs, with this tool's reference releases (sensitivity)": [r for r in shared if r["set"] == "exploit"],
              "vul4j, all CVEs": [r for r in rows if r["set"] == "vul4j"],
              "exploit labels, all CVEs": [r for r in rows if r["set"] == "exploit" and not r["reference"]]}
    res = {"tool": "Jaralyzer v0.0.1 (authors' release)", "sha256": {p.name: h for p, h in SHA256.items()}, "development_data": True,
           "cves": {f"{s}, {'in' if k else 'not in'} Jaralyzer's knowledge base": n for (s, k), n in sorted(every.items())}, "results": {}}
    for name, g in groups.items():
        extra = ["reimplementation"] if name.startswith("vul4j") else []
        res["results"][name] = {**{t: tally(g, t) for t in tools + extra}, "ours_vs_jaralyzer": paired(g, "ours", "jaralyzer"),
                                "wrong_answers_jaralyzer_vs_ours": paired(g, "jaralyzer", "ours", wrong=True),
                                "ours_vs_jaralyzer_as_released": paired(g, "ours", "jaralyzer_as_released")}
    v = groups["vul4j, shared CVEs, all 4 conditions"]
    both = [r for r in v if "review" not in (r["jaralyzer"], r["reimplementation"])]
    res["reimplementation_agrees_with_authors_tool"] = {"same_answer_including_no_answer": f"{sum(r['jaralyzer'] == r['reimplementation'] for r in v)}/{len(v)}",
                                                        "same_verdict_when_both_answer": f"{sum(r['jaralyzer'] == r['reimplementation'] for r in both)}/{len(both)}",
                                                        "pairs (authors, reimplementation)": {f"{a} / {b}": n for (a, b), n in Counter((r["jaralyzer"], r["reimplementation"]) for r in v).most_common()}}
    cols = ["set", "cve", "library", "version", "condition", "truth", "reference", "ours", "jaralyzer", "jaralyzer_why", "jaralyzer_as_released", "jaralyzer_default_mode", "reimplementation", "jaralyzer_ms"]
    with (RESULTS / "jaralyzer_official_dev.csv").open("w", newline="", encoding="utf-8") as f:
        wr = csv.DictWriter(f, cols, extrasaction="ignore", lineterminator="\n")
        wr.writeheader(); wr.writerows(rows)
    (RESULTS / "jaralyzer_official_dev.json").write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(res["cves"], indent=1))
    for name, g in res["results"].items():
        print(f"\n{name}")
        for t in tools + ["reimplementation"]:
            if t in g:
                x = g[t]
                print(f"  {t:24} answered {x['answered']:3}/{x['cases']:3} = {x['answered_pct']:5}%  correct {x['correct_when_answered_pct']}%  overall {x['correct_overall_pct']}%  wrongly safe {x['wrongly_safe']}  false alarm {x['false_alarm']}")
        print("  ours vs jaralyzer  ", g["ours_vs_jaralyzer"])
    print(json.dumps(res["reimplementation_agrees_with_authors_tool"], indent=1))


if __name__ == "__main__":
    main()
