#!/usr/bin/env python3
"""Run the AUTHORS' Jaralyzer ONCE on the locked main-test CVEs that its knowledge base covers.

    .venv/bin/python pilot/eval_jaralyzer_test_main.py register            # before the scan: hashes and reading rules
    JAVA_HOME=<jdk 17> .venv/bin/python pilot/eval_jaralyzer_test_main.py run
    .venv/bin/python pilot/eval_jaralyzer_test_main.py score               # recompute from the saved scan

Scanning, reading and scoring are the functions of eval_jaralyzer_official.py, fixed on development data; its hash
is registered. This project's answers are the saved ones of the frozen engine (exploit_eval_test_main.csv); that
engine is not run again here. CVEs of `test_reserve` are deleted from the working copy of the knowledge base.
"""
from __future__ import annotations

import csv
import hashlib
import json
import shutil
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "pilot"))
import eval_jaralyzer_official as official  # noqa: E402

RESULTS = ROOT / "pilot/results"
REGISTERED, RESULT = RESULTS / "jaralyzer_official_test_main_registered.json", RESULTS / "jaralyzer_official_test_main.json"
OURS = RESULTS / "exploit_eval_test_main.csv"
official.OUT = official.TOOL / "scan_test_main"
PRIMARY = "shared CVEs"
READING = {
    "cases": "undisputed releases of the main-test CVEs in Jaralyzer's knowledge base, without the releases this project's signatures were built from",
    "answer": "default scan decides; repackaging mode only for a CVE the default scan did not report; UNDECIDED or not reported = no answer",
    "primary": "correct answers per CVE, exact two-sided sign test (ours_vs_jaralyzer)",
    "secondary": "wrong answers per CVE; answered and correct releases of each tool; CVEs for which this project has a signature; with reference releases",
    "disputed": "reported separately, never in the primary result",
    "failures": "an error of the tool on a JAR = no answer; if the process is killed, only the JARs without a result are scanned again",
    "size": "at most 22 CVEs: fewer than 6 differing CVEs cannot reach p < 0.05, and no significant difference does not mean equal",
    "after_the_run": "reported as it is; no rule is changed and nothing is scanned a second time",
}


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def cases() -> list[dict]:
    kb, rows = official.kb_cves(official.KB), []
    for r in csv.DictReader(OURS.open(encoding="utf-8")):
        assert r["split"] == "test_main"
        if r["cve"] not in kb:
            continue
        jar = ROOT / "pilot/work/exploit_eval/jars" / f"{r['jar_sha1']}.jar"
        assert hashlib.sha1(jar.read_bytes()).hexdigest() == r["jar_sha1"], jar
        rows.append({"set": "exploit", "id": r["jar_sha1"], "cve": r["cve"], "library": f"{r['group']}:{r['artifact']}", "version": r["version"],
                     "condition": "C1_standard", "jar": str(jar), "truth": "vulnerable" if r["label"] == "vulnerable" else "safe",
                     "ours": r["answer"], "reference": r["relation"] == "reference", "disputed": r["role"] == "disputed",
                     "signature": r["status"] == "resolved"})
    return rows


def state(rows: list[dict]) -> dict:
    files = [Path(__file__), Path(official.__file__), ROOT / "pilot/java/JaralyzerOfficialRunner.java", OURS, RESULTS / "exploit_labels_lock.json"]
    main = [r for r in rows if not r["disputed"] and not r["reference"]]
    return {"sha256": {**{p.name: sha(p) for p in files}, **{p.name: h for p, h in official.SHA256.items()}},
            "our_engine_sha256": json.loads(OURS.with_suffix(".json").read_text())["engine_sha256"],
            "counts": {"cves": len({r["cve"] for r in rows}), "releases": len(rows), "jars": len({r["jar"] for r in rows}),
                       "primary_cves": len({r["cve"] for r in main}), "primary_releases": len(main), "disputed_releases": sum(r["disputed"] for r in rows)}}


def prepare_kb(rows: list[dict]) -> None:
    """scan() uses this file if it exists. Only the reserve CVEs, still locked, are removed from it."""
    official.OUT.mkdir(exist_ok=True)
    db = official.OUT / "kb_without_locked_cves.db"
    if db.exists():
        return
    main_test = {r["cve"] for r in csv.DictReader(OURS.open(encoding="utf-8"))}
    reserve = set(json.loads((RESULTS / "exploit_labels_lock.json").read_text())["test_cves"]) - main_test
    assert len(reserve) == 38
    tmp = db.with_suffix(".tmp")
    shutil.copyfile(official.KB, tmp)
    con = sqlite3.connect(tmp)
    con.executemany("delete from vulnerabilities where cve=?", [(c,) for c in reserve])
    con.commit()
    con.close()
    tmp.rename(db)
    left = official.kb_cves(db)
    assert not reserve & left and {r["cve"] for r in rows} <= left


def score(rows: list[dict]) -> None:
    official.read_scan(rows)
    tools = ["ours", "jaralyzer", "jaralyzer_as_released", "jaralyzer_default_mode"]
    ok = [r for r in rows if not r["disputed"]]
    main = [r for r in ok if not r["reference"]]
    groups = {PRIMARY: main, "shared CVEs for which this project has a signature": [r for r in main if r["signature"]],
              "shared CVEs, with this project's reference releases (sensitivity)": ok, "disputed releases": [r for r in rows if r["disputed"]]}
    res = {"tool": "Jaralyzer v0.0.1 (authors' release)", "split": "test_main", "registered": json.loads(REGISTERED.read_text()),
           "tool_errors": sum(r["jaralyzer_why"] == "error" for r in rows), "results": {}}
    for name, g in groups.items():
        if not g:
            continue
        res["results"][name] = {"cves": len({r["cve"] for r in g}), **{t: official.tally(g, t) for t in tools},
                                "ours_vs_jaralyzer": official.paired(g, "ours", "jaralyzer"),
                                "wrong_answers_jaralyzer_vs_ours": official.paired(g, "jaralyzer", "ours", wrong=True),
                                "ours_vs_jaralyzer_as_released": official.paired(g, "ours", "jaralyzer_as_released")}
    cols = ["cve", "library", "version", "truth", "reference", "disputed", "signature", "ours", "jaralyzer", "jaralyzer_why", "jaralyzer_as_released", "jaralyzer_default_mode", "jaralyzer_ms"]
    with RESULT.with_suffix(".csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, cols, extrasaction="ignore", lineterminator="\n")
        w.writeheader(); w.writerows(rows)
    RESULT.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in res.items() if k != "registered"}, indent=1))


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in ("register", "run", "score"):
        sys.exit(__doc__)
    rows = cases()
    now = state(rows)
    if sys.argv[1] == "register":
        if REGISTERED.exists():
            sys.exit(f"refused: {REGISTERED.name} already exists")
        REGISTERED.write_text(json.dumps({"registered_at": datetime.now().astimezone().isoformat(timespec="seconds"), "reading": READING, **now}, indent=2) + "\n", encoding="utf-8")
        return print(REGISTERED.read_text())
    if not REGISTERED.exists():
        sys.exit("refused: run `register` first")
    was = json.loads(REGISTERED.read_text())
    if changed := [k for k in now if was[k] != now[k]]:
        sys.exit(f"refused: changed since registration: {', '.join(changed)}")
    if sys.argv[1] == "run":
        if RESULT.exists():
            sys.exit(f"refused: already scored ({RESULT.name})")
        prepare_kb(rows)
        official.scan(rows, workers=2)
    score(rows)


if __name__ == "__main__":
    main()
