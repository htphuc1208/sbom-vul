#!/usr/bin/env python3
"""Compare published numbers with the re-runs; `--save` writes pilot/results/after_fix/.

  rerun_compare.py [study ...]      published | old code | new code (D1, D2 fixed)
  rerun_compare.py --fix2 [study]   published | new code | fix2 (D1-D5 fixed)
  rerun_compare.py --audit [study]  published | d16 (commit 6979b01) | audit (its audit findings fixed too); heldout,
                                    real, blind_e2e and method only
"""
from __future__ import annotations

import csv
import json
import shutil
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BASE = REPO / "pilot/work/rerun_after_fix"
PUB = REPO / "pilot/results"
OUT = PUB / "after_fix"
DIRS = {"published": PUB, "old": BASE / "old/pilot/results", "new": BASE / "new/pilot/results"}
if FIX2 := "--fix2" in sys.argv:
    sys.argv.remove("--fix2")
    DIRS = {"published": PUB, "new": BASE / "new/pilot/results", "fix2": BASE / "fix2/pilot/results"}
if AUDIT := "--audit" in sys.argv:
    sys.argv.remove("--audit")
    DIRS = {"published": PUB, "d16": BASE / "d16/pilot/results", "audit": BASE / "audit/pilot/results"}
_, BEFORE, AFTER = DIRS
CLEAR = ("not_affected", "resolved_with_pedigree")


def load(arm: str, name: str):
    p = DIRS[arm] / name
    if not p.is_file():
        return None
    return list(csv.DictReader(p.open(encoding="utf-8"))) if name.endswith(".csv") else json.loads(p.read_text(encoding="utf-8"))


def table(title: str, cols: dict[str, dict]) -> None:
    keys = list(dict.fromkeys(k for c in cols.values() for k in c))
    print(f"\n### {title}\n| | " + " | ".join(cols) + " |\n|---|" + "---:|" * len(cols))
    for k in keys:
        print(f"| {k} | " + " | ".join(str(c.get(k, 0)) for c in cols.values()) + " |")


def group(state: str) -> str:
    return "cleared" if state in CLEAR else state


def scale(name: str, base: str) -> None:
    cols, ids = {}, {}
    for arm in DIRS:
        rows = load(arm, base + ".csv")
        ids[arm] = {(r["osv_id"], r["ga"]) for r in rows}
        res = [r for r in rows if r["status"] in ("resolved", "cached") and (base != "census_s1_ondemand_1000" or int(r["sig_count"]) > 0)]  # each study's own definition
        c = Counter("status " + ("resolved" if r["status"] == "cached" else r["status"]) for r in rows)
        for side, good in (("vuln", ("affected",)), ("fixed", CLEAR)):
            for r in res:
                if s := r[f"unseen_{side}_state"]:
                    c[f"unseen {side}: " + ("correct" if s in good else "review" if s == "in_triage" else "WRONG")] += 1
        ok = c["unseen vuln: correct"] + c["unseen fixed: correct"]
        bad = c["unseen vuln: WRONG"] + c["unseen fixed: WRONG"]
        tot = ok + bad + c["unseen vuln: review"] + c["unseen fixed: review"]
        cols[arm] = dict(sorted(c.items())) | {"accuracy when decided": f"{ok/(ok+bad):.1%}", "decided": f"{ok+bad}/{tot}"}
    print("\nsame sample in all three:", ids["published"] == ids[BEFORE] == ids[AFTER])
    table(name, cols)
    o, n = ({(r["osv_id"], r["ga"]): r for r in load(a, base + ".csv")} for a in (BEFORE, AFTER))
    ok_st = ("resolved", "cached")
    print(f"\nstatus changes {BEFORE} -> {AFTER}:", dict(Counter((o[k]["status"], n[k]["status"]) for k in o if o[k]["status"] != n[k]["status"])))
    print("reference versions changed:", sum(o[k]["vuln_versions"] != n[k]["vuln_versions"] or o[k]["fixed_versions"] != n[k]["fixed_versions"]
                                              for k in o if o[k]["status"] in ok_st or n[k]["status"] in ok_st))
    for k in o:
        for side in ("vuln", "fixed"):
            a, b = (x[k][f"unseen_{side}_ver"] + "=" + group(x[k][f"unseen_{side}_state"]) for x in (o, n))
            if a != b and a != "=" and b != "=":
                print(f"  {k[1]} {o[k]['cve']} {side}: {a} -> {b}")


def verdicts(name: str, f: str, by) -> None:
    n, o = load(AFTER, f)["rows"], load(BEFORE, f)["rows"]
    for part in sorted({by(r) for r in n}):
        nn, oo = ([r for r in x if by(r) == part] for x in (n, o))
        table(f"{name}: {part}", {"published": Counter(group(r["published"]) for r in nn),
                                  BEFORE: Counter(group(r["state"]) for r in oo), AFTER: Counter(group(r["state"]) for r in nn)})
    key = lambda r: (r.get("image", r.get("gav", r.get("pair_id"))), by(r), r.get("published_path") or r.get("path") or r["jar"], r["ga"], r["cve"], r["ver"])
    before = {key(r): r for r in o}
    print("dropped:", [k for k in before if k not in {key(r) for r in n}])
    for b in n:
        a = before[key(b)]
        if group(a["state"]) != group(b["state"]):
            print(f"  [{by(b)}] {b['ga']} {b['ver']} {b['cve']} in {Path(b['jar']).name}: {group(a['state'])} -> {group(b['state'])}"
                  f"\n      {BEFORE}: {a['detail'][:150]}\n      {AFTER}: {b['detail'][:150]}")


def e2e(ds: str) -> None:
    f = f"e2e_{ds}_summary.json"
    d = {a: load(a, f) for a in DIRS}
    for sc in d[AFTER]["strict_e2e_metrics"]:
        table(f"end-to-end {ds} / {sc} (final output P4)", {
            a: {k: d[a]["strict_e2e_metrics"][sc]["P4_representative_vex"][k] for k in ("tp", "fp", "fn", "tn", "explicit_in_triage", "precision", "recall", "f1")}
            for a in DIRS})
    key = ("query_id", "method", "scanner")
    rows = {a: {tuple(r[k] for k in key): r["decision"] for r in load(a, f"e2e_{ds}_predictions.csv")} for a in DIRS}
    for a in ("published", BEFORE):
        print(f"decisions that differ, {a} -> {AFTER}:", [(*k, rows[a].get(k), v) for k, v in rows[AFTER].items() if rows[a].get(k) != v])
    print("libraries recovered:", {a: d[a]["sbom_quality"]["upstream_recovered"]["Ours_v5_origin_aware"] for a in DIRS})


def method() -> None:
    # the audit round repeated the controlled variants, the probes and the 79 JARs, not the unseen versions
    d = {a: load(a, "method_evidence_eval_axes134.json" if AUDIT and a != "published" else "method_evidence_eval.json") for a in DIRS}
    for ax in ("axis1_pilot_107", "axis4_real_79") if AUDIT else ("axis1_pilot_107", "axis2_ondemand_43_cves", "axis4_real_79"):
        m = "phase1_plus_phase2_diff"
        table(f"method evidence {ax}", {a: {k: d[a][ax]["modes"][m][k] for k in ("tp", "fp", "fn", "tn", "in_triage")} for a in DIRS})
    for ax in ("axis3_security_probes",):
        print(f"probes identical {BEFORE}/{AFTER}:", d[BEFORE][ax] == d[AFTER][ax], f"| published/{AFTER}:", d["published"][ax] == d[AFTER][ax])


STUDIES = {
    "s1": lambda: scale("1,000-CVE study", "census_s1_ondemand_1000"),
    "scale": lambda: scale("120-CVE benchmark", "ondemand_scale"),
    "blind": lambda: scale("120-CVE blind benchmark", "blind_v5_ondemand"),
    "s2": lambda: verdicts("Debian", "s2_verdicts.json", lambda r: r["role"]),
    "s3": lambda: verdicts("Uber-JAR", "s3_verdicts.json", lambda r: "hidden CVE candidates"),
    "s4": lambda: verdicts("Docker", "s4_verdicts.json", lambda r: r["kind"]),
    "heldout": lambda: e2e("heldout"), "real": lambda: e2e("real"), "blind_e2e": lambda: e2e("blind_v5"),
    "method": method,
}
if __name__ == "__main__":
    if sys.argv[1:] == ["--save"]:
        # fix2 re-ran only the studies its fixes can change, so files equal to "new" are not its results
        if AUDIT:  # both arms started from a copy of the "new" results
            arms = dict.fromkeys(("d16", "audit"), (PUB, BASE / "new/pilot/results"))
        else:
            arms = {"fix2": (PUB, DIRS["new"])} if FIX2 else {"old": (PUB,), "new": (PUB,)}
        for arm, bases in arms.items():
            (OUT / arm).mkdir(parents=True, exist_ok=True)
            for p in DIRS[arm].iterdir():
                if p.is_file() and not any((b / p.name).is_file() and (b / p.name).read_bytes() == p.read_bytes() for b in bases):
                    shutil.copy2(p, OUT / arm / p.name)
                    print("saved", arm, p.name)
    else:
        for s in sys.argv[1:] or STUDIES:
            STUDIES[s]()
