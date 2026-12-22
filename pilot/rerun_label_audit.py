#!/usr/bin/env python3
"""Check the "fixed"/"vulnerable" labels of the adjacent-release tests against every branch of the OSV advisory."""
import csv
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from sbom_recovery.ondemand import OSVCatalog, advisory_affects_version  # noqa: E402

cat = OSVCatalog(REPO / ".studio-data/runtime/osv/osv-scalibr/Maven/all.zip", online=False)
arms = {"published": REPO / "pilot/results", **{a: REPO / f"pilot/work/rerun_after_fix/{a}/pilot/results" for a in ("old", "new")}}
for base in sys.argv[1:] or ["census_s1_ondemand_1000", "ondemand_scale", "blind_v5_ondemand"]:
    for arm, d in arms.items():
        c, lines = Counter(), []
        for r in csv.DictReader((d / f"{base}.csv").open(encoding="utf-8")):
            for side, truth in (("vuln", True), ("fixed", False)):
                v, s = r[f"unseen_{side}_ver"], r[f"unseen_{side}_state"]
                if not s or r["status"] not in ("resolved", "cached") or (base.startswith("census") and int(r["sig_count"]) == 0):
                    continue
                label_ok = advisory_affects_version(cat.get_advisory(r["osv_id"]), r["ga"], v) == truth
                right = s == ("affected" if truth else "x") or (not truth and s in ("not_affected", "resolved_with_pedigree"))
                verdict = "review" if s == "in_triage" else "correct" if right else "WRONG"
                c[("label ok" if label_ok else "LABEL WRONG", verdict)] += 1
                if verdict == "WRONG" or not label_ok:
                    lines.append(f"    {r['ga']} {r['cve']} {v} labelled {side}, verdict {s}{'' if label_ok else '  <- advisory disagrees with the label'}")
        print(f"\n{base} / {arm}: {dict(c)}")
        print(*lines, sep="\n")
