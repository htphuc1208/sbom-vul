#!/usr/bin/env python3
"""Exploratory trial: run the project's on-demand verifier on the labelled Red Hat builds.

Inputs : pilot/results/redhat_backport_scored.csv (groups A/B), redhat_random_scored.csv (determinate rows)
Output : pilot/results/redhat_tool_trial_<label>.csv (default label: after_fix)

Earlier runs kept for comparison, both made before the D1/D2 fixes (see docs/RND_GUIDE_THESIS.md):
redhat_tool_trial.csv (code as it was) and redhat_tool_trial_merged.csv (D1 patched in memory only).

This set was used to diagnose defects, so it is DEVELOPMENT data, not a blind test.
Needs network (patches, Maven Central JARs) and the JARs in pilot/work/redhat/jars.
"""
import argparse, collections, csv, sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
RES = ROOT / "pilot/results"
WORK = ROOT / "pilot/work"
OSV_ZIP = WORK / "direct_audit/latest/osv/osv-scalibr/Maven/all.zip"
SHARDS = 4
FIELDS = ["group", "ga", "redhat_version", "cve", "bytecode_label", "tool_state", "evidence_tier",
          "resolution", "ref_vulnerable", "ref_fixed", "detail"]


def load_rows():
    rows = [(r["group"], r) for r in csv.DictReader(open(RES / "redhat_backport_scored.csv"))]
    rows += [("random", r) for r in csv.DictReader(open(RES / "redhat_random_scored.csv"))
             if r["verdict"] in ("patched", "unpatched")]
    return rows


def run_shard(shard, label):
    from sbom_recovery.ondemand import OnDemandMethodVerifier
    rows = load_rows()
    gas = sorted({r["ga"] for _, r in rows})
    cache = WORK / "redhat_tool_trial" / label / str(shard)
    (cache / "forms_cache.db").unlink(missing_ok=True)  # this script's own cache: always rebuild verdict forms
    ver = OnDemandMethodVerifier(cache, osv_zip=OSV_ZIP, online=True)
    out = []
    for group, r in rows:
        if gas.index(r["ga"]) % SHARDS != shard:
            continue
        g, a = r["ga"].split(":")
        jar = WORK / "redhat/jars" / f"{g}__{a}__{r['redhat_version']}.jar"
        rec = dict(group=group, ga=r["ga"], redhat_version=r["redhat_version"], cve=r["cve"], bytecode_label=r["verdict"])
        if not jar.is_file():
            rec["tool_state"] = "no_jar"
        else:
            ev, res = ver.verify_finding(jar, r["ga"], r["cve"], installed_version=r["redhat_version"])
            rec.update(tool_state=ev.state, evidence_tier=ev.evidence_tier, resolution=res.status,
                       ref_vulnerable="|".join(res.vuln_versions), ref_fixed="|".join(res.fixed_versions), detail=ev.detail)
        out.append(rec)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--label", default="after_fix")
    args = ap.parse_args()
    with ProcessPoolExecutor(SHARDS) as ex:
        rows = [r for part in ex.map(run_shard, range(SHARDS), [args.label] * SHARDS) for r in part]
    rows.sort(key=lambda r: (r["group"], r["ga"], r["redhat_version"], r["cve"]))
    dest = RES / f"redhat_tool_trial_{args.label}.csv"
    with open(dest, "w", newline="") as f:
        w = csv.DictWriter(f, FIELDS); w.writeheader(); w.writerows(rows)
    for key, n in sorted(collections.Counter((r["group"], r["bytecode_label"], r["tool_state"]) for r in rows).items()):
        print(*key, n)
    print("wrote", dest.relative_to(ROOT), len(rows), "rows")


if __name__ == "__main__":
    main()
