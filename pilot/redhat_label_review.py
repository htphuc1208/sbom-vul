#!/usr/bin/env python3
"""Re-check the Red Hat labels used in docs/kiem_chung_scanner_2026-12-20.md, section 2.4.

The first pass (pilot/direct_audit/redhat_verify.py) called a build "patched" when any class touched by the fix
differs from upstream. That is too loose in two ways, both measured here:
  1. javap pads its output, so a different constant-pool size alone changes the text;
  2. Red Hat may have changed the class for another reason, e.g. a patch for a different CVE.

Outputs (originals are not modified):
  pilot/results/redhat_relabel.csv   verdict per pair with javap padding ignored + build date vs CVE date
"""
import csv, datetime, random, re, sys, zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pilot/direct_audit"))
import redhat_verify as rv  # noqa: E402  (reads the frozen OSV snapshot)

RES = ROOT / "pilot/results"


def javap(jar, classes):
    return {c: re.sub(r"[ \t]+", " ", t) for c, t in rv.javap(jar, classes).items()}


def build_date(jar):
    """Newest class timestamp in the archive: when the code was compiled, unlike the repository's Last-Modified."""
    with zipfile.ZipFile(jar) as z:
        dates = [i.date_time for i in z.infolist() if i.filename.endswith(".class")]
    newest = max(dates, default=(1980, 1, 1, 0, 0, 0))
    return datetime.date(*newest[:3]).isoformat() if newest[0] > 1995 else ""


def review(row):
    ga, rh = row["ga"], row["redhat_version"]
    out = {k: row.get(k, "") for k in ("group", "ga", "redhat_version", "cve", "published")}
    out["old_verdict"] = out["new_verdict"] = row["verdict"]
    rj = rv.J / rv.jarname(ga, rh)
    if not rj.is_file():
        return out
    out["built"] = build_date(rj)
    if not row.get("upstream_version") or not row.get("fix_refs"):
        return out
    uj = rv.U / rv.jarname(ga, row["upstream_version"])
    fix = set()
    for ref in row["fix_refs"].split("|"):
        fix |= rv.patch_classes(*ref.split("/")) or set()
    with zipfile.ZipFile(rj) as a, zipfile.ZipFile(uj) as b:
        na, nb = ({n[:-6] for n in z.namelist() if n.endswith(".class") and not n.startswith("META-INF/")} for z in (a, b))
    both = na & nb
    target = sorted(x for x in both if x in fix or any(x.startswith(f + "$") for f in fix))
    only = [x for x in na - nb if x in fix]
    if not target and not only:
        return out
    rnd = random.Random(ga + rh)
    control = sorted(both - set(target))
    control = rnd.sample(control, min(60, len(control)))
    left, right = javap(rj, target + control), javap(uj, target + control)
    changed = [x for x in target if left.get(x) != right.get(x)]
    noise = [x for x in control if left.get(x) != right.get(x)]
    out.update(fix_classes=len(target), fix_changed="|".join(changed + only), control=len(control), control_changed=len(noise))
    if control and len(noise) / len(control) > 0.10:
        out["new_verdict"] = "noisy_rebuild"
    else:
        out["new_verdict"] = "changed" if changed or only else "unchanged"
    return out


def main():
    rows = list(csv.DictReader(open(RES / "redhat_backport_verify.csv")))
    rows += list(csv.DictReader(open(RES / "redhat_backport_verify_random.csv")))
    with ThreadPoolExecutor(4) as ex:
        out = list(ex.map(review, rows))
    fields = ["group", "ga", "redhat_version", "cve", "published", "built", "old_verdict", "new_verdict",
              "fix_classes", "fix_changed", "control", "control_changed"]
    with open(RES / "redhat_relabel.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fields)
        w.writeheader()
        w.writerows(out)
    import collections
    for (g, a, b), n in sorted(collections.Counter((r["group"], r["old_verdict"], r["new_verdict"]) for r in out).items()):
        print(f"{g:11} {a:20} -> {b:20} {n}")


if __name__ == "__main__":
    main()
