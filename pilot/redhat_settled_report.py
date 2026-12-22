#!/usr/bin/env python3
"""Settle the Red Hat labels and score the tool on them (docs/KET_QUA_RED_HAT_3_BUOC.md).

Step 1  labels of the 8 "changed" random cases and the 28 Red Hat backports, decided by looking for the CVE's own fix
Step 2  why 142 of the 200 random cases were dropped, and an upper bound from build dates
Step 3  confusion table of the existing tool run (redhat_tool_trial_after_fix.csv) on the settled labels

Run pilot/redhat_label_review.py first (it writes redhat_relabel.csv). This script needs no network unless
--extra is given, which runs the tool on the seven later-found Keycloak cases.
"""
import argparse, collections, csv, datetime, email.utils, gzip, json, math, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "pilot/direct_audit")]
import redhat_verify as rv  # noqa: E402

RES = ROOT / "pilot/results"
VEX = ROOT / "pilot/work/redhat/vex"
C = collections.Counter

# Step 1: each case was read by hand (Red Hat JAR vs same-version upstream vs first fixed release, javap -c -p).
RANDOM8 = {
    ("artemis-server", "2.28.0.redhat-00016"): ("vulnerable", "createQueue() has no routing-type check; Red Hat VEX: fix deferred"),
    ("undertow-core", "2.0.21.Final-redhat-00001"): ("vulnerable", "handlePath() and ParseState.reset() equal upstream; the class differs only in member order"),
    ("camel-sql", "3.20.1.redhat-00050"): ("patched", "deserializationFilter + setObjectInputFilter present, methods equal the 3.21.4 release"),
    ("undertow-core", "2.2.26.SP1-redhat-00001"): ("vulnerable", "WriteTimeoutStreamSinkConduit equals upstream; the change is the CVE-2023-5379 patch"),
    ("activemq-client", "5.11.0.redhat-630262"): ("vulnerable", "no verifyHostName anywhere; Red Hat VEX: known_affected"),
    ("activemq-client", "5.11.0.redhat-630310"): ("vulnerable", "no verifyHostName anywhere; Red Hat VEX: known_affected"),
    ("undertow-core", "2.0.28.SP1-redhat-00002"): ("vulnerable", "strict parser absent; the change is one unrelated AJP option; Red Hat VEX: will not fix"),
    ("wildfly-elytron-http-oidc", "2.2.4.SP01-redhat-00001"): ("vulnerable", "no nonce validation; Red Hat fixed it in 2.2.9"),
}
# The 28 Red Hat "fixed" builds: all contain the CVE's fix. hibernate-validator does it with Red Hat's own switch.
OWN_FIX = ("hibernate-validator", "Red Hat's own switch: expression language off unless enabled (upstream redesigned the API)")
# Dropped random cases that could contain a fix (built after it was known), checked one by one.
DROPPED = {
    ("keycloak-services", "18.0.21.redhat-00001", "CVE-2024-4540"): ("patched_code", "21/21 identifiers added by the fix are present"),
    ("keycloak-services", "26.4.14.redhat-00001", "CVE-2026-2603"): ("patched_code", "2/2 identifiers added by the fix are present"),
    ("keycloak-services", "26.4.13.redhat-00001", "CVE-2026-9704"): ("patched_code", "46/47 identifiers added by the fix are present"),
    ("keycloak-services", "18.0.22.redhat-00002", "CVE-2024-4629"): ("patched_vendor", "Red Hat lists 18.0.16 as fixed on this branch"),
    ("keycloak-services", "22.0.12.redhat-00001", "CVE-2023-6134"): ("patched_vendor", "Red Hat lists 22.0.7 as fixed; upstream's new method is absent, so the patch was adapted"),
    ("keycloak-core", "4.8.18.Final-redhat-00001", "CVE-2019-14820"): ("patched_vendor", "Red Hat lists 4.8.13 as fixed on this branch"),
    ("keycloak-model-storage-services", "26.2.10.redhat-00002", "CVE-2025-9162"): ("patched_vendor", "Red Hat lists 26.2.9 as fixed on this branch"),
    ("jackson-databind", "2.6.3.redhat-4", "CVE-2018-5968"): ("vulnerable", "blocked class names appear nowhere in the JAR"),
    ("keycloak-services", "18.0.21.redhat-00001", "CVE-2025-12110"): ("vulnerable", "0/3 identifiers added by the fix are present"),
}


def read(name):
    return list(csv.DictReader(open(RES / name)))


def art(row):
    return row["ga"].split(":")[1]


def wilson(k, n, z=1.96):
    p, d = k / n, 1 + z * z / n
    c, h = p + z * z / 2 / n, z * math.sqrt(p * (1 - p) / n + z * z / 4 / n / n)
    return f"{k}/{n} = {100 * p:.1f}% (Wilson 95%: {100 * (c - h) / d:.1f}-{100 * (c + h) / d:.1f}%)"


def first_known(row):
    """Earliest public trace of the fix: CVE publication, Red Hat release date, or the date inside the patch."""
    dates = [row["published"]]
    for o, r, kind, ident, _ in rv.fix_refs(row["advisories"].split("|")):
        f = rv.P / f"{o}__{r}__{kind}__{ident}.patch"
        if f.is_file():
            for d in re.findall(r"^Date: (.+)$", f.read_text(errors="replace"), re.M):
                try:
                    dates.append(email.utils.parsedate_to_datetime(d).date().isoformat())
                except (TypeError, ValueError):
                    pass
    v = VEX / f"{row['cve'].lower()}.json.gz"
    if v.is_file():
        dates.append((json.loads(gzip.open(v).read())["vulnerabilities"][0].get("release_date") or "9999")[:10])
    return min(d for d in dates if d)


def run_extra():
    from sbom_recovery.ondemand import OnDemandMethodVerifier
    ver = OnDemandMethodVerifier(ROOT / "pilot/work/redhat_tool_trial/extra", online=True,
                                 osv_zip=ROOT / "pilot/work/direct_audit/latest/osv/osv-scalibr/Maven/all.zip")
    rows = []
    for (a, version, cve), (label, _) in DROPPED.items():
        if not label.startswith("patched"):
            continue
        ev, res = ver.verify_finding(rv.J / f"org.keycloak__{a}__{version}.jar", f"org.keycloak:{a}", cve, installed_version=version)
        rows.append(dict(ga=f"org.keycloak:{a}", redhat_version=version, cve=cve, label=label, tool_state=ev.state,
                         resolution=res.status, detail=ev.detail))
    with open(RES / "redhat_tool_extra_keycloak.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, list(rows[0])); w.writeheader(); w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extra", action="store_true", help="also run the tool on the later-found Keycloak cases (network)")
    if ap.parse_args().extra:
        run_extra()
    relabel = {(r["ga"], r["redhat_version"], r["cve"]): r for r in read("redhat_relabel.csv") if r["group"] == "C_random"}
    tool = {(r["group"], r["ga"], r["redhat_version"], r["cve"]): r["tool_state"] for r in read("redhat_tool_trial_after_fix.csv")}
    settled = []

    def add(group, row, label, basis):
        settled.append(dict(group=group, ga=row["ga"], redhat_version=row["redhat_version"], cve=row["cve"], label=label, basis=basis,
                            tool_state=tool.get(("random" if group.startswith("random") else "A_fixed", row["ga"], row["redhat_version"], row["cve"]), "")))

    rnd = read("redhat_backport_verify_random.csv")
    for r in rnd:
        if r["verdict"] == "patched":
            add("random_changed", r, *RANDOM8[art(r), r["redhat_version"]])
        elif r["verdict"] == "unpatched":
            assert relabel[r["ga"], r["redhat_version"], r["cve"]]["new_verdict"] == "unchanged"
            add("random_unchanged", r, "vulnerable", "every class the fix touches equals upstream")
    for r in read("redhat_backport_verify.csv"):
        if r["group"] == "A_fixed" and r["verdict"] == "patched":
            add("redhat_fixed", r, "patched", OWN_FIX[1] if art(r) == OWN_FIX[0] else "the CVE's own fix is present; Red Hat lists the build as fixed")

    print("STEP 1")
    ch = [r for r in settled if r["group"] == "random_changed"]
    print("  8 changed:", dict(C(r["label"] for r in ch)))
    print("  wrong alerts among the 58 decidable:", wilson(1, 58))
    print("  28 Red Hat backports confirmed:", sum(r["group"] == "redhat_fixed" for r in settled))

    print("STEP 2")
    kept = [r for r in rnd if r["verdict"] in ("patched", "unpatched")]
    drop = [r for r in rnd if r not in kept]
    print("  reasons:", dict(C(r["verdict"] for r in drop)))
    print("  Keycloak: dropped", sum("org.keycloak:" in r["ga"] for r in drop), "kept", sum("org.keycloak:" in r["ga"] for r in kept))
    before, possible, half_year = [], [], 0
    for r in rnd:
        built = relabel[r["ga"], r["redhat_version"], r["cve"]]["built"]
        if r["verdict"] == "no_redhat_jar" and not built:
            continue  # parent POMs and similar: no JAR, no code
        known = first_known(r)
        if built and known > built:
            before.append(r)
            half_year += (datetime.date.fromisoformat(known) - datetime.date.fromisoformat(built)).days > 180
        else:
            possible.append(r)
    n = len(before) + len(possible)
    print(f"  with a JAR: {n}; built before the fix was known: {len(before)} ({half_year} by more than 180 days)")
    state = []
    for r in possible:
        key = (art(r), r["redhat_version"], r["cve"])
        lab = next((s["label"] for s in settled if (s["ga"], s["redhat_version"], s["cve"]) == (r["ga"], r["redhat_version"], r["cve"])), None)
        state.append(DROPPED.get(key, ("",))[0] or {"patched": "patched_code"}.get(lab, lab) or "unresolved")
    st = C(state)
    print("  the rest:", dict(st))
    code, vendor, open_ = st["patched_code"], st["patched_vendor"], st["unresolved"]
    print("  wrong alerts, proven in code:", wilson(code, n))
    print("  plus Red Hat's version statement:", wilson(code + vendor, n))
    print("  at most (every unresolved case wrong):", wilson(code + vendor + open_, n))

    print("STEP 3")
    for label in ("vulnerable", "patched"):
        rows = [r for r in settled if r["label"] == label]
        c = C(r["tool_state"] for r in rows)
        print(f"  {label:10} n={len(rows)} libraries={len({r['ga'] for r in rows})} tool:", dict(c))
        print("     called safe:", wilson(c["resolved_with_pedigree"] + c["not_affected"], len(rows)))
    with open(RES / "redhat_settled_labels.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, list(settled[0])); w.writeheader(); w.writerows(settled)
    print("wrote pilot/results/redhat_settled_labels.csv", len(settled))


if __name__ == "__main__":
    main()
