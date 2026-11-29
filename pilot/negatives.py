#!/usr/bin/env python3
"""Experiment 2: negatives, near / unknown versions, and an unseen check of the origin rule.

2a  negatives against the S3 reference database
    random       held-out popular libraries (ecosyste.ms top 10,000, not in the reference database)
    shared code  libraries that share code or history with a target (commons-lang3 vs commons-text,
                 commons-collections4 vs commons-collections ...), queried with their own component left out
    fork         forks of a target (collections-generic, snakeyaml-engine), own component left out
2b  versions: every release of the 5 libraries (full, 50%, 25% of its classes) against S2,
    once with the release in the database (known) and once without it (unknown version)
2c  unseen origin check: random Apache ServiceMix bundles; each bundle's POM names the wrapped upstream artifact
    (pkgGroupId/pkgArtifactId/pkgVersion), which gives ground truth that does not depend on the origin rule
2d  multi-component artifacts: synthetic queries mixing 2-3 components (target versions and popular libraries)

Queries of 2b/2c/2d are built from per-class fingerprints (a subset = a random subset of the classes), so no new JAR
has to be normalized. Note: jNorm output depends on the other classes of a JAR (report section 4.9), so jNorm
subsets taken from a full-JAR fingerprint are slightly optimistic.

Usage
  python3 -I pilot/negatives.py fetch      # held-out popular libraries + ServiceMix bundles and upstreams
  python3 -I pilot/negatives.py hash
  python3 -I pilot/negatives.py analyze    # results/negatives.md, results/negatives.csv
"""
from __future__ import annotations

import collections
import csv
import json
import random
import re
import sys
import time
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pilot  # noqa: E402
import scaling  # noqa: E402

WORK = pilot.WORK
OUT = WORK / "exp2"
JARS = OUT / "jars"
MANIFEST = OUT / "queries.json"
SEED = 20261130
N_RANDOM, N_SERVICEMIX = 300, 60
SMX = "org/apache/servicemix/bundles"
FORKS = {("net.sourceforge.collections", "collections-generic"): ("commons-collections", "commons-collections"),
         ("org.apache.servicemix.bundles", "org.apache.servicemix.bundles.collections-generic"): ("commons-collections", "commons-collections"),
         ("org.snakeyaml", "snakeyaml-engine"): ("org.yaml", "snakeyaml")}
SHARED = {("org.apache.commons", "commons-lang3"), ("org.apache.commons", "commons-collections4"),
          ("commons-fileupload", "commons-fileupload"), ("org.apache.tomcat.embed", "tomcat-embed-core")}


def log(*a):
    print("[exp2]", *a, flush=True)


def download(url: str, dst: Path) -> bool:
    if dst.exists():
        return True
    for attempt in range(2):
        try:
            data = scaling.http(url)
            break
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                raise SystemExit(f"repository refused us (HTTP {e.code}); stopping")
            return False
        except Exception as e:   # timeouts, resets: retry once, then skip this artifact
            log("network error", url, type(e).__name__)
            time.sleep(5)
    else:
        return False
    if len(data) > scaling.MAX_REF_BYTES:
        return False
    dst.write_bytes(data)
    time.sleep(0.2)
    return True


def jar_url(g: str, a: str, v: str) -> str:
    return f"{pilot.CENTRAL}/{g.replace('.', '/')}/{a}/{v}/{a}-{v}.jar"


def cmd_fetch() -> None:
    JARS.mkdir(parents=True, exist_ok=True)
    in_db = {(r["g"], r["a"]) for r in scaling.manifest()}
    items = []
    # 2a random: held-out popular libraries
    frame = []
    for f in sorted((WORK / "obfscan" / "eco_pages").glob("*.json")):
        frame += json.loads(f.read_text())
    seen, cand = set(), []
    for p in frame:
        if p["name"].count(":") == 1 and p["name"] not in seen and p.get("latest_release_number"):
            seen.add(p["name"])
            g, a = p["name"].split(":")
            if (g, a) not in in_db:
                cand.append((g, a, p["latest_release_number"]))
    rng = random.Random(SEED)
    rng.shuffle(cand)
    for g, a, v in cand:
        if sum(i["kind"] == "random" for i in items) >= N_RANDOM:
            break
        jar = JARS / scaling.jar_name(g, a, v)
        if download(jar_url(g, a, v), jar):
            items.append({"kind": "random", "g": g, "a": a, "v": v, "jar": jar.name})
    log("random negatives:", sum(i["kind"] == "random" for i in items))
    # 2c ServiceMix bundles and the upstream artifact each one wraps
    listing = scaling.http(f"{pilot.CENTRAL}/{SMX}/").decode()
    arts = sorted(set(re.findall(r'href="(org\.apache\.servicemix\.bundles\.[^"/]+)/"', listing)))
    rng.shuffle(arts)
    n = 0
    for art in arts:
        if n >= N_SERVICEMIX:
            break
        try:
            meta = scaling.http(f"{pilot.CENTRAL}/{SMX}/{art}/maven-metadata.xml").decode()
            m = re.search(r"<release>([^<]+)</release>", meta) or re.search(r"<latest>([^<]+)</latest>", meta)
            v = m.group(1)
            pom = scaling.http(f"{pilot.CENTRAL}/{SMX}/{art}/{v}/{art}-{v}.pom").decode()
        except Exception:
            continue
        props = {k: re.search(rf"<{k}>([^<$]+)</{k}>", pom) for k in ("pkgGroupId", "pkgArtifactId", "pkgVersion")}
        if not all(props.values()):
            continue
        ug, ua, uv = (props[k].group(1).strip() for k in ("pkgGroupId", "pkgArtifactId", "pkgVersion"))
        bjar, ujar = JARS / scaling.jar_name("org.apache.servicemix.bundles", art, v), JARS / scaling.jar_name(ug, ua, uv)
        if download(jar_url("org.apache.servicemix.bundles", art, v), bjar) and download(jar_url(ug, ua, uv), ujar):
            items.append({"kind": "smx-bundle", "g": "org.apache.servicemix.bundles", "a": art, "v": v, "jar": bjar.name,
                          "upstream": [ug, ua, uv]})
            items.append({"kind": "smx-upstream", "g": ug, "a": ua, "v": uv, "jar": ujar.name, "bundle": art})
            n += 1
        time.sleep(0.2)
    log("ServiceMix bundle/upstream pairs:", n)
    MANIFEST.write_text(json.dumps(items, indent=1))


def cmd_hash() -> None:
    items = json.loads(MANIFEST.read_text())
    todo = [JARS / i["jar"] for i in items if not (WORK / "hashes" / f"{i['jar']}.tsv").exists()]
    log(len(todo), "JARs to fingerprint")
    for k in range(0, len(todo), 100):
        pilot.hash_dump(todo[k:k + 100])


# ----------------------------------------------------------------------------- analysis

MATCHERS = ("unshade", "count", "origin", "origin5")
TARGETS = {(l["group"], l["artifact"]): l for l in pilot.CONFIG}


def subset(rows, frac: float, key: str):
    rows = sorted(rows)
    if frac < 1 and rows:
        rows = random.Random(zlib_seed(f"{key}:{frac}")).sample(rows, max(1, round(len(rows) * frac)))
    return rows


def make_query(rows, frac: float, key: str):
    rows = subset(rows, frac, key)
    return {h for *_, h in rows}, {q for _, _, q, _ in rows}, {c for c, *_ in rows}


def residual(qrows, U_best: set) -> int:
    """Classes of the query that sit in a package where the chosen release matched, but whose fingerprint is not in
    that release: changed or added classes, i.e. evidence of a different (possibly unknown) version or a modification.
    Uses the query's own package names, so it works after relocation and ignores application classes."""
    pk = lambda c: c.rsplit("/", 1)[0] if "/" in c else ""
    P = {pk(c) for c, _, _, h in qrows if h in U_best}
    return sum(1 for c, _, _, h in qrows if pk(c) in P and h not in U_best)


def zlib_seed(s: str) -> int:
    import zlib
    return zlib.crc32(s.encode())


def components(idx, rounds):
    """[(ga, versions, ref indices of that ga in its first round)] in reporting order."""
    out, seen = [], set()
    for rd in rounds:
        by = collections.defaultdict(list)
        for i in rd:
            by[idx.ga[i]].append(i)
        for ga, ix in by.items():
            if ga not in seen:
                seen.add(ga)
                out.append((ga, {idx.refs[i]["v"] for i in ix}, ix, rd))
    return out


def target_signatures():
    sig = {}
    for ga, l in TARGETS.items():
        rows = scaling.ref_rows(scaling.jar_name(l["group"], l["artifact"], l["vuln"]), "raw")
        pkg = l["relocate"].replace(".", "/")
        sig[ga] = {c[len(pkg) + 1:] for c, *_ in rows if c.startswith(pkg + "/") and "$" not in c}
    return sig


def contains_targets(classnames, sig) -> set:
    """Targets whose classes are present by library-relative path (any relocation prefix), >= 30% of them."""
    found = set()
    names = [c for c in classnames if "$" not in c]
    for ga, rel in sig.items():
        hit = set()
        for n in names:
            parts = n.split("/")
            for k in (1, 2, 3):
                t = "/".join(parts[-k:])
                if t in rel:
                    hit.add(t)
        if rel and len(hit) >= 0.3 * len(rel):
            found.add(ga)
    return found


def target_releases(refs) -> dict:
    out = collections.defaultdict(list)
    for r in refs:
        if (r["g"], r["a"]) in TARGETS:
            rows = scaling.ref_rows(r["jar"], "raw")
            if rows:
                out[(r["g"], r["a"])].append({h for *_, h in rows})
    return out


def contains_targets_raw(jar: str, releases) -> set:
    """Ground truth for 'contains a target': >= 30% of the classes of some release are present byte-identically
    (Unshade's unqualified hash, so relocation does not matter). Name-based checks were misled by successors such as
    commons-collections4, which keeps the class layout of commons-collections but is different code."""
    rows = scaling.ref_rows(jar, "raw") or []
    U = {h for *_, h in rows}
    return {ga for ga, vs in releases.items() if any(V and len(V & U) >= 0.3 * len(V) for V in vs)}


def clone_map(refs) -> dict:
    """S3 bundle / clone components -> the target whose code they carry (>= 90% of some release, raw hashes)."""
    tv = collections.defaultdict(list)
    for r in refs:
        if (r["g"], r["a"]) in TARGETS:
            rows = scaling.ref_rows(r["jar"], "raw")
            if rows:
                tv[(r["g"], r["a"])].append({h for *_, h in rows})
    out = {}
    for r in refs:
        if r["role"] in ("bundle", "related") and (r["g"], r["a"]) not in TARGETS:
            rows = scaling.ref_rows(r["jar"], "raw")
            if not rows:
                continue
            U = {h for *_, h in rows}
            for ga, vs in tv.items():
                if any(len(V & U) >= 0.9 * len(V) for V in vs if V):
                    out[(r["g"], r["a"])] = ga
    return out


def part_a(refs, affected, sig, clones, rows_out):
    releases = target_releases(refs)
    items = json.loads(MANIFEST.read_text()) if MANIFEST.exists() else []
    family = set(TARGETS) | set(clones)
    all_aff = set().union(*affected.values())
    for rep in ("raw", "jnorm"):
        idx = scaling.Index(refs, rep)
        queries = []
        for it in items:
            if it["kind"] == "random":
                rws = scaling.ref_rows(it["jar"], rep)
                if rws:
                    queries.append(("random", it, rws, frozenset()))
        for i, r in enumerate(idx.refs):
            ga = idx.ga[i]
            if ga in FORKS:
                own = frozenset(j for j, g in enumerate(idx.ga) if g == ga)
                queries.append(("fork, own library absent", r, scaling.ref_rows(r["jar"], rep), own))
            elif ga in SHARED:
                own = frozenset(j for j, g in enumerate(idx.ga) if g == ga)
                queries.append(("shared code, own library absent", r, scaling.ref_rows(r["jar"], rep), own))
                queries.append(("shared code, other versions of own library present", r, scaling.ref_rows(r["jar"], rep),
                                frozenset({i})))
        log(f"2a {rep}: {len(queries)} queries")
        for cat, it, rws, ex in queries:
            T, TQ, names = make_query(rws, 1.0, it["jar"])
            truth = set() if cat.startswith("fork") else contains_targets_raw(it["jar"], releases)
            for m in MATCHERS:
                comps = components(idx, idx.match(T, TQ, m, exclude=ex))
                rep_ga = {c[0] for c in comps}
                fam = rep_ga & family
                ok_ga = set(truth) | {c for c, t in clones.items() if t in truth}
                reported = {(idx.refs[i]["g"], idx.refs[i]["a"], idx.refs[i]["v"]) for c in comps for i in c[3]}
                rows_out.append({
                    "part": "2a", "category": cat if not truth else cat + " (contains target)", "rep": rep, "matcher": m,
                    "query": f'{it["g"]}:{it["a"]}:{it["v"]}', "truth": ";".join(f"{g}:{a}" for g, a in sorted(truth)),
                    "target_reported": ";".join(sorted(f"{g}:{a}" for g, a in fam)),
                    "false_target": bool(fam - ok_ga), "found_truth": bool(truth) and bool(fam & ok_ga),
                    "flags_cve": bool(reported & all_aff),
                    "fork_reported_as_original": cat.startswith("fork") and FORKS[(it["g"], it["a"])] in {clones.get(g, g) for g in fam},
                })


def part_b(refs, affected, rows_out):
    s2 = [r for r in refs if r["tier"] in ("S1", "S2")]
    cve_of = {ga: l["cve"] for ga, l in TARGETS.items()}
    for rep in ("raw", "jnorm"):
        idx = scaling.Index(s2, rep)
        by_ga = collections.defaultdict(list)
        for i, g in enumerate(idx.ga):
            by_ga[g].append(i)
        log(f"2b {rep}: {len(idx.refs)} releases as queries")
        for i, r in enumerate(idx.refs):
            ga, v = idx.ga[i], r["v"]
            aff = affected[cve_of[ga]]
            for frac in (1.0, 0.5, 0.25):
                qrows = subset(scaling.ref_rows(r["jar"], rep), frac, r["jar"])
                T, TQ = {h for *_, h in qrows}, {q for _, _, q, _ in qrows}
                for mode in ("known", "unknown"):
                    ex = frozenset({i}) if mode == "unknown" else frozenset()
                    for m in ("count", "origin5"):
                        comps = [c for c in components(idx, idx.match(T, TQ, m, exclude=ex)) if c[0] == ga]
                        V = comps[0][1] if comps else set()
                        best = comps[0][2][0] if comps else None
                        resid = residual(qrows, idx.U[best]) if best is not None else None
                        certain = len(V) == 1 and resid == 0
                        # strict: additionally the chosen release is matched completely (a partial embedding of a
                        # larger release and an unknown release whose classes all occur in another one look the same)
                        strict = certain and len(T & idx.U[best]) == len(idx.U[best])
                        subsumed = any(T <= idx.U[j] for j in by_ga[ga] if j not in ex and j != i)
                        rows_out.append({
                            "part": "2b", "category": f"{mode} version, {int(frac * 100)}% of classes", "rep": rep, "matcher": m,
                            "query": r["id"], "truth": v, "versions": ";".join(sorted(V)), "set_size": len(V),
                            "found": bool(V), "exact": V == {v}, "truth_in_set": v in V,
                            "certain": certain, "certain_correct": certain and V == {v}, "residual": resid,
                            "strict": strict, "strict_correct": strict and V == {v},
                            "query_within_other_release": subsumed,
                            "truth_affected": (ga[0], ga[1], v) in aff,
                            "pred_affected_any": any((ga[0], ga[1], x) in aff for x in V),
                            "pred_affected_all": bool(V) and all((ga[0], ga[1], x) in aff for x in V),
                        })


def part_c(refs, rows_out):
    items = json.loads(MANIFEST.read_text())
    extra = [{"id": f'{i["g"]}:{i["a"]}:{i["v"]}', "g": i["g"], "a": i["a"], "v": i["v"], "jar": i["jar"],
              "tier": "X", "role": i["kind"]} for i in items if i["kind"].startswith("smx")]
    have = {r["jar"] for r in refs}
    db = refs + [e for e in extra if e["jar"] not in have]
    idx = scaling.Index(db, "raw")
    log(f"2c raw: {len(idx.refs)} references incl. ServiceMix pairs")
    for b in [i for i in items if i["kind"] == "smx-bundle"]:
        ug, ua, uv = b["upstream"]
        up_rows = scaling.ref_rows(scaling.jar_name(ug, ua, uv), "raw")
        b_rows = scaling.ref_rows(b["jar"], "raw")
        if not up_rows or not b_rows:
            continue
        Uu, Ub = {h for *_, h in up_rows}, {h for *_, h in b_rows}
        ident = len(Uu & Ub) / len(Uu)
        for frac in (1.0, 0.5, 0.25):
            T, TQ, _ = make_query(up_rows, frac, b["jar"])
            for m in ("count", "origin", "origin5"):
                comps = components(idx, idx.match(T, TQ, m))
                first = next((c for c in comps if c[0] in ((ug, ua), (b["g"], b["a"]))), None)
                if first is None:
                    verdict = "neither"
                else:
                    in_round = {idx.ga[i] for i in first[3]}
                    both = (ug, ua) in in_round and (b["g"], b["a"]) in in_round
                    verdict = "tie" if both else ("upstream" if first[0] == (ug, ua) else "bundle")
                rows_out.append({"part": "2c", "category": f"{int(frac * 100)}% of upstream classes", "rep": "raw",
                                 "matcher": m, "query": f"{ug}:{ua}:{uv}", "truth": b["a"], "verdict": verdict,
                                 "upstream_in_bundle": round(ident, 3),
                                 "first_reported": f"{comps[0][0][0]}:{comps[0][0][1]}" if comps else ""})


def part_d(refs, rows_out):
    pool_t = [r for r in refs if r["tier"] in ("S1", "S2") and scaling.ref_rows(r["jar"], "raw")]
    pool_d = [r for r in refs if r["role"] == "distractor" and len(scaling.ref_rows(r["jar"], "raw") or []) >= 30]
    idx = scaling.Index(refs, "raw")
    rng = random.Random(SEED)
    for qn in range(100):
        k = rng.choice((2, 3))
        libs = rng.sample(sorted({(r["g"], r["a"]) for r in pool_t}), 1)
        parts = [rng.choice([r for r in pool_t if (r["g"], r["a"]) == libs[0]])] + rng.sample(pool_d, k - 1)
        T, TQ = set(), set()
        for r in parts:
            t, tq, _ = make_query(scaling.ref_rows(r["jar"], "raw"), 0.5, f"{qn}:{r['jar']}")
            T |= t
            TQ |= tq
        truth = {(r["g"], r["a"]) for r in parts}
        for m in ("count", "origin5"):
            got = {c[0] for c in components(idx, idx.match(T, TQ, m))}
            rows_out.append({"part": "2d", "category": f"{k} components", "rep": "raw", "matcher": m, "query": f"mix{qn}",
                             "truth": ";".join(f"{g}:{a}" for g, a in sorted(truth)),
                             "found_components": len(truth & got), "true_components": len(truth),
                             "extra_components": len(got - truth)})


def cmd_analyze() -> None:
    refs = scaling.manifest()
    affected = scaling.affected_by_cve()
    sig = target_signatures()
    clones = clone_map(refs)
    log("clones of targets in S3:", len(clones))
    rows = []
    part_a(refs, affected, sig, clones, rows)
    part_b(refs, affected, rows)
    part_c(refs, rows)
    part_d(refs, rows)
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with open(pilot.RESULTS / "negatives.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    summarize(rows)


def summarize(rows) -> None:
    out = ["# Experiment 2: negatives, unknown versions, unseen origin check", ""]
    g = collections.defaultdict(list)
    for r in rows:
        g[(r["part"], r["category"], r["rep"], r["matcher"])].append(r)
    out += ["## 2a Negatives (S3 database; own component left out for shared-code and fork queries)", "",
            "| Category | Repr. | Matcher | queries | target falsely reported | CVE flagged | fork reported as original | positives found |",
            "|---|---|---|---:|---:|---:|---:|---:|"]
    for (p, c, rep, m), rs in sorted(g.items()):
        if p == "2a":
            pos = [r for r in rs if r["truth"]]
            out.append(f"| {c} | {rep} | {m} | {len(rs)} | {sum(r['false_target'] for r in rs)} | {sum(r['flags_cve'] for r in rs)} | "
                       f"{sum(r['fork_reported_as_original'] for r in rs)} | {sum(r['found_truth'] for r in pos)}/{len(pos)} |")
    out += ["", "## 2b Every release as query (S2 database)", "",
            "certain = a single version AND no class in the library's packages (as found in the query) has a fingerprint "
            "outside that version.", "",
            "strict = certain AND the chosen release is matched completely. within other release = every class of the query "
            "also occurs, byte-identical, in another release that is in the database (indistinguishable from it).", "",
            "| Case | Repr. | Matcher | queries | found | exact | truth in set | mean set | certain | certain and wrong | "
            "of which within other release | strict | strict and wrong | CVE wrong (any-rule) |",
            "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for (p, c, rep, m), rs in sorted(g.items()):
        if p == "2b":
            n = len(rs)
            f = [r for r in rs if r["found"]]
            cw = sum(r["certain"] and not r["certain_correct"] for r in rs)
            cve_wrong = sum(r["truth_affected"] != r["pred_affected_any"] for r in rs)
            cws = sum(r["certain"] and not r["certain_correct"] and r["query_within_other_release"] for r in rs)
            sw = sum(r["strict"] and not r["strict_correct"] for r in rs)
            out.append(f"| {c} | {rep} | {m} | {n} | {len(f)} | {sum(r['exact'] for r in rs)} | {sum(r['truth_in_set'] for r in rs)} | "
                       f"{sum(r['set_size'] for r in f) / max(1, len(f)):.2f} | {sum(r['certain'] for r in rs)} | {cw} | {cws} | "
                       f"{sum(r['strict'] for r in rs)} | {sw} | {cve_wrong} |")
    out += ["", "## 2c Unseen origin check: random Apache ServiceMix bundles vs the upstream they wrap (raw)", "",
            "| Query | Matcher | pairs | upstream (correct) | bundle | tie | neither |", "|---|---|---:|---:|---:|---:|---:|"]
    for (p, c, rep, m), rs in sorted(g.items()):
        if p == "2c":
            v = collections.Counter(r["verdict"] for r in rs)
            out.append(f"| {c} | {m} | {len(rs)} | {v['upstream']} | {v['bundle']} | {v['tie']} | {v['neither']} |")
    wrong = sorted({(r["query"], r["truth"], r["upstream_in_bundle"]) for r in rows
                    if r["part"] == "2c" and r["matcher"] == "origin5" and r["verdict"] != "upstream"})
    out += ["", "origin5 not choosing the upstream (upstream artifact, bundle, share of upstream classes byte-identical in bundle):", ""]
    out += [f"- `{q}` / `{b}` ({i})" for q, b, i in wrong[:30]]
    out += ["", "## 2d Synthetic multi-component queries (raw, 50% of each component)", "",
            "| Case | Matcher | queries | components found | extra components per query |", "|---|---|---:|---:|---:|"]
    for (p, c, rep, m), rs in sorted(g.items()):
        if p == "2d":
            out.append(f"| {c} | {m} | {len(rs)} | {sum(r['found_components'] for r in rs)}/{sum(r['true_components'] for r in rs)} | "
                       f"{sum(r['extra_components'] for r in rs) / len(rs):.2f} |")
    (pilot.RESULTS / "negatives.md").write_text("\n".join(out) + "\n")
    print("\n".join(out))


if __name__ == "__main__":
    {"fetch": cmd_fetch, "hash": cmd_hash, "analyze": cmd_analyze}[sys.argv[1]]()
