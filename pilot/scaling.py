#!/usr/bin/env python3
"""Experiment 1: does component/version recovery degrade when the reference database grows?

The 135 pilot variants are the queries; only the reference database changes (cumulative tiers):
  S1  the 20 reference versions of the pilot (4 per library)
  S2  + every released version of the 5 libraries (maven-metadata.xml on repo1)
  S3  + related code (successors, forks, libraries that share or vendor code, artifacts that bundle a target
        library, found in the popular-library sample) and the popular-library sample itself as distractors

Matchers (all non-deep-learning), each on raw Unshade hashes and on jNorm hashes (unqualified):
  unshade   Unshade's rule: a reference is reported if all of its classes are present
  count     current partial matching: >= 3 classes and >= 10% of the reference present; most matched classes wins
  idf       same filters, score = sum of IDF weights of the matched classes (df over references)
  twostage  component by IDF over components (df over groupId:artifactId), then version by matched count
  origin    count; when references of different components tie, the component is chosen by (1) namespace affinity:
            share of the groupId/artifactId tokens that occur in the package paths of the matched classes, (2) containment
            of the reference (prefers the original
            library over a byte-identical re-bundle such as a servicemix bundle)
  origin5   origin, but components whose best reference matches within 5% of the best count also count as tied:
            jNorm output depends on the other classes in the JAR, so identical code can differ by a few classes

Every matcher returns a top candidate SET (ties kept). Per query we also compute an oracle: using the exact,
untransformed classes of the truth version that are present in the query (by name), can the truth version be told
apart from the other versions of the same library at all? If not, the ambiguity is irreducible.

Usage
  python3 -I pilot/scaling.py refs       # assemble the reference tiers, download JARs (work/scaling/)
  python3 -I pilot/scaling.py hash       # Unshade fingerprints of all references (Docker)
  python3 -I pilot/scaling.py jnorm [N]  # jNorm fingerprints, one JVM per JAR, N parallel containers, resumable
  python3 -I pilot/scaling.py analyze    # results/scaling.csv, results/scaling.md
"""
from __future__ import annotations

import collections
import csv
import functools
import json
import math
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pilot  # noqa: E402  (reuses paths, Docker helpers and the pilot's ground truth)

WORK = pilot.WORK
OUT = WORK / "scaling"
JARS = OUT / "jars"
MANIFEST = OUT / "refs.json"
UA = {"User-Agent": "sbom-pilot/0.1 (research; reference database scaling)"}
MAX_REF_BYTES = 60 << 20

# code related to the target libraries: successors, forks, libraries sharing or vendoring code (all versions)
RELATED_ALL_VERSIONS = [
    ("org.apache.commons", "commons-lang3"),          # commons-text grew out of lang3 (StrSubstitutor...), and is its dependency
    ("org.apache.commons", "commons-collections4"),   # successor of commons-collections 3
    ("org.snakeyaml", "snakeyaml-engine"),           # YAML 1.2 rewrite of snakeyaml
    ("commons-fileupload", "commons-fileupload"),     # uses / once vendored parts of commons-io
]
RELATED_PINNED = [
    ("net.sourceforge.collections", "collections-generic", "4.01"),   # generified fork of commons-collections
    ("org.apache.commons", "commons-io", "1.3.2"),                      # old groupId of commons-io
    ("org.apache.tomcat.embed", "tomcat-embed-core", "9.0.98"),        # vendors fileupload/io code
    ("org.apache.tomcat.embed", "tomcat-embed-core", "10.1.34"),
]
# found in the popular-library sample: bundle a target library without relocation (see report section 4.9)
BUNDLES = [
    ("org.wso2.extension.siddhi.map.json", "siddhi-map-json"),   # gson
    ("io.siddhi.extension.map.json", "siddhi-map-json"),          # gson
    ("io.mosip.kernel", "kernel-auth-adapter"),                   # commons-collections + snakeyaml
]


def osv_clones() -> list[tuple[str, str]]:
    """Maven packages that OSV lists as affected by a pilot CVE but that are not the library itself: re-bundles and
    vendored copies (servicemix bundles, annotated copies, frameworks shipping the code). Real component variants."""
    targets = {(l["group"], l["artifact"]) for l in pilot.CONFIG}
    out = []
    for f in sorted((WORK / "fixsrc").glob("osv_GHSA-*.json")):
        for a in json.loads(f.read_text()).get("affected", []):
            pk = a.get("package", {})
            if pk.get("ecosystem") == "Maven" and ":" in pk.get("name", ""):
                ga = tuple(pk["name"].split(":", 1))
                if ga not in targets and ga not in out:
                    out.append(ga)
    return out


def log(*a):
    print("[scale]", *a, flush=True)


def http(url: str) -> bytes:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def versions(g: str, a: str) -> list[str]:
    meta = http(f"{pilot.CENTRAL}/{g.replace('.', '/')}/{a}/maven-metadata.xml").decode()
    return [v for v in re.findall(r"<version>([^<]+)</version>", meta) if "SNAPSHOT" not in v]


def jar_name(g: str, a: str, v: str) -> str:
    return f"{g}__{a}__{v}.jar"


def cmd_refs() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    refs: dict[str, dict] = {}

    def add(g, a, v, tier, role, lib=None, url=None):
        rid = f"{g}:{a}:{v}"
        if rid not in refs:
            refs[rid] = {"id": rid, "g": g, "a": a, "v": v, "tier": tier, "role": role, "lib": lib,
                         "url": url or f"{pilot.CENTRAL}/{g.replace('.', '/')}/{a}/{v}/{a}-{v}.jar",
                         "jar": jar_name(g, a, v)}

    for lib in pilot.CONFIG:
        for v in lib["reference"]:
            add(lib["group"], lib["artifact"], v, "S1", "target", lib["key"])
    for lib in pilot.CONFIG:
        for v in versions(lib["group"], lib["artifact"]):
            add(lib["group"], lib["artifact"], v, "S2", "target", lib["key"])
        time.sleep(0.2)
    for g, a in RELATED_ALL_VERSIONS:
        for v in versions(g, a):
            add(g, a, v, "S3", "related")
        time.sleep(0.2)
    for g, a, v in RELATED_PINNED:
        add(g, a, v, "S3", "related")
    for g, a in osv_clones():   # latest 3 versions of each OSV-listed clone
        try:
            for v in versions(g, a)[-3:]:
                add(g, a, v, "S3", "bundle")
        except urllib.error.HTTPError:
            pass
        time.sleep(0.2)
    sample = [json.loads(l) for l in (WORK / "obfscan" / "results.jsonl").read_text().splitlines()]
    for r in sample:
        if r["population"] == "popular" and "error" not in r and (r["g"], r["a"]) in BUNDLES:
            add(r["g"], r["a"], r["v"], "S3", "bundle", url=r["url"])
    for r in sample:
        if r["population"] == "popular" and "error" not in r:
            add(r["g"], r["a"], r["v"], "S3", "distractor", url=r["url"])
    # download
    JARS.mkdir(parents=True, exist_ok=True)
    for i, ref in enumerate(refs.values(), 1):
        dst = JARS / ref["jar"]
        if dst.exists() or ref.get("missing"):
            continue
        try:
            data = http(ref["url"])
            if len(data) > MAX_REF_BYTES:
                ref["missing"] = f"larger than {MAX_REF_BYTES >> 20} MB"
                continue
            dst.write_bytes(data)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                raise SystemExit(f"repository refused us (HTTP {e.code}); stopping")
            ref["missing"] = f"http {e.code}"
        time.sleep(0.2)
        if i % 100 == 0:
            log(f"  {i}/{len(refs)} references")
    for ref in refs.values():
        if not (JARS / ref["jar"]).exists():
            ref.setdefault("missing", "not downloaded")
    MANIFEST.write_text(json.dumps(list(refs.values()), indent=1))
    by = collections.Counter((r["tier"], r["role"]) for r in refs.values() if "missing" not in r)
    log("references:", dict(by), "| missing:", sum("missing" in r for r in refs.values()))


def manifest() -> list[dict]:
    return [r for r in json.loads(MANIFEST.read_text()) if "missing" not in r]


def cmd_hash() -> None:
    todo = [JARS / r["jar"] for r in manifest() if not (WORK / "hashes" / f"{r['jar']}.tsv").exists()]
    log(len(todo), "reference JARs to fingerprint")
    for i in range(0, len(todo), 100):   # bounded command lines
        pilot.hash_dump(todo[i:i + 100])


def cmd_jnorm(workers: int = 1) -> None:
    order = {"S1": 0, "S2": 1, "S3": 2}
    role = {"target": 0, "related": 1, "bundle": 2, "distractor": 3}
    # targets / related / bundles smallest first; distractors in a seeded random order, so that a run stopped
    # early has normalized a random (not a small-JAR-biased) subset of them
    rnd = {r["id"]: k for k, r in enumerate(__import__("random").Random(20261129).sample(manifest(), len(manifest())))}
    refs = sorted(manifest(), key=lambda r: (order[r["tier"]], role[r["role"]],
                                             rnd[r["id"]] if r["role"] == "distractor" else (JARS / r["jar"]).stat().st_size))
    shards = [[r for i, r in enumerate(refs) if i % workers == w] for w in range(workers)]
    java = (f"java -Xmx900m -XX:+ExitOnOutOfMemoryError -Djdk.attach.allowAttachSelf=true "
            f"-XX:+EnableDynamicAgentLoading -Dlogback.configurationFile=/dev/null "
            f"-cp {pilot.JNORM_CP}:/work/jnormdump JNormDump /work/{pilot.JNORM_OUT}")
    procs = []
    for w, shard in enumerate(shards):
        rel = " ".join(f"/work/scaling/jars/{r['jar']}" for r in shard)
        script = (f"mkdir -p /tmp/jd && javac -nowarn -cp {pilot.JNORM_CP} -d /tmp/jd /pilotjava/JNormDump.java && "
                  f"for j in {rel}; do o=/work/{pilot.JNORM_OUT}/$(basename $j).tsv; [ -s $o ] && continue; "
                  f"timeout 900 {java.replace('/work/jnormdump', '/tmp/jd')} $j 2>&1 | grep -E '^(DONE|JAR_FAIL)|OutOfMemory'; "
                  f"chown {pilot.UID_GID} $o 2>/dev/null; done; exit 0")
        cmd = ["docker", "run", "--rm", "--name", f"scaling-jnorm-{w}", "-v", f"{pilot.JNORM}:/jnorm:ro",
               "-v", f"{WORK}:/work", "-v", f"{pilot.ROOT / 'java'}:/pilotjava:ro", "--entrypoint", "sh", pilot.IMAGE,
               "-c", script]
        procs.append(subprocess.Popen(cmd))
    for p in procs:
        p.wait()


# ----------------------------------------------------------------------------- analysis

TIERS = ("S1", "S2", "S3")
MATCHERS = ("unshade", "count", "idf", "twostage", "origin", "origin5")


@functools.lru_cache(maxsize=None)
def ref_rows(jar: str, rep: str) -> list[tuple[str, str, int, int]] | None:
    f = WORK / ("hashes" if rep == "raw" else pilot.JNORM_OUT) / f"{jar}.tsv"
    if not f.exists():
        return None
    rows = []
    for line in f.read_text().splitlines():
        c, u, q, h = line.split("\t")
        if "FAIL" not in (q, h):
            rows.append((c, u, int(q), int(h)))
    return rows


def affected_by_cve() -> dict[str, set[tuple[str, str, str]]]:
    """CVE -> {(groupId, artifactId, version)} listed as affected by OSV (the library and its re-bundles)."""
    out = {}
    for lib in pilot.CONFIG:
        rec = json.loads((WORK / "fixsrc" / f"osv_{lib['cve']}.json").read_text())
        aff = set()
        for vid in [a for a in rec.get("aliases", []) if a.startswith("GHSA")]:
            for a in json.loads((WORK / "fixsrc" / f"osv_{vid}.json").read_text()).get("affected", []):
                name = a.get("package", {}).get("name", "")
                if a.get("package", {}).get("ecosystem") == "Maven" and ":" in name:
                    g, art = name.split(":", 1)
                    aff |= {(g, art, v) for v in a.get("versions", [])}
        out[lib["cve"]] = aff
    return out


class Index:
    def __init__(self, refs: list[dict], rep: str):
        self.refs, self.U, self.Q, self.pkg = [], [], [], []
        for r in refs:
            rows = ref_rows(r["jar"], rep)
            if rows:
                self.refs.append(r)
                self.U.append({h for _, _, _, h in rows})
                self.Q.append({q for _, _, q, _ in rows})
                self.pkg.append({h: c.rsplit("/", 1)[0] for c, _, _, h in rows})
        self.ga = [(r["g"], r["a"]) for r in self.refs]
        self.inv = collections.defaultdict(list)
        for i, us in enumerate(self.U):
            for h in us:
                self.inv[h].append(i)
        n = len(self.refs)
        n_ga = len(set(self.ga))
        self.idf_ref = {h: math.log(n / len(ix)) for h, ix in self.inv.items()}
        self.idf_ga = {h: math.log(n_ga / len({self.ga[i] for i in ix})) for h, ix in self.inv.items()}

    def counts(self, T: set[int], exclude: frozenset = frozenset()) -> dict[int, list[int]]:
        hit = collections.defaultdict(list)
        for h in T:
            for i in self.inv.get(h, ()):
                if i not in exclude:
                    hit[i].append(h)
        return hit

    def match(self, T: set[int], TQ: set[int], matcher: str, rounds: int = 6,
              exclude: frozenset = frozenset()) -> list[set[int]]:
        """Rounds of tied top candidates (reference indices); each round explains (removes) its matched classes.
        References in `exclude` are treated as absent from the database (leave-out experiments)."""
        if matcher == "unshade":
            hit = self.counts(T, exclude)
            full = {i for i, hs in hit.items() if len(hs) == len(self.U[i])}
            full |= {i for i in range(len(self.refs)) if i not in exclude and self.Q[i] and self.Q[i] <= TQ}
            return [full] if full else []
        out, remaining = [], set(T)
        for _ in range(rounds):
            hit = self.counts(remaining, exclude)
            ok = {i: hs for i, hs in hit.items() if len(hs) >= pilot.MIN_MATCH and len(hs) / len(self.U[i]) >= pilot.MIN_CONTAIN}
            if not ok:
                break
            if matcher == "count":
                score = {i: len(hs) for i, hs in ok.items()}
            elif matcher == "idf":
                score = {i: round(sum(self.idf_ref[h] for h in hs), 9) for i, hs in ok.items()}
            elif matcher in ("origin", "origin5"):
                def affinity(i, hs):
                    segs = {seg for h in hs for seg in self.pkg[i].get(h, "").split("/")}
                    toks = set(re.split(r"[.\-_]", f"{self.refs[i]['g']}.{self.refs[i]['a']}")) - {""}
                    return round(len(toks & segs) / len(toks), 6)
                best_n = max(len(hs) for hs in ok.values())
                floor = best_n * 0.95 if matcher == "origin5" else best_n
                tied = {i: hs for i, hs in ok.items() if len(hs) >= floor}
                # the tie-break decides the COMPONENT only; tied versions of the chosen component stay a set
                comp = collections.defaultdict(tuple)
                for i, hs in tied.items():
                    comp[self.ga[i]] = max(comp[self.ga[i]], (affinity(i, hs), round(len(hs) / len(self.U[i]), 6)))
                best_ga = {g for g, v in comp.items() if v == max(comp.values())}
                # versions of the chosen component: those with its highest matched count (exact ties)
                top_n = max(len(tied[i]) for i in tied if self.ga[i] in best_ga)
                score = {i: 1 for i in tied if self.ga[i] in best_ga and len(tied[i]) == top_n}
            else:  # twostage: component by IDF over components, then version by matched count
                comp = collections.defaultdict(float)
                for i, hs in ok.items():
                    comp[self.ga[i]] = max(comp[self.ga[i]], round(sum(self.idf_ga[h] for h in hs), 9))
                best_ga = {g for g, v in comp.items() if v == max(comp.values())}
                score = {i: len(hs) for i, hs in ok.items() if self.ga[i] in best_ga}
            best = max(score.values())
            top = {i for i, v in score.items() if v == best}
            out.append(top)
            for i in top:
                remaining -= set(ok[i])
        return out


def query_set() -> list[dict]:
    vc = {(r["library"], r["variant"]): r["vulnerable_code_present"] == "True"
          for r in csv.DictReader(open(pilot.RESULTS / "variants.csv"))}
    libs = {l["key"]: l for l in pilot.CONFIG}
    out = []
    for jar in pilot.all_variants():
        key, variant = jar.stem.split("__", 1)
        lib = libs[key]
        clean = variant == "fixed" or variant.startswith("fixed_")
        raw = pilot.load_hashes(jar)
        jn, _ = pilot.load_jnorm(jar)
        orig = jar.with_suffix(".origclasses")
        names = ({n.split("/")[-1] for n in orig.read_text().split()} if orig.exists() else {u for _, u, _, _ in raw})
        deps = lib["fixed_deps"] if clean else lib["deps"]
        out.append({"lib": lib, "variant": variant, "truth": lib["fixed"] if clean else lib["vuln"],
                    "target": (lib["group"], lib["artifact"]), "legit": {(lib["group"], lib["artifact"])} | {(g, a) for g, a, _ in deps},
                    "vuln_code": vc[(key, variant)], "names": names,
                    "raw": ({h for *_, h in raw}, {q for _, _, q, _ in raw}),
                    "jnorm": ({h for *_, h in jn}, {q for _, _, q, _ in jn})})
    return out


def oracle(q: dict, versions: list[dict]) -> tuple[bool, int]:
    """Exact untransformed classes of the truth version that are present in the query (by simple name): can they tell
    the truth version apart from the other versions of the library? Returns (distinguishable, size of tied set)."""
    g, a = q["target"]
    truth_rows = ref_rows(jar_name(g, a, q["truth"]), "raw") or []
    Qs = {h for _, u, _, h in truth_rows if u in q["names"]}
    if not Qs:
        return False, 0
    cnt = {}
    for r in versions:
        rows = ref_rows(r["jar"], "raw")
        if rows:
            cnt[r["v"]] = len(Qs & {h for *_, h in rows})
    best = max(cnt.values())
    top = {v for v, c in cnt.items() if c == best}
    return top == {q["truth"]}, len(top)


def cmd_analyze() -> None:
    refs = manifest()
    affected = affected_by_cve()
    queries = query_set()
    disputed = {l["key"] for l in pilot.CONFIG if l.get("disputed")}
    rows = []
    for tier in TIERS:
        members = [r for r in refs if TIERS.index(r["tier"]) <= TIERS.index(tier)]
        # oracle over the versions of each target library available in this tier
        orc = {}
        for q in queries:
            vers = [r for r in members if (r["g"], r["a"]) == q["target"]]
            orc[(q["lib"]["key"], q["variant"])] = oracle(q, vers)
        for rep in ("raw", "jnorm"):
            idx = Index(members, rep)
            log(f"{tier} {rep}: {len(idx.refs)}/{len(members)} references indexed, {len(idx.inv)} distinct class hashes")
            for matcher in MATCHERS:
                t0 = time.perf_counter()
                for q in queries:
                    T, TQ = q[rep]
                    rounds = idx.match(T, TQ, matcher)
                    gas = [{idx.ga[i] for i in rd} for rd in rounds]
                    out_ga = set().union(*gas) if gas else set()
                    first_t = next((k for k, gs in enumerate(gas) if q["target"] in gs), None)
                    V = ({idx.refs[i]["v"] for i in rounds[first_t] if idx.ga[i] == q["target"]}
                         if first_t is not None else set())
                    reported = {(idx.refs[i]["g"], idx.refs[i]["a"], idx.refs[i]["v"]) for rd in rounds for i in rd}
                    dist, oset = orc[(q["lib"]["key"], q["variant"])]
                    rows.append({
                        "tier": tier, "rep": rep, "matcher": matcher, "refs": len(idx.refs),
                        "library": q["lib"]["key"], "variant": q["variant"], "truth": q["truth"],
                        "found": first_t is not None,
                        # target reported, and no foreign component ranked before it or tied with it (true
                        # dependencies such as commons-lang3 inside the commons-text variants are allowed)
                        "clean_top1": first_t is not None and all(gs <= q["legit"] for gs in gas[:first_t + 1]),
                        "exact": V == {q["truth"]}, "truth_in_set": q["truth"] in V, "set_size": len(V),
                        "versions": ";".join(sorted(V, key=lambda v: [int(x) if x.isdigit() else x for x in re.split(r"[.-]", v)])),
                        "other_components": ";".join(sorted(f"{g}:{a}" for g, a in out_ga - q["legit"])),
                        "flags_cve": bool(reported & affected[q["lib"]["cve"]]),
                        "vuln_code": q["vuln_code"], "disputed": q["lib"]["key"] in disputed,
                        "oracle_distinguishable": dist, "oracle_set": oset,
                    })
                dt = (time.perf_counter() - t0) / len(queries) * 1000
                for r in rows[-len(queries):]:
                    r["ms_per_query"] = round(dt, 2)
    with open(pilot.RESULTS / "scaling.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    summarize(rows)


def summarize(rows: list[dict]) -> None:
    out = ["# Experiment 1: reference database scaling", "",
           "Queries: the 135 pilot variants. CVE columns exclude the disputed CVE (snakeyaml).", "",
           "| Tier | Repr. | Matcher | refs | component found | target unambiguous | exact version | truth in set | mean set size | "
           "queries with other components | CVE TP/FN/FP/TN | precision | recall | ms/query |",
           "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|"]
    grp = collections.defaultdict(list)
    for r in rows:
        grp[(r["tier"], r["rep"], r["matcher"])].append(r)
    for (tier, rep, m), rs in grp.items():
        n = len(rs)
        c = lambda k: sum(bool(r[k]) for r in rs)
        found = [r for r in rs if r["found"]]
        und = [r for r in rs if not r["disputed"]]
        tp = sum(r["vuln_code"] and r["flags_cve"] for r in und)
        fn = sum(r["vuln_code"] and not r["flags_cve"] for r in und)
        fp = sum(not r["vuln_code"] and r["flags_cve"] for r in und)
        tn = len(und) - tp - fn - fp
        mss = sum(r["set_size"] for r in found) / len(found) if found else 0
        out.append(f"| {tier} | {rep} | {m} | {rs[0]['refs']} | {c('found')}/{n} | {c('clean_top1')}/{n} | {c('exact')}/{n} | "
                   f"{c('truth_in_set')}/{n} | {mss:.2f} | {sum(bool(r['other_components']) for r in rs)} | {tp}/{fn}/{fp}/{tn} | "
                   f"{tp / max(1, tp + fp):.2f} | {tp / max(1, tp + fn):.2f} | {rs[0]['ms_per_query']} |")
    # irreducible vs transformation-induced version errors
    out += ["", "## Exact-version failures: irreducible or not", "",
            "Oracle = exact untransformed classes of the truth version that are present in the query, ranked against all "
            "versions of the library in the tier.", "",
            "| Tier | Repr. | Matcher | exact | failed, oracle also ambiguous (irreducible) | failed, oracle distinguishes (reducible) | of which component not found |",
            "|---|---|---|---:|---:|---:|---:|"]
    for (tier, rep, m), rs in grp.items():
        if m not in ("count", "origin", "origin5"):
            continue
        fail = [r for r in rs if not r["exact"]]
        irr = [r for r in fail if not r["oracle_distinguishable"]]
        red = [r for r in fail if r["oracle_distinguishable"]]
        out.append(f"| {tier} | {rep} | {m} | {sum(r['exact'] for r in rs)}/{len(rs)} | {len(irr)} | {len(red)} | "
                   f"{sum(not r['found'] for r in red)} |")
    oth = collections.Counter(c for r in rows if r["tier"] == "S3" and r["matcher"] == "count" for c in r["other_components"].split(";") if c)
    out += ["", "## Other components reported at S3 (count matcher, both representations)", ""]
    out += [f"- `{c}`: {k} queries" for c, k in oth.most_common(15)]
    (pilot.RESULTS / "scaling.md").write_text("\n".join(out) + "\n")
    print("\n".join(out))


if __name__ == "__main__":
    if sys.argv[1] == "jnorm":
        cmd_jnorm(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
    else:
        {"refs": cmd_refs, "hash": cmd_hash, "analyze": cmd_analyze}[sys.argv[1]]()
