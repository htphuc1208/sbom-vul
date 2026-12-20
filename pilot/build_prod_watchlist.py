#!/usr/bin/env python3
"""Build Production-Scale Watchlist DB (1,500+ OSV Maven GAs / ~4,000+ JARs) + 500-JAR Clean FP Stress Test (v5.1).

Outputs:
  - .studio-data/runtime/references/norm_watchlist_prod.db  (SQLite v2 disk B-tree index)
  - pilot/results/prod_watchlist_eval.json                  (scale, cold-start, VmHWM RSS, query latency, 500-JAR FP test)
"""
from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sbom_recovery.bytecode import analyze_jar  # noqa: E402
from sbom_recovery.matcher import ReferenceEntry, ReferenceIndex, extract_jar_provenance_full  # noqa: E402
from sbom_recovery.metrics import wilson_ci  # noqa: E402
from sbom_recovery.ondemand import (  # noqa: E402
    OSVCatalog,
    _download_maven_jar,
    _fetch_maven_versions,
    _ver_sort_key,
    select_branch_boundary_pairs,
)
from sbom_recovery.outer_identity import inspect_outer_identity  # noqa: E402

RUNTIME = ROOT / ".studio-data" / "runtime"
OSV_ZIP = RUNTIME / "osv" / "osv-scalibr" / "Maven" / "all.zip"
OUT_DB = RUNTIME / "references" / "norm_watchlist_prod.db"
WORK = ROOT / "pilot" / "work" / "prod_watchlist"
RESULTS = ROOT / "pilot" / "results"
OUT_EVAL = RESULTS / "prod_watchlist_eval.json"

MAX_PROD_JAR_BYTES = 18 * 1024 * 1024
MAVEN_CENTRAL = "https://maven-central.storage-download.googleapis.com/maven2/"
SOLR_API = "https://search.maven.org/solrsearch/select"
UA = {"User-Agent": "Apache-Maven/3.9.11 (sbom-proof-census)"}

import sbom_recovery.ondemand as _od_mod  # noqa: E402
_od_mod.MAVEN_CENTRAL = MAVEN_CENTRAL

_PRERELEASE_RE = re.compile(r"(?:snapshot|alpha|beta|rc|cr|milestone|m\d+|ea|preview|incubating|dev)", re.I)
_UBER_NAME_RE = re.compile(r"(?:shaded|uber|fat|all|bundle|dist|assembly|standalone|with-dependencies|full|cli|server|agent)", re.I)


def verify_v51_freeze() -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "pilot" / "freeze_v5.py"), "--tag", "v5.1.1", "--verify"],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"v5.1.1 freeze verification failed:\n{proc.stdout}\n{proc.stderr}")
    return json.loads((RESULTS / "v5.1.1_freeze_manifest.json").read_text(encoding="utf-8"))


def _profile_cache_path(g: str, a: str, v: str) -> Path:
    key = hashlib.sha256(f"{g}:{a}:{v}".encode("utf-8")).hexdigest()[:20]
    return WORK / "profiles" / f"{key}.json.gz"


def _save_profile_cache(entry: ReferenceEntry) -> None:
    p = _profile_cache_path(entry.group, entry.artifact, entry.version)
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "group": entry.group,
        "artifact": entry.artifact,
        "version": entry.version,
        "unqualified_hashes": sorted(entry.unqualified_hashes),
        "hash_to_pkg": {str(k): v for k, v in entry.hash_to_pkg.items()},
        "informative_hashes": sorted(entry.informative_hashes) if entry.informative_hashes is not None else [],
        "release_timestamp": entry.release_timestamp,
        "declared_deps": sorted(entry.declared_deps),
        "pom_relocations": sorted(entry.pom_relocations),
    }
    tmp = p.with_suffix(f".gz.tmp.{os.getpid()}_{id(payload)}")
    with gzip.open(tmp, "wt", encoding="utf-8", compresslevel=4) as fp:
        json.dump(payload, fp)
    tmp.replace(p)


def _load_profile_cache(g: str, a: str, v: str) -> ReferenceEntry | None:
    p = _profile_cache_path(g, a, v)
    if not p.is_file():
        return None
    try:
        with gzip.open(p, "rt", encoding="utf-8") as fp:
            d = json.load(fp)
        return ReferenceEntry(
            group=d["group"],
            artifact=d["artifact"],
            version=d["version"],
            unqualified_hashes=set(d["unqualified_hashes"]),
            hash_to_pkg={int(k): v for k, v in d["hash_to_pkg"].items()},
            informative_hashes=set(d["informative_hashes"]),
            release_timestamp=int(d.get("release_timestamp", 0)),
            declared_deps=frozenset(d.get("declared_deps") or ()),
            pom_relocations=frozenset(d.get("pom_relocations") or ()),
        )
    except Exception:
        return None


def _parse_jar_to_entry(g: str, a: str, v: str, jp: Path) -> ReferenceEntry | None:
    cached = _load_profile_cache(g, a, v)
    if cached is not None:
        return cached
    try:
        if jp.stat().st_size > MAX_PROD_JAR_BYTES or jp.stat().st_size < 100:
            return None
        prof = analyze_jar(jp, inspect_nested=False)
        if not prof.norm_hashes:
            return None
        ts, deps, relocs = extract_jar_provenance_full(jp)
        entry = ReferenceEntry(
            group=g,
            artifact=a,
            version=v,
            unqualified_hashes=prof.norm_hashes,
            hash_to_pkg=prof.hash_to_pkg,
            informative_hashes=prof.informative_hashes,
            release_timestamp=ts,
            declared_deps=deps,
            pom_relocations=relocs,
        )
        _save_profile_cache(entry)
        return entry
    except Exception:
        return None


def _find_existing_local_jar(g: str, a: str, v: str) -> Path | None:
    fname = f"{g}__{a}__{v}.jar"
    for d in (
        WORK / "cache" / "jars",
        ROOT / "pilot" / "work" / "real_corpus" / "refs",
        ROOT / "pilot" / "work" / "heldout" / "inputs",
        ROOT / "pilot" / "work" / "central",
        ROOT / "pilot" / "work" / "ondemand_bench" / "cache" / "jars",
        ROOT / "pilot" / "work" / "blind_v5_ondemand_cache" / "jars",
    ):
        cand = d / fname
        if cand.is_file() and cand.stat().st_size > 0:
            return cand
    return None


def _seed_local_reference_entries() -> dict[str, ReferenceEntry]:
    """Always preserve all existing local reference JARs so zero backward coverage loss."""
    by_gav: dict[str, ReferenceEntry] = {}
    ref_dirs = [
        ROOT / "pilot" / "work" / "real_corpus" / "refs",
        ROOT / "pilot" / "work" / "heldout" / "inputs",
        ROOT / "pilot" / "work" / "central",
    ]
    for rdir in ref_dirs:
        if not rdir.is_dir():
            continue
        for jp in sorted(rdir.glob("*.jar")):
            if jp.name.startswith("q") or "__" not in jp.name:
                continue
            parts = jp.name[:-4].split("__")
            if len(parts) != 3:
                continue
            g, a, v = parts
            gav = f"{g}:{a}:{v}"
            if gav in by_gav:
                continue
            e = _parse_jar_to_entry(g, a, v, jp)
            if e is not None:
                by_gav[gav] = e
    return by_gav


def _rank_osv_maven_gas() -> list[tuple[str, list[dict[str, Any]]]]:
    """Rank all Maven GAs in OSV all.zip by advisory count and recency."""
    ga_advs: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    with zipfile.ZipFile(OSV_ZIP) as zf:
        for name in sorted(zf.namelist()):
            if not name.endswith(".json"):
                continue
            try:
                rec = json.loads(zf.read(name))
            except Exception:
                continue
            for aff in rec.get("affected") or []:
                pkg = aff.get("package") or {}
                if pkg.get("ecosystem") != "Maven":
                    continue
                ga = str(pkg.get("name", "")).strip()
                if ":" in ga:
                    ga_advs[ga].append(rec)
    ranked = sorted(
        ga_advs.items(),
        key=lambda kv: (
            -len(kv[1]),
            -sum(1 for a in kv[1] if str(a.get("published", "")) >= "2023"),
            kv[0],
        ),
    )
    return ranked


def _pick_versions_for_ga(ga: str, advs: list[dict[str, Any]], cache_dir: Path) -> list[str]:
    """Select up to 3 representative releases per GA: boundary (vuln, fixed) + latest stable."""
    picked: list[str] = []
    # Sort advisories newest first so we capture recent CVE boundaries
    advs_sorted = sorted(advs, key=lambda a: str(a.get("published", "")), reverse=True)
    for adv in advs_sorted[:3]:
        pairs = select_branch_boundary_pairs(adv, ga, cache_dir, online=True, max_branches=2)
        if pairs:
            _, v_vuln, v_fixed = pairs[-1]
            for v in (v_vuln, v_fixed):
                if v and v not in picked:
                    picked.append(v)
            break

    meta = _fetch_maven_versions(ga, cache_dir, online=True)
    if meta:
        stable = [v for v in meta if not _PRERELEASE_RE.search(v)]
        pool = sorted(stable or meta, key=_ver_sort_key)
        if pool:
            latest = pool[-1]
            if latest not in picked:
                picked.append(latest)
            if len(picked) < 2 and len(pool) >= 2:
                prev = pool[max(0, len(pool) // 2)]
                if prev not in picked:
                    picked.append(prev)
    return picked[:3]


def _process_one_ga_worker(args_tuple: tuple[str, list[dict[str, Any]], str]) -> list[tuple[str, str, str]]:
    """Multi-process worker: download & parse up to 3 JARs per GA into gzip profile cache, returning (g, a, v) keys."""
    ga, advs, cache_dir_s = args_tuple
    cache_dir = Path(cache_dir_s)
    g, a = ga.split(":", 1)
    if g.startswith("org.jenkins-ci.") or g.startswith("io.jenkins."):
        return []
    vers = _pick_versions_for_ga(ga, advs, cache_dir)
    ok_gavs: list[tuple[str, str, str]] = []
    for v in vers:
        if _profile_cache_path(g, a, v).is_file():
            ok_gavs.append((g, a, v))
            continue
        jp = _find_existing_local_jar(g, a, v)
        if jp is None:
            jp = _download_maven_jar(ga, v, cache_dir, online=True, timeout=12)
        if jp is None:
            continue
        e = _parse_jar_to_entry(g, a, v, jp)
        if e is not None:
            ok_gavs.append((g, a, v))
    return ok_gavs


def _benchmark_prod_db_isolated(db_path: Path) -> dict[str, Any]:
    """Run an isolated fresh Python subprocess to measure cold startup ms, VmHWM Peak RSS MB, and query ms."""
    sample_small: list[str] = []
    sample_fat: list[str] = []
    for d in (
        ROOT / "pilot" / "work" / "real_corpus" / "jars",
        ROOT / "pilot" / "work" / "heldout" / "inputs",
        WORK / "cache" / "jars",
    ):
        if not d.is_dir():
            continue
        for jp in sorted(d.glob("*.jar")):
            sz = jp.stat().st_size
            if 50_000 <= sz <= 800_000 and len(sample_small) < 8:
                sample_small.append(str(jp))
            elif sz >= 5_000_000 and len(sample_fat) < 6:
                sample_fat.append(str(jp))

    bench_code = r"""
import json, statistics, sys, time
from pathlib import Path
from sbom_recovery.bytecode import analyze_jar
from sbom_recovery.matcher import ReferenceIndex

db_path = Path(sys.argv[1])
small_jars = json.loads(sys.argv[2])
fat_jars = json.loads(sys.argv[3])

def vm_hwm_mb():
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("VmHWM:"):
            return round(int(line.split()[1]) / 1024.0, 2)
    return -1.0

t0 = time.perf_counter()
idx = ReferenceIndex.open_sqlite(db_path)
cold_open_ms = round((time.perf_counter() - t0) * 1000.0, 2)
rss_after_open = vm_hwm_mb()

def measure(paths):
    parse_ms, match_ms = [], []
    for p in paths:
        t1 = time.perf_counter()
        prof = analyze_jar(Path(p), inspect_nested=False)
        t2 = time.perf_counter()
        _ = idx.match_origin_aware(prof.informative_hashes, query_hash_to_names=prof.hash_to_names)
        t3 = time.perf_counter()
        parse_ms.append((t2 - t1) * 1000.0)
        match_ms.append((t3 - t2) * 1000.0)
    if not match_ms:
        return {}
    ms_s = sorted(match_ms)
    return {
        "count": len(ms_s),
        "match_median_ms": round(statistics.median(ms_s), 2),
        "match_p95_ms": round(ms_s[min(len(ms_s) - 1, int(0.95 * len(ms_s)))], 2),
        "parse_median_ms": round(statistics.median(parse_ms), 2),
    }

res = {
    "cold_open_ms": cold_open_ms,
    "rss_after_open_mb": rss_after_open,
    "small_jar_bench": measure(small_jars),
    "fat_jar_bench": measure(fat_jars),
    "peak_vm_hwm_mb": vm_hwm_mb(),
    "refs": len(idx.refs),
    "gas": len(idx.ga_tokens),
}
idx.close()
print(json.dumps(res))
"""
    proc = subprocess.run(
        [sys.executable, "-c", bench_code, str(db_path), json.dumps(sample_small), json.dumps(sample_fat)],
        capture_output=True, text=True, check=True, timeout=300,
    )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def _solr_query(q: str, rows: int = 150, start: int = 0) -> list[dict[str, Any]]:
    params = urllib.parse.urlencode({"q": q, "rows": rows, "start": start, "wt": "json"})
    url = f"{SOLR_API}?{params}"
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=35) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            return data.get("response", {}).get("docs", [])
        except Exception:
            time.sleep(1.5 * (attempt + 1))
    return []


def _run_500_clean_fp_stress_test(db_path: Path, watchlist_gas: set[str], target_n: int = 500) -> dict[str, Any]:
    """Harvest 500 unseen clean Maven Central JARs (0 GA overlap with prod watchlist) and measure FP rate."""
    clean_dir = WORK / "clean_500_jars"
    clean_dir.mkdir(parents=True, exist_ok=True)
    ckpt = WORK / "clean_500_results.jsonl"

    done: dict[str, dict[str, Any]] = {}
    if ckpt.is_file():
        for line in ckpt.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    rec = json.loads(line)
                    done[rec["gav"]] = rec
                except Exception:
                    pass

    candidates: list[tuple[str, str, str]] = []
    seen_ga: set[str] = set()
    # Harvest unseen clean Maven Central GAs (0 GA overlap with norm_watchlist_prod.db) directly from the
    # real Maven ecosystem POM dependency graph (`declared_deps` across cached profiles) + Maven Central CDN!
    # Zero dependence on flaky search.maven.org Solr API.
    dep_gas: set[str] = set()
    for p in sorted((WORK / "profiles").glob("*.json.gz")):
        try:
            with gzip.open(p, "rt", encoding="utf-8") as fp:
                d = json.load(fp)
            for dep in d.get("declared_deps") or []:
                if ":" in dep and dep not in watchlist_gas:
                    dep_gas.add(dep)
        except Exception:
            continue

    rng = __import__("random").Random(20261210)
    clean_ga_pool = [
        ga for ga in sorted(dep_gas)
        if not ga.startswith(("org.jenkins-ci.", "io.jenkins."))
        and not _UBER_NAME_RE.search(ga.split(":", 1)[1])
    ]
    rng.shuffle(clean_ga_pool)
    print(f"  [fp-stress] found {len(clean_ga_pool)} unique non-watchlist Maven GAs from ecosystem POM graph; resolving latest releases...", flush=True)

    meta_cache = WORK / "clean_meta_cache"
    meta_cache.mkdir(parents=True, exist_ok=True)

    def _resolve_latest_clean(ga: str) -> tuple[str, str, str] | None:
        g, a = ga.split(":", 1)
        vers = _fetch_maven_versions(ga, meta_cache, online=True)
        if not vers:
            return None
        stable = [v for v in vers if not _PRERELEASE_RE.search(v)]
        pool_v = sorted(stable or vers, key=_ver_sort_key)
        return (g, a, pool_v[-1]) if pool_v else None

    with ThreadPoolExecutor(max_workers=12) as pool:
        futs = [pool.submit(_resolve_latest_clean, ga) for ga in clean_ga_pool[: target_n * 3]]
        for fut in as_completed(futs):
            res = fut.result()
            if res is not None:
                candidates.append(res)
                if len(candidates) >= target_n * 2:
                    break
    print(f"  [fp-stress] resolved {len(candidates)} candidate unseen clean Maven Central GAVs", flush=True)

    def _download_clean_jar(g: str, a: str, v: str) -> tuple[str, str, str, Path | None]:
        dest = clean_dir / f"{g}__{a}__{v}.jar"
        if dest.is_file() and dest.stat().st_size > 0:
            return g, a, v, dest
        url = f"{MAVEN_CENTRAL}{g.replace('.', '/')}/{a}/{v}/{a}-{v}.jar"
        tmp = dest.with_suffix(".jar.tmp")
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=15) as resp:
                cl = resp.headers.get("Content-Length")
                if cl and cl.isdigit() and int(cl) > 5 * 1024 * 1024:
                    return g, a, v, None
                data = resp.read(5 * 1024 * 1024 + 1)
                if len(data) < 2048 or len(data) > 5 * 1024 * 1024 or data[:4] != b"PK\x03\x04":
                    return g, a, v, None
                tmp.write_bytes(data)
                tmp.replace(dest)
                return g, a, v, dest
        except Exception:
            tmp.unlink(missing_ok=True)
            return g, a, v, None

    idx = ReferenceIndex.open_sqlite(db_path)
    try:
        needed = [c for c in candidates if f"{c[0]}:{c[1]}:{c[2]}" not in done]
        batch_size = 40
        pos = 0
        with ckpt.open("a", encoding="utf-8") as ckpt_fp:
            while len(done) < target_n and pos < len(needed):
                batch = needed[pos : pos + batch_size]
                pos += batch_size
                with ThreadPoolExecutor(max_workers=6) as pool:
                    futs = [pool.submit(_download_clean_jar, g, a, v) for g, a, v in batch]
                    for fut in as_completed(futs):
                        if len(done) >= target_n:
                            break
                        g, a, v, jp = fut.result()
                        if jp is None:
                            continue
                        gav = f"{g}:{a}:{v}"
                        if gav in done:
                            continue
                        try:
                            outer = inspect_outer_identity(jp, allow_checksum_lookup=False, inspect_nested=False)
                            # Skip genuine multi-POM shaded bundles when selecting clean negative controls
                            if len(outer.pom_properties) > 1:
                                continue
                            prof = analyze_jar(jp, inspect_nested=False)
                            if prof.total_classes < 10 or len(prof.informative_hashes) < 8:
                                continue
                            t0 = time.perf_counter()
                            comps = idx.match_origin_aware(prof.informative_hashes, query_hash_to_names=prof.hash_to_names)
                            q_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                            hits = [
                                {
                                    "ga": c.ga,
                                    "versions": c.candidate_versions[:3],
                                    "matched_classes": c.matched_classes,
                                    "reference_classes": c.reference_classes,
                                    "containment": c.containment,
                                    "relocation_rule": c.relocation_rule,
                                    "sample_classes": c.matched_class_names[:5],
                                }
                                for c in comps
                            ]
                            # Check whether any hit is actually an undeclared shaded/copied upstream (relocated)
                            rec = {
                                "gav": gav,
                                "ga": f"{g}:{a}",
                                "size_bytes": jp.stat().st_size,
                                "class_count": prof.total_classes,
                                "informative_hashes": len(prof.informative_hashes),
                                "query_ms": q_ms,
                                "hit_count": len(hits),
                                "hits": hits,
                            }
                            done[gav] = rec
                            ckpt_fp.write(json.dumps(rec) + "\n")
                            ckpt_fp.flush()
                        except Exception:
                            continue
    finally:
        idx.close()

    records = list(done.values())[:target_n]
    n_total = len(records)
    raw_hit_jars = [r for r in records if r["hit_count"] > 0]
    # Separate true foreign-package hits vs relocated shaded copies discovered inside seemingly clean JARs
    relocated_shaded = [r for r in raw_hit_jars if any(h["relocation_rule"] and h["relocation_rule"] != "unrelocated" for h in r["hits"])]
    unrelocated_hits = [r for r in raw_hit_jars if any((not h["relocation_rule"]) or h["relocation_rule"] == "unrelocated" for h in r["hits"])]
    raw_rate = len(raw_hit_jars) / max(1, n_total)
    ci_lo, ci_hi = wilson_ci(len(raw_hit_jars), n_total)
    return {
        "tested_clean_jars": n_total,
        "distinct_gas": len({r["ga"] for r in records}),
        "raw_hit_jar_count": len(raw_hit_jars),
        "raw_hit_rate": round(raw_rate, 6),
        "raw_hit_rate_wilson_95": [round(ci_lo, 6), round(ci_hi, 6)],
        "relocated_shaded_discovered_count": len(relocated_shaded),
        "unrelocated_hit_jar_count": len(unrelocated_hits),
        "median_query_ms": round(sorted(r["query_ms"] for r in records)[len(records) // 2], 2) if records else 0.0,
        "hit_details": raw_hit_jars[:50],
    }


def _process_hub_ga_worker(args_tuple: tuple[str, str]) -> tuple[str, str, str] | None:
    """Download & parse the latest stable Maven Central JAR of a non-OSV ecosystem hub GA."""
    ga, cache_dir_s = args_tuple
    cache_dir = Path(cache_dir_s)
    g, a = ga.split(":", 1)
    vers = _fetch_maven_versions(ga, cache_dir, online=True)
    if not vers:
        return None
    stable = [v for v in vers if not _PRERELEASE_RE.search(v)]
    pool_v = sorted(stable or vers, key=_ver_sort_key)
    if not pool_v:
        return None
    v = pool_v[-1]
    if _profile_cache_path(g, a, v).is_file():
        return (g, a, v)
    jp = _find_existing_local_jar(g, a, v)
    if jp is None:
        jp = _download_maven_jar(ga, v, cache_dir, online=True, timeout=12)
    if jp is None:
        return None
    e = _parse_jar_to_entry(g, a, v, jp)
    return (g, a, v) if e is not None else None


def _run_enrich_hubs(top_k: int, workers: int, freeze: dict[str, Any]) -> None:
    """Data-driven Watchlist Construction Ablation: add Top-K most-depended clean Maven hub GAs
    (ranked strictly by POM in-degree across the 4,547 OSV profiles) so frozen v5.1.1 Axioms 1-3
    automatically strip reverse-shadowed upstream hashes from downstream OSV fat-JARs.
    """
    t0 = time.perf_counter()
    prev_summary = json.loads(OUT_EVAL.read_text(encoding="utf-8"))
    # Save v1 (OSV-only 1800 GAs) metrics for side-by-side ablation!
    v1_snapshot = {
        "distinct_ga_count": prev_summary["distinct_ga_count"],
        "ref_jar_count": prev_summary["ref_jar_count"],
        "db_size_mb": prev_summary["db_size_mb"],
        "clean_500_fp_stress_test": prev_summary["clean_500_fp_stress_test"],
    }

    # Load all existing cached profiles (OSV 1,800 GAs / 4,547 JARs) and count POM in-degree of non-OSV deps
    existing_entries: dict[str, ReferenceEntry] = {}
    existing_gas: set[str] = set()
    dep_in_degree: collections.Counter[str] = collections.Counter()
    for pf in sorted((WORK / "profiles").glob("*.json.gz")):
        try:
            with gzip.open(pf, "rt", encoding="utf-8") as fp:
                d = json.load(fp)
            e = ReferenceEntry(
                group=d["group"], artifact=d["artifact"], version=d["version"],
                unqualified_hashes=set(d["unqualified_hashes"]),
                hash_to_pkg={int(k): v for k, v in d["hash_to_pkg"].items()},
                informative_hashes=set(d["informative_hashes"]),
                release_timestamp=int(d.get("release_timestamp", 0)),
                declared_deps=frozenset(d.get("declared_deps") or ()),
                pom_relocations=frozenset(d.get("pom_relocations") or ()),
            )
            existing_entries[e.gav] = e
            existing_gas.add(e.ga)
            for dep in e.declared_deps:
                if ":" in dep:
                    dep_in_degree[dep] += 1
        except Exception:
            continue

    # Rank non-indexed atomic clean hubs strictly by in-degree in OSV POM graph (zero cherry-picking!)
    hub_cands = [
        ga for ga, _cnt in dep_in_degree.most_common()
        if ga not in existing_gas
        and not ga.startswith(("org.jenkins-ci.", "io.jenkins."))
        and not _UBER_NAME_RE.search(ga.split(":", 1)[1])
    ][: top_k + 120]

    print(f"[enrich-hubs] loaded {len(existing_entries)} existing refs ({len(existing_gas)} GAs); fetching top {top_k} POM-graph hub upstreams...", flush=True)
    hub_cache = WORK / "hub_cache"
    hub_cache.mkdir(parents=True, exist_ok=True)
    added_gavs: list[tuple[str, str, str]] = []
    with ProcessPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(_process_hub_ga_worker, (ga, str(hub_cache))) for ga in hub_cands]
        for fut in as_completed(futs):
            res = fut.result()
            if res is not None:
                added_gavs.append(res)
                if len(added_gavs) >= top_k:
                    break

    for g, a, v in added_gavs:
        e = _load_profile_cache(g, a, v)
        if e is not None:
            existing_entries[e.gav] = e
            existing_gas.add(e.ga)

    entries_list = sorted(existing_entries.values(), key=lambda e: (e.group, e.artifact, e.version))
    print(f"[enrich-hubs] rebuilding {OUT_DB.name} with {len(entries_list)} refs ({len(existing_gas)} GAs, +{len(added_gavs)} clean hubs)...", flush=True)
    t_idx = time.perf_counter()
    idx = ReferenceIndex(entries_list)
    idx.save_sqlite(
        OUT_DB,
        profile="norm",
        metadata={
            "version": "v5.1.1-prod-enriched",
            "freeze_bundle": freeze["core_sha256_bundle"],
            "ref_count": len(entries_list),
            "ga_count": len(idx.by_ga),
            "clean_hubs_added": len(added_gavs),
            "built_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
    )
    index_build_sec = round(time.perf_counter() - t_idx, 2)
    db_size_mb = round(OUT_DB.stat().st_size / (1024 * 1024), 2)
    conn = sqlite3.connect(OUT_DB)
    try:
        n_origin_rows = conn.execute("SELECT COUNT(*) FROM ref_hashes WHERE is_origin = 1").fetchone()[0]
        n_unique_origin_hashes = conn.execute("SELECT COUNT(DISTINCT h) FROM ref_hashes WHERE is_origin = 1").fetchone()[0]
    finally:
        conn.close()
    del idx, entries_list

    perf = _benchmark_prod_db_isolated(OUT_DB)
    print(f"  [perf-v2] {json.dumps(perf)}", flush=True)

    # Re-evaluate ALL already-downloaded unseen clean JARs that remain disjoint from the enriched DB!
    clean_ckpt = WORK / "clean_500_results.jsonl"
    clean_dir = WORK / "clean_500_jars"
    idx_d = ReferenceIndex.open_sqlite(OUT_DB)
    re_rows: list[dict[str, Any]] = []
    try:
        if clean_ckpt.is_file():
            for line in clean_ckpt.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                old = json.loads(line)
                if old["ga"] in existing_gas:
                    continue  # was promoted into Top-K hubs; keep strictly 0 GA overlap!
                g, a, v = old["gav"].split(":", 2)
                jp = clean_dir / f"{g}__{a}__{v}.jar"
                if not jp.is_file():
                    continue
                prof = analyze_jar(jp, inspect_nested=False)
                t_q = time.perf_counter()
                comps = idx_d.match_origin_aware(prof.informative_hashes, query_hash_to_names=prof.hash_to_names)
                q_ms = round((time.perf_counter() - t_q) * 1000.0, 2)
                hits = [
                    {
                        "ga": c.ga, "versions": c.candidate_versions[:3],
                        "matched_classes": c.matched_classes, "reference_classes": c.reference_classes,
                        "containment": c.containment, "relocation_rule": c.relocation_rule,
                        "sample_classes": c.matched_class_names[:5],
                    }
                    for c in comps
                ]
                re_rows.append({**old, "query_ms": q_ms, "hit_count": len(hits), "hits": hits})
    finally:
        idx_d.close()

    n_tot = len(re_rows)
    raw_hits = [r for r in re_rows if r["hit_count"] > 0]
    reloc_sh = [r for r in raw_hits if any(h["relocation_rule"] and h["relocation_rule"] != "unrelocated" for h in r["hits"])]
    unrel_h = [r for r in raw_hits if any((not h["relocation_rule"]) or h["relocation_rule"] == "unrelocated" for h in r["hits"])]
    ci_lo, ci_hi = wilson_ci(len(raw_hits), n_tot)
    fp_v2 = {
        "tested_clean_jars": n_tot,
        "distinct_gas": len({r["ga"] for r in re_rows}),
        "raw_hit_jar_count": len(raw_hits),
        "raw_hit_rate": round(len(raw_hits) / max(1, n_tot), 6),
        "raw_hit_rate_wilson_95": [round(ci_lo, 6), round(ci_hi, 6)],
        "relocated_shaded_discovered_count": len(reloc_sh),
        "unrelocated_hit_jar_count": len(unrel_h),
        "median_query_ms": round(sorted(r["query_ms"] for r in re_rows)[n_tot // 2], 2) if n_tot else 0.0,
        "hit_details": raw_hits[:50],
    }
    print(
        f"  [fp-stress-v2] tested={n_tot} raw_hits={len(raw_hits)} ({fp_v2['raw_hit_rate']:.2%}, "
        f"unrelocated={len(unrel_h)}, relocated_shaded={len(reloc_sh)}) vs v1={v1_snapshot['clean_500_fp_stress_test']['raw_hit_jar_count']}/500",
        flush=True,
    )

    updated = {
        **prev_summary,
        "v51_freeze_bundle": freeze["core_sha256_bundle"],
        "v51_frozen_utc": freeze["frozen_utc"],
        "db_size_mb": db_size_mb,
        "ref_jar_count": len(existing_entries),
        "distinct_ga_count": len(existing_gas),
        "clean_hubs_added": len(added_gavs),
        "origin_hash_rows": n_origin_rows,
        "unique_origin_hashes": n_unique_origin_hashes,
        "index_build_sec": index_build_sec,
        "isolated_runtime_benchmark": perf,
        "clean_500_fp_stress_test": fp_v2,
        "watchlist_ablation_v1_osv_only": v1_snapshot,
        "enrich_wall_sec": round(time.perf_counter() - t0, 2),
    }
    OUT_EVAL.write_text(json.dumps(updated, indent=2), encoding="utf-8")
    print(f"[ok] Enriched prod watchlist & updated {OUT_EVAL}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-gas", type=int, default=1600, help="Target distinct Maven GAs in prod watchlist DB")
    parser.add_argument("--max-candidates", type=int, default=2600, help="Max top OSV GAs to attempt")
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--clean-fp-n", type=int, default=500, help="Unseen clean Maven Central JARs for FP stress test")
    parser.add_argument("--fp-only", action="store_true", help="Skip DB rebuild and only run 500-JAR clean FP test on existing DB")
    parser.add_argument("--enrich-hubs", type=int, default=0, help="Add Top-K POM-graph clean upstream hub GAs to eliminate reverse-shadowing FPs")
    args = parser.parse_args()

    t_start = time.perf_counter()
    freeze = verify_v51_freeze()
    WORK.mkdir(parents=True, exist_ok=True)
    cache_dir = WORK / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)

    if args.enrich_hubs > 0:
        _run_enrich_hubs(args.enrich_hubs, args.workers, freeze)
        return

    if args.fp_only and OUT_DB.is_file() and OUT_EVAL.is_file():
        summary = json.loads(OUT_EVAL.read_text(encoding="utf-8"))
        idx_d = ReferenceIndex.open_sqlite(OUT_DB)
        watchlist_gas = set(idx_d.ga_tokens.keys())
        idx_d.close()
        print(f"[prod-watchlist] --fp-only mode against {OUT_DB.name} ({len(watchlist_gas)} GAs)", flush=True)
        fp_eval = _run_500_clean_fp_stress_test(OUT_DB, watchlist_gas, target_n=args.clean_fp_n)
        summary["clean_500_fp_stress_test"] = fp_eval
        OUT_EVAL.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(
            f"[fp-stress] tested={fp_eval['tested_clean_jars']} raw_hits={fp_eval['raw_hit_jar_count']} "
            f"({fp_eval['raw_hit_rate']:.4%}, CI={fp_eval['raw_hit_rate_wilson_95']})",
            flush=True,
        )
        return

    print(f"[prod-watchlist] v5.1 freeze verified ({freeze['core_sha256_bundle'][:16]}). Seeding local refs...", flush=True)
    by_gav = _seed_local_reference_entries()
    seed_gas = {e.ga for e in by_gav.values()}
    print(f"[prod-watchlist] seeded {len(by_gav)} local ref JARs ({len(seed_gas)} GAs)", flush=True)

    ranked = _rank_osv_maven_gas()
    print(f"[prod-watchlist] total OSV Maven GAs available: {len(ranked)}. Indexing up to {args.target_gas} GAs...", flush=True)

    cand_list = [
        (ga, advs) for ga, advs in ranked[: args.max_candidates]
        if not ga.startswith(("org.jenkins-ci.", "io.jenkins."))
    ]
    covered_gas: set[str] = set(seed_gas)
    collected_gavs: set[tuple[str, str, str]] = {(e.group, e.artifact, e.version) for e in by_gav.values()}
    attempted = 0
    cand_iter = iter(cand_list)
    window = max(args.workers * 3, 18)

    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        in_flight: dict[Any, str] = {}
        while len(in_flight) < window:
            nxt = next(cand_iter, None)
            if nxt is None:
                break
            in_flight[pool.submit(_process_one_ga_worker, (nxt[0], nxt[1], str(cache_dir)))] = nxt[0]

        while in_flight:
            done_fut = next(as_completed(list(in_flight.keys())))
            ga = in_flight.pop(done_fut)
            attempted += 1
            try:
                gavs = done_fut.result()
            except Exception:
                gavs = []
            for g, a, v in gavs:
                collected_gavs.add((g, a, v))
                covered_gas.add(f"{g}:{a}")
            if attempted % 50 == 0 or len(covered_gas) >= args.target_gas:
                print(
                    f"  [progress] attempted={attempted}/{len(cand_list)} | covered_gas={len(covered_gas)} | "
                    f"total_jars={len(collected_gavs)} | elapsed={time.perf_counter() - t_start:.1f}s",
                    flush=True,
                )
            if len(covered_gas) >= args.target_gas:
                break
            nxt = next(cand_iter, None)
            if nxt is not None:
                in_flight[pool.submit(_process_one_ga_worker, (nxt[0], nxt[1], str(cache_dir)))] = nxt[0]

    # Load all cached profiles from disk into by_gav
    for g, a, v in sorted(collected_gavs):
        gav = f"{g}:{a}:{v}"
        if gav not in by_gav:
            e = _load_profile_cache(g, a, v)
            if e is not None:
                by_gav[gav] = e

    entries_list = sorted(by_gav.values(), key=lambda e: (e.group, e.artifact, e.version))
    print(f"[prod-watchlist] building ReferenceIndex over {len(entries_list)} JARs ({len(covered_gas)} GAs)...", flush=True)
    t_idx = time.perf_counter()
    idx = ReferenceIndex(entries_list)
    idx.save_sqlite(
        OUT_DB,
        profile="norm",
        metadata={
            "version": "v5.1-prod",
            "freeze_bundle": freeze["core_sha256_bundle"],
            "ref_count": len(entries_list),
            "ga_count": len(idx.by_ga),
            "built_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
    )
    index_build_sec = round(time.perf_counter() - t_idx, 2)
    db_size_mb = round(OUT_DB.stat().st_size / (1024 * 1024), 2)

    # Count unique origin hashes directly in SQLite v2 (`ref_hashes` & `hash_stats`)
    conn = sqlite3.connect(OUT_DB)
    try:
        n_origin_rows = conn.execute("SELECT COUNT(*) FROM ref_hashes WHERE is_origin = 1").fetchone()[0]
        n_unique_origin_hashes = conn.execute("SELECT COUNT(DISTINCT h) FROM ref_hashes WHERE is_origin = 1").fetchone()[0]
    finally:
        conn.close()

    print(
        f"[prod-watchlist] saved {OUT_DB} ({db_size_mb} MB, {len(entries_list)} refs, {len(idx.by_ga)} GAs, "
        f"{n_unique_origin_hashes} unique origin hashes) in {index_build_sec}s",
        flush=True,
    )
    watchlist_gas = set(idx.by_ga.keys())
    del idx
    del entries_list

    print("[prod-watchlist] running isolated cold-start, VmHWM RSS & latency benchmark...", flush=True)
    perf = _benchmark_prod_db_isolated(OUT_DB)
    print(f"  [perf] {json.dumps(perf)}", flush=True)

    print(f"[prod-watchlist] running {args.clean_fp_n} unseen clean Maven Central JARs FP stress test...", flush=True)
    fp_eval = _run_500_clean_fp_stress_test(OUT_DB, watchlist_gas, target_n=args.clean_fp_n)
    print(
        f"  [fp-stress] tested={fp_eval['tested_clean_jars']} raw_hits={fp_eval['raw_hit_jar_count']} "
        f"({fp_eval['raw_hit_rate']:.4%}, CI={fp_eval['raw_hit_rate_wilson_95']})",
        flush=True,
    )

    summary = {
        "v51_freeze_bundle": freeze["core_sha256_bundle"],
        "v51_frozen_utc": freeze["frozen_utc"],
        "db_path": str(OUT_DB.relative_to(ROOT)),
        "db_size_mb": db_size_mb,
        "ref_jar_count": len(by_gav),
        "distinct_ga_count": len(watchlist_gas),
        "origin_hash_rows": n_origin_rows,
        "unique_origin_hashes": n_unique_origin_hashes,
        "index_build_sec": index_build_sec,
        "total_wall_sec": round(time.perf_counter() - t_start, 2),
        "isolated_runtime_benchmark": perf,
        "clean_500_fp_stress_test": fp_eval,
    }
    OUT_EVAL.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"[ok] Wrote {OUT_EVAL}", flush=True)


if __name__ == "__main__":
    main()
