#!/usr/bin/env python3
"""Study 2: Auto-Harvested Debian Java DSA/DLA Security Backport Census (v5.1 Frozen).

Eliminates small-N cherry-picking by harvesting 30-60+ real Debian Java security backport pairs
directly from live `https://security-tracker.debian.org/tracker/data/json` + `snapshot.debian.org`,
strictly disjoint from the 5 Dev pairs (`real_corpus`) and 2 Blind-v5 pairs (`blind_v5`).

For each verified `(pre_jar, post_jar)` pair where:
  1. `sha256(pre_jar) != sha256(post_jar)` (security patch truly modified the JAR bytecode)
  2. Upstream Maven version metadata is UNCHANGED between `pre_jar` and `post_jar`
evaluates metadata scanners (`OSV-Scanner`, `Trivy`, `Grype`) vs frozen `v5.1` zero-curation
`OnDemandMethodVerifier` + `analyze_reachability`, computing exact FP reduction & McNemar p-values.

Outputs:
  - pilot/results/census_s2_debian_auto.json
  - pilot/results/census_s2_debian_auto.csv
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sbom_recovery.emitter import emit_bundle  # noqa: E402
from sbom_recovery.matcher import RecoveredComponent  # noqa: E402
from sbom_recovery.metrics import mcnemar_exact_test, wilson_ci  # noqa: E402
from sbom_recovery.ondemand import OSVCatalog, OnDemandMethodVerifier, _ver_sort_key  # noqa: E402
from sbom_recovery.outer_identity import inspect_outer_identity  # noqa: E402
from sbom_recovery.reachability import analyze_reachability  # noqa: E402
from sbom_recovery.scanners import GrypeAdapter, OSVScannerAdapter, TrivyAdapter  # noqa: E402

RUNTIME = ROOT / ".studio-data" / "runtime"
RESULTS = ROOT / "pilot" / "results"
WORK = ROOT / "pilot" / "work" / "census_s2"
OSV_ZIP = RUNTIME / "osv" / "osv-scalibr" / "Maven" / "all.zip"

DEBIAN_TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
SNAPSHOT_BASE = "https://snapshot.debian.org"
UA = {"User-Agent": "sbom-proof/0.5.1 (debian-backport-census)"}

_DEB_BACKPORT_RE = re.compile(r"[+~]deb(?:8|9|10|11|12|13)u\d+")

# Strict exclusion of all Dev (5) + Blind-v5 (2) Debian backport pairs
EXCLUDED_DEV_BLIND_PAIRS = frozenset({
    ("jackson-databind", "2.12.1-1+deb11u1"),
    ("commons-io", "2.6-2+deb10u1"),
    ("libcommons-collections3-java", "3.2.1-7+deb8u1"),
    ("google-gson", "2.8.5-3+deb10u1"),
    ("protobuf", "3.21.12-3+deb12u1"),
    ("libcommons-fileupload-java", "1.4-1+deb11u1"),
    ("jackson-databind", "2.9.8-3+deb10u3"),
})


def verify_v51_freeze() -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "pilot" / "freeze_v5.py"), "--tag", "v5.1", "--verify"],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"v5.1 freeze verification failed:\n{proc.stdout}\n{proc.stderr}")
    return json.loads((RESULTS / "v5.1_freeze_manifest.json").read_text(encoding="utf-8"))


def _fetch_json_cached(url: str, cache_path: Path, *, timeout: int = 30, delay: float = 0.25) -> Any | None:
    if cache_path.is_file():
        try:
            return json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception:
            pass
    for attempt in range(3):
        try:
            time.sleep(delay * (attempt + 1))
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
            data = json.loads(raw.decode("utf-8", "replace"))
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            cache_path.write_bytes(raw)
            return data
        except Exception:
            time.sleep(0.5 * (attempt + 1))
    return None


def _download_file_cached(url: str, dest: Path, *, max_bytes: int = 40 * 1024 * 1024, delay: float = 0.2) -> Path | None:
    if dest.is_file() and dest.stat().st_size > 0:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    for attempt in range(3):
        try:
            time.sleep(delay * (attempt + 1))
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=45) as resp:
                cl = resp.headers.get("Content-Length")
                if cl and cl.isdigit() and int(cl) > max_bytes:
                    return None
                total = 0
                with tmp.open("wb") as fp:
                    while chunk := resp.read(256 * 1024):
                        total += len(chunk)
                        if total > max_bytes:
                            tmp.unlink(missing_ok=True)
                            return None
                        fp.write(chunk)
            if total > 0:
                tmp.replace(dest)
                return dest
        except Exception:
            tmp.unlink(missing_ok=True)
            time.sleep(0.6 * (attempt + 1))
    return None


def _load_maven_osv_cves() -> dict[str, list[dict[str, Any]]]:
    """Map CVE-ID -> list of `{osv_id, ga, has_commit}` from local Maven OSV all.zip."""
    cve_map: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    with zipfile.ZipFile(OSV_ZIP) as zf:
        for name in sorted(zf.namelist()):
            if not name.endswith(".json"):
                continue
            try:
                rec = json.loads(zf.read(name))
            except Exception:
                continue
            cves = [a for a in (rec.get("aliases") or []) if str(a).startswith("CVE-")]
            if str(rec.get("id", "")).startswith("CVE-"):
                cves.append(str(rec["id"]))
            if not cves:
                continue
            refs = [str(r.get("url", "")) for r in (rec.get("references") or [])]
            has_commit = any(("/commit/" in u or "/pull/" in u or "gitbox.apache.org" in u) for u in refs)
            for aff in rec.get("affected") or []:
                pkg = aff.get("package") or {}
                if pkg.get("ecosystem") != "Maven" or ":" not in str(pkg.get("name", "")):
                    continue
                ga = str(pkg["name"])
                for cve in dict.fromkeys(cves):
                    cve_map[cve].append({"osv_id": rec.get("id", ""), "ga": ga, "has_commit": has_commit})
    return cve_map


def _upstream_base(deb_ver: str) -> str:
    # Strip epoch and debian revision suffix: e.g. `1:2.12.1-1+deb11u1` -> `1:2.12.1`
    return deb_ver.rsplit("-", 1)[0] if "-" in deb_ver else deb_ver


def _deb_rev_sort_key(deb_ver: str) -> tuple:
    # Exact Debian dpkg ordering: `~` sorts BEFORE empty string, `+` sorts AFTER empty string
    rev = deb_ver.rsplit("-", 1)[1] if "-" in deb_ver else deb_ver
    m = re.match(r"^(\d+(?:\.\d+)*)(?:([+~])deb(\d+)u(\d+))?(.*)$", rev)
    if m:
        base_r = tuple(int(x) for x in m.group(1).split("."))
        sep = m.group(2) or ""
        sep_ord = -1 if sep == "~" else (1 if sep == "+" else 0)
        deb_maj = int(m.group(3)) if m.group(3) else 0
        deb_u = int(m.group(4)) if m.group(4) else 0
        rest = m.group(5) or ""
        return (base_r, sep_ord, deb_maj, deb_u, rest)
    return ((0,), 0, 0, 0, rev)


def _extract_matching_jar_pair_from_debs(
    pre_deb: Path,
    post_deb: Path,
    candidate_gas: list[str],
    out_pre_jar: Path,
    out_post_jar: Path,
) -> tuple[str, str, Path, Path, str, str] | None:
    """Extract all JARs from BOTH pre/post `.deb`s and locate the exact JAR matching `candidate_gas`
    whose bytecode ACTUALLY CHANGED (`sha256(pre) != sha256(post)`) while upstream version stayed identical!
    """
    tmp_pre = Path(tempfile.mkdtemp(prefix="deb_pre_"))
    tmp_post = Path(tempfile.mkdtemp(prefix="deb_post_"))
    try:
        r1 = subprocess.run(["dpkg-deb", "-x", str(pre_deb), str(tmp_pre)], capture_output=True, text=True, check=False)
        r2 = subprocess.run(["dpkg-deb", "-x", str(post_deb), str(tmp_post)], capture_output=True, text=True, check=False)
        if r1.returncode != 0 or r2.returncode != 0:
            return None

        def _index_jars(root: Path) -> dict[str, tuple[str, str, Path, str]]:
            # rel_or_stem -> (ga, ver, path, sha256)
            ga_set = set(candidate_gas)
            found: dict[str, tuple[str, str, Path, str]] = {}
            for jp in sorted(root.rglob("*.jar")):
                if not jp.is_file() or jp.is_symlink() or jp.stat().st_size <= 2048:
                    continue
                outer = inspect_outer_identity(jp, allow_checksum_lookup=False, inspect_nested=False)
                matched_ga = ""
                matched_ver = ""
                for gav in outer.pom_properties:
                    if gav.count(":") == 2:
                        g, a, v = gav.split(":")
                        ga = f"{g}:{a}"
                        if ga in ga_set:
                            matched_ga, matched_ver = ga, v
                            break
                if not matched_ga:
                    stem = jp.stem.lower()
                    for ga in candidate_gas:
                        art = ga.split(":", 1)[1].lower()
                        if stem == art or stem.startswith(art + "-") or stem.startswith(art + "_"):
                            matched_ga = ga
                            m = re.search(r"-(\d+(?:\.\d+)+[\w.-]*)$", stem)
                            if m:
                                matched_ver = m.group(1)
                            if not matched_ver:
                                for k in ("Implementation-Version", "Bundle-Version", "Specification-Version"):
                                    val = (outer.manifest_claims or {}).get(k, "")
                                    if val and re.match(r"^\d", str(val)):
                                        matched_ver = str(val).split()[0]
                                        break
                            break
                if not matched_ga:
                    continue
                key = f"{matched_ga}::{jp.name}"
                found[key] = (matched_ga, matched_ver, jp, _sha256_file(jp))
            return found

        pre_map = _index_jars(tmp_pre)
        post_map = _index_jars(tmp_post)
        for key in sorted(set(pre_map) & set(post_map)):
            pre_ga, pre_ver, pre_jp, pre_sha = pre_map[key]
            post_ga, post_ver, post_jp, post_sha = post_map[key]
            if pre_ga != post_ga or pre_sha == post_sha:
                continue
            if pre_ver and post_ver and pre_ver != post_ver:
                continue
            out_pre_jar.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(pre_jp, out_pre_jar)
            shutil.copy2(post_jp, out_post_jar)
            return pre_ga, (pre_ver or post_ver), out_pre_jar, out_post_jar, pre_sha, post_sha
        return None
    finally:
        shutil.rmtree(tmp_pre, ignore_errors=True)
        shutil.rmtree(tmp_post, ignore_errors=True)


def _sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _scan_jar_with_scanners(
    jar_path: Path,
    ga: str,
    ver: str,
    target_cve: str,
    adapters: dict[str, Any],
) -> dict[str, bool]:
    """Run OSV-Scanner, Trivy, and Grype on a Debian JAR (direct SBOM from JAR metadata)."""
    outer = inspect_outer_identity(jar_path, allow_checksum_lookup=False, inspect_nested=False)
    comps: list[RecoveredComponent] = []
    seen: set[str] = set()
    for gav in outer.pom_properties:
        if gav.count(":") == 2 and gav not in seen:
            seen.add(gav)
            g, a, v = gav.split(":")
            comps.append(
                RecoveredComponent(
                    group=g, artifact=a, ga=f"{g}:{a}", candidate_versions=[v],
                    matched_classes=0, reference_classes=0, containment=1.0, affinity=1.0,
                    certain_in_db=True, sources=["pom.properties"], confidence_score=0.9,
                )
            )
    if not comps and ga and ver:
        g, a = ga.split(":", 1)
        comps.append(
            RecoveredComponent(
                group=g, artifact=a, ga=ga, candidate_versions=[ver],
                matched_classes=0, reference_classes=0, containment=1.0, affinity=1.0,
                certain_in_db=True, sources=["jar-manifest"], confidence_score=0.85,
            )
        )
    bundle = emit_bundle(artifact_name=jar_path.name, outer=outer, components=comps, vex_items=[], policy="P1_conservative")
    flags: dict[str, bool] = {}
    for sname, ad in adapters.items():
        if not ad.available():
            flags[sname] = False
            continue
        res = ad.scan_sbom(bundle["sbom"])
        hit = False
        for f in res.get("findings") or []:
            cids = {f.get("cve_id", ""), *list(f.get("aliases") or [])}
            if target_cve in cids:
                hit = True
                break
        flags[sname] = hit
    return flags


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-pairs", type=int, default=55, help="Target harvested verified Debian backport pairs")
    parser.add_argument("--max-per-src", type=int, default=3, help="Max pairs per Debian source package for diversity")
    parser.add_argument("--max-attempts", type=int, default=260, help="Max candidate (src, cve, ver) probes")
    args = parser.parse_args()

    t_start = time.perf_counter()
    freeze = verify_v51_freeze()
    WORK.mkdir(parents=True, exist_ok=True)
    snap_cache = WORK / "snap_meta"
    deb_dir = WORK / "debs"
    jar_dir = WORK / "jars"
    od_cache = WORK / "ondemand_cache"
    tracker_path = WORK / "debian_security_tracker.json"

    print(f"[study2] v5.1 freeze verified ({freeze['core_sha256_bundle'][:16]}).", flush=True)
    if not tracker_path.is_file():
        print(f"[study2] downloading Debian Security Tracker JSON ({DEBIAN_TRACKER_URL})...", flush=True)
        _download_file_cached(DEBIAN_TRACKER_URL, tracker_path, max_bytes=200 * 1024 * 1024, delay=0.1)
    tracker = json.loads(tracker_path.read_text(encoding="utf-8"))
    maven_cves = _load_maven_osv_cves()
    print(f"[study2] tracker packages={len(tracker)}, Maven OSV CVEs={len(maven_cves)}", flush=True)

    # Collect ALL candidate (src_pkg, cve, deb_release, post_ver, candidate_gas, has_commit)
    candidates: list[dict[str, Any]] = []
    seen_key: set[tuple[str, str, str]] = set()
    for src_pkg, cve_dict in sorted(tracker.items()):
        if not isinstance(cve_dict, dict):
            continue
        for cve_id, info in cve_dict.items():
            if cve_id not in maven_cves or not isinstance(info, dict):
                continue
            rels = info.get("releases") or {}
            for rel_name in ("trixie", "bookworm", "bullseye", "buster", "stretch", "forky"):
                rinfo = rels.get(rel_name)
                if not isinstance(rinfo, dict):
                    continue
                fver = str(rinfo.get("fixed_version") or "").strip()
                if not fver or not _DEB_BACKPORT_RE.search(fver):
                    continue
                if (src_pkg, fver) in EXCLUDED_DEV_BLIND_PAIRS:
                    continue
                key = (src_pkg, cve_id, fver)
                if key in seen_key:
                    continue
                seen_key.add(key)
                gas = list(dict.fromkeys(m["ga"] for m in maven_cves[cve_id]))
                has_c = any(m["has_commit"] for m in maven_cves[cve_id])
                candidates.append({
                    "src_pkg": src_pkg,
                    "cve": cve_id,
                    "release": rel_name,
                    "post_ver": fver,
                    "candidate_gas": gas,
                    "has_commit": has_c,
                })

    # Order: prioritize diverse packages across Debian 10-13; do NOT filter out non-commit CVEs (include both, prefer recent releases first)
    # Sort deterministically by (release recency, distinct src_pkg round-robin)
    by_src: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    rel_rank = {"bookworm": 0, "trixie": 1, "bullseye": 2, "buster": 3, "stretch": 4}
    for c in sorted(candidates, key=lambda x: (rel_rank.get(x["release"], 9), not x["has_commit"], x["src_pkg"], x["cve"])):
        by_src[c["src_pkg"]].append(c)

    # Round-robin across source packages so we maximize library diversity automatically!
    ordered: list[dict[str, Any]] = []
    max_len = max((len(v) for v in by_src.values()), default=0)
    for idx in range(max_len):
        for src_pkg in sorted(by_src.keys()):
            if idx < len(by_src[src_pkg]):
                ordered.append(by_src[src_pkg][idx])

    print(
        f"[study2] discovered {len(candidates)} candidate Debian Java backport entries across {len(by_src)} source packages",
        flush=True,
    )

    harvest_ckpt = WORK / "harvested_pairs.jsonl"
    harvested: dict[str, dict[str, Any]] = {}
    if harvest_ckpt.is_file():
        for line in harvest_ckpt.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    rec = json.loads(line)
                    harvested[rec["pair_id"]] = rec
                except Exception:
                    pass

    src_counts: collections.Counter[str] = collections.Counter(r["src_pkg"] for r in harvested.values())
    attempts = 0

    with harvest_ckpt.open("a", encoding="utf-8") as hfp:
        for cand in ordered:
            if len(harvested) >= args.target_pairs or attempts >= args.max_attempts:
                break
            src_pkg = cand["src_pkg"]
            if src_counts[src_pkg] >= args.max_per_src:
                continue
            cve = cand["cve"]
            post_ver = cand["post_ver"]
            pair_id = f"{src_pkg}__{cve}__{post_ver}"
            if pair_id in harvested:
                continue
            attempts += 1

            # 1) Query snapshot.debian.org for all versions of src_pkg
            pkg_meta = _fetch_json_cached(
                f"{SNAPSHOT_BASE}/mr/package/{urllib.parse.quote(src_pkg)}/",
                snap_cache / f"pkg_{src_pkg}.json",
            )
            if not pkg_meta or not pkg_meta.get("result"):
                continue
            all_vers = [str(r.get("version", "")) for r in pkg_meta["result"] if r.get("version")]
            if post_ver not in all_vers:
                continue
            up_base = _upstream_base(post_ver)
            same_up = [v for v in all_vers if _upstream_base(v) == up_base]
            post_key = _deb_rev_sort_key(post_ver)
            post_deb_maj = post_key[2]  # e.g., 12 for `+deb12u1`, 13 for `~deb13u1`
            # Strict Debian release-branch isolation: predecessor must have NO `+deb*` suffix (deb_maj==0)
            # OR share the EXACT SAME Debian release series (`deb_maj == post_deb_maj`)!
            # Prevents comparing Debian 11 security upload (`+deb11u2`) against Debian 12 (`+deb12u1`)!
            older_same_up = [
                v for v in same_up
                if _deb_rev_sort_key(v) < post_key and _deb_rev_sort_key(v)[2] in (0, post_deb_maj)
            ]
            if not older_same_up:
                continue
            pre_ver = max(older_same_up, key=_deb_rev_sort_key)

            # 2) Query binfiles for both pre_ver and post_ver
            pre_bins = _fetch_json_cached(
                f"{SNAPSHOT_BASE}/mr/package/{urllib.parse.quote(src_pkg)}/{urllib.parse.quote(pre_ver)}/allfiles?fileinfo=1",
                snap_cache / f"files_{src_pkg}_{hashlib.sha256(pre_ver.encode()).hexdigest()[:12]}.json",
            )
            post_bins = _fetch_json_cached(
                f"{SNAPSHOT_BASE}/mr/package/{urllib.parse.quote(src_pkg)}/{urllib.parse.quote(post_ver)}/allfiles?fileinfo=1",
                snap_cache / f"files_{src_pkg}_{hashlib.sha256(post_ver.encode()).hexdigest()[:12]}.json",
            )
            if not pre_bins or not post_bins:
                continue

            def _pick_java_debs(allfiles_obj: dict[str, Any]) -> dict[str, tuple[str, str]]:
                # Returns binary_pkg_name -> (filename, sha1_hash)
                fi = allfiles_obj.get("fileinfo") or {}
                out_map: dict[str, tuple[str, str]] = {}
                for b in (allfiles_obj.get("result") or {}).get("binaries") or []:
                    bname = str(b.get("name", ""))
                    if any(bname.endswith(suf) for suf in ("-doc", "-dev", "-dbgsym", "-examples", "-source")):
                        continue
                    for f in b.get("files") or []:
                        h = str(f.get("hash", ""))
                        infos = fi.get(h) or []
                        fname = infos[0].get("name", "") if infos else ""
                        if fname.endswith("_all.deb") or (fname.endswith(".deb") and ("java" in bname or "jar" in bname or bname == src_pkg)):
                            out_map[bname] = (fname, h)
                            break
                return out_map

            pre_map = _pick_java_debs(pre_bins)
            post_map = _pick_java_debs(post_bins)
            common_bins = sorted(
                set(pre_map) & set(post_map),
                key=lambda bn: (0 if ("java" in bn and "lib" in bn) else (1 if "java" in bn else 2), len(bn), bn),
            )
            if not common_bins:
                continue

            matched_pair = None
            for bname in common_bins[:4]:
                pre_fn, pre_h = pre_map[bname]
                post_fn, post_h = post_map[bname]
                if pre_h == post_h:
                    continue
                pre_deb = _download_file_cached(f"{SNAPSHOT_BASE}/file/{pre_h}", deb_dir / pre_fn)
                post_deb = _download_file_cached(f"{SNAPSHOT_BASE}/file/{post_h}", deb_dir / post_fn)
                if not pre_deb or not post_deb:
                    continue
                safe_id = hashlib.sha256(f"{pair_id}:{bname}".encode()).hexdigest()[:14]
                pair_ext = _extract_matching_jar_pair_from_debs(
                    pre_deb, post_deb, cand["candidate_gas"],
                    jar_dir / f"{safe_id}_pre.jar",
                    jar_dir / f"{safe_id}_post.jar",
                )
                if not pair_ext:
                    continue
                pre_ga, up_ver, pre_jar, post_jar, pre_sha, post_sha = pair_ext
                matched_pair = {
                    "pair_id": pair_id,
                    "src_pkg": src_pkg,
                    "binary_pkg": bname,
                    "release": cand["release"],
                    "cve": cve,
                    "ga": pre_ga,
                    "upstream_version": up_ver or up_base.split(":")[-1].split("+")[0],
                    "pre_deb_ver": pre_ver,
                    "post_deb_ver": post_ver,
                    "pre_jar": str(pre_jar),
                    "post_jar": str(post_jar),
                    "pre_sha256": pre_sha,
                    "post_sha256": post_sha,
                }
                break

            if matched_pair:
                harvested[pair_id] = matched_pair
                src_counts[src_pkg] += 1
                hfp.write(json.dumps(matched_pair) + "\n")
                hfp.flush()
                print(
                    f"  [harvested {len(harvested)}/{args.target_pairs}] {src_pkg} ({matched_pair['release']}) "
                    f"{matched_pair['ga']}@{matched_pair['upstream_version']} | {cve} | {pre_ver} -> {post_ver}",
                    flush=True,
                )

    pairs = list(harvested.values())
    print(f"[study2] total verified Debian backport pairs harvested: {len(pairs)} ({len({p['src_pkg'] for p in pairs})} packages)", flush=True)

    # Evaluate every harvested pair with OSV-Scanner, Trivy, Grype vs frozen v5.1 OnDemandMethodVerifier (ZERO seed forms!)
    adapters = {
        "osv": OSVScannerAdapter(RUNTIME / "osv-scanner", RUNTIME / "osv"),
        "trivy": TrivyAdapter(RUNTIME / "trivy", RUNTIME / "trivy-cache"),
        "grype": GrypeAdapter(RUNTIME / "grype", RUNTIME / "grype-cache"),
    }
    verifier = OnDemandMethodVerifier(cache_dir=od_cache, osv_zip=OSV_ZIP, seed_forms_path=None, online=True)

    eval_rows: list[dict[str, Any]] = []
    # Build McNemar prediction rows (2 queries per pair: pre_jar [actual=True] & post_jar [actual=False])
    mcnemar_rows: dict[str, list[dict[str, Any]]] = {k: [] for k in ("osv", "trivy", "grype", "ours_v51")}

    for idx, p in enumerate(pairs, 1):
        pre_jar = Path(p["pre_jar"])
        post_jar = Path(p["post_jar"])
        ga, ver, cve = p["ga"], p["upstream_version"], p["cve"]

        pre_sc = _scan_jar_with_scanners(pre_jar, ga, ver, cve, adapters)
        post_sc = _scan_jar_with_scanners(post_jar, ga, ver, cve, adapters)

        t0 = time.perf_counter()
        ev_pre, res_pre = verifier.verify_finding(pre_jar, ga, cve, installed_version=ver, declared_affected=True, allow_class_absence_clear=False)
        ev_post, _ = verifier.verify_finding(post_jar, ga, cve, installed_version=ver, declared_affected=True, allow_class_absence_clear=False)
        v_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        row = {
            **p,
            "resolution_status": res_pre.status,
            "commit_channel": res_pre.commit_channel,
            "sig_count": len(res_pre.form.norm_forms) if res_pre.form else 0,
            "pre_osv_flag": pre_sc["osv"],
            "post_osv_flag": post_sc["osv"],
            "pre_trivy_flag": pre_sc["trivy"],
            "post_trivy_flag": post_sc["trivy"],
            "pre_grype_flag": pre_sc["grype"],
            "post_grype_flag": post_sc["grype"],
            "pre_v51_state": ev_pre.state,
            "post_v51_state": ev_post.state,
            "pre_v51_detail": ev_pre.detail,
            "post_v51_detail": ev_post.detail,
            "verify_ms": v_ms,
        }
        eval_rows.append(row)

        for sname in ("osv", "trivy", "grype"):
            mcnemar_rows[sname].append({
                "query_id": f"{p['pair_id']}:pre", "actual": True,
                "decision": "affected" if pre_sc[sname] else "clear",
            })
            mcnemar_rows[sname].append({
                "query_id": f"{p['pair_id']}:post", "actual": False,
                "decision": "affected" if post_sc[sname] else "clear",
            })
        mcnemar_rows["ours_v51"].append({
            "query_id": f"{p['pair_id']}:pre", "actual": True,
            "decision": "affected" if ev_pre.state == "affected" else ("clear" if ev_pre.state in ("not_affected", "resolved_with_pedigree") else "in_triage"),
        })
        mcnemar_rows["ours_v51"].append({
            "query_id": f"{p['pair_id']}:post", "actual": False,
            "decision": "affected" if ev_post.state == "affected" else ("clear" if ev_post.state in ("not_affected", "resolved_with_pedigree") else "in_triage"),
        })

        if idx % 10 == 0 or idx == len(pairs):
            print(f"  [eval {idx}/{len(pairs)}] {p['src_pkg']} {cve}: pre={ev_pre.state} post={ev_post.state} (osv_post={post_sc['osv']})", flush=True)

    # Save CSV
    csv_path = RESULTS / "census_s2_debian_auto.csv"
    if eval_rows:
        with csv_path.open("w", newline="", encoding="utf-8") as fp:
            w = csv.DictWriter(fp, fieldnames=list(eval_rows[0].keys()))
            w.writeheader()
            w.writerows(eval_rows)

    # Compute summary metrics
    n_pairs = len(eval_rows)
    resolved_pairs = [r for r in eval_rows if r["sig_count"] > 0]
    pre_tp = sum(1 for r in eval_rows if r["pre_v51_state"] == "affected")
    pre_fn = sum(1 for r in eval_rows if r["pre_v51_state"] in ("not_affected", "resolved_with_pedigree"))
    pre_abs = sum(1 for r in eval_rows if r["pre_v51_state"] == "in_triage")
    post_tn = sum(1 for r in eval_rows if r["post_v51_state"] in ("not_affected", "resolved_with_pedigree"))
    post_fp = sum(1 for r in eval_rows if r["post_v51_state"] == "affected")
    post_abs = sum(1 for r in eval_rows if r["post_v51_state"] == "in_triage")

    scanner_stats: dict[str, Any] = {}
    for sname in ("osv", "trivy", "grype"):
        s_pre_tp = sum(1 for r in eval_rows if r[f"pre_{sname}_flag"])
        s_post_fp = sum(1 for r in eval_rows if r[f"post_{sname}_flag"])
        # Among post_jar false positives fired by this scanner, how many did v5.1 eliminate?
        elim = sum(
            1 for r in eval_rows
            if r[f"post_{sname}_flag"] and r["post_v51_state"] in ("not_affected", "resolved_with_pedigree")
        )
        # Among resolved pairs where scanner fired FP on post_jar, how many eliminated?
        res_post_fp = sum(1 for r in resolved_pairs if r[f"post_{sname}_flag"])
        res_elim = sum(
            1 for r in resolved_pairs
            if r[f"post_{sname}_flag"] and r["post_v51_state"] in ("not_affected", "resolved_with_pedigree")
        )
        # Real VEX overlay workflow (`sbom-proof verify`): when v5.1 abstains (`in_triage`), retain scanner alert;
        # when v5.1 proves `not_affected`/`resolved_with_pedigree`, suppress scanner false positive!
        overlay_rows: list[dict[str, Any]] = []
        for r in eval_rows:
            for role, actual, sc_key, st_key in (
                ("pre", True, f"pre_{sname}_flag", "pre_v51_state"),
                ("post", False, f"post_{sname}_flag", "post_v51_state"),
            ):
                sc_flag = bool(r[sc_key])
                v_st = r[st_key]
                if v_st in ("not_affected", "resolved_with_pedigree"):
                    ov_dec = "clear"
                elif v_st == "affected":
                    ov_dec = "affected"
                else:
                    ov_dec = "affected" if sc_flag else "clear"
                overlay_rows.append({"query_id": f"{r['pair_id']}:{role}", "actual": actual, "decision": ov_dec})
        scanner_stats[sname] = {
            "pre_tp": s_pre_tp,
            "post_fp": s_post_fp,
            "post_fp_rate": round(s_post_fp / max(1, n_pairs), 4),
            "post_fp_eliminated_by_v51": elim,
            "post_fp_elimination_rate_overall": round(elim / max(1, s_post_fp), 4),
            "post_fp_elimination_rate_on_resolved": round(res_elim / max(1, res_post_fp), 4),
            "mcnemar_vs_ours_v51": mcnemar_exact_test(mcnemar_rows[sname], overlay_rows),
            "mcnemar_standalone_decided": mcnemar_exact_test(mcnemar_rows[sname], mcnemar_rows["ours_v51"]),
        }

    dec_prec_den = pre_tp + post_fp
    dec_rec_den = pre_tp + pre_fn
    summary = {
        "v51_freeze_bundle": freeze["core_sha256_bundle"],
        "v51_frozen_utc": freeze["frozen_utc"],
        "tracker_candidates_discovered": len(candidates),
        "harvested_pairs": n_pairs,
        "harvested_jars": n_pairs * 2,
        "distinct_debian_packages": len({r["src_pkg"] for r in eval_rows}),
        "distinct_maven_gas": len({r["ga"] for r in eval_rows}),
        "releases_covered": dict(collections.Counter(r["release"] for r in eval_rows)),
        "auto_resolved_pairs": len(resolved_pairs),
        "auto_resolution_rate": round(len(resolved_pairs) / max(1, n_pairs), 4),
        "resolution_status_counts": dict(collections.Counter(r["resolution_status"] for r in eval_rows)),
        "ours_v51_zero_curation": {
            "pre_tp": pre_tp,
            "pre_fn": pre_fn,
            "pre_abstain": pre_abs,
            "post_tn_fp_eliminated": post_tn,
            "post_fp": post_fp,
            "post_abstain": post_abs,
            "decided_precision": round(pre_tp / max(1, dec_prec_den), 4),
            "decided_precision_wilson_95": [round(x, 4) for x in wilson_ci(pre_tp, dec_prec_den)],
            "decided_recall": round(pre_tp / max(1, dec_rec_den), 4),
            "decided_recall_wilson_95": [round(x, 4) for x in wilson_ci(pre_tp, dec_rec_den)],
            "post_tn_rate_on_resolved": round(post_tn / max(1, len(resolved_pairs)), 4),
            "post_tn_rate_on_resolved_wilson_95": [round(x, 4) for x in wilson_ci(post_tn, len(resolved_pairs))],
        },
        "baseline_scanners_before_vs_after": scanner_stats,
        "total_wall_sec": round(time.perf_counter() - t_start, 2),
        "pairs": eval_rows,
    }

    out_json = RESULTS / "census_s2_debian_auto.json"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"[ok] Study 2 complete -> {out_json}", flush=True)
    print(json.dumps(summary["ours_v51_zero_curation"], indent=2), flush=True)


if __name__ == "__main__":
    main()
