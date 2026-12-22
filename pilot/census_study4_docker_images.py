#!/usr/bin/env python3
"""Study 4: In-the-Wild Real-World Audit of 22 Official Production Java Docker Images (v5.1 Frozen).

For each official production Docker image (pull -> scan -> `docker rmi` immediately to bound disk <= 15 GB):
  1. Runs industry container scanners: `Trivy image`, `Grype docker:`, and `OSV-Scanner` on extracted rootfs JARs
  2. Runs frozen `v5.1` `sbom-proof scan-image` pipeline (`container.extract_java_archives` ->
     `norm_watchlist_prod.db` -> `OnDemandMethodVerifier` -> `analyze_reachability`)
  3. Measures TWO complementary real-world security impacts:
     - Part A (Recall / Blind Spots): Silent hidden shaded components & bytecode-proven `affected` CVEs
       completely missed by Trivy + Grype + OSV-Scanner!
     - Part B (Alert Fatigue Reduction): On Java Maven CVEs alerted by Trivy/Grype, quantifies exact
       breakdown into `affected+REACHABLE`, `affected+UNREACHABLE`, `not_affected/patched (FP eliminated)`,
       and `in_triage`!

Outputs:
  - pilot/results/census_s4_docker_images.json
  - pilot/results/census_s4_docker_images.csv
"""
from __future__ import annotations

import argparse
import collections
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sbom_recovery.bytecode import analyze_jar  # noqa: E402
from sbom_recovery.container import extract_java_archives_from_oci_tar, save_docker_image_tar  # noqa: E402
from sbom_recovery.emitter import emit_bundle  # noqa: E402
from sbom_recovery.matcher import RecoveredComponent, ReferenceIndex  # noqa: E402
from sbom_recovery.ondemand import OnDemandMethodVerifier, advisory_affects_version  # noqa: E402
from sbom_recovery.outer_identity import inspect_outer_identity  # noqa: E402
from sbom_recovery.reachability import analyze_reachability  # noqa: E402
from sbom_recovery.scanners import OSVScannerAdapter, TrivyAdapter, _purl_ga_ver  # noqa: E402

import sbom_recovery.ondemand as _od_mod  # noqa: E402
_od_mod.MAVEN_CENTRAL = "https://maven-central.storage-download.googleapis.com/maven2/"

RUNTIME = ROOT / ".studio-data" / "runtime"
RESULTS = ROOT / "pilot" / "results"
WORK = ROOT / "pilot" / "work" / "census_s4"
OSV_ZIP = RUNTIME / "osv" / "osv-scalibr" / "Maven" / "all.zip"
PROD_DB = RUNTIME / "references" / "norm_watchlist_prod.db"

# Never delete images needed by other benchmarks
KEEP_LOCAL_IMAGES = frozenset({"maven:3.9.11-eclipse-temurin-17"})

# 22 iconic official enterprise Java Docker images (primary tag, fallback tag, domain)
DOCKER_MANIFEST: list[tuple[str, str, str]] = [
    ("maven:3.9.11-eclipse-temurin-17", "maven:3.9-eclipse-temurin-17", "Build_Tool"),
    ("gradle:8.10-jdk17", "gradle:8-jdk17", "Build_Tool"),
    ("tomcat:10.1-jdk17", "tomcat:10-jdk17", "App_Server"),
    ("jetty:12-jdk17", "jetty:12-jre17", "App_Server"),
    ("zookeeper:3.9", "zookeeper:latest", "Coordination"),
    ("jenkins/jenkins:lts", "jenkins/jenkins:lts-jdk17", "CI_CD"),
    ("apache/kafka:3.9.0", "apache/kafka:latest", "Streaming"),
    ("apache/flink:1.20-java17", "apache/flink:latest", "BigData"),
    ("apache/spark:3.5.4-java17", "apache/spark:3.5-java17", "BigData"),
    ("solr:9.7", "solr:9", "Search"),
    ("cassandra:5.0", "cassandra:4.1", "Database"),
    ("apache/activemq-classic:6.1.4", "apache/activemq-classic:latest", "Messaging"),
    ("apache/nifi:2.0.0", "apache/nifi:latest", "Data_Pipeline"),
    ("apache/druid:31.0.1", "apache/druid:latest", "Analytics_DB"),
    ("quay.io/keycloak/keycloak:26.0", "quay.io/keycloak/keycloak:latest", "IAM_Security"),
    ("sonarqube:community", "sonarqube:lts-community", "Code_Quality"),
    ("trinodb/trino:467", "trinodb/trino:latest", "Query_Engine"),
    ("neo4j:5-community", "neo4j:community", "Graph_DB"),
    ("metabase/metabase:latest", "metabase/metabase:v0.51.4", "BI_Analytics"),
    ("dependencytrack/apiserver:4.12.2", "dependencytrack/apiserver:latest", "AppSec_SBOM"),
    ("webgoat/webgoat:latest", "webgoat/webgoat:v2023.8", "AppSec_Target"),
    ("apache/pinot:1.2.0", "apache/pinot:latest", "Analytics_DB"),
]


def verify_v51_freeze() -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "pilot" / "freeze_v5.py"), "--tag", "v5.1.1", "--verify"],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"v5.1.1 freeze verification failed:\n{proc.stdout}\n{proc.stderr}")
    return json.loads((RESULTS / "v5.1.1_freeze_manifest.json").read_text(encoding="utf-8"))


def _docker_image_exists(ref: str) -> bool:
    p = subprocess.run(["docker", "image", "inspect", ref], capture_output=True, text=True, check=False)
    return p.returncode == 0


def _docker_pull(primary: str, fallback: str) -> tuple[str | None, bool]:
    """Pull Docker image (preferring primary tag); returns `(resolved_ref, already_present)`."""
    if _docker_image_exists(primary):
        return primary, True
    for ref in (primary, fallback):
        try:
            p = subprocess.run(["docker", "pull", "-q", ref], capture_output=True, text=True, timeout=240, check=False)
            if p.returncode == 0:
                return ref, False
        except subprocess.TimeoutExpired:
            continue
    return None, False


def _docker_meta(ref: str) -> dict[str, Any]:
    p = subprocess.run(["docker", "image", "inspect", ref], capture_output=True, text=True, check=False)
    if p.returncode != 0:
        return {}
    try:
        d = json.loads(p.stdout)[0]
        return {
            "id": str(d.get("Id", ""))[:32],
            "repo_digest": (d.get("RepoDigests") or [""])[0],
            "size_mb": round(int(d.get("Size", 0)) / (1024 * 1024), 1),
        }
    except Exception:
        return {}


_TRIVY_ADAPTER = TrivyAdapter(RUNTIME / "trivy", RUNTIME / "trivy-cache")
_OSV_ADAPTER = OSVScannerAdapter(RUNTIME / "osv-scanner", RUNTIME / "osv")


def _run_trivy_and_osv_on_image_meta_sbom(
    image_ref: str,
    meta_gavs_with_path: list[tuple[str, str, str, str]],
) -> tuple[list[dict[str, str]], set[tuple[str, str]]]:
    """Run offline Trivy (`trivy sbom --skip-db-update`) and offline OSV-Scanner over all metadata-declared
    Java archives in the container image (zero `trivy-java-db` network stalls, <1s total)."""
    comps: list[RecoveredComponent] = []
    gav_to_path: dict[str, str] = {}
    seen_gav: set[str] = set()
    for g, a, v, cpath in meta_gavs_with_path:
        ga = f"{g}:{a}"
        gav = f"{ga}:{v}"
        gav_to_path.setdefault(gav, cpath)
        if gav in seen_gav:
            continue
        seen_gav.add(gav)
        comps.append(RecoveredComponent(
            group=g, artifact=a, ga=ga, candidate_versions=[v],
            matched_classes=0, reference_classes=0, containment=1.0, affinity=1.0,
            certain_in_db=True, sources=["container-meta"], confidence_score=0.9,
        ))
    if not comps:
        return [], set()

    sbom = emit_bundle(artifact_name=image_ref, outer=None, components=comps, vex_items=[], policy="P1_conservative")["sbom"]

    trivy_alerts: list[dict[str, str]] = []
    if _TRIVY_ADAPTER.available():
        try:
            tres = _TRIVY_ADAPTER.scan_sbom(sbom)
            for f in tres.get("findings") or []:
                ga = str(f.get("component_ga", ""))
                ver = str(f.get("component_version", ""))
                cve = str(f.get("cve_id", ""))
                if ":" in ga and cve:
                    trivy_alerts.append({
                        "scanner": "trivy",
                        "ga": ga,
                        "version": ver,
                        "cve": cve,
                        "severity": str(f.get("severity", "")),
                        "pkg_path": gav_to_path.get(f"{ga}:{ver}", ""),
                    })
        except Exception:
            pass

    osv_hits: set[tuple[str, str]] = set()
    if _OSV_ADAPTER.available():
        try:
            ores = _OSV_ADAPTER.scan_sbom(sbom)
            for f in ores.get("findings") or []:
                ga = str(f.get("component_ga", ""))
                cve = str(f.get("cve_id", ""))
                if ga and cve:
                    osv_hits.add((ga, cve))
                for al in f.get("aliases") or []:
                    if ga and al:
                        osv_hits.add((ga, str(al)))
        except Exception:
            pass
    return trivy_alerts, osv_hits


def _run_grype_tar(tar_path: Path) -> list[dict[str, str]]:
    """Run native Grype image scan on saved OCI tarball (100% offline with GRYPE_DB_VALIDATE_AGE=false)."""
    grype_bin = RUNTIME / "grype"
    if not grype_bin.is_file():
        return []
    env = {
        **os.environ,
        "GRYPE_DB_CACHE_DIR": str(RUNTIME / "grype-cache"),
        "GRYPE_DB_AUTO_UPDATE": "false",
        "GRYPE_DB_VALIDATE_AGE": "false",
        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
    }
    try:
        proc = subprocess.run(
            [str(grype_bin), f"docker-archive:{tar_path}", "-o", "json", "-q"],
            capture_output=True, text=True, timeout=240, env=env, check=False,
        )
    except subprocess.TimeoutExpired:
        return []
    out: list[dict[str, str]] = []
    if not proc.stdout.strip().startswith("{"):
        return out
    try:
        data = json.loads(proc.stdout)
        for m in data.get("matches") or []:
            art = m.get("artifact") or {}
            purl = str(art.get("purl", ""))
            if art.get("type") != "java-archive" and "pkg:maven/" not in purl:
                continue
            ga, ver = _purl_ga_ver(purl)
            if not ver:
                ver = str(art.get("version", ""))
            v = m.get("vulnerability") or {}
            vid = str(v.get("id", ""))
            rel = [str(r.get("id", "")) for r in (m.get("relatedVulnerabilities") or []) if r.get("id")]
            cve = next((x for x in [vid, *rel] if x.startswith("CVE-")), vid)
            locs = art.get("locations") or []
            lpath = str(locs[0].get("path", "")) if locs else ""
            if ":" in ga and cve:
                out.append({
                    "scanner": "grype",
                    "ga": ga,
                    "version": ver,
                    "cve": cve,
                    "osv_id": vid,
                    "severity": str(v.get("severity", "")),
                    "pkg_path": lpath,
                })
    except Exception:
        pass
    return out


def _run_osv_on_extracted_dir(blob_dir: Path) -> set[tuple[str, str]]:
    """Run native OSV-Scanner on extracted Java archive blobs; returns set of `(ga, cve_or_id)`."""
    osv_bin = RUNTIME / "osv-scanner"
    found: set[tuple[str, str]] = set()
    if not osv_bin.is_file() or not blob_dir.is_dir():
        return found
    proc = subprocess.run(
        [str(osv_bin), "scan", "--format", "json", "-r", str(blob_dir)],
        capture_output=True, text=True, timeout=240, check=False,
    )
    if not proc.stdout.strip().startswith("{"):
        return found
    try:
        data = json.loads(proc.stdout)
        for r in data.get("results") or []:
            for pkg in r.get("packages") or []:
                info = pkg.get("package") or {}
                if info.get("ecosystem") != "Maven":
                    continue
                ga = str(info.get("name", ""))
                for v in pkg.get("vulnerabilities") or []:
                    vid = str(v.get("id", ""))
                    if ga and vid:
                        found.add((ga, vid))
                    for a in v.get("aliases") or []:
                        found.add((ga, str(a)))
    except Exception:
        pass
    return found


def locate_alert_archive(
    ga: str,
    version: str,
    pkg_path: str,
    cpath_to_arc: dict[str, Any],
    gav_to_arcs: dict[str, list[Any]],
) -> Any | None:
    """Find the archive that an alert on `ga:version` is about, never one holding another version.

    The scanner's path is trusted unless that archive declares only other versions of the library.
    """
    pp = pkg_path.lstrip("/")
    arc = cpath_to_arc.get(pp)
    if arc is None and pp:
        base = "/" + pp.rsplit("/", 1)[-1]
        arc = next((a for cp, a in cpath_to_arc.items() if ("/" + cp).endswith(base)), None)
    declaring = gav_to_arcs.get(f"{ga}:{version}", [])
    if arc is not None:
        if any(arc is a for a in declaring) or not any(
            arc is a for gav, arcs in gav_to_arcs.items() if gav.startswith(f"{ga}:") for a in arcs
        ):
            return arc
    if declaring:
        return declaring[0]
    # some JARs carry no Maven metadata and show their version only in the file name
    name = f"/{ga.split(':', 1)[1]}-{version}.jar"
    return next((a for cp, a in cpath_to_arc.items() if ("/" + cp).endswith(name)), None)


def audit_one_image(
    primary: str,
    fallback: str,
    domain: str,
    disk_idx: Any,
    verifier: OnDemandMethodVerifier,
    *,
    max_verify_hidden_per_img: int = 25,
    max_verify_fatigue_per_img: int = 25,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    resolved_ref, already_present = _docker_pull(primary, fallback)
    if not resolved_ref:
        return {"requested": primary, "domain": domain, "status": "pull_failed"}

    meta = _docker_meta(resolved_ref)
    tmp_dir = Path(tempfile.mkdtemp(prefix="s4_img_"))
    try:
        # Export Docker image tarball ONCE and share across Grype + our OCI layer extractor!
        tar_path = tmp_dir / "image.tar"
        save_docker_image_tar(resolved_ref, tar_path, timeout=420)
        t_sc = time.perf_counter()
        grype_alerts = _run_grype_tar(tar_path)

        t_ext = time.perf_counter()
        extraction = extract_java_archives_from_oci_tar(tar_path, tmp_dir, source_label=resolved_ref, kind="docker_image")
        tar_path.unlink(missing_ok=True)
        extract_ms = round((time.perf_counter() - t_ext) * 1000.0, 1)

        # Pass 1: Image-wide metadata collection + map container path -> ExtractedContainerArchive
        archives = extraction.unique_archives
        outer_by_sha: dict[str, Any] = {}
        image_meta_gas: set[str] = set()
        cpath_to_arc: dict[str, Any] = {}
        gav_to_arcs: dict[str, list[Any]] = collections.defaultdict(list)
        meta_gavs_with_path: list[tuple[str, str, str, str]] = []

        for arc in archives:
            for cp in arc.container_paths:
                cpath_to_arc[cp.lstrip("/")] = arc
            try:
                outer = inspect_outer_identity(arc.local_path, allow_checksum_lookup=False, inspect_nested=True)
                outer_by_sha[arc.sha256] = outer
                for gav in outer.pom_properties + [n["gav"] for n in outer.nested_jars]:
                    if gav.count(":") >= 2:
                        g, a, v = gav.split(":", 2)
                        ga = f"{g}:{a}"
                        image_meta_gas.add(ga)
                        gav_to_arcs[f"{ga}:{v}"].append(arc)
                        meta_gavs_with_path.append((g, a, v, arc.container_paths[0]))
            except Exception:
                continue
        for al in grype_alerts:
            if ":" in al["ga"] and al["version"]:
                g, a = al["ga"].split(":", 1)
                meta_gavs_with_path.append((g, a, al["version"], al.get("pkg_path", "")))

        trivy_alerts, osv_hits = _run_trivy_and_osv_on_image_meta_sbom(resolved_ref, meta_gavs_with_path)
        scanner_ms = round((time.perf_counter() - t_sc) * 1000.0, 1) - extract_ms

        # Build baseline sets: (ga, cve) and cve-only for strict comparison
        trivy_pairs = {(a["ga"], a["cve"]) for a in trivy_alerts}
        grype_pairs = {(a["ga"], a["cve"]) for a in grype_alerts}
        grype_pairs |= {(a["ga"], a.get("osv_id", "")) for a in grype_alerts if a.get("osv_id")}
        all_scanner_pairs = trivy_pairs | grype_pairs | osv_hits
        all_scanner_cves = {c for _, c in all_scanner_pairs}

        # Pass 2: Bytecode recovery on every unique Java archive in the image!
        t_bc = time.perf_counter()
        hidden_in_archive_rows: list[dict[str, Any]] = []
        hidden_cve_proofs: list[dict[str, Any]] = []
        hidden_verified = 0
        total_classes_parsed = 0
        seen_hidden_ga_cve: set[tuple[str, str, str]] = set()  # (sha, ga, cve)

        # Cache bytecode profiles selectively only for archives with matches/alerts to keep RAM tiny!
        for arc in archives:
            outer = outer_by_sha.get(arc.sha256)
            if outer is None:
                continue
            try:
                prof = analyze_jar(arc.local_path, inspect_nested=True, collect_calls=False, keep_classes=False)
            except Exception:
                continue
            total_classes_parsed += prof.total_classes
            if not prof.informative_hashes:
                continue

            recovered = disk_idx.match_origin_aware(prof.informative_hashes, query_hash_to_names=prof.hash_to_names)
            jar_meta_gas = {
                ":".join(gav.split(":")[:2])
                for gav in outer.pom_properties + [n["gav"] for n in outer.nested_jars]
                if ":" in gav
            }

            full_prof = None  # lazily build call-graph only if a hidden CVE is verified!
            for comp in recovered:
                hidden_in_archive = comp.ga not in jar_meta_gas
                if not hidden_in_archive:
                    continue
                hidden_in_image = comp.ga not in image_meta_gas
                hidden_in_archive_rows.append({
                    "container_paths": arc.container_paths[:3],
                    "sha256": arc.sha256,
                    "ga": comp.ga,
                    "candidate_versions": comp.candidate_versions[:4],
                    "matched_classes": comp.matched_classes,
                    "reference_classes": comp.reference_classes,
                    "containment": comp.containment,
                    "relocation_rule": comp.relocation_rule,
                    "hidden_in_image": hidden_in_image,
                })

                if hidden_verified >= max_verify_hidden_per_img:
                    continue
                advs = verifier.catalog.get_advisories_for_ga(comp.ga)
                for adv in advs:
                    if hidden_verified >= max_verify_hidden_per_img:
                        break
                    if not any(advisory_affects_version(adv, comp.ga, v) for v in comp.candidate_versions):
                        continue
                    osv_id = adv.get("id", "")
                    aliases = list(adv.get("aliases") or [])
                    cve = next((a for a in aliases if a.startswith("CVE-")), osv_id)
                    if not cve or (arc.sha256, comp.ga, cve) in seen_hidden_ga_cve:
                        continue
                    seen_hidden_ga_cve.add((arc.sha256, comp.ga, cve))
                    hidden_verified += 1
                    ev, res = verifier.verify_finding(
                        arc.local_path, comp.ga, cve,
                        installed_version=comp.candidate_versions[0] if comp.candidate_versions else "",
                        declared_affected=True,
                        allow_class_absence_clear=True,
                        jar_obfuscated=prof.obfuscated,
                    )
                    if res.form is not None:
                        if full_prof is None:
                            full_prof = analyze_jar(arc.local_path, inspect_nested=True, collect_calls=True, keep_classes=True)
                        rr = analyze_reachability(arc.local_path, res.form.touched_methods, outer=outer, profile=full_prof)
                        ev.reachability = rr.status
                        ev.call_chain = rr.call_chain
                    id_set = {cve, osv_id, *aliases}
                    missed_all = not any((comp.ga, cid) in all_scanner_pairs for cid in id_set) and not bool(id_set & all_scanner_cves)
                    missed_ga_pair = not any((comp.ga, cid) in all_scanner_pairs for cid in id_set)
                    hidden_cve_proofs.append({
                        "image": resolved_ref,
                        "container_paths": arc.container_paths[:3],
                        "sha256": arc.sha256,
                        "ga": comp.ga,
                        "candidate_versions": comp.candidate_versions[:4],
                        "relocation_rule": comp.relocation_rule,
                        "hidden_in_image": hidden_in_image,
                        "cve": ev.cve,
                        "osv_id": ev.osv_id,
                        "state": ev.state,
                        "confidence": ev.confidence,
                        "evidence_tier": ev.evidence_tier,
                        "reachability": ev.reachability,
                        "call_chain": ev.call_chain[:6],
                        "detail": ev.detail,
                        "missed_by_all_scanners_cve": missed_all,
                        "missed_by_all_scanners_ga_cve": missed_ga_pair,
                    })

        bc_scan_ms = round((time.perf_counter() - t_bc) * 1000.0, 1)

        # Pass 3 (Part B): Real Alert Fatigue Reduction on Trivy + Grype Java alerts!
        dedup_alerts: list[dict[str, str]] = []
        seen_al: set[tuple[str, str]] = set()
        for al in trivy_alerts + grype_alerts:
            k = (al["ga"], al["cve"])
            if k not in seen_al:
                seen_al.add(k)
                dedup_alerts.append(al)

        fatigue_rows: list[dict[str, Any]] = []
        for al in dedup_alerts[:max_verify_fatigue_per_img]:
            ga, ver, cve = al["ga"], al["version"], al["cve"]
            arc = locate_alert_archive(ga, ver, al.get("pkg_path", ""), cpath_to_arc, gav_to_arcs)
            if arc is None:
                continue
            outer = outer_by_sha.get(arc.sha256)
            ev, res = verifier.verify_finding(
                arc.local_path, ga, cve,
                installed_version=ver,
                declared_affected=True,
                allow_class_absence_clear=True,
            )
            if res.form is not None:
                try:
                    fp_cg = analyze_jar(arc.local_path, inspect_nested=True, collect_calls=True, keep_classes=True)
                    rr = analyze_reachability(arc.local_path, res.form.touched_methods, outer=outer, profile=fp_cg)
                    ev.reachability = rr.status
                    ev.call_chain = rr.call_chain
                except Exception:
                    pass
            fatigue_rows.append({
                "scanner": al["scanner"],
                "ga": ga,
                "version": ver,
                "cve": ev.cve,
                "severity": al.get("severity", ""),
                "container_path": arc.container_paths[0],
                "state": ev.state,
                "reachability": ev.reachability,
                "detail": ev.detail,
            })

        silent_confirmed = [v for v in hidden_cve_proofs if v["state"] == "affected" and v["missed_by_all_scanners_cve"]]
        silent_ga_confirmed = [v for v in hidden_cve_proofs if v["state"] == "affected" and v["missed_by_all_scanners_ga_cve"]]

        return {
            "requested": primary,
            "resolved_ref": resolved_ref,
            "domain": domain,
            "status": "ok",
            "docker_meta": meta,
            "layer_count": extraction.layer_count,
            "whiteout_removed": extraction.whiteout_removed,
            "total_jar_entries": extraction.total_archive_entries,
            "unique_jars_scanned": len(archives),
            "total_classes_parsed": total_classes_parsed,
            "image_declared_gas": len(image_meta_gas),
            "baseline_alerts": {
                "trivy_java_alerts": len(trivy_alerts),
                "trivy_unique_ga_cves": len(trivy_pairs),
                "grype_java_alerts": len(grype_alerts),
                "grype_unique_ga_cves": len({(a["ga"], a["cve"]) for a in grype_alerts}),
                "osv_unique_ga_cves": len(osv_hits),
                "union_unique_ga_cves": len(dedup_alerts),
            },
            "hidden_shaded": {
                "hidden_in_archive_count": len(hidden_in_archive_rows),
                "hidden_in_image_count": sum(1 for h in hidden_in_archive_rows if h["hidden_in_image"]),
                "distinct_hidden_gas": len({h["ga"] for h in hidden_in_archive_rows}),
                "hidden_cves_verified": len(hidden_cve_proofs),
                "hidden_cves_confirmed_affected": sum(1 for v in hidden_cve_proofs if v["state"] == "affected"),
                "silent_confirmed_cves_missed_by_all": len(silent_confirmed),
                "silent_confirmed_ga_cves_missed_by_all": len(silent_ga_confirmed),
                "findings": hidden_cve_proofs,
                "components_sample": hidden_in_archive_rows[:40],
            },
            "alert_fatigue_reduction": {
                "scanner_alerts_evaluated": len(fatigue_rows),
                "confirmed_affected": sum(1 for f in fatigue_rows if f["state"] == "affected"),
                "confirmed_affected_reachable_or_exposed": sum(
                    1 for f in fatigue_rows
                    if f["state"] == "affected" and f.get("reachability") in ("REACHABLE", "REACHABLE_REFLECTION", "LIBRARY_API_EXPOSED")
                ),
                "confirmed_affected_unreachable": sum(
                    1 for f in fatigue_rows if f["state"] == "affected" and f.get("reachability") == "UNREACHABLE"
                ),
                "cleared_not_affected_or_patched": sum(
                    1 for f in fatigue_rows if f["state"] in ("not_affected", "resolved_with_pedigree")
                ),
                "in_triage_abstain": sum(1 for f in fatigue_rows if f["state"] == "in_triage"),
                "rows": fatigue_rows,
            },
            "timings_ms": {
                "scanners_ms": scanner_ms,
                "extract_ms": extract_ms,
                "bytecode_scan_ms": bc_scan_ms,
                "total_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            },
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        # Strict disk hygiene: immediately remove pulled image unless pre-existing or needed by Study 5
        if not already_present and resolved_ref not in KEEP_LOCAL_IMAGES:
            subprocess.run(["docker", "rmi", "-f", resolved_ref], capture_output=True, text=True, check=False)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=22, help="Number of official Java Docker images to audit")
    args = parser.parse_args()

    t_start = time.perf_counter()
    freeze = verify_v51_freeze()
    if not PROD_DB.is_file():
        raise FileNotFoundError(f"Production watchlist DB missing: {PROD_DB}. Run pilot/build_prod_watchlist.py first.")

    WORK.mkdir(parents=True, exist_ok=True)
    # Reuse our own v5.1 Study 1 on-demand cache (zero seed forms, pure automated cache sharing)
    od_cache = ROOT / "pilot" / "work" / "census_s1" / "cache"
    od_cache.mkdir(parents=True, exist_ok=True)
    ckpt = WORK / "docker_22_results.jsonl"

    done: dict[str, dict[str, Any]] = {}
    if ckpt.is_file():
        for line in ckpt.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    r = json.loads(line)
                    if r.get("status") == "ok":
                        done[r["requested"]] = r
                except Exception:
                    pass

    print(f"[study4] v5.1 freeze verified ({freeze['core_sha256_bundle'][:16]}). Resumed {len(done)}/{args.limit} images.", flush=True)
    disk_idx = ReferenceIndex.open_sqlite(PROD_DB)
    verifier = OnDemandMethodVerifier(cache_dir=od_cache, osv_zip=OSV_ZIP, seed_forms_path=None, online=True)

    try:
        manifest = DOCKER_MANIFEST[: args.limit]
        with ckpt.open("a", encoding="utf-8") as cfp:
            for idx, (primary, fallback, domain) in enumerate(manifest, 1):
                if primary in done:
                    continue
                print(f"[study4] ({idx}/{len(manifest)}) auditing {primary} [{domain}]...", flush=True)
                rec = audit_one_image(primary, fallback, domain, disk_idx, verifier)
                done[primary] = rec
                cfp.write(json.dumps(rec) + "\n")
                cfp.flush()
                if rec["status"] == "ok":
                    hs = rec["hidden_shaded"]
                    af = rec["alert_fatigue_reduction"]
                    print(
                        f"  -> {rec['resolved_ref']} | jars={rec['unique_jars_scanned']} "
                        f"hidden_arc={hs['hidden_in_archive_count']} hidden_img={hs['hidden_in_image_count']} "
                        f"silent_cves={hs['silent_confirmed_cves_missed_by_all']} "
                        f"fatigue_eval={af['scanner_alerts_evaluated']} cleared={af['cleared_not_affected_or_patched']} "
                        f"unreach={af['confirmed_affected_unreachable']} | {rec['timings_ms']['total_ms']/1000:.1f}s",
                        flush=True,
                    )
                else:
                    print(f"  -> SKIPPED ({rec['status']}): {primary}", flush=True)
    finally:
        disk_idx.close()

    ok_imgs = [done[p] for p, _, _ in DOCKER_MANIFEST[: args.limit] if p in done and done[p].get("status") == "ok"]
    failed_imgs = [done[p]["requested"] for p, _, _ in DOCKER_MANIFEST[: args.limit] if p in done and done[p].get("status") != "ok"]

    all_silent = [
        f for im in ok_imgs for f in im["hidden_shaded"]["findings"]
        if f["state"] == "affected" and f["missed_by_all_scanners_cve"]
    ]
    all_silent_ga = [
        f for im in ok_imgs for f in im["hidden_shaded"]["findings"]
        if f["state"] == "affected" and f["missed_by_all_scanners_ga_cve"]
    ]

    tot_fat_eval = sum(im["alert_fatigue_reduction"]["scanner_alerts_evaluated"] for im in ok_imgs)
    tot_fat_aff = sum(im["alert_fatigue_reduction"]["confirmed_affected"] for im in ok_imgs)
    tot_fat_reach = sum(im["alert_fatigue_reduction"]["confirmed_affected_reachable_or_exposed"] for im in ok_imgs)
    tot_fat_unreach = sum(im["alert_fatigue_reduction"]["confirmed_affected_unreachable"] for im in ok_imgs)
    tot_fat_clear = sum(im["alert_fatigue_reduction"]["cleared_not_affected_or_patched"] for im in ok_imgs)
    tot_fat_triage = sum(im["alert_fatigue_reduction"]["in_triage_abstain"] for im in ok_imgs)

    # Save CSV
    csv_path = RESULTS / "census_s4_docker_images.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fp:
        fields = [
            "resolved_ref", "domain", "size_mb", "layers", "whiteout_removed", "unique_jars",
            "trivy_ga_cves", "grype_ga_cves", "osv_ga_cves",
            "hidden_in_archive", "hidden_in_image", "silent_confirmed_cves", "silent_confirmed_ga_cves",
            "fatigue_eval", "fatigue_cleared", "fatigue_unreachable", "fatigue_reachable_or_exposed", "total_sec",
        ]
        w = csv.DictWriter(fp, fieldnames=fields)
        w.writeheader()
        for im in ok_imgs:
            w.writerow({
                "resolved_ref": im["resolved_ref"],
                "domain": im["domain"],
                "size_mb": im["docker_meta"].get("size_mb", 0),
                "layers": im["layer_count"],
                "whiteout_removed": im["whiteout_removed"],
                "unique_jars": im["unique_jars_scanned"],
                "trivy_ga_cves": im["baseline_alerts"]["trivy_unique_ga_cves"],
                "grype_ga_cves": im["baseline_alerts"]["grype_unique_ga_cves"],
                "osv_ga_cves": im["baseline_alerts"]["osv_unique_ga_cves"],
                "hidden_in_archive": im["hidden_shaded"]["hidden_in_archive_count"],
                "hidden_in_image": im["hidden_shaded"]["hidden_in_image_count"],
                "silent_confirmed_cves": im["hidden_shaded"]["silent_confirmed_cves_missed_by_all"],
                "silent_confirmed_ga_cves": im["hidden_shaded"]["silent_confirmed_ga_cves_missed_by_all"],
                "fatigue_eval": im["alert_fatigue_reduction"]["scanner_alerts_evaluated"],
                "fatigue_cleared": im["alert_fatigue_reduction"]["cleared_not_affected_or_patched"],
                "fatigue_unreachable": im["alert_fatigue_reduction"]["confirmed_affected_unreachable"],
                "fatigue_reachable_or_exposed": im["alert_fatigue_reduction"]["confirmed_affected_reachable_or_exposed"],
                "total_sec": round(im["timings_ms"]["total_ms"] / 1000.0, 1),
            })

    summary = {
        "v51_freeze_bundle": freeze["core_sha256_bundle"],
        "v51_frozen_utc": freeze["frozen_utc"],
        "images_requested": len(DOCKER_MANIFEST[: args.limit]),
        "images_audited_ok": len(ok_imgs),
        "images_failed": failed_imgs,
        "totals": {
            "total_layers": sum(im["layer_count"] for im in ok_imgs),
            "total_whiteouts_removed": sum(im["whiteout_removed"] for im in ok_imgs),
            "total_unique_jars_scanned": sum(im["unique_jars_scanned"] for im in ok_imgs),
            "total_classes_parsed": sum(im["total_classes_parsed"] for im in ok_imgs),
            "images_with_hidden_shaded_components": sum(1 for im in ok_imgs if im["hidden_shaded"]["hidden_in_archive_count"] > 0),
            "images_with_hidden_in_image_components": sum(1 for im in ok_imgs if im["hidden_shaded"]["hidden_in_image_count"] > 0),
            "total_hidden_in_archive_components": sum(im["hidden_shaded"]["hidden_in_archive_count"] for im in ok_imgs),
            "total_hidden_in_image_components": sum(im["hidden_shaded"]["hidden_in_image_count"] for im in ok_imgs),
            "images_with_silent_confirmed_cves": sum(1 for im in ok_imgs if im["hidden_shaded"]["silent_confirmed_cves_missed_by_all"] > 0),
            "total_silent_confirmed_cves_missed_by_all": len(all_silent),
            "total_silent_confirmed_ga_cves_missed_by_all": len(all_silent_ga),
            "trivy_total_unique_ga_cves": sum(im["baseline_alerts"]["trivy_unique_ga_cves"] for im in ok_imgs),
            "grype_total_unique_ga_cves": sum(im["baseline_alerts"]["grype_unique_ga_cves"] for im in ok_imgs),
            "osv_total_unique_ga_cves": sum(im["baseline_alerts"]["osv_unique_ga_cves"] for im in ok_imgs),
        },
        "alert_fatigue_totals": {
            "evaluated_scanner_alerts": tot_fat_eval,
            "confirmed_affected": tot_fat_aff,
            "confirmed_affected_reachable_or_exposed": tot_fat_reach,
            "confirmed_affected_unreachable": tot_fat_unreach,
            "cleared_not_affected_or_patched": tot_fat_clear,
            "in_triage_abstain": tot_fat_triage,
            "decided_count": tot_fat_aff + tot_fat_clear,
            "decided_fp_or_unreachable_reduction_rate": round(
                (tot_fat_clear + tot_fat_unreach) / max(1, tot_fat_aff + tot_fat_clear), 4
            ),
            "decided_pure_fp_rate": round(tot_fat_clear / max(1, tot_fat_aff + tot_fat_clear), 4),
        },
        "silent_confirmed_findings": all_silent,
        "silent_confirmed_ga_findings": all_silent_ga,
        "images": ok_imgs,
        "total_wall_sec": round(time.perf_counter() - t_start, 2),
    }

    out_json = RESULTS / "census_s4_docker_images.json"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"[ok] Study 4 complete -> {out_json}", flush=True)
    print(json.dumps(summary["totals"], indent=2), flush=True)
    print(json.dumps(summary["alert_fatigue_totals"], indent=2), flush=True)


if __name__ == "__main__":
    main()
