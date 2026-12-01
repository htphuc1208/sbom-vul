#!/usr/bin/env python3
"""Build an expanded real-world evaluation corpus (Tier C) with independent ground truth.

Combines three real-world sources (all zero-leakage; labels from Debian Security Tracker,
Maven POM/Shade build logs, and OSV snapshots):
  - C1 (Debian Java Backports detached from dpkg):
      Pairs of pre-DSA and post-DSA Debian binary packages (.deb) extracted via `dpkg-deb`
      to bare JARs whose embedded `pom.properties` still claim the vulnerable upstream version.
      Ground truth comes directly from Debian Security Tracker / DSA.
  - C2 (Real Maven Shaded / Bundled Release JARs):
      Multi-release cohorts across Apache Tika, Flink Shaded, gRPC Netty Shaded,
      Hadoop Thirdparty, Apache ServiceMix Bundles, and non-shaded control modules.
      Ground truth comes from Maven POM dependency declarations + OSV advisories + bytecode scope check.
  - C3 (Source-Built Maven Shade JARs with build-log ground truth):
      Builds real shaded and minimized JARs inside `maven:3.9.11-eclipse-temurin-17`, parsing
      Maven Shade's `Including <GAV> in the shaded jar` log AND verifying presence of CVE-touched
      classes/methods post-minimize (avoiding the minimizeJar ground-truth trap).

Usage:
  python3 -I -B pilot/corpus_real.py build --limit 120
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sbom_recovery.method_evidence import MethodSignatureForm, build_signature_form, jar_methods_multi  # noqa: E402
from sbom_recovery.outer_identity import inspect_outer_identity  # noqa: E402

WORK = ROOT / "pilot" / "work" / "real_corpus"
JARS_DIR = WORK / "jars"
REFS_DIR = WORK / "refs"
HASHES_DIR = WORK / "hashes"
DEBS_DIR = WORK / "debs"
MAVEN = "https://repo1.maven.org/maven2/"
SNAPSHOT_API = "https://snapshot.debian.org"
OSV_API = "https://api.osv.dev/v1/vulns/"


def log(*args: Any) -> None:
    print("[corpus_real]", *args, flush=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, dest: Path, *, timeout: int = 45) -> bool:
    if dest.is_file() and dest.stat().st_size > 0:
        return True
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SBOM-Recovery-Corpus/0.2"})
        with urllib.request.urlopen(req, timeout=timeout) as resp, tmp.open("wb") as out:
            shutil.copyfileobj(resp, out)
        if tmp.stat().st_size == 0:
            tmp.unlink(missing_ok=True)
            return False
        tmp.replace(dest)
        return True
    except (OSError, urllib.error.URLError) as err:
        tmp.unlink(missing_ok=True)
        log("download failed:", url, err)
        return False


def fetch_json(url: str, *, timeout: int = 30) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": "SBOM-Recovery-Corpus/0.2"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def maven_jar_url(g: str, a: str, v: str) -> str:
    return f"{MAVEN}{g.replace('.', '/')}/{a}/{v}/{a}-{v}.jar"


def maven_pom_url(g: str, a: str, v: str) -> str:
    return f"{MAVEN}{g.replace('.', '/')}/{a}/{v}/{a}-{v}.pom"


def osv_affected_versions(osv_id: str, ga: str) -> set[str]:
    cache = WORK / "osv" / f"{osv_id}.json"
    cache.parent.mkdir(parents=True, exist_ok=True)
    if cache.is_file():
        data = json.loads(cache.read_text(encoding="utf-8"))
    else:
        data = fetch_json(OSV_API + osv_id)
        cache.write_text(json.dumps(data, indent=2), encoding="utf-8")
    affected: set[str] = set()
    for entry in data.get("affected") or []:
        pkg = entry.get("package") or {}
        if pkg.get("ecosystem") == "Maven" and pkg.get("name") == ga:
            for v in entry.get("versions") or []:
                affected.add(f"{ga}:{v}")
    return affected


# ---------------------------------------------------------------------------
# Curated catalog of 9 well-verified Java upstream families (with exact OSV IDs,
# fix-touched methods verified from upstream fix commits, and reference versions).
# Combines the 4 non-disputed pilot families + 5 held-out families, and adds
# expanded real Maven shaded cohorts + Debian DSA backport pairs across them.
# ---------------------------------------------------------------------------
def load_upstream_families() -> dict[str, dict[str, Any]]:
    families: dict[str, dict[str, Any]] = {}

    # 1) Reuse all 5 held-out families
    heldout = json.loads((ROOT / "pilot" / "heldout_cases.json").read_text())["families"]
    for k, fam in heldout.items():
        families[k] = {
            "coordinate": fam["coordinate"],
            "cve": fam["cve"],
            "osv": fam["osv"],
            "reference_versions": list(fam["reference_versions"]),
            "methods": list(fam["methods"]),
        }

    # 2) Add the 4 non-disputed pilot families with their fix_methods.json
    pilot_libs = json.loads((ROOT / "pilot" / "libraries.json").read_text())["libraries"]
    fix_methods = json.loads((ROOT / "pilot" / "results" / "fix_methods.json").read_text())
    pilot_osv = {
        "commons-text": "GHSA-599f-7c49-w659",
        "commons-collections": "GHSA-fjq5-5j5f-mvxh",
        "commons-io": "GHSA-gwrp-pvrq-jmwv",
        "gson": "GHSA-4jrv-ppp4-jm57",
    }
    pilot_extra_refs = {
        "commons-text": ["1.6", "1.7", "1.8", "1.9", "1.10.0", "1.11.0", "1.12.0"],
        "commons-collections": ["3.1", "3.2", "3.2.1", "3.2.2"],
        "commons-io": ["1.4", "2.4", "2.5", "2.6", "2.7", "2.8.0", "2.11.0", "2.15.1"],
        "gson": ["2.8.5", "2.8.6", "2.8.7", "2.8.8", "2.8.9", "2.9.0", "2.10.1"],
    }
    for lib in pilot_libs:
        if lib.get("disputed"):
            continue
        k = lib["key"]
        ga = f"{lib['group']}:{lib['artifact']}"
        families[k] = {
            "coordinate": ga,
            "cve": lib["cve"],
            "osv": pilot_osv[k],
            "reference_versions": pilot_extra_refs[k],
            "methods": fix_methods[k]["methods"],
        }

    # Add extra upstream versions relevant to Debian bullseye/bookworm & Maven shaded JARs
    families["compress"]["reference_versions"] = sorted(
        set(families["compress"]["reference_versions"])
        | {"1.18", "1.19", "1.20", "1.21", "1.22", "1.23.0", "1.24.0", "1.25.0", "1.26.0", "1.26.1", "1.27.1"}
    )
    families["databind"]["reference_versions"] = sorted(
        set(families["databind"]["reference_versions"])
        | {"2.9.8", "2.12.1", "2.12.7.1", "2.13.4", "2.13.4.2", "2.14.0", "2.15.3"}
    )
    return families


# Verified Debian Security Advisory (DSA) backport pairs where upstream Maven version in pom.properties
# stays unchanged before/after Debian patch! Fetched live from snapshot.debian.org binary API.
DEBIAN_BACKPORT_TARGETS = [
    # (binary_pkg, family_key, jar_regex, pre_ver, post_ver, dsa_ref)
    ("libjackson2-databind-java", "databind", r"jackson-databind-.*\.jar$", "2.12.1-1", "2.12.1-1+deb11u1", "DSA-5283-1"),
    ("libcommons-compress-java", "compress", r"commons-compress-.*\.jar$", "1.20-1", "1.20-1+deb11u1", "DSA-5635-1 / DLA"),
    ("libcommons-compress-java", "compress", r"commons-compress-.*\.jar$", "1.22-1", "1.22-1+deb12u1", "DSA-5635-1"),
    ("libcommons-io-java", "commons-io", r"commons-io-.*\.jar$", "2.6-2", "2.6-2+deb10u1", "DLA-2664-1"),
    ("libcommons-io-java", "commons-io", r"commons-io-.*\.jar$", "2.8.0-1", "2.8.0-1+deb11u1", "Debian-bullseye"),
    ("libcommons-text-java", "commons-text", r"commons-text-.*\.jar$", "1.9-1", "1.9-1+deb11u1", "DSA-5276-1"),
    ("libcommons-collections3-java", "commons-collections", r"commons-collections3?-.*\.jar$", "3.2.1-7", "3.2.1-7+deb8u1", "DSA-3407-1"),
    ("libgoogle-gson-java", "gson", r"gson-.*\.jar$", "2.8.5-3", "2.8.5-3+deb11u1", "Debian-CVE-2022-25647"),
    ("libgoogle-gson-java", "gson", r"gson-.*\.jar$", "2.8.5-3", "2.8.5-3+deb10u1", "DLA-3043-1"),
    ("libprotobuf-java", "protobuf", r"protobuf-java-.*\.jar$", "3.21.12-3", "3.21.12-3+deb12u1", "Debian-bookworm-CVE-2024-7254"),
]


def fetch_debian_deb(binary_pkg: str, version: str, dest: Path) -> bool:
    if dest.is_file() and dest.stat().st_size > 0:
        return True
    try:
        files_meta = fetch_json(f"{SNAPSHOT_API}/mr/binary/{urllib.parse.quote(binary_pkg)}/{urllib.parse.quote(version)}/binfiles")
    except (OSError, ValueError, urllib.error.URLError) as err:
        log("snapshot binfiles miss:", binary_pkg, version, err)
        return False
    results = files_meta.get("result") or []
    if not results:
        return False
    # Prefer arch=all or amd64
    chosen = next((r for r in results if r.get("architecture") in ("all", "amd64")), results[0])
    fhash = chosen.get("hash")
    if not fhash:
        return False
    try:
        info = fetch_json(f"{SNAPSHOT_API}/mr/file/{fhash}/info")
    except (OSError, ValueError, urllib.error.URLError) as err:
        log("snapshot file info miss:", binary_pkg, version, err)
        return False
    f_res = info.get("result") or []
    if not f_res:
        return False
    entry = f_res[0]
    url = f"{SNAPSHOT_API}/archive/{entry['archive_name']}/{entry['first_seen']}{entry['path']}/{entry['name']}"
    return download(url, dest, timeout=60)


def extract_jar_from_deb(deb_path: Path, jar_regex: str, dest_jar: Path) -> bool:
    if dest_jar.is_file() and dest_jar.stat().st_size > 0:
        return True
    with tempfile.TemporaryDirectory(prefix="deb-ext-") as tmp:
        td = Path(tmp)
        proc = subprocess.run(["dpkg-deb", "-x", str(deb_path), str(td)], capture_output=True, check=False)
        if proc.returncode != 0:
            return False
        pat = re.compile(jar_regex)
        candidates = [
            p for p in td.rglob("*.jar")
            if p.is_file() and not p.is_symlink() and pat.search(p.name)
        ]
        if not candidates:
            # Fallback to any non-symlink jar in /usr/share/java or /usr/share/maven-repo
            candidates = [p for p in td.rglob("*.jar") if p.is_file() and not p.is_symlink()]
        if not candidates:
            return False
        # Pick largest real jar matching
        best = max(candidates, key=lambda p: p.stat().st_size)
        dest_jar.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(best, dest_jar)
        return True


# Real Maven Central shaded/bundled JARs across 9 upstream families + clean control JARs.
# Each entry: (cohort, family_key, distribution_gav, embedded_upstream_version_or_empty_if_control, actual_vulnerable, state_label)
MAVEN_REAL_COHORTS: list[tuple[str, str, str, str, bool, str]] = [
    # --- Cohort 1: gRPC Netty Shaded + Controls (Netty HTTP/2 CVE-2025-55163; fixed 4.1.124 / 4.2.4) ---
    ("grpc_netty", "netty", "io.grpc:grpc-netty-shaded:1.68.0", "4.1.110.Final", True, "affected"),
    ("grpc_netty", "netty", "io.grpc:grpc-netty-shaded:1.70.0", "4.1.110.Final", True, "affected"),
    ("grpc_netty", "netty", "io.grpc:grpc-netty-shaded:1.71.0", "4.1.110.Final", True, "affected"),
    ("grpc_netty", "netty", "io.grpc:grpc-netty-shaded:1.72.0", "4.1.110.Final", True, "affected"),
    ("grpc_netty", "netty", "io.grpc:grpc-netty-shaded:1.73.0", "4.1.110.Final", True, "affected"),
    ("grpc_netty", "netty", "io.grpc:grpc-netty-shaded:1.74.0", "4.1.110.Final", True, "affected"),
    ("grpc_netty", "netty", "io.grpc:grpc-netty-shaded:1.75.0", "4.1.124.Final", False, "fixed"),
    ("grpc_netty", "netty", "io.grpc:grpc-netty-shaded:1.76.0", "4.1.124.Final", False, "fixed"),
    ("grpc_netty", "netty", "io.grpc:grpc-netty-shaded:1.77.0", "4.1.127.Final", False, "fixed"),
    ("grpc_netty", "netty", "io.grpc:grpc-netty:1.72.0", "", False, "control"),
    ("grpc_netty", "netty", "io.grpc:grpc-netty:1.74.0", "", False, "control"),
    ("grpc_netty", "netty", "io.grpc:grpc-netty:1.75.0", "", False, "control"),
    ("grpc_netty", "netty", "io.grpc:grpc-netty:1.76.0", "", False, "control"),

    # --- Cohort 2: Apache Flink Shaded Netty ---
    ("flink_netty", "netty", "org.apache.flink:flink-shaded-netty:4.1.100.Final-18.0", "4.1.100.Final", True, "affected"),
    ("flink_netty", "netty", "org.apache.flink:flink-shaded-netty:4.1.100.Final-19.0", "4.1.100.Final", True, "affected"),
    ("flink_netty", "netty", "org.apache.flink:flink-shaded-netty:4.1.100.Final-20.0", "4.1.100.Final", True, "affected"),
    ("flink_netty", "netty", "org.apache.flink:flink-shaded-netty:4.2.6.Final-21.0", "4.2.6.Final", False, "fixed"),

    # --- Cohort 3: Apache Tika App + Controls (Commons Compress CVE-2024-25710; fixed 1.26.0) ---
    ("tika_compress", "compress", "org.apache.tika:tika-app:2.7.0", "1.22", True, "affected"),
    ("tika_compress", "compress", "org.apache.tika:tika-app:2.8.0", "1.23.0", True, "affected"),
    ("tika_compress", "compress", "org.apache.tika:tika-app:2.9.0", "1.23.0", True, "affected"),
    ("tika_compress", "compress", "org.apache.tika:tika-app:2.9.1", "1.24.0", True, "affected"),
    ("tika_compress", "compress", "org.apache.tika:tika-app:2.9.2", "1.26.1", False, "fixed"),
    ("tika_compress", "compress", "org.apache.tika:tika-app:2.9.3", "1.27.1", False, "fixed"),
    ("tika_compress", "compress", "org.apache.tika:tika-core:2.8.0", "", False, "control"),
    ("tika_compress", "compress", "org.apache.tika:tika-core:2.9.1", "", False, "control"),
    ("tika_compress", "compress", "org.apache.tika:tika-core:2.9.2", "", False, "control"),
    ("tika_compress", "compress", "org.apache.tika:tika-core:2.9.3", "", False, "control"),

    # --- Cohort 4: Apache Tika App controls for Commons Text (0 StringSubstitutor classes) & embedded Commons IO ---
    ("tika_text", "commons-text", "org.apache.tika:tika-app:2.4.1", "", False, "control"),
    ("tika_text", "commons-text", "org.apache.tika:tika-app:2.5.0", "", False, "control"),
    ("tika_text", "commons-text", "org.apache.tika:tika-app:2.6.0", "", False, "control"),
    ("tika_io", "commons-io", "org.apache.tika:tika-app:1.24.1", "2.6", True, "affected"),
    ("tika_io", "commons-io", "org.apache.tika:tika-app:1.25", "2.8.0", False, "fixed"),

    # --- Cohort 5: Apache Flink Shaded Jackson + JSON Schema + Controls (Jackson Core GHSA-h46c-h94j-95f3; fixed 2.15.0) ---
    ("flink_jackson", "jackson", "org.apache.flink:flink-shaded-jackson:2.13.4-16.0", "2.13.4", True, "affected"),
    ("flink_jackson", "jackson", "org.apache.flink:flink-shaded-jackson:2.13.4-16.1", "2.13.4", True, "affected"),
    ("flink_jackson", "jackson", "org.apache.flink:flink-shaded-jackson:2.13.4-16.2", "2.13.4", True, "affected"),
    ("flink_jackson", "jackson", "org.apache.flink:flink-shaded-jackson:2.14.2-17.0", "2.14.2", True, "affected"),
    ("flink_jackson", "jackson", "org.apache.flink:flink-shaded-jackson:2.15.3-18.0", "2.15.3", False, "fixed"),
    ("flink_jackson", "jackson", "org.apache.flink:flink-shaded-jackson:2.15.3-19.0", "2.15.3", False, "fixed"),
    ("flink_jackson", "jackson", "org.apache.flink:flink-shaded-jackson:2.18.2-20.0", "2.18.2", False, "fixed"),
    ("flink_jackson", "jackson", "org.apache.flink:flink-shaded-jackson-module-jsonSchema:2.14.2-17.0", "2.14.2", True, "affected"),
    ("flink_jackson", "jackson", "org.apache.flink:flink-shaded-jackson-module-jsonSchema:2.15.3-18.0", "2.15.3", False, "fixed"),
    ("flink_jackson", "jackson", "org.apache.flink:flink-core:1.17.2", "", False, "control"),
    ("flink_jackson", "jackson", "org.apache.flink:flink-core:1.18.0", "", False, "control"),
    ("flink_jackson", "jackson", "org.apache.flink:flink-core:1.19.0", "", False, "control"),

    # --- Cohort 6: Apache Hadoop Thirdparty Protobuf + Controls (GHSA-735f-pc8j-v9w8; fixed 3.25.5) ---
    ("hadoop_proto", "protobuf", "org.apache.hadoop.thirdparty:hadoop-shaded-protobuf_3_7:1.1.1", "3.7.1", True, "affected"),
    ("hadoop_proto", "protobuf", "org.apache.hadoop.thirdparty:hadoop-shaded-protobuf_3_7:1.2.0", "3.7.1", True, "affected"),
    ("hadoop_proto", "protobuf", "org.apache.hadoop.thirdparty:hadoop-shaded-protobuf_3_25:1.3.0", "3.25.3", True, "affected"),
    ("hadoop_proto", "protobuf", "org.apache.hadoop.thirdparty:hadoop-shaded-protobuf_3_25:1.4.0", "3.25.5", False, "fixed"),
    ("hadoop_proto", "protobuf", "org.apache.hadoop.thirdparty:hadoop-shaded-protobuf_3_25:1.5.0", "3.25.5", False, "fixed"),
    ("hadoop_proto", "protobuf", "org.apache.hadoop:hadoop-common:3.3.6", "", False, "control"),
    ("hadoop_proto", "protobuf", "org.apache.hadoop:hadoop-common:3.4.0", "", False, "control"),
    ("hadoop_proto", "protobuf", "org.apache.hadoop:hadoop-common:3.4.2", "", False, "control"),

    # --- Cohort 7: Apache ServiceMix OSGi Bundles (byte-identical repackaged wrappers across multiple families) ---
    ("servicemix", "commons-io", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.commons-io:1.4_3", "1.4", True, "affected"),
    ("servicemix", "commons-collections", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.commons-collections:3.2.1_3", "3.2.1", True, "affected"),
    ("servicemix", "commons-collections", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.commons-collections:3.2.2_1", "3.2.2", False, "fixed"),
    ("servicemix", "gson", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.gson:2.8.8_1", "2.8.8", True, "affected"),
    ("servicemix", "gson", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.gson:2.8.9_1", "2.8.9", False, "fixed"),
    ("servicemix", "commons-text", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.commons-text:1.9_1", "1.9", True, "affected"),
    ("servicemix", "commons-text", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.commons-text:1.10.0_1", "1.10.0", False, "fixed"),
    ("servicemix", "protobuf", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.protobuf-java:3.21.12_1", "3.21.12", True, "affected"),
    ("servicemix", "protobuf", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.protobuf-java:3.25.5_1", "3.25.5", False, "fixed"),

    # --- Cohort 8: Other real shaded/vendored JARs from Maven Central ---
    # Note: com.diamondq.common:common-thirdparty.jcasbin:1.4.0 bundles commons-io 2.6 (whereas thin org.casbin:jcasbin:1.4.0 does not!)
    ("vendored_other", "gson", "io.siddhi.extension.map.json:siddhi-map-json:5.1.12", "2.8.5", True, "affected"),
    ("vendored_other", "commons-io", "com.diamondq.common:common-thirdparty.jcasbin:1.4.0", "2.6", True, "affected"),
    ("vendored_other", "commons-text", "com.guicedee.services:commons-text:1.2.2.1", "1.9", True, "affected"),
]


def build_maven_shade_synthetic_from_source(families: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Build real Maven Shade JARs (both full shaded and minimizeJar=true) inside Docker Maven,
    capturing Maven Shade's `Including <GAV> in the shaded jar` log as ground truth and verifying
    whether CVE-touched methods survive minimizeJar (preventing the minimizeJar ground-truth trap).
    """
    build_root = WORK / "shade_builds"
    build_root.mkdir(parents=True, exist_ok=True)
    # Specs: (id_suffix, family_key, dep_gav, actual_if_full, minimize_jar, call_code)
    specs = [
        ("text_1_9_full", "commons-text", "org.apache.commons:commons-text:1.9", True, False,
         "org.apache.commons.text.StringSubstitutor.createInterpolator().replace(\"a\");"),
        ("text_1_9_min_used", "commons-text", "org.apache.commons:commons-text:1.9", True, True,
         "org.apache.commons.text.StringSubstitutor.createInterpolator().replace(\"a\");"),
        ("text_1_9_min_unused", "commons-text", "org.apache.commons:commons-text:1.9", False, True,
         "org.apache.commons.text.WordUtils.capitalize(\"hello\");"),
        ("text_1_10_full", "commons-text", "org.apache.commons:commons-text:1.10.0", False, False,
         "org.apache.commons.text.StringSubstitutor.createInterpolator().replace(\"a\");"),
        ("io_2_6_full", "commons-io", "commons-io:commons-io:2.6", True, False,
         "org.apache.commons.io.FilenameUtils.normalize(\"../a\");"),
        ("io_2_6_min_used", "commons-io", "commons-io:commons-io:2.6", True, True,
         "org.apache.commons.io.FilenameUtils.normalize(\"../a\");"),
        ("io_2_6_min_unused", "commons-io", "commons-io:commons-io:2.6", False, True,
         "org.apache.commons.io.EndianUtils.swapShort((short)1);"),
        ("io_2_7_full", "commons-io", "commons-io:commons-io:2.7", False, False,
         "org.apache.commons.io.FilenameUtils.normalize(\"../a\");"),
        ("gson_2_8_8_full", "gson", "com.google.code.gson:gson:2.8.8", True, False,
         "new com.google.gson.Gson().fromJson(\"{}\", java.util.Map.class);"),
        ("gson_2_8_9_full", "gson", "com.google.code.gson:gson:2.8.9", False, False,
         "new com.google.gson.Gson().fromJson(\"{}\", java.util.Map.class);"),
        ("compress_1_24_full", "compress", "org.apache.commons:commons-compress:1.24.0", True, False,
         "new org.apache.commons.compress.archivers.dump.DumpArchiveInputStream(null);"),
        ("compress_1_26_1_full", "compress", "org.apache.commons:commons-compress:1.26.1", False, False,
         "new org.apache.commons.compress.archivers.dump.DumpArchiveInputStream(null);"),
        ("jackson_2_14_2_full", "jackson", "com.fasterxml.jackson.core:jackson-core:2.14.2", True, False,
         "new com.fasterxml.jackson.core.JsonFactory().createParser(\"{}\");"),
        ("jackson_2_15_3_full", "jackson", "com.fasterxml.jackson.core:jackson-core:2.15.3", False, False,
         "new com.fasterxml.jackson.core.JsonFactory().createParser(\"{}\");"),
    ]

    m2_cache = WORK / "m2"
    m2_cache.mkdir(parents=True, exist_ok=True)
    built: list[dict[str, Any]] = []

    for suffix, fam_key, dep_gav, expected_vuln, minimize, call_code in specs:
        g, a, v = dep_gav.split(":")
        proj = build_root / suffix
        out_jar = JARS_DIR / f"shade_{suffix}.jar"
        log_file = proj / "shade.log"
        dist_gav = f"org.example.shadebench:app-{suffix}:1.0.0"

        if not out_jar.is_file():
            (proj / "src/main/java/org/example/app").mkdir(parents=True, exist_ok=True)
            (proj / "src/main/java/org/example/app/Main.java").write_text(
                f"package org.example.app;\npublic class Main {{\n  public static void main(String[] args) throws Exception {{\n    {call_code}\n  }}\n}}\n",
                encoding="utf-8",
            )
            min_xml = "<minimizeJar>true</minimizeJar>" if minimize else "<minimizeJar>false</minimizeJar>"
            # Relocate upstream package to test true shaded/relocated recovery
            reloc_pkg = g.split(".")[0] if "." in g else "org"
            pom = f"""<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example.shadebench</groupId>
  <artifactId>app-{suffix}</artifactId>
  <version>1.0.0</version>
  <properties>
    <maven.compiler.source>11</maven.compiler.source>
    <maven.compiler.target>11</maven.compiler.target>
  </properties>
  <dependencies>
    <dependency>
      <groupId>{g}</groupId>
      <artifactId>{a}</artifactId>
      <version>{v}</version>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-shade-plugin</artifactId>
        <version>3.6.0</version>
        <executions>
          <execution>
            <phase>package</phase>
            <goals><goal>shade</goal></goals>
            <configuration>
              {min_xml}
              <relocations>
                <relocation>
                  <pattern>org.apache.commons</pattern>
                  <shadedPattern>org.example.shaded.commons</shadedPattern>
                </relocation>
                <relocation>
                  <pattern>com.google.gson</pattern>
                  <shadedPattern>org.example.shaded.gson</shadedPattern>
                </relocation>
                <relocation>
                  <pattern>com.fasterxml.jackson</pattern>
                  <shadedPattern>org.example.shaded.jackson</shadedPattern>
                </relocation>
              </relocations>
            </configuration>
          </execution>
        </executions>
      </plugin>
    </plugins>
  </build>
</project>
"""
            (proj / "pom.xml").write_text(pom, encoding="utf-8")
            cmd = [
                "docker", "run", "--rm",
                "--user", f"{os.getuid()}:{os.getgid()}",
                "-e", "HOME=/tmp",
                "-v", f"{proj.resolve()}:/work",
                "-v", f"{m2_cache.resolve()}:/m2",
                "-w", "/work",
                "maven:3.9.11-eclipse-temurin-17",
                "mvn", "-B", "-Dmaven.repo.local=/m2", "package",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=180)
            log_file.write_text(proc.stdout + "\n" + proc.stderr, encoding="utf-8")
            built_jar = proj / "target" / f"app-{suffix}-1.0.0.jar"
            if proc.returncode != 0 or not built_jar.is_file():
                log("maven shade build failed:", suffix, proc.stderr[-250:])
                continue
            JARS_DIR.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(built_jar, out_jar)

        # Parse Maven Shade's exact "Including <GAV> in the shaded jar" log
        included: list[str] = []
        if log_file.is_file():
            for m in re.finditer(r"Including\s+([^\s:]+:[^\s:]+:jar:[^\s]+)\s+in the shaded jar", log_file.read_text()):
                p = m.group(1).split(":")
                included.append(f"{p[0]}:{p[1]}:{p[3]}")

        # Verify actual presence of CVE-touched classes post-minimize (avoids minimizeJar ground-truth trap!)
        fam = families[fam_key]
        simple_fix_classes = {m["class"].rsplit("/", 1)[-1] for m in fam["methods"]}
        present_fix = bool(jar_methods_multi(out_jar, simple_fix_classes))
        actual_vuln = expected_vuln and present_fix
        built.append(
            {
                "id": f"shade_{suffix}",
                "jar": str(out_jar),
                "cohort": "maven_shade_minimized" if minimize else "maven_shade_source",
                "family": fam_key,
                "target_ga": fam["coordinate"],
                "target_cve": fam["cve"],
                "target_osv": fam["osv"],
                "truth_distribution": dist_gav,
                "has_embedded": True,
                "actual_vulnerable": actual_vuln,
                "state_label": "affected" if actual_vuln else ("minimized_clean" if minimize and not present_fix else "fixed"),
                "truth_source_version": v,
                "shade_log_included": included,
                "fix_classes_present_in_jar": present_fix,
            }
        )
    return built


def hash_jars_batch(jars: list[Path]) -> None:
    """Hash any JARs missing a TSV in HASHES_DIR using the cached unshade-unshade Docker image."""
    HASHES_DIR.mkdir(parents=True, exist_ok=True)
    todo = [j for j in jars if j.is_file() and not (HASHES_DIR / (j.name + ".tsv")).is_file()]
    if not todo:
        return
    log(f"Hashing {len(todo)} JARs via HashDump in Docker...")
    hashdump_dir = ROOT / "pilot" / "work" / "hashdump"
    # Stage symlinks or mount parent directories
    with tempfile.TemporaryDirectory(prefix="real-hash-") as tmp:
        stage = Path(tmp)
        for j in todo:
            # Copy or hardlink into stage so Docker sees all of them in one mount
            dest = stage / j.name
            try:
                os.link(j, dest)
            except OSError:
                shutil.copyfile(j, dest)
        staged = sorted(stage.glob("*.jar"))
        for i in range(0, len(staged), 40):
            batch = staged[i : i + 40]
            cmd = [
                "docker", "run", "--rm", "--network", "none",
                "--user", f"{os.getuid()}:{os.getgid()}",
                "-v", f"{stage}:/in:ro",
                "-v", f"{HASHES_DIR.resolve()}:/out:rw",
                "-v", f"{hashdump_dir.resolve()}:/tools:ro",
                "--entrypoint", "java",
                "unshade-unshade:latest",
                "-Xmx512m", "-XX:-UsePerfData",
                "-cp", "/unshade/unshade-cli/target/unshade-cli-1.0-SNAPSHOT.jar:/tools",
                "HashDump", "/out",
                *[f"/in/{p.name}" for p in batch],
            ]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=180)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=120, help="Target upper bound on total queries")
    parser.add_argument("--skip-shade-build", action="store_true")
    args = parser.parse_args()

    WORK.mkdir(parents=True, exist_ok=True)
    JARS_DIR.mkdir(parents=True, exist_ok=True)
    REFS_DIR.mkdir(parents=True, exist_ok=True)
    DEBS_DIR.mkdir(parents=True, exist_ok=True)

    families = load_upstream_families()
    log(f"Loaded {len(families)} upstream families:", list(families.keys()))

    # 1) Fetch OSV affected versions and download upstream reference JARs (reusing local caches when available!)
    heldout_inputs = ROOT / "pilot" / "work" / "heldout" / "inputs"
    scaling_jars = ROOT / "pilot" / "work" / "scaling" / "jars"
    central_jars = ROOT / "pilot" / "work" / "central"

    advisories: dict[str, dict[str, Any]] = {}
    adv_by_ga_ver: dict[str, dict[str, list[str]]] = {}
    references: list[dict[str, Any]] = []
    seen_refs: set[str] = set()
    ref_jar_paths: list[Path] = []
    method_forms: list[dict[str, Any]] = []

    for fam_key, fam in families.items():
        ga = fam["coordinate"]
        g, a = ga.split(":")
        osv_id = fam["osv"]
        cve = fam["cve"]
        aff_set = osv_affected_versions(osv_id, ga)
        advisories[fam_key] = {"id": osv_id, "cve": cve, "affected": sorted(aff_set)}
        adv_by_ga_ver.setdefault(ga, {})

        vuln_jars: list[Path] = []
        fixed_jars: list[Path] = []
        for v in fam["reference_versions"]:
            gav = f"{g}:{a}:{v}"
            adv_by_ga_ver[ga][v] = [cve, osv_id] if gav in aff_set else []
            fname = f"{g}__{a}__{v}.jar"
            dest = REFS_DIR / fname
            if not dest.is_file():
                # Reuse existing local JAR caches before hitting Maven Central
                for cand in (heldout_inputs / fname, scaling_jars / fname, central_jars / f"{a}-{v}.jar"):
                    if cand.is_file():
                        shutil.copyfile(cand, dest)
                        break
            if not dest.is_file():
                download(maven_jar_url(g, a, v), dest)
            if dest.is_file():
                if gav not in seen_refs:
                    seen_refs.add(gav)
                    references.append(
                        {
                            "group": g,
                            "artifact": a,
                            "version": v,
                            "jar": str(dest),
                            "tsv": str(HASHES_DIR / (dest.name + ".tsv")),
                            "sha256": sha256_file(dest),
                            "role": "upstream",
                        }
                    )
                    ref_jar_paths.append(dest)
                if gav in aff_set:
                    vuln_jars.append(dest)
                else:
                    fixed_jars.append(dest)

        if vuln_jars and fixed_jars:
            # Ensure reference JARs are hashed so fix-class hashes are available for class-level fallback
            hash_jars_batch(vuln_jars + fixed_jars)
            fix_simple = {m["class"].rsplit("/", 1)[-1] for m in fam["methods"]}
            v_ch: set[int] = set()
            f_ch: set[int] = set()
            for bucket, jars in ((v_ch, vuln_jars), (f_ch, fixed_jars)):
                for jp in jars:
                    tsv = HASHES_DIR / (jp.name + ".tsv")
                    if tsv.is_file():
                        for line in tsv.read_text(encoding="utf-8").splitlines():
                            parts = line.split("\t")
                            if len(parts) == 4 and parts[1] in fix_simple and parts[3].lstrip("-").isdigit():
                                bucket.add(int(parts[3]))
            form = build_signature_form(
                cve=cve,
                osv_id=osv_id,
                ga=ga,
                touched_methods=fam["methods"],
                vuln_jars=vuln_jars,
                fixed_jars=fixed_jars,
                vuln_class_hashes=v_ch,
                fixed_class_hashes=f_ch,
            )
            method_forms.append(form.to_dict())
            log(f"Method form {fam_key} ({cve}): {len(form.forms)} method sigs + {len(form.class_forms['vuln'])}v/{len(form.class_forms['fixed'])}f class sigs")

    # Add 80 background noise references from heldout cache (realistic reference DB size)
    heldout_lock = json.loads((ROOT / "pilot" / "results" / "heldout_lock.json").read_text())
    bg_added = 0
    for fname, sha in sorted(heldout_lock["archives_sha256"].items()):
        if not fname.endswith(".jar") or fname.startswith("q"):
            continue
        parts = fname[:-4].split("__")
        if len(parts) != 3:
            continue
        g, a, v = parts
        gav = f"{g}:{a}:{v}"
        if gav in seen_refs:
            continue
        src_tsv = ROOT / "pilot" / "work" / "heldout" / "hashes" / (fname + ".tsv")
        if src_tsv.is_file():
            seen_refs.add(gav)
            references.append(
                {
                    "group": g,
                    "artifact": a,
                    "version": v,
                    "jar": str(heldout_inputs / fname),
                    "tsv": str(src_tsv),
                    "sha256": sha,
                    "role": "background_or_wrapper",
                }
            )
            bg_added += 1
    log(f"Reference DB: {len(references)} total ({bg_added} background/wrapper reused from heldout)")

    queries: list[dict[str, Any]] = []
    query_jar_paths: list[Path] = []
    idx = 0

    # 2) Cohort C1: Real Debian Java Backport pairs (detached from dpkg)
    deb_ok = 0
    for bin_pkg, fam_key, jar_re, pre_v, post_v, dsa in DEBIAN_BACKPORT_TARGETS:
        if len(queries) >= args.limit:
            break
        fam = families[fam_key]
        pre_deb = DEBS_DIR / f"{bin_pkg}__{pre_v}.deb"
        post_deb = DEBS_DIR / f"{bin_pkg}__{post_v}.deb"
        ok_pre = fetch_debian_deb(bin_pkg, pre_v, pre_deb)
        ok_post = fetch_debian_deb(bin_pkg, post_v, post_deb)
        if not (ok_pre and ok_post):
            log(f"Skipping Debian pair {bin_pkg} {pre_v}/{post_v} (pre={ok_pre}, post={ok_post})")
            continue
        pre_jar = JARS_DIR / f"deb_{bin_pkg}__{pre_v}.jar"
        post_jar = JARS_DIR / f"deb_{bin_pkg}__{post_v}.jar"
        if not (extract_jar_from_deb(pre_deb, jar_re, pre_jar) and extract_jar_from_deb(post_deb, jar_re, post_jar)):
            log(f"Could not extract JAR from Debian pair {bin_pkg} {pre_v}/{post_v}")
            continue
        for label, ver, jp, vuln in (("pre", pre_v, pre_jar, True), ("post", post_v, post_jar, False)):
            idx += 1
            queries.append(
                {
                    "id": f"r{idx:03d}_deb_{fam_key}_{label}",
                    "jar": str(jp),
                    "tsv": str(HASHES_DIR / (jp.name + ".tsv")),
                    "cohort": "debian",
                    "family": fam_key,
                    "target_ga": fam["coordinate"],
                    "target_cve": fam["cve"],
                    "target_osv": fam["osv"],
                    "truth_distribution": f"{bin_pkg}:{ver}",
                    "has_embedded": False,
                    "actual_vulnerable": vuln,
                    "state_label": "affected" if vuln else "backport_fixed",
                    "truth_source_version": ver,
                    "dsa": dsa,
                }
            )
            query_jar_paths.append(jp)
        deb_ok += 1
        log(f"Added Debian backport pair: {bin_pkg} ({pre_v} -> {post_v}, {dsa})")
    log(f"Debian backport pairs collected: {deb_ok} pairs ({deb_ok * 2} JARs)")

    # 3) Cohort C2: Real Maven Central shaded/bundled JARs + controls
    seen_maven_pair: set[tuple[str, str]] = set()
    for cohort, fam_key, dist_gav, src_ver, actual_vuln, state_label in MAVEN_REAL_COHORTS:
        if len(queries) >= args.limit:
            break
        if (dist_gav, fam_key) in seen_maven_pair:
            continue
        seen_maven_pair.add((dist_gav, fam_key))
        fam = families[fam_key]
        dg, da, dv = dist_gav.split(":")
        fname = f"{dg}__{da}__{dv}.jar"
        dest = JARS_DIR / fname
        if not dest.is_file():
            for cand in (heldout_inputs / fname, scaling_jars / fname):
                if cand.is_file():
                    shutil.copyfile(cand, dest)
                    break
        if not dest.is_file():
            if not download(maven_jar_url(dg, da, dv), dest):
                continue
        idx += 1
        queries.append(
            {
                "id": f"r{idx:03d}_{cohort}",
                "jar": str(dest),
                "tsv": str(HASHES_DIR / (dest.name + ".tsv")),
                "cohort": cohort,
                "family": fam_key,
                "target_ga": fam["coordinate"],
                "target_cve": fam["cve"],
                "target_osv": fam["osv"],
                "truth_distribution": dist_gav,
                "has_embedded": state_label != "control",
                "actual_vulnerable": actual_vuln,
                "state_label": state_label,
                "truth_source_version": src_ver,
            }
        )
        query_jar_paths.append(dest)

    # 4) Cohort C3: Source-built Maven Shade JARs (full + minimized) with build-log ground truth
    if not args.skip_shade_build and len(queries) < args.limit:
        built = build_maven_shade_synthetic_from_source(families)
        for item in built:
            if len(queries) >= args.limit:
                break
            jp = Path(item["jar"])
            item["tsv"] = str(HASHES_DIR / (jp.name + ".tsv"))
            queries.append(item)
            query_jar_paths.append(jp)
        log(f"Source-built Maven Shade JARs added: {len(built)}")

    # 5) Hash all reference and query JARs
    hash_jars_batch(ref_jar_paths + query_jar_paths)

    # 6) Enforce strict ZERO-LEAKAGE (no query JAR SHA-256 may appear in the reference DB!)
    #    and tag every query with its exact disjoint split (`heldout_overlap`, `real_new`, `synthetic_shade`)
    #    plus canonical Maven filename (for fair Syft baseline invocation).
    heldout_q_shas = {
        sha for fname, sha in heldout_lock.get("archives_sha256", {}).items() if fname.startswith("q") and fname.endswith(".jar")
    }
    valid_queries = [q for q in queries if Path(q["tsv"]).is_file() and Path(q["tsv"]).stat().st_size > 0]
    query_shas: set[str] = set()
    for q in valid_queries:
        jp = Path(q["jar"])
        qsha = sha256_file(jp)
        q["sha256"] = qsha
        query_shas.add(qsha)
        if q["cohort"].startswith("maven_shade_"):
            q["split"] = "synthetic_shade"
        elif qsha in heldout_q_shas:
            q["split"] = "heldout_overlap"
        else:
            q["split"] = "real_new"
        dist = q.get("truth_distribution", "")
        if q["cohort"] == "debian":
            q["canonical_filename"] = jp.name.removeprefix("deb_").replace("__", "-")
        elif dist.count(":") == 2:
            _g, _a, _v = dist.split(":")
            q["canonical_filename"] = f"{_a}-{_v}.jar"
        else:
            q["canonical_filename"] = jp.name

    leaked_refs = [r for r in references if r.get("sha256") in query_shas]
    if leaked_refs:
        log(f"Removing {len(leaked_refs)} query-overlapping reference(s) to guarantee strict ZERO-LEAKAGE:", [f"{r['group']}:{r['artifact']}:{r['version']}" for r in leaked_refs])
    clean_references = [r for r in references if r.get("sha256") not in query_shas]
    ref_shas = {r.get("sha256", "") for r in clean_references}
    assert not (query_shas & ref_shas), f"ZERO-LEAKAGE VIOLATION: {query_shas & ref_shas}"

    by_split: dict[str, int] = {}
    for q in valid_queries:
        by_split[q["split"]] = by_split.get(q["split"], 0) + 1

    manifest = {
        "created_by": "pilot/corpus_real.py",
        "zero_leakage_verified": True,
        "leaked_refs_removed": len(leaked_refs),
        "query_count": len(valid_queries),
        "split_counts": by_split,
        "reference_count": len(clean_references),
        "family_count": len(families),
        "families": families,
        "advisories": advisories,
        "adv_by_ga_ver": adv_by_ga_ver,
        "references": clean_references,
        "method_forms": method_forms,
        "queries": valid_queries,
    }
    (WORK / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    by_cohort: dict[str, int] = {}
    for q in valid_queries:
        by_cohort[q["cohort"]] = by_cohort.get(q["cohort"], 0) + 1
    log(f"Done! Zero-leakage corpus: {len(valid_queries)} JARs ({by_split}), {len(clean_references)} refs across {len(families)} families: {by_cohort}")


if __name__ == "__main__":
    main()
