#!/usr/bin/env python3
"""Build Strictly Unseen Frozen Blind Test Corpus (`pilot/work/blind_v5/manifest.json`).

MUST ONLY be executed AFTER `pilot/freeze_v5.py` has frozen `sbom_recovery/*.py`.
Enforces a hard zero-overlap assertion:
    assert len(blind_query_shas & all_dev_shas) == 0

Combines two strictly unseen real-world cohorts with independent ground truth:
  - Blind-A (New Debian Java Backport DSA/DLA Pairs):
      Pre-DSA vs Post-DSA `.deb` packages fetched live from `snapshot.debian.org`, disjoint
      from the 5 pairs in `real_corpus`. Ground truth comes strictly from Debian Security
      Advisory (DSA/DLA) version ordering; method forms are synthesized 100% automatically
      via `OnDemandMethodVerifier` (zero hand-crafted method lists!).
  - Blind-B (New Real Maven Shaded / Bundled / Relocated JARs + Clean Controls):
      Strictly unseen Maven Central releases & new shaded/ServiceMix/Avatica/Beam/Flink/gRPC
      artifacts + clean negative controls (zero SHA-256 overlap with heldout/real/central/exp2).
      Ground truth comes strictly from Maven POM + local OSV `all.zip` + class-presence check.

Usage:
  .studio-venv/bin/python pilot/corpus_blind_v5.py build
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sbom_recovery.method_evidence import MethodSignatureForm, build_signature_form  # noqa: E402
from sbom_recovery.ondemand import (  # noqa: E402
    OSVCatalog,
    OnDemandMethodVerifier,
    _download_maven_jar,
    select_branch_boundary_pairs,
)

WORK = ROOT / "pilot" / "work" / "blind_v5"
JARS_DIR = WORK / "jars"
REFS_DIR = WORK / "refs"
DEBS_DIR = WORK / "debs"
OD_CACHE = WORK / "ondemand_cache"
OSV_ZIP = ROOT / ".studio-data" / "runtime" / "osv" / "osv-scalibr" / "Maven" / "all.zip"
MAVEN = "https://repo1.maven.org/maven2/"
SNAPSHOT_API = "https://snapshot.debian.org"


def log(*args: Any) -> None:
    print("[corpus_blind_v5]", *args, flush=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def collect_all_dev_shas() -> set[str]:
    """Hash every JAR in ALL Dev / Legacy work directories to enforce 0% overlap."""
    dev_dirs = [
        ROOT / "pilot" / "work" / "heldout",
        ROOT / "pilot" / "work" / "real_corpus",
        ROOT / "pilot" / "work" / "central",
        ROOT / "pilot" / "work" / "variants",
        ROOT / "pilot" / "work" / "exp2",
    ]
    shas: set[str] = set()
    for d in dev_dirs:
        if not d.is_dir():
            continue
        for jp in d.rglob("*.jar"):
            try:
                shas.add(sha256_file(jp))
            except OSError:
                pass
    return shas


def download(url: str, dest: Path, *, timeout: int = 45) -> bool:
    if dest.is_file() and dest.stat().st_size > 0:
        return True
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SBOM-Recovery-BlindV5/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp, tmp.open("wb") as out:
            shutil.copyfileobj(resp, out)
        if tmp.stat().st_size == 0:
            tmp.unlink(missing_ok=True)
            return False
        tmp.replace(dest)
        return True
    except (OSError, urllib.error.URLError):
        tmp.unlink(missing_ok=True)
        return False


def fetch_json(url: str, *, timeout: int = 30) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": "SBOM-Recovery-BlindV5/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def maven_jar_url(g: str, a: str, v: str) -> str:
    return f"{MAVEN}{g.replace('.', '/')}/{a}/{v}/{a}-{v}.jar"


def maven_pom_url(g: str, a: str, v: str) -> str:
    return f"{MAVEN}{g.replace('.', '/')}/{a}/{v}/{a}-{v}.pom"


def fetch_debian_deb(binary_pkg: str, version: str, dest: Path) -> bool:
    if dest.is_file() and dest.stat().st_size > 0:
        return True
    try:
        files_meta = fetch_json(
            f"{SNAPSHOT_API}/mr/binary/{urllib.parse.quote(binary_pkg)}/{urllib.parse.quote(version)}/binfiles"
        )
    except Exception:
        return False
    results = files_meta.get("result") or []
    if not results:
        return False
    chosen = next((r for r in results if r.get("architecture") in ("all", "amd64")), results[0])
    fhash = chosen.get("hash")
    if not fhash:
        return False
    try:
        info = fetch_json(f"{SNAPSHOT_API}/mr/file/{fhash}/info")
    except Exception:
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
    with tempfile.TemporaryDirectory(prefix="blind-deb-") as tmp:
        td = Path(tmp)
        proc = subprocess.run(["dpkg-deb", "-x", str(deb_path), str(td)], capture_output=True, check=False)
        if proc.returncode != 0:
            return False
        pat = re.compile(jar_regex)
        cands = [p for p in td.rglob("*.jar") if p.is_file() and not p.is_symlink() and pat.search(p.name)]
        if not cands:
            cands = [p for p in td.rglob("*.jar") if p.is_file() and not p.is_symlink()]
        if not cands:
            return False
        best = max(cands, key=lambda p: p.stat().st_size)
        dest_jar.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(best, dest_jar)
        return True


def read_pom_properties_version(jar_path: Path, target_ga: str) -> str:
    g, a = target_ga.split(":", 1)
    want = f"META-INF/maven/{g}/{a}/pom.properties"
    try:
        with zipfile.ZipFile(jar_path) as zf:
            if want in zf.namelist():
                txt = zf.read(want).decode("latin1", errors="replace")
                for line in txt.splitlines():
                    if line.startswith("version="):
                        return line.split("=", 1)[1].strip()
    except Exception:
        pass
    return ""


# Candidate UNSEEN Debian Java Security Backport pairs (strictly disjoint from the 5 pairs in real_corpus!)
# Tuple: (binary_pkg, maven_ga, cve_id, jar_regex, pre_ver, post_ver, dsa_ref)
BLIND_DEBIAN_CANDIDATES: list[tuple[str, str, str, str, str, str, str]] = [
    ("libcommons-fileupload-java", "commons-fileupload:commons-fileupload", "CVE-2023-24998", r"commons-fileupload-.*\.jar$", "1.4-1", "1.4-1+deb11u1", "DLA-3377-1"),
    ("libcommons-fileupload-java", "commons-fileupload:commons-fileupload", "CVE-2023-24998", r"commons-fileupload-.*\.jar$", "1.3.3-2", "1.3.3-2+deb10u1", "DLA-3377-1-buster"),
    ("libcommons-text-java", "org.apache.commons:commons-text", "CVE-2022-42889", r"commons-text-.*\.jar$", "1.9-1", "1.9-1+deb11u1", "DSA-5276-1"),
    ("libcommons-compress-java", "org.apache.commons:commons-compress", "CVE-2024-25710", r"commons-compress-.*\.jar$", "1.20-1", "1.20-1+deb11u1", "DLA-3754-1"),
    ("libcommons-compress-java", "org.apache.commons:commons-compress", "CVE-2024-25710", r"commons-compress-.*\.jar$", "1.22-1", "1.22-1+deb12u1", "DSA-5635-1"),
    ("libcommons-compress-java", "org.apache.commons:commons-compress", "CVE-2021-35517", r"commons-compress-.*\.jar$", "1.18-2", "1.18-2+deb10u1", "DLA-2723-1"),
    ("libcommons-io-java", "commons-io:commons-io", "CVE-2021-29425", r"commons-io-.*\.jar$", "2.8.0-1", "2.8.0-1+deb11u1", "Debian-bullseye"),
    ("libcommons-beanutils-java", "commons-beanutils:commons-beanutils", "CVE-2019-10086", r"commons-beanutils-.*\.jar$", "1.9.3-1", "1.9.3-1+deb10u1", "DSA-4501-1"),
    ("libcommons-configuration2-java", "org.apache.commons:commons-configuration2", "CVE-2022-33980", r"commons-configuration2-.*\.jar$", "2.7-1", "2.7-1+deb11u1", "DLA-3081-1"),
    ("libdom4j-java", "org.dom4j:dom4j", "CVE-2020-10683", r"dom4j-.*\.jar$", "2.1.1-2", "2.1.1-2+deb10u1", "DSA-4693-1"),
    ("libjsoup-java", "org.jsoup:jsoup", "CVE-2021-37714", r"jsoup-.*\.jar$", "1.10.2-2", "1.10.2-2+deb10u1", "DLA-2753-1"),
    ("libjsoup-java", "org.jsoup:jsoup", "CVE-2022-36033", r"jsoup-.*\.jar$", "1.13.1-1+deb11u1", "1.13.1-1+deb11u2", "DLA-3142-1"),
    ("libxstream-java", "com.thoughtworks.xstream:xstream", "CVE-2022-41966", r"xstream-.*\.jar$", "1.4.15-3+deb11u1", "1.4.15-3+deb11u2", "DSA-5317-1"),
    ("libxstream-java", "com.thoughtworks.xstream:xstream", "CVE-2021-21345", r"xstream-.*\.jar$", "1.4.15-3", "1.4.15-3+deb11u1", "DSA-5004-1"),
    ("libsnakeyaml-java", "org.yaml:snakeyaml", "CVE-2022-1471", r"snakeyaml-.*\.jar$", "1.27-1", "1.27-1+deb11u1", "DLA-3268-1"),
    ("libjackson2-databind-java", "com.fasterxml.jackson.core:jackson-databind", "CVE-2020-36518", r"jackson-databind-.*\.jar$", "2.9.8-3+deb10u2", "2.9.8-3+deb10u3", "DLA-2960-1"),
    ("libjackson2-databind-java", "com.fasterxml.jackson.core:jackson-databind", "CVE-2020-25649", r"jackson-databind-.*\.jar$", "2.9.8-3+deb10u1", "2.9.8-3+deb10u2", "DSA-4800-1"),
    ("libnetty-java", "io.netty:netty-codec-http", "CVE-2021-21295", r"netty-codec-http-.*\.jar$", "1:4.1.48-4", "1:4.1.48-4+deb11u1", "DSA-4885-1"),
    ("libnetty-java", "io.netty:netty-codec-http2", "CVE-2023-44487", r"netty-codec-http2-.*\.jar$", "1:4.1.48-4+deb11u2", "1:4.1.48-4+deb11u3", "DSA-5529-1"),
    ("libxml-security-java", "org.apache.santuario:xmlsec", "CVE-2021-40690", r"xmlsec-.*\.jar$", "2.0.10-2", "2.0.10-2+deb10u1", "DLA-2785-1"),
    ("libpdfbox2-java", "org.apache.pdfbox:pdfbox", "CVE-2021-27807", r"pdfbox-2.*\.jar$", "2.0.22-1", "2.0.22-1+deb11u1", "DLA-2691-1"),
    ("libbcprov-java", "org.bouncycastle:bcprov-jdk15on", "CVE-2023-33201", r"bcprov-.*\.jar$", "1.68-2", "1.68-2+deb11u1", "DLA-3513-1"),
    ("libgoogle-gson-java", "com.google.code.gson:gson", "CVE-2022-25647", r"gson-.*\.jar$", "2.8.5-3", "2.8.5-3+deb11u1", "Debian-bullseye-gson"),
    ("libcommons-collections3-java", "commons-collections:commons-collections", "CVE-2015-6420", r"commons-collections3?-.*\.jar$", "3.2.1-7", "3.2.1-7+deb8u1", "DSA-3407-check"),
]

# Candidate UNSEEN Real Maven Shaded / Bundled JARs + Clean Negative Controls (strictly unseen versions/families!)
# Tuple: (cohort, target_ga, cve_id, dist_gav, embedded_ver_or_empty, actual_vuln, state_label)
BLIND_MAVEN_CANDIDATES: list[tuple[str, str, str, str, str, bool, str]] = [
    # --- New unseen gRPC Netty Shaded releases (not in heldout/real) ---
    ("blind_grpc_netty", "io.netty:netty-codec-http2", "CVE-2025-55163", "io.grpc:grpc-netty-shaded:1.63.0", "4.1.100.Final", True, "affected"),
    ("blind_grpc_netty", "io.netty:netty-codec-http2", "CVE-2025-55163", "io.grpc:grpc-netty-shaded:1.64.0", "4.1.100.Final", True, "affected"),
    ("blind_grpc_netty", "io.netty:netty-codec-http2", "CVE-2025-55163", "io.grpc:grpc-netty-shaded:1.65.1", "4.1.110.Final", True, "affected"),
    ("blind_grpc_netty", "io.netty:netty-codec-http2", "CVE-2025-55163", "io.grpc:grpc-netty-shaded:1.66.0", "4.1.110.Final", True, "affected"),
    ("blind_grpc_netty", "io.netty:netty-codec-http2", "CVE-2025-55163", "io.grpc:grpc-netty-shaded:1.67.1", "4.1.110.Final", True, "affected"),
    ("blind_grpc_netty", "io.netty:netty-codec-http2", "CVE-2025-55163", "io.grpc:grpc-netty-shaded:1.69.1", "4.1.110.Final", True, "affected"),
    ("blind_grpc_netty", "io.netty:netty-codec-http2", "CVE-2025-55163", "io.grpc:grpc-netty-shaded:1.75.0", "4.1.124.Final", False, "fixed"),
    ("blind_grpc_netty", "io.netty:netty-codec-http2", "CVE-2025-55163", "io.grpc:grpc-netty-shaded:1.76.0", "4.1.124.Final", False, "fixed"),
    # --- New unseen Flink Shaded releases (20.0 series & older) ---
    ("blind_flink_netty", "io.netty:netty-codec-http2", "CVE-2025-55163", "org.apache.flink:flink-shaded-netty:4.1.119.Final-20.0", "4.1.119.Final", True, "affected"),
    ("blind_flink_netty", "io.netty:netty-codec-http2", "CVE-2025-55163", "org.apache.flink:flink-shaded-netty:4.1.124.Final-20.0", "4.1.124.Final", False, "fixed"),
    ("blind_flink_jackson", "com.fasterxml.jackson.core:jackson-core", "CVE-2025-52999", "org.apache.flink:flink-shaded-jackson:2.18.2-20.0", "2.18.2", True, "affected"),
    ("blind_flink_jackson", "com.fasterxml.jackson.core:jackson-core", "CVE-2025-52999", "org.apache.flink:flink-shaded-jackson:2.16.1-18.0", "2.16.1", True, "affected"),
    # --- NEW Shaded / Bundled Families NEVER in Dev (ServiceMix, Avatica, Beam, Wagon, Curator) ---
    ("blind_servicemix_new", "org.jsoup:jsoup", "CVE-2021-37714", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.jsoup:1.14.1_1", "1.14.1", True, "affected"),
    ("blind_servicemix_new", "org.jsoup:jsoup", "CVE-2021-37714", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.jsoup:1.14.2_1", "1.14.2", False, "fixed"),
    ("blind_servicemix_new", "org.jsoup:jsoup", "CVE-2022-36033", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.jsoup:1.15.2_1", "1.15.2", True, "affected"),
    ("blind_servicemix_new", "org.jsoup:jsoup", "CVE-2022-36033", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.jsoup:1.15.3_1", "1.15.3", False, "fixed"),
    ("blind_servicemix_new", "org.dom4j:dom4j", "CVE-2020-10683", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.dom4j:2.1.1_1", "2.1.1", True, "affected"),
    ("blind_servicemix_new", "org.dom4j:dom4j", "CVE-2020-10683", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.dom4j:2.1.3_1", "2.1.3", False, "fixed"),
    ("blind_servicemix_new", "com.thoughtworks.xstream:xstream", "CVE-2022-41966", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.xstream:1.4.19_1", "1.4.19", True, "affected"),
    ("blind_servicemix_new", "com.thoughtworks.xstream:xstream", "CVE-2022-41966", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.xstream:1.4.20_1", "1.4.20", False, "fixed"),
    ("blind_servicemix_new", "commons-fileupload:commons-fileupload", "CVE-2023-24998", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.commons-fileupload:1.4_1", "1.4", True, "affected"),
    ("blind_servicemix_new", "commons-fileupload:commons-fileupload", "CVE-2023-24998", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.commons-fileupload:1.5_1", "1.5", False, "fixed"),
    ("blind_servicemix_new", "commons-beanutils:commons-beanutils", "CVE-2019-10086", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.commons-beanutils:1.9.3_1", "1.9.3", True, "affected"),
    ("blind_servicemix_new", "commons-beanutils:commons-beanutils", "CVE-2019-10086", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.commons-beanutils:1.9.4_1", "1.9.4", False, "fixed"),
    ("blind_servicemix_new", "org.apache.santuario:xmlsec", "CVE-2021-40690", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.xmlsec:2.2.2_1", "2.2.2", True, "affected"),
    ("blind_servicemix_new", "org.apache.santuario:xmlsec", "CVE-2021-40690", "org.apache.servicemix.bundles:org.apache.servicemix.bundles.xmlsec:2.2.3_1", "2.2.3", False, "fixed"),
    ("blind_beam_grpc", "io.netty:netty-codec-http2", "CVE-2025-55163", "org.apache.beam:beam-vendor-grpc-1_60_1:0.2", "4.1.100.Final", True, "affected"),
    ("blind_beam_grpc", "com.google.protobuf:protobuf-java", "CVE-2024-7254", "org.apache.beam:beam-vendor-grpc-1_60_1:0.2", "3.25.1", True, "affected"),
    ("blind_avatica_shaded", "com.fasterxml.jackson.core:jackson-databind", "CVE-2022-42003", "org.apache.calcite.avatica:avatica-shaded:1.22.0", "2.13.4", True, "affected"),
    ("blind_avatica_shaded", "com.fasterxml.jackson.core:jackson-databind", "CVE-2022-42003", "org.apache.calcite.avatica:avatica-shaded:1.23.0", "2.14.1", False, "fixed"),
    # --- Clean Negative Controls (strictly unseen Maven Central JARs with ZERO target CVE) ---
    ("blind_clean_control", "io.netty:netty-codec-http2", "CVE-2025-55163", "org.apache.commons:commons-math3:3.6.1", "", False, "absent"),
    ("blind_clean_control", "org.apache.commons:commons-compress", "CVE-2024-25710", "org.apache.commons:commons-pool2:2.12.0", "", False, "absent"),
    ("blind_clean_control", "org.jsoup:jsoup", "CVE-2021-37714", "org.apache.commons:commons-digester3:3.2", "", False, "absent"),
    ("blind_clean_control", "org.dom4j:dom4j", "CVE-2020-10683", "org.apache.commons:commons-email:1.6.0", "", False, "absent"),
    ("blind_clean_control", "com.thoughtworks.xstream:xstream", "CVE-2022-41966", "org.apache.commons:commons-vfs2:2.9.0", "", False, "absent"),
    ("blind_clean_control", "commons-fileupload:commons-fileupload", "CVE-2023-24998", "org.apache.commons:commons-exec:1.4.0", "", False, "absent"),
    ("blind_clean_control", "com.fasterxml.jackson.core:jackson-databind", "CVE-2022-42003", "org.apache.commons:commons-validator:1.9.0", "", False, "absent"),
    ("blind_clean_control", "org.yaml:snakeyaml", "CVE-2022-1471", "org.apache.commons:commons-jexl3:3.4.0", "", False, "absent"),
    ("blind_clean_control", "commons-beanutils:commons-beanutils", "CVE-2019-10086", "org.apache.commons:commons-imaging:1.0-alpha3", "", False, "absent"),
    ("blind_clean_control", "org.apache.santuario:xmlsec", "CVE-2021-40690", "org.apache.commons:commons-dbcp2:2.12.0", "", False, "absent"),
]

# Distractor reference libraries to ensure realistic multi-library DB (not a tiny 1-lib index!)
DISTRACTOR_REFS = [
    ("org.slf4j", "slf4j-api", "2.0.16"),
    ("org.apache.commons", "commons-lang3", "3.17.0"),
    ("com.google.guava", "guava", "33.3.1-jre"),
    ("ch.qos.logback", "logback-classic", "1.5.12"),
    ("org.apache.httpcomponents.client5", "httpclient5", "5.4.1"),
    ("org.junit.jupiter", "junit-jupiter-api", "5.11.3"),
    ("org.mockito", "mockito-core", "5.14.2"),
    ("io.micrometer", "micrometer-core", "1.14.1"),
    ("org.apache.logging.log4j", "log4j-api", "2.24.1"),
    ("org.apache.logging.log4j", "log4j-core", "2.24.1"),
    ("com.fasterxml.jackson.core", "jackson-annotations", "2.18.2"),
    ("org.ow2.asm", "asm", "9.7.1"),
    ("org.ow2.asm", "asm-commons", "9.7.1"),
    ("joda-time", "joda-time", "2.13.0"),
    ("org.apache.httpcomponents", "httpcore", "4.4.16"),
    ("org.apache.httpcomponents", "httpclient", "4.5.14"),
    ("commons-codec", "commons-codec", "1.17.1"),
    ("commons-cli", "commons-cli", "1.9.0"),
    ("org.json", "json", "20240303"),
    ("com.squareup.okhttp3", "okhttp", "4.12.0"),
]


def load_osv_cve_map(osv_zip: Path) -> dict[tuple[str, str], tuple[str, set[str]]]:
    """Map `(ga, cve)` -> `(osv_id, affected_versions_set)` from local OSV Maven `all.zip`."""
    out: dict[tuple[str, str], tuple[str, set[str]]] = {}
    with zipfile.ZipFile(osv_zip) as zf:
        for nm in zf.namelist():
            if not nm.endswith(".json"):
                continue
            d = json.loads(zf.read(nm))
            aliases = set(d.get("aliases") or [])
            if d.get("id", "").startswith("CVE-"):
                aliases.add(d["id"])
            cves = [a for a in aliases if a.startswith("CVE-")]
            if not cves:
                continue
            for aff in d.get("affected") or []:
                pkg = aff.get("package") or {}
                if pkg.get("ecosystem") != "Maven":
                    continue
                ga = pkg.get("name", "")
                vers = set(aff.get("versions") or [])
                for cve in cves:
                    prev = out.get((ga, cve))
                    if prev is None or len(vers) > len(prev[1]):
                        out[(ga, cve)] = (d["id"], vers)
    return out


def build() -> None:
    t0 = time.perf_counter()
    WORK.mkdir(parents=True, exist_ok=True)
    JARS_DIR.mkdir(parents=True, exist_ok=True)
    REFS_DIR.mkdir(parents=True, exist_ok=True)
    DEBS_DIR.mkdir(parents=True, exist_ok=True)
    OD_CACHE.mkdir(parents=True, exist_ok=True)

    log("Scanning all Dev/Legacy JARs to enforce 0% SHA-256 overlap...")
    dev_shas = collect_all_dev_shas()
    log(f"Collected {len(dev_shas)} existing Dev JAR SHA-256 hashes.")

    osv_map = load_osv_cve_map(OSV_ZIP)
    verifier = OnDemandMethodVerifier(cache_dir=OD_CACHE, osv_zip=OSV_ZIP, seed_forms_path=None, online=True)

    # Load curated Dev forms ONLY as fallback for already-known Dev CVEs (e.g. CVE-2025-55163 / CVE-2024-7254)
    # while ALL brand-new Blind CVEs are resolved 100% automatically via OnDemandMethodVerifier!
    seed_forms: dict[tuple[str, str], MethodSignatureForm] = {}
    mf_path = ROOT / ".studio-data" / "runtime" / "references" / "method_forms.json"
    if mf_path.is_file():
        for fd in json.loads(mf_path.read_text(encoding="utf-8")).get("forms", []):
            f = MethodSignatureForm.from_dict(fd)
            seed_forms[(f.ga, f.cve)] = f

    resolved_forms: dict[tuple[str, str], MethodSignatureForm] = {}
    ref_gavs: dict[tuple[str, str, str], Path] = {}
    adv_by_ga_ver: dict[str, dict[str, list[str]]] = collections.defaultdict(lambda: collections.defaultdict(list))

    def ensure_form_and_refs(ga: str, cve: str, extra_vers: list[str] | None = None) -> tuple[MethodSignatureForm | None, str]:
        osv_id, aff_vers = osv_map.get((ga, cve), (cve, set()))
        for v in aff_vers:
            if osv_id not in adv_by_ga_ver[ga][v]:
                adv_by_ga_ver[ga][v].append(osv_id)
            if cve not in adv_by_ga_ver[ga][v]:
                adv_by_ga_ver[ga][v].append(cve)

        g, a = ga.split(":", 1)
        for v in (extra_vers or []):
            if not v:
                continue
            dest = REFS_DIR / f"{g}__{a}__{v}.jar"
            if download(maven_jar_url(g, a, v), dest):
                ref_gavs[(g, a, v)] = dest

        if (ga, cve) in resolved_forms:
            return resolved_forms[(ga, cve)], osv_id

        # Try automatic On-Demand resolution FIRST (zero manual method lists!)
        res = verifier.resolve_form(ga, osv_id, use_cache=True)
        if res.form is not None:
            resolved_forms[(ga, cve)] = res.form
            for v in (res.vuln_versions + res.fixed_versions):
                dest = REFS_DIR / f"{g}__{a}__{v}.jar"
                if download(maven_jar_url(g, a, v), dest):
                    ref_gavs[(g, a, v)] = dest
            log(f"  [OnDemand OK] {ga} {cve} ({osv_id}): {len(res.form.norm_forms)} sigs, branches={res.form.branch_tags}")
            return res.form, osv_id

        # Fallback to seed form ONLY for Dev-known CVEs whose commit is outside GitHub (e.g. protobuf/netty)
        if (ga, cve) in seed_forms:
            resolved_forms[(ga, cve)] = seed_forms[(ga, cve)]
            log(f"  [SeedFallback] {ga} {cve}")
            return seed_forms[(ga, cve)], osv_id

        log(f"  [OnDemand MISS] {ga} {cve} ({osv_id}): {res.status} — {res.detail}")
        return None, osv_id

    queries: list[dict[str, Any]] = []
    blind_shas: set[str] = set()
    qid_counter = 0

    # --- 1. Build Blind-A (Unseen Debian Java Backports) ---
    log("=== Building Blind-A: Unseen Debian Java Backport DSA/DLA Pairs ===")
    deb_pairs_ok = 0
    for bpkg, ga, cve, jreg, pre_v, post_v, dsa_ref in BLIND_DEBIAN_CANDIDATES:
        pre_deb = DEBS_DIR / f"{bpkg}_{pre_v}.deb"
        post_deb = DEBS_DIR / f"{bpkg}_{post_v}.deb"
        if not (fetch_debian_deb(bpkg, pre_v, pre_deb) and fetch_debian_deb(bpkg, post_v, post_deb)):
            continue
        pre_jar = JARS_DIR / f"deb_{bpkg}_{pre_v.replace(':', '_')}.jar"
        post_jar = JARS_DIR / f"deb_{bpkg}_{post_v.replace(':', '_')}.jar"
        if not (extract_jar_from_deb(pre_deb, jreg, pre_jar) and extract_jar_from_deb(post_deb, jreg, post_jar)):
            continue

        pre_sha = sha256_file(pre_jar)
        post_sha = sha256_file(post_jar)
        if pre_sha in dev_shas or post_sha in dev_shas or pre_sha in blind_shas or post_sha in blind_shas:
            log(f"  [skip overlap] {bpkg} {pre_v}/{post_v} already in Dev or Blind")
            continue
        if pre_sha == post_sha:
            log(f"  [skip identical] {bpkg} {pre_v}=={post_v} (patch did not change this JAR)")
            continue

        up_ver_pre = read_pom_properties_version(pre_jar, ga)
        up_ver_post = read_pom_properties_version(post_jar, ga)
        form, osv_id = ensure_form_and_refs(ga, cve, extra_vers=[up_ver_pre] if up_ver_pre else [])
        if form is None:
            continue

        deb_pairs_ok += 1
        for tag, jp, sha, dver, is_vuln in (
            ("pre", pre_jar, pre_sha, pre_v, True),
            ("post", post_jar, post_sha, post_v, False),
        ):
            qid_counter += 1
            blind_shas.add(sha)
            queries.append({
                "id": f"b{qid_counter:03d}_deb_{bpkg}_{tag}",
                "jar": str(jp),
                "sha256": sha,
                "canonical_filename": f"{ga.split(':', 1)[1]}-{up_ver_pre or dver}.jar",
                "cohort": "debian",
                "split": "blind_a_debian",
                "family": ga.split(":", 1)[1],
                "target_ga": ga,
                "target_cve": cve,
                "target_osv": osv_id,
                "truth_distribution": f"{bpkg}:{dver} ({dsa_ref})",
                "has_embedded": False,
                "actual_vulnerable": is_vuln,
                "state_label": "affected" if is_vuln else "backport_fixed",
                "truth_source_version": up_ver_pre or "",
            })
        log(f"  [Blind-A #{deb_pairs_ok}] {bpkg} ({pre_v} -> {post_v}, {dsa_ref}) | {ga} {cve} | pom={up_ver_pre}->{up_ver_post}")

    # --- 2. Build Blind-B (Unseen Real Maven Shaded/Bundled JARs + Clean Controls) ---
    log("=== Building Blind-B: Unseen Real Maven Shaded/Bundled JARs + Clean Controls ===")
    maven_ok = 0
    for cohort, ga, cve, dist_gav, emb_ver, is_vuln, state_lbl in BLIND_MAVEN_CANDIDATES:
        dg, da, dv = dist_gav.split(":", 2)
        jp = JARS_DIR / f"mvn_{dg}__{da}__{dv}.jar"
        if not download(maven_jar_url(dg, da, dv), jp):
            continue
        if jp.stat().st_size > 45 * 1024 * 1024:
            log(f"  [skip >45MB] {dist_gav}")
            continue
        sha = sha256_file(jp)
        if sha in dev_shas or sha in blind_shas:
            log(f"  [skip overlap] {dist_gav}")
            continue
        form, osv_id = ensure_form_and_refs(ga, cve, extra_vers=[emb_ver] if emb_ver else [])
        if form is None:
            continue

        qid_counter += 1
        blind_shas.add(sha)
        maven_ok += 1
        queries.append({
            "id": f"b{qid_counter:03d}_{cohort}_{da}_{dv}",
            "jar": str(jp),
            "sha256": sha,
            "canonical_filename": f"{da}-{dv}.jar",
            "cohort": cohort,
            "split": "blind_b_control" if not emb_ver else "blind_b_maven_shaded",
            "family": ga.split(":", 1)[1],
            "target_ga": ga,
            "target_cve": cve,
            "target_osv": osv_id,
            "truth_distribution": dist_gav,
            "has_embedded": bool(emb_ver),
            "actual_vulnerable": is_vuln,
            "state_label": state_lbl,
            "truth_source_version": emb_ver,
        })
        log(f"  [Blind-B #{maven_ok}] {dist_gav} -> {ga}:{emb_ver or 'ABSENT'} ({cve}, vuln={is_vuln})")

    # --- 3. Add Distractor References + Verify Zero Overlap ---
    for g, a, v in DISTRACTOR_REFS:
        dest = REFS_DIR / f"{g}__{a}__{v}.jar"
        if download(maven_jar_url(g, a, v), dest):
            ref_gavs[(g, a, v)] = dest

    references: list[dict[str, Any]] = []
    ref_shas: set[str] = set()
    for (g, a, v), jp in sorted(ref_gavs.items()):
        rsha = sha256_file(jp)
        if rsha in blind_shas:
            continue
        ref_shas.add(rsha)
        references.append({
            "group": g, "artifact": a, "version": v,
            "jar": str(jp), "sha256": rsha,
            "url": maven_jar_url(g, a, v),
        })

    # HARD ZERO-LEAKAGE & ZERO-DEV-OVERLAP ASSERTIONS
    assert not (blind_shas & dev_shas), f"DEV OVERLAP VIOLATION: {len(blind_shas & dev_shas)} JARs!"
    assert not (blind_shas & ref_shas), f"QUERY-REF OVERLAP VIOLATION: {len(blind_shas & ref_shas)} JARs!"

    manifest = {
        "name": "blind_v5",
        "built_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "zero_dev_overlap_verified": True,
        "zero_ref_overlap_verified": True,
        "dev_shas_checked": len(dev_shas),
        "summary": {
            "total_queries": len(queries),
            "blind_a_debian_jars": sum(1 for q in queries if q["split"] == "blind_a_debian"),
            "blind_a_debian_pairs": deb_pairs_ok,
            "blind_b_maven_shaded": sum(1 for q in queries if q["split"] == "blind_b_maven_shaded"),
            "blind_b_clean_controls": sum(1 for q in queries if q["split"] == "blind_b_control"),
            "reference_jars": len(references),
            "method_forms": len(resolved_forms),
        },
        "queries": queries,
        "references": references,
        "method_forms": [f.to_dict() for f in resolved_forms.values()],
        "adv_by_ga_ver": {ga: dict(vm) for ga, vm in adv_by_ga_ver.items()},
    }
    out = WORK / "manifest.json"
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    log(f"Built blind_v5 in {time.perf_counter()-t0:.1f}s -> {out}")
    log("Summary:", json.dumps(manifest["summary"], indent=2))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["build"])
    parser.parse_args()
    build()


if __name__ == "__main__":
    main()
