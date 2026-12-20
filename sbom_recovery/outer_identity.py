"""Outer distribution artifact identity and build-trace extraction from Java JARs.

Separates two signal tiers so evaluations never conflate intrinsic JAR evidence
with external checksum/registry lookups:
  - Tier A (intrinsic): pom.properties, embedded pom.xml (<name>, <artifactId>,
    <relocations>, maven-shade-plugin marker), MANIFEST.MF (Implementation-*,
    Specification-*, Bundle-*, Automatic-Module-Name, Start-Class),
    META-INF/DEPENDENCIES, and Spring Boot BOOT-INF/lib/*.jar.
  - Tier B (external/checksum): optional SHA-1 / SHA-256 lookup against a local
    index or Maven Central (explicitly tagged tier="checksum" / "registry").
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

PROP_PATH = re.compile(r"META-INF/maven/([^/]+)/([^/]+)/pom\.properties\Z")
POM_PATH = re.compile(r"META-INF/maven/([^/]+)/([^/]+)/pom\.xml\Z")
COORD_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-]{0,199}\Z")
EXACT_VER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+\-]{0,199}\Z")
ARTIFACT_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-]{1,120}\Z")
# Matches Maven coordinates inside Apache META-INF/DEPENDENCIES lines, e.g.:
#   - Netty/All-in-One (https://...) io.netty:netty-all:jar:4.1.100.Final
DEPS_COORD_RE = re.compile(
    r"\b([a-zA-Z0-9_.\-]+\.[a-zA-Z0-9_.\-]+):([a-zA-Z0-9_.\-]+):(?:jar|bundle|pom|war|zip):([0-9][a-zA-Z0-9._+\-]*)\b"
)

MAX_EXPANDED = 500 * 1024 * 1024
MAX_NESTED = 64


def valid_part(value: Any) -> bool:
    return isinstance(value, str) and bool(COORD_PART.fullmatch(value)) and ".." not in value


def exact_version(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(EXACT_VER.fullmatch(value))
        and value.lower() not in {"unknown", "unspecified", "none", "latest", "release", "null", "n/a"}
        and not value.upper().endswith(("-SNAPSHOT", "+"))
    )


def file_digests(path: Path) -> dict[str, str]:
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(1024 * 1024):
            sha1.update(chunk)
            sha256.update(chunk)
    return {"sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def parse_manifest(raw: str) -> dict[str, str]:
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    main = text.split("\n\n", 1)[0]
    unfolded = re.sub(r"\n ", "", main)
    headers: dict[str, str] = {}
    for line in unfolded.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def parse_pom_xml(raw: bytes) -> dict[str, Any]:
    """Extract name, coordinates, shade plugin presence, and relocation rules from an embedded pom.xml."""
    info: dict[str, Any] = {
        "groupId": "",
        "artifactId": "",
        "version": "",
        "name": "",
        "is_shaded": False,
        "minimize_jar": False,
        "relocations": [],
    }
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return info

    parent_g = ""
    parent_v = ""
    for child in root:
        tag = _strip_ns(child.tag)
        if tag == "parent":
            for pc in child:
                pt = _strip_ns(pc.tag)
                if pt == "groupId" and pc.text:
                    parent_g = pc.text.strip()
                elif pt == "version" and pc.text:
                    parent_v = pc.text.strip()
        elif tag in ("groupId", "artifactId", "version", "name") and child.text:
            info[tag] = child.text.strip()

    if not info["groupId"]:
        info["groupId"] = parent_g
    if not info["version"]:
        info["version"] = parent_v

    for elem in root.iter():
        tag = _strip_ns(elem.tag)
        if tag == "artifactId" and elem.text and elem.text.strip() == "maven-shade-plugin":
            info["is_shaded"] = True
        elif tag == "minimizeJar" and elem.text and elem.text.strip().lower() == "true":
            info["minimize_jar"] = True
        elif tag == "relocation":
            pattern = shaded = ""
            for rc in elem:
                rt = _strip_ns(rc.tag)
                if rt == "pattern" and rc.text:
                    pattern = rc.text.strip()
                elif rt == "shadedPattern" and rc.text:
                    shaded = rc.text.strip()
            if pattern and shaded:
                info["relocations"].append({"pattern": pattern, "shadedPattern": shaded})
    return info


def parse_dependencies_file(raw: str) -> tuple[str, list[str]]:
    """Extract Apache project header and declared transitive Maven GAVs from META-INF/DEPENDENCIES."""
    header = ""
    coords: list[str] = []
    seen: set[str] = set()
    lines = raw.replace("\r\n", "\n").splitlines()
    for line in lines:
        s = line.strip()
        if not s or s.startswith("//"):
            continue
        if not header and not s.startswith("From:") and not s.startswith("-"):
            header = s
            continue
        for m in DEPS_COORD_RE.finditer(s):
            g, a, v = m.groups()
            if valid_part(g) and valid_part(a) and exact_version(v):
                gav = f"{g}:{a}:{v}"
                if gav not in seen:
                    seen.add(gav)
                    coords.append(gav)
    return header, coords


def _normalize_title(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", value.lower()).strip()


def _slugify_title(value: str) -> str:
    return re.sub(r"[^a-z0-9._\-]+", "-", value.lower()).strip("-")


@dataclass
class OuterIdentity:
    gav: str = ""
    group: str = ""
    artifact: str = ""
    version: str = ""
    confidence: str = "none"  # high | medium | low | none
    tier: str = "none"  # intrinsic | checksum | registry | none
    reason: str = ""
    signals: list[dict[str, str]] = field(default_factory=list)
    pom_properties: list[str] = field(default_factory=list)
    dependencies_coords: list[str] = field(default_factory=list)
    nested_jars: list[dict[str, Any]] = field(default_factory=list)
    relocations: list[dict[str, str]] = field(default_factory=list)
    manifest_claims: dict[str, str] = field(default_factory=dict)
    is_shaded_build: bool = False
    is_minimized_build: bool = False
    is_spring_boot: bool = False
    digests: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_zip_entries(archive: zipfile.ZipFile, budget: list[int]) -> tuple[zipfile.ZipInfo, ...]:
    entries = tuple(archive.infolist())
    if len(entries) > 80_000:
        raise ValueError("JAR has too many entries (>80,000).")
    total = sum(entry.file_size for entry in entries)
    budget[0] -= total
    if budget[0] < 0:
        raise ValueError("JAR exceeds expanded size limit.")
    seen: set[str] = set()
    for entry in entries:
        p = PurePosixPath(entry.filename)
        if p.is_absolute() or ".." in p.parts or "\\" in entry.filename:
            raise ValueError(f"Unsafe JAR path: {entry.filename}")
        seen.add(entry.filename)
    return entries


def _lookup_maven_central_sha1(sha1: str, timeout: float = 5.0) -> str | None:
    url = f"https://search.maven.org/solrsearch/select?q=1:{urllib.parse.quote(sha1)}&rows=3&wt=json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SBOM-Recovery/0.2"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        docs = data.get("response", {}).get("docs") or []
        if len(docs) == 1:
            d = docs[0]
            g, a, v = d.get("g", ""), d.get("a", ""), d.get("v", "")
            if valid_part(g) and valid_part(a) and exact_version(v):
                return f"{g}:{a}:{v}"
    except (OSError, ValueError, urllib.error.URLError):
        return None
    return None


def inspect_outer_identity(
    jar_path: Path,
    *,
    allow_checksum_lookup: bool = False,
    local_sha_index: dict[str, str] | None = None,
    inspect_nested: bool = True,
) -> OuterIdentity:
    """Identify the outer distributed artifact GAV and collect all build traces from a JAR."""
    result = OuterIdentity(digests=file_digests(jar_path))
    budget = [MAX_EXPANDED]

    try:
        with zipfile.ZipFile(jar_path) as zf:
            entries = validate_zip_entries(zf, budget)
            entry_map = {e.filename: e for e in entries}

            # 1. Read pom.properties
            props: dict[str, dict[str, str]] = {}
            for entry in entries:
                m = PROP_PATH.fullmatch(entry.filename)
                if not m or entry.file_size > 32_768:
                    continue
                g, a = m.groups()
                raw = zf.read(entry).decode("latin1")
                kv = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line and not line.startswith("#"))
                v = kv.get("version", "").strip()
                if kv.get("groupId", "").strip() == g and kv.get("artifactId", "").strip() == a and valid_part(g) and valid_part(a) and exact_version(v):
                    gav = f"{g}:{a}:{v}"
                    props[gav] = {"group": g, "artifact": a, "version": v, "path": entry.filename}

            result.pom_properties = sorted(props.keys())

            # 2. Read embedded pom.xml files
            poms: dict[str, dict[str, Any]] = {}
            for entry in entries:
                m = POM_PATH.fullmatch(entry.filename)
                if not m or entry.file_size > 2 * 1024 * 1024:
                    continue
                g, a = m.groups()
                pinfo = parse_pom_xml(zf.read(entry))
                poms[f"{g}:{a}"] = pinfo
                if pinfo["is_shaded"]:
                    result.is_shaded_build = True
                if pinfo["minimize_jar"]:
                    result.is_minimized_build = True
                if pinfo["relocations"]:
                    result.relocations.extend(pinfo["relocations"])

            # 3. Read MANIFEST.MF
            mf: dict[str, str] = {}
            if "META-INF/MANIFEST.MF" in entry_map and entry_map["META-INF/MANIFEST.MF"].file_size <= 256_000:
                mf = parse_manifest(zf.read("META-INF/MANIFEST.MF").decode("utf-8", "replace"))
            impl_title = mf.get("Implementation-Title", "")
            impl_ver = mf.get("Implementation-Version", "")
            impl_vendor_id = mf.get("Implementation-Vendor-Id", "")
            spec_title = mf.get("Specification-Title", "")
            bundle_sym = mf.get("Bundle-SymbolicName", "").split(";", 1)[0].strip()
            bundle_ver = mf.get("Bundle-Version", "")
            auto_mod = mf.get("Automatic-Module-Name", "")
            start_class = mf.get("Start-Class", "")
            if start_class or any(e.filename.startswith("BOOT-INF/lib/") for e in entries):
                result.is_spring_boot = True

            result.manifest_claims = {
                k: v
                for k, v in {
                    "Implementation-Title": impl_title,
                    "Implementation-Version": impl_ver,
                    "Implementation-Vendor-Id": impl_vendor_id,
                    "Specification-Title": spec_title,
                    "Bundle-SymbolicName": bundle_sym,
                    "Bundle-Version": bundle_ver,
                    "Automatic-Module-Name": auto_mod,
                    "Main-Class": mf.get("Main-Class", ""),
                    "Start-Class": start_class,
                }.items()
                if v
            }

            # 4. Read META-INF/DEPENDENCIES
            deps_header = ""
            if "META-INF/DEPENDENCIES" in entry_map and entry_map["META-INF/DEPENDENCIES"].file_size <= 2 * 1024 * 1024:
                deps_header, result.dependencies_coords = parse_dependencies_file(
                    zf.read("META-INF/DEPENDENCIES").decode("utf-8", "replace")
                )
                if deps_header:
                    result.manifest_claims["DEPENDENCIES-Header"] = deps_header

            # 5. Inspect nested JARs (e.g., Spring Boot BOOT-INF/lib/*.jar)
            if inspect_nested:
                nested_entries = [e for e in entries if e.filename.lower().endswith(".jar")]
                if len(nested_entries) > MAX_NESTED:
                    result.warnings.append(f"Inspected first {MAX_NESTED} of {len(nested_entries)} nested JARs.")
                for item in nested_entries[:MAX_NESTED]:
                    if item.file_size > 32 * 1024 * 1024:
                        result.warnings.append(f"Skipped oversized nested JAR: {item.filename}")
                        continue
                    try:
                        payload = zf.read(item)
                        with zipfile.ZipFile(io.BytesIO(payload)) as inner:
                            inner_entries = validate_zip_entries(inner, budget)
                            for ie in inner_entries:
                                im = PROP_PATH.fullmatch(ie.filename)
                                if not im or ie.file_size > 16_384:
                                    continue
                                ig, ia = im.groups()
                                iraw = inner.read(ie).decode("latin1")
                                ikv = dict(
                                    line.split("=", 1) for line in iraw.splitlines() if "=" in line and not line.startswith("#")
                                )
                                iv = ikv.get("version", "").strip()
                                if ikv.get("groupId", "").strip() == ig and ikv.get("artifactId", "").strip() == ia and exact_version(iv):
                                    result.nested_jars.append(
                                        {
                                            "path": item.filename,
                                            "group": ig,
                                            "artifact": ia,
                                            "version": iv,
                                            "gav": f"{ig}:{ia}:{iv}",
                                            "sha256": hashlib.sha256(payload).hexdigest(),
                                        }
                                    )
                    except (zipfile.BadZipFile, ValueError, RuntimeError) as err:
                        result.warnings.append(f"Nested JAR {item.filename}: {err}")

    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as err:
        raise ValueError(f"Invalid JAR structure: {err}") from err

    # --- Tier A Resolution: Intrinsic JAR signals ---
    # Collect top-level class package prefixes to prevent A1 from misclaiming a lone leftover
    # inner pom.properties as the outer fat JAR identity.
    class_pkgs: list[str] = []
    try:
        with zipfile.ZipFile(jar_path) as zf_cls:
            for nm in zf_cls.namelist():
                if nm.endswith(".class") and "/" in nm:
                    class_pkgs.append(nm.rsplit("/", 1)[0].lower())
    except Exception:
        pass

    # A1. Single unambiguous pom.properties (guarded against leftover inner pom in foreign fat JAR)
    if len(props) == 1:
        gav = next(iter(props))
        g, a, v = gav.split(":")
        toks = set(re.split(r"[.\-_]", f"{g}.{a}".lower())) - {"", "org", "com", "net", "io", "java"}
        foreign_fat_jar = False
        # Pure structural namespace check: if packaged classes exist and ZERO share any identifier
        # segment with the lone pom.properties (and the POM is not a shade build), refuse promotion.
        if class_pkgs and toks and not result.is_shaded_build:
            matching_pkgs = sum(1 for p in class_pkgs if any(t in p.split("/") for t in toks))
            if matching_pkgs == 0:
                foreign_fat_jar = True
                result.warnings.append(
                    f"Single pom.properties ({gav}) has 0 class package overlap across {len(class_pkgs)} classes; "
                    "not promoted to outer distribution GAV."
                )
        if not foreign_fat_jar:
            result.gav, result.group, result.artifact, result.version = gav, g, a, v
            result.confidence = "high"
            result.tier = "intrinsic"
            result.reason = "single pom.properties in JAR"
            result.signals.append({"kind": "pom.properties", "detail": props[gav]["path"]})
            return result

    # A2. Multiple pom.properties -> deterministic conjunctive Evidence Hierarchy (zero arbitrary point weights)
    if len(props) > 1:
        manifest_titles = {t for t in (impl_title, spec_title, bundle_sym, deps_header) if t}
        norm_titles = {_normalize_title(t) for t in manifest_titles if _normalize_title(t)}
        ver_claim = impl_ver or bundle_ver

        def _title_matches(g: str, a: str, pinfo: dict[str, Any]) -> list[str]:
            hits: list[str] = []
            if {a, f"{g}.{a}", f"{g}:{a}"} & manifest_titles:
                hits.append("artifact matches MANIFEST title/bundle")
            pom_name = pinfo.get("name", "")
            if pom_name and _normalize_title(pom_name) in norm_titles:
                hits.append(f"pom.xml <name> '{pom_name}' matches MANIFEST title")
            return hits

        def _accept_a2(gav: str, detail: str) -> OuterIdentity:
            g, a, v = gav.split(":")
            result.gav, result.group, result.artifact, result.version = gav, g, a, v
            result.confidence = "high"
            result.tier = "intrinsic"
            result.reason = "pom.properties disambiguated by deterministic MANIFEST/pom.xml agreement"
            result.signals.append({"kind": "pom+manifest", "detail": detail})
            return result

        # Rule A2.1: Unique candidate agreeing on BOTH version AND title/bundle/pom-name (strongest conjunctive proof)
        if ver_claim and manifest_titles:
            a21 = []
            for gav, meta in props.items():
                g, a, v = meta["group"], meta["artifact"], meta["version"]
                if v != ver_claim:
                    continue
                t_reasons = _title_matches(g, a, poms.get(f"{g}:{a}", {}))
                if t_reasons:
                    a21.append((gav, f"version={v}; " + "; ".join(t_reasons)))
            if len(a21) == 1:
                return _accept_a2(*a21[0])

        # Rule A2.2: Unique candidate whose embedded pom.xml declares maven-shade-plugin (and matches version if claimed)
        a22 = []
        for gav, meta in props.items():
            g, a, v = meta["group"], meta["artifact"], meta["version"]
            if poms.get(f"{g}:{a}", {}).get("is_shaded") and (not ver_claim or v == ver_claim):
                a22.append((gav, f"pom.xml declares maven-shade-plugin (version={v})"))
        if len(a22) == 1:
            return _accept_a2(*a22[0])

        # Rule A2.3: Unique candidate agreeing on exact title/pom-name (when version absent from MANIFEST)
        if manifest_titles:
            a23 = []
            for gav, meta in props.items():
                g, a, _v = meta["group"], meta["artifact"], meta["version"]
                t_reasons = _title_matches(g, a, poms.get(f"{g}:{a}", {}))
                if t_reasons and (not impl_vendor_id or impl_vendor_id == g):
                    a23.append((gav, "; ".join(t_reasons)))
            if len(a23) == 1:
                return _accept_a2(*a23[0])

    # A3/A4 (Record-only manifest heuristics):
    # Do NOT fabricate unverified Maven PURLs from Implementation-Title slugs or Automatic-Module-Name
    # splits (which mis-map real JARs such as commons-collections -> org.apache:commons-collections).
    # Record them strictly as non-binding manifest claims for human review / checksum verification.
    ver_claim = impl_ver or bundle_ver
    if impl_vendor_id and valid_part(impl_vendor_id) and exact_version(ver_claim):
        title_source = impl_title or spec_title or deps_header
        if title_source:
            cand_a = title_source if (ARTIFACT_TOKEN.fullmatch(title_source) and valid_part(title_source)) else _slugify_title(title_source)
            if valid_part(cand_a) and len(cand_a) >= 3:
                result.manifest_claims["Heuristic-GAV"] = f"{impl_vendor_id}:{cand_a}:{ver_claim}"
                result.signals.append(
                    {"kind": "manifest-hint", "detail": f"unverified hint {impl_vendor_id}:{cand_a}:{ver_claim}"}
                )
    elif exact_version(ver_claim):
        mod = auto_mod or bundle_sym
        if mod and "." in mod:
            result.manifest_claims["Module-Hint"] = f"{mod}@{ver_claim}"
            result.signals.append({"kind": "module-hint", "detail": f"unverified hint {mod}@{ver_claim}"})

    # --- Tier B Resolution: Local checksum index or Maven Central SHA-1 lookup (optional, explicitly tagged) ---
    if local_sha_index:
        hit = local_sha_index.get(result.digests["sha256"]) or local_sha_index.get(result.digests["sha1"])
        if hit and hit.count(":") == 2:
            g, a, v = hit.split(":")
            result.gav, result.group, result.artifact, result.version = hit, g, a, v
            result.confidence = "high"
            result.tier = "checksum"
            result.reason = "exact SHA match in local reference index"
            result.signals.append({"kind": "local-checksum", "detail": result.digests["sha256"][:16]})
            return result

    if allow_checksum_lookup and result.confidence != "high":
        central_hit = _lookup_maven_central_sha1(result.digests["sha1"])
        if central_hit:
            g, a, v = central_hit.split(":")
            result.gav, result.group, result.artifact, result.version = central_hit, g, a, v
            result.confidence = "high"
            result.tier = "checksum"
            result.reason = "exact SHA-1 match on Maven Central"
            result.signals.append({"kind": "maven-central-sha1", "detail": result.digests["sha1"]})
            return result

    return result
