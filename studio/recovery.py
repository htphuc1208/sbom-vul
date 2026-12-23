"""Static Maven/JAR evidence, Origin-Aware matching, and method VEX."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import urllib.error
import urllib.request
import uuid
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Protocol

from sbom_recovery.bytecode import analyze_jar, parse_classfile
from sbom_recovery.matcher import ReferenceEntry, ReferenceIndex
from sbom_recovery.method_evidence import BytecodeMethodEvidenceProvider, VexEvidence
from sbom_recovery.ondemand import OnDemandMethodVerifier, advisory_affects_version, evaluate_with_installed_proof
from sbom_recovery.outer_identity import OuterIdentity, inspect_outer_identity
from sbom_recovery.reachability import analyze_reachability

from .assessment import advisory_row
from .domain import DEPENDENCIES_KIND, exact_version, issue, parse_purl, purl_for, valid_part

MAVEN = "https://repo.maven.apache.org/maven2/"
MAX_EXPANDED = 500 * 1024 * 1024
MAX_NESTED = 24
MAX_OTHER_CHECKS = 100  # code comparisons per JAR for CVEs that do not cover the guessed versions; the rest is listed unchecked
PROP_PATH = re.compile(r"META-INF/maven/([^/]+)/([^/]+)/pom\.properties\Z")


def digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def candidate(group: str, name: str, version: str, confidence: str, evidence: list) -> dict:
    return {
        "group": group, "name": name, "version": version,
        "purl": purl_for(group, name, version), "key": f"{group}:{name}",
        "confidence": confidence, "evidence": evidence,
    }


def evidence(kind: str, detail: str, source: str = "") -> dict:
    return {"kind": kind, "detail": detail, "source": source}


def validate_archive(archive: zipfile.ZipFile, budget: list[int]) -> tuple[zipfile.ZipInfo, ...]:
    entries = tuple(archive.infolist())
    if len(entries) > 50_000:
        raise ValueError("JAR có quá nhiều mục.")
    total = sum(entry.file_size for entry in entries)
    budget[0] -= total
    if budget[0] < 0:
        raise ValueError("JAR vượt giới hạn kích thước giải nén.")
    names = set()
    for entry in entries:
        name = PurePosixPath(entry.filename)
        if name.is_absolute() or ".." in name.parts or "\\" in entry.filename or entry.filename in names:
            raise ValueError("JAR chứa đường dẫn không hợp lệ hoặc bị trùng.")
        names.add(entry.filename)
    return entries


def jar_metadata(archive: zipfile.ZipFile, entries: tuple, name: str, sha: str) -> list[dict]:
    coordinates = []
    for entry in entries:
        match = PROP_PATH.fullmatch(entry.filename)
        if not match or entry.file_size > 16_384:
            continue
        raw = archive.read(entry).decode("latin1")
        fields = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line and not line.startswith("#"))
        group, artifact = match.groups()
        version = fields.get("version")
        if not valid_part(group) or not valid_part(artifact) or not exact_version(version):
            continue
        if fields.get("groupId") != group or fields.get("artifactId") != artifact:
            continue
        coordinates.append(candidate(group, artifact, version, "medium", [
            evidence("Maven metadata", "pom.properties nhất quán với đường dẫn trong archive.", name + " · " + entry.filename),
            evidence("SHA-256", sha, name),
        ]))
    return coordinates


def inspect_jar_full(
    path: Path, name: str, *, allow_checksum_lookup: bool = False
) -> tuple[list[dict], list[dict], OuterIdentity]:
    """Inspect JAR for outer distribution identity, embedded pom.properties, META-INF/DEPENDENCIES, and nested JARs."""
    outer = inspect_outer_identity(path, allow_checksum_lookup=allow_checksum_lookup, inspect_nested=True)
    warnings = [issue("JAR_SCOPE", w) for w in outer.warnings]
    result: list[dict] = []
    sha = outer.digests.get("sha256", "")

    for gav in outer.pom_properties:
        g, a, v = gav.split(":")
        result.append(candidate(g, a, v, "medium", [
            evidence("Maven metadata", "pom.properties nhất quán với đường dẫn trong archive.", name),
            evidence("SHA-256", sha, name),
        ]))

    for nested in outer.nested_jars:
        result.append(candidate(nested["group"], nested["artifact"], nested["version"], "medium", [
            evidence("Nested JAR metadata", f"pom.properties trong {nested['path']}.", nested["path"]),
            evidence("SHA-256", nested["sha256"], nested["path"]),
        ]))

    return result, warnings, outer


def inspect_jar(path: Path, name: str) -> tuple[list[dict], list[dict]]:
    """Backward-compatible wrapper returning (candidates, warnings)."""
    result, warnings, _ = inspect_jar_full(path, name)
    return result, warnings


class RecoveryEngine(Protocol):
    def recover(self, artifact: Path, reference: dict) -> list[dict]: ...


def fingerprint_rows(path: Path) -> tuple[dict[str, set[str]], int]:
    rows = defaultdict(set)
    failures = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) != 4 or not parts[3].lstrip("-").isdigit():
            failures += 1
            continue
        rows[parts[3]].add(parts[0])
    return dict(rows), failures


class PurePythonNormFingerprint:
    """Zero-Docker, zero-JDK normalized bytecode recovery engine using SQLite watchlist DB."""

    def __init__(self, runtime: Path):
        self.runtime = runtime
        self.profile = "norm"
        self.last_observed_hashes: set[int] = set()
        self.last_obfuscated: bool = False
        self.last_profile: Any = None
        self.last_recovered: list[Any] = []

    def recover(self, artifact: Path, db_path: Path) -> list[dict]:
        prof = analyze_jar(artifact, inspect_nested=True, collect_calls=True, keep_classes=True)
        self.last_observed_hashes = prof.norm_hashes
        self.last_obfuscated = prof.obfuscated
        self.last_profile = prof

        q_hashes = prof.informative_hashes or prof.norm_hashes
        try:
            with ReferenceIndex.open_sqlite(db_path) as sidx:
                recovered = sidx.match_origin_aware(q_hashes, query_hash_to_names=prof.hash_to_names)
        except ValueError:
            index = ReferenceIndex.load_sqlite(db_path)
            recovered = index.match_origin_aware(q_hashes, query_hash_to_names=prof.hash_to_names)
        self.last_recovered = list(recovered)
        result: list[dict] = []
        for comp in recovered:
            for ver in comp.candidate_versions:
                conf = "high" if comp.certain_in_db else "medium"
                reloc = f" · reloc={comp.relocation_rule}" if comp.relocation_rule else ""
                ev_list = [
                    evidence(
                        "Bytecode (Pure-Python Norm + Origin-Aware)",
                        f"{comp.matched_classes}/{comp.reference_classes} class gốc khớp "
                        f"(C_origin {comp.containment:.2f}, affinity {comp.affinity:.2f}, "
                        f"{len(comp.candidate_versions)} ứng viên{reloc}) · {prof.parse_errors} lỗi đọc.",
                        "Watchlist SQLite " + db_path.name,
                    ),
                ]
                if comp.matched_class_names:
                    ev_list.append(evidence("Class khớp", ", ".join(comp.matched_class_names[:25]), "norm"))
                match = candidate(comp.group, comp.artifact, ver, conf, ev_list)
                match["matched"] = comp.matched_classes
                match["reference_classes"] = comp.reference_classes
                match["containment"] = comp.containment
                match["affinity"] = comp.affinity
                match["confidence_score"] = comp.confidence_score
                match["certain_in_db"] = comp.certain_in_db
                match["version_bounds"] = comp.version_bounds
                result.append(match)
        return result


class DockerFingerprint:
    """Runs HashDump or JNormDump in Docker and matches with Origin-Aware v5."""

    def __init__(self, runtime: Path, profile: str):
        self.runtime = runtime
        self.profile = profile
        self.last_observed_hashes: set[int] = set()

    def recover(self, artifact: Path, reference: dict) -> list[dict]:
        tools = self.runtime / "java"
        lock = json.loads((tools / "runtime.json").read_text())
        result = []
        sha = digest(artifact)
        # Note: Do NOT return early on SHA-256 match, because a wrapper JAR in the reference DB
        # still embeds hidden upstream components that must be recovered via bytecode matching!
        for item in reference["references"]:
            if item.get("jar_sha256") and item["jar_sha256"] == sha:
                result.append(candidate(item["group"], item["name"], item["version"], "high", [
                    evidence("SHA-256 tham chiếu", sha, item.get("url", "")),
                ]))

        with tempfile.TemporaryDirectory(prefix="studio-fingerprint-") as outdir:
            name = "sbom-studio-" + uuid.uuid4().hex[:14]
            common = [
                "docker", "run", "--rm", "--name", name, "--network", "none", "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--cpus", "0.75",
                "--pids-limit", "96", "--memory", "768m", "--user", f"{os.getuid()}:{os.getgid()}",
                "--tmpfs", "/tmp:rw,mode=1777,size=64m", "-v", f"{artifact}:/input/source.jar:ro",
                "-v", f"{outdir}:/output:rw", "-v", f"{tools}:/tools:ro", "--entrypoint", "java", lock["image"],
                "-Xmx480m", "-XX:+ExitOnOutOfMemoryError",
            ]
            if self.profile == "raw":
                args = ["-cp", "/unshade/unshade-cli/target/unshade-cli-1.0-SNAPSHOT.jar:/tools", "HashDump"]
            else:
                args = [
                    "-Djdk.attach.allowAttachSelf=true", "-XX:+EnableDynamicAgentLoading",
                    "-Dlogback.configurationFile=/dev/null", "-cp",
                    "/tools/jnorm-core.jar:/tools/jnorm-unqualifier.jar:/tools", "JNormDump",
                ]
            try:
                completed = subprocess.run(
                    [*common, *args, "/output", "/input/source.jar"], check=False,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=150,
                )
            except subprocess.TimeoutExpired as err:
                subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=20, check=False)
                raise ValueError("Bộ fingerprint vượt giới hạn thời gian.") from err
            output = Path(outdir) / "source.jar.tsv"
            if completed.returncode or not output.is_file():
                raise ValueError("Bộ fingerprint không xử lý được JAR.")
            observed_str, failed = fingerprint_rows(output)

        observed_int = {int(k) for k in observed_str}
        hash_to_names = {int(k): v for k, v in observed_str.items()}
        self.last_observed_hashes = observed_int

        entries = []
        for item in reference["references"]:
            unq = {int(h) for h in item["hashes"]}
            hp = {int(k): v for k, v in (item.get("hash_pkg") or {}).items()}
            entries.append(
                ReferenceEntry(
                    group=item["group"],
                    artifact=item["name"],
                    version=item["version"],
                    unqualified_hashes=unq,
                    hash_to_pkg=hp,
                    jar_sha256=item.get("jar_sha256", ""),
                    url=item.get("url", ""),
                )
            )
        index = ReferenceIndex(entries)
        recovered = index.match_origin_aware(observed_int, query_hash_to_names=hash_to_names)

        for comp in recovered:
            for ver in comp.candidate_versions:
                conf = "high" if comp.certain_in_db else "medium"
                ev_list = [
                    evidence(
                        f"Bytecode ({self.profile} + Origin-Aware)",
                        f"{comp.matched_classes}/{comp.reference_classes} class khớp "
                        f"(containment {comp.containment:.2f}, affinity {comp.affinity:.2f}, "
                        f"{len(comp.candidate_versions)} ứng viên) · {failed} lỗi đọc.",
                        "Kho tham chiếu " + reference["id"],
                    ),
                ]
                if comp.matched_class_names:
                    ev_list.append(evidence("Class khớp", ", ".join(comp.matched_class_names[:25]), self.profile))
                match = candidate(comp.group, comp.artifact, ver, conf, ev_list)
                match["matched"] = comp.matched_classes
                match["reference_classes"] = comp.reference_classes
                match["containment"] = comp.containment
                match["affinity"] = comp.affinity
                match["confidence_score"] = comp.confidence_score
                match["certain_in_db"] = comp.certain_in_db
                match["version_bounds"] = comp.version_bounds
                result.append(match)
        return result


def lookup_guessed(
    runtime: Path, osv_zip: Path, guesses: dict[str, tuple[list[str], list[str], bool]], reported: dict[str, set[str]],
    *, online: bool = False,
) -> dict[str, dict[str, Any]]:
    """The other vulnerabilities of libraries whose version is only a guess, by the rules of `scan-image`.

    A scanner only reports what covers the guessed version, so it says nothing about a real version that is not in
    the reference database. `guesses` maps a library to (versions in use, bounds, chosen by a reviewer) and `reported`
    to the advisories already known for those versions. Only identical code speaks against a reviewer's choice.
    """
    verifier = OnDemandMethodVerifier(cache_dir=runtime / "ondemand-cache", osv_zip=osv_zip, online=online)
    out: dict[str, dict[str, Any]] = {}
    ranked = []
    for ga, (versions, bounds, reviewed) in sorted(guesses.items()):
        found, likely = verifier.advisories_to_check(ga, versions, (bounds[0], bounds[1]))
        out[ga] = {"likely": [] if reviewed else likely, "rows": []}
        for cve, adv, found_by in found:
            if {cve, adv.get("id"), *(adv.get("aliases") or [])} & reported.get(ga, set()):
                continue
            affected = [v for v in likely if advisory_affects_version(adv, ga, v)]
            in_use = [v for v in versions if v in affected]
            row = {
                "cve": cve, "found_by": "library" if reviewed and found_by == "neighbours" else found_by,
                "installed_version": [*in_use, *reversed(affected), *versions][0],
                "advisory": {**advisory_row(adv, ga, cve), "affected": affected},
            }
            out[ga]["rows"].append(row)
            ranked.append(row)
    ranked.sort(key=lambda row: ("version", "neighbours", "library").index(row["found_by"]))
    for position, row in enumerate(ranked):
        row["compare"] = position < MAX_OTHER_CHECKS
    return out


def evaluate_method_vex(
    runtime: Path,
    artifact: Path,
    retrieved_gas: set[str],
    *,
    declared_affected_gas: set[str] | None = None,
    declared_cves_by_ga: dict[str, set[str]] | None = None,
    class_hashes: set[int] | None = None,
    norm_class_hashes: set[int] | None = None,
    jar_obfuscated: bool | None = None,
    outer: OuterIdentity | None = None,
    bytecode_profile: Any | None = None,
    allow_online_ondemand: bool = False,
    report: Callable[[int, int], None] | None = None,
    versions_by_ga: dict[str, set[str]] | None = None,
    guessed: dict[str, dict[str, Any]] | None = None,
    osv_zip: Path | None = None,
) -> list[dict[str, Any]]:
    """Run pluggable method-level bytecode VEX + static reachability (plus optional on-demand OSV resolution).

    `guessed` comes from `lookup_guessed`; its verdicts also carry `found_by` and `advisory`.
    """
    forms_path = method_forms_path(runtime)
    provider = BytecodeMethodEvidenceProvider.from_json(forms_path) if forms_path.is_file() else BytecodeMethodEvidenceProvider({})
    out: list[dict[str, Any]] = []
    aff_gas = declared_affected_gas or set()
    installed = {ga: sorted(versions) for ga, versions in (versions_by_ga or {}).items()}
    others = {(ga, row["cve"]): row for ga, found in (guessed or {}).items() for row in found["rows"]}
    seen_ga_cve: set[tuple[str, str]] = set()

    # Reuse or lazily compute call-graph profile once for reachability across all CVEs
    prof = bytecode_profile
    if prof is None and (retrieved_gas & set(provider.forms_by_ga.keys()) or declared_cves_by_ga or others):
        try:
            prof = analyze_jar(artifact, inspect_nested=True, collect_calls=True, keep_classes=True)
        except Exception:
            prof = None
    eff_obf = jar_obfuscated if jar_obfuscated is not None else (prof.obfuscated if prof is not None else None)

    total = sum(len(provider.forms_by_ga.get(ga, ())) for ga in retrieved_gas) + sum(map(len, (declared_cves_by_ga or {}).values())) + len(others)
    done = 0

    def tick() -> None:
        nonlocal done
        done += 1
        if report:
            report(min(done, total), total)

    for ga in sorted(retrieved_gas):
        if ga not in provider.forms_by_ga:
            continue
        for form in provider.forms_by_ga[ga]:
            tick()
            if (ga, form.cve) in others:
                continue  # needs the stricter rules for a guessed version, below
            ev = evaluate_with_installed_proof(
                provider,
                artifact,
                form,
                cache_dir=runtime / "ondemand-cache",
                online=allow_online_ondemand,
                declared_affected=(ga in aff_gas),
                class_hashes=class_hashes,
                norm_class_hashes=norm_class_hashes or (prof.norm_hashes if prof else None),
                jar_obfuscated=eff_obf,
                installed_versions=installed.get(ga),
            )
            if prof is not None:
                rr = analyze_reachability(artifact, form.touched_methods, outer=outer, profile=prof)
                ev.reachability = rr.status
                ev.call_chain = rr.call_chain
            seen_ga_cve.add((ga, ev.cve))
            d = ev.to_dict()
            d["profile_source"] = "curated"
            out.append(d)

    # On-demand fallback for CVEs outside the curated seed forms: those reported for the versions in use, then the
    # other ones of libraries whose version is only a guess.
    pending = [(ga, cve, None) for ga, cves in sorted((declared_cves_by_ga or {}).items()) for cve in sorted(cves)]
    pending += [(ga, cve, row) for (ga, cve), row in others.items()]
    if pending:
        osv_zip = osv_zip or runtime / "osv" / "osv-scalibr" / "Maven" / "all.zip"
        od_verifier = OnDemandMethodVerifier(
            cache_dir=runtime / "ondemand-cache",
            osv_zip=osv_zip if osv_zip.is_file() else None,
            seed_forms_path=forms_path if forms_path.is_file() else None,
            online=allow_online_ondemand,
        )
        curated = {(ga, form.cve) for ga, forms in provider.forms_by_ga.items() for form in forms}
        for ga, cve, row in pending:
            tick()
            if (ga, cve) in seen_ga_cve:
                continue
            if row and not row["compare"] and (ga, cve) not in curated:
                ev = VexEvidence(cve=cve, osv_id=row["advisory"]["osv_id"], ga=ga, state="in_triage",
                                 detail=f"not compared: over the limit of {MAX_OTHER_CHECKS} for this JAR")
                resolution = {"status": "not_compared"}
            else:
                ev, res = od_verifier.verify_finding(
                    artifact,
                    ga,
                    cve,
                    declared_affected=True,
                    jar_obfuscated=eff_obf,
                    installed_version=row["installed_version"] if row else installed[ga][0] if len(installed.get(ga, ())) == 1 else "",
                    candidate_versions=installed.get(ga),
                    likely_versions=guessed[ga]["likely"] if row else None,
                    found_by=row["found_by"] if row else "version",
                )
                unlikely = row is not None and row["found_by"] == "library" and ev.state != "affected"  # its reachability is not shown
                if res.form is not None and prof is not None and not unlikely:
                    rr = analyze_reachability(artifact, res.form.touched_methods, outer=outer, profile=prof)
                    ev.reachability = rr.status
                    ev.call_chain = rr.call_chain
                resolution = res.to_dict()
            seen_ga_cve.add((ga, ev.cve))
            d = ev.to_dict()
            d["profile_source"] = "on-demand"
            d["resolution"] = resolution
            if row:
                d["found_by"], d["advisory"] = row["found_by"], row["advisory"]
                if row["found_by"] != "version":
                    d["detail"] += f" [the advisory does not cover {', '.join(installed.get(ga, [])[:3])}, but that version is only the closest match]"
            out.append(d)
    return out


def reference_manifest(runtime: Path, profile: str) -> Path:
    if profile == "norm":
        prod = runtime / "references" / "norm_watchlist_prod.db"
        if prod.is_file():
            return prod
        return runtime / "references" / "norm_watchlist.db"
    return runtime / "references" / (profile + ".json")


def method_forms_path(runtime: Path) -> Path:
    return runtime / "references" / "method_forms.json"


def reference_info(runtime: Path, profile: str, *, path: Path | None = None) -> dict[str, Any]:
    path = path or reference_manifest(runtime, profile)
    if not path.is_file():
        return {"available": False, "id": None, "count": 0}
    if profile == "norm":
        try:
            conn = sqlite3.connect(path)
            try:
                cnt = conn.execute("SELECT COUNT(*) FROM refs").fetchone()[0]
                return {"available": True, "id": "norm-watchlist-sqlite", "file": path.name, "count": int(cnt)}
            finally:
                conn.close()
        except sqlite3.Error:
            return {"available": False, "id": None, "count": 0}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {"available": True, "id": data.get("id"), "file": path.name, "count": len(data.get("references", []))}
    except (OSError, ValueError):
        return {"available": False, "id": None, "count": 0}


def method_forms_count(runtime: Path) -> int:
    path = method_forms_path(runtime)
    if not path.is_file():
        return 0
    try:
        return int(json.loads(path.read_text(encoding="utf-8")).get("count", 0))
    except (OSError, ValueError):
        return 0


def engine_available(runtime: Path, profile: str) -> bool:
    if profile == "norm":
        return reference_manifest(runtime, "norm").is_file()
    return (runtime / "java" / "runtime.json").is_file() and reference_manifest(runtime, profile).is_file()


def registry_check(key: tuple[str, str, str]) -> tuple[str, str]:
    group, name, version = key
    prefix = MAVEN + group.replace(".", "/") + "/" + name + "/"
    url = prefix + f"{version}/{name}-{version}.pom" if version else prefix + "maven-metadata.xml"
    try:
        request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "SBOM-Studio/0.2"})
        with urllib.request.urlopen(request, timeout=4) as response:
            if response.geturl() != url:
                return "unavailable", url
            return "found", url
    except urllib.error.HTTPError as err:
        return ("absent" if err.code == 404 else "unavailable"), url
    except (OSError, ValueError):
        return "unavailable", url


def probe_registry(items: list) -> dict:
    keys = list(dict.fromkeys(
        (c["group"], c["artifact"], c["scan_version"] or (c["version"] if exact_version(c["version"]) else ""))
        for c in items
        if valid_part(c["group"]) and valid_part(c["artifact"])
        and (not c["purl"] or (c["key"] and "repository_url=" not in c["purl"]))
    ))[:64]
    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(zip(keys, pool.map(registry_check, keys)))


def annotate_version_checks(proposals: list[dict], outer: OuterIdentity | None) -> None:
    """Record whether a candidate version has independent support in the analyzed JAR."""
    declared = defaultdict(set)
    if outer:
        coordinates = [*outer.pom_properties, *outer.dependencies_coords]
        coordinates.extend(f"{jar['group']}:{jar['artifact']}:{jar['version']}" for jar in outer.nested_jars)
        if outer.confidence == "high" and outer.tier in {"intrinsic", "checksum"} and outer.gav:
            coordinates.append(outer.gav)
        for gav in coordinates:
            ga, _, version = gav.rpartition(":")
            declared[ga].add(version)

    for proposal in proposals:
        for choice in proposal["candidates"]:
            versions = declared.get(choice["key"], set())
            version = choice["version"]
            kinds = {item["kind"] for item in choice["evidence"]}
            if versions - {version}:
                detail = "JAR khai báo version cho thành phần này: " + ", ".join(sorted(versions)) + "."
                choice["version_check"] = {"status": "conflict", "detail": detail}
            elif "SHA-256 tham chiếu" in kinds or (
                outer and outer.tier == "checksum" and outer.confidence == "high"
                and outer.gav == f'{choice["key"]}:{version}'
            ):
                choice["version_check"] = {"status": "confirmed", "detail": "Checksum toàn JAR khớp bản tham chiếu."}
            elif version in versions:
                choice["version_check"] = {"status": "confirmed", "detail": "Version khớp metadata trong JAR."}
            elif any(kind.startswith("Bytecode") for kind in kinds):
                choice["version_check"] = {"status": "unconfirmed", "detail": "Fingerprint khớp, version cần metadata hoặc checksum để xác nhận."}


def apply_declared_versions(proposals: list[dict], outer: OuterIdentity | None, *, artifact_only: bool) -> None:
    """Prefer the version the JAR itself states over a fingerprint guess.

    The matcher proves that a library is present; its version is only as good as the reference database.
    `pom.properties` inside the JAR (or a nested JAR) wins, then `META-INF/DEPENDENCIES` when it names exactly
    one version. Matcher results are kept as the other candidates, so nothing the engine found is lost.
    """
    if not outer:
        return
    stated: dict[str, dict[str, set[str]]] = {"pom.properties": defaultdict(set), DEPENDENCIES_KIND: defaultdict(set)}
    for gav in [*outer.pom_properties, *(f"{j['group']}:{j['artifact']}:{j['version']}" for j in outer.nested_jars)]:
        ga, _, version = gav.rpartition(":")
        stated["pom.properties"][ga].add(version)
    for gav in outer.dependencies_coords:
        ga, _, version = gav.rpartition(":")
        if exact_version(version):
            stated[DEPENDENCIES_KIND][ga].add(version)
    listed = bool(outer.dependencies_coords)

    for proposal in proposals:
        if proposal["pointer"] is not None:
            continue  # the uploaded SBOM already names this component; changing it needs a decision
        key = proposal["key"]
        source = next((s for s in stated if stated[s].get(key)), None)
        if source is None:
            proposal["unlisted"] = listed
            continue
        versions = stated[source][key]
        if source == DEPENDENCIES_KIND and len(versions) != 1:
            continue
        for version in sorted(versions - {c["version"] for c in proposal["candidates"]}):
            first = proposal["candidates"][0]
            choice = candidate(first["group"], first["name"], version, "medium", [
                evidence(source, f"JAR khai báo {key}:{version}; bytecode của thư viện có trong JAR.", source),
            ])
            choice["version_check"] = {"status": "confirmed", "detail": f"Version lấy từ {source} trong JAR."}
            proposal["candidates"].insert(0, choice)
        proposal["declared"] = {
            "source": source, "versions": sorted(versions), "auto": artifact_only and source == "pom.properties",
        }
        if len(versions) == 1:
            proposal["default"] = next(c for c in proposal["candidates"] if c["version"] in versions)


# Artifact-name parts that mark another packaging of the same code (bcprov-jdk18on / bcprov-ext-debug-jdk14).
_PACKAGING_TOKEN = re.compile(r"(?:debug|ext|fips|lite|jre|android|jdk\d\w*|lts\d\w*)\Z")


def library_family(key: str) -> str:
    group, _, artifact = key.partition(":")
    tokens = artifact.split("-")
    return group + ":" + "-".join([tokens[0], *(t for t in tokens[1:] if not _PACKAGING_TOKEN.match(t))])


def group_variants(proposals: list[dict]) -> None:
    """Point repackaged siblings at one representative instead of asking about each of them."""
    families = defaultdict(list)
    for proposal in proposals:
        if proposal["pointer"] is None:
            families[library_family(proposal["key"])].append(proposal)

    def strength(proposal: dict) -> tuple:
        return max((c.get("matched", 0), c.get("containment", 0.0)) for c in proposal["candidates"])

    for members in families.values():
        if len(members) < 2:
            continue
        stated = [p for p in members if p.get("declared")]
        primary = max(stated or members, key=strength)
        for proposal in members:
            if proposal is not primary and not proposal.get("declared"):
                proposal["variant_of"] = primary["id"]


def identifier_for(*values: str) -> str:
    return hashlib.sha256("\0".join(values).encode()).hexdigest()[:20]


def suggest(
    items: list, artifact_results: list, registry: dict, *, artifact_only: bool,
) -> list[dict]:
    by_key = defaultdict(dict)
    for match in artifact_results:
        versions = by_key[match["key"]]
        old = versions.get(match["version"])
        if old:
            match = {
                **old,
                **match,
                "confidence": "high" if "high" in (old["confidence"], match["confidence"]) else "medium",
                "evidence": [*old["evidence"], *match["evidence"]],
            }
        versions[match["version"]] = match

    proposals = []
    item_by_key = defaultdict(list)
    for item in items:
        key = item["key"]
        if not key and valid_part(item["group"]) and valid_part(item["artifact"]):
            key = f'{item["group"]}:{item["artifact"]}'
        if key:
            item_by_key[key].append(item)

    def put(item: dict | None, choices: list, *, reason: str) -> None:
        choices = sorted(choices, key=lambda c: (c["confidence"] != "high", -c.get("matched", 0), c["version"]))
        best = [choice for choice in choices if choice["confidence"] == "high"]
        standard = best[0] if len(best) == 1 else (choices[0] if not best and len(choices) == 1 else None)
        pid = identifier_for(item["id"] if item else choices[0]["key"], reason)
        proposals.append({
            "id": pid, "component": item["id"] if item else "studio-recovered-" + pid,
            "pointer": item["pointer"] if item else None, "name": item["name"] if item else choices[0]["name"],
            "key": item["key"] if item and item.get("key") else choices[0]["key"],
            "previous": item["version"] if item else None, "reason": reason,
            "candidates": choices, "default": standard,
            "advisory_equivalence": "UNASSESSED",
            "equivalence_classes": [],
            "disputed_advisories": [],
            "common_advisories": [],
        })

    for key, components in item_by_key.items():
        for item in components:
            purl = parse_purl(item["purl"])
            artifact_choices = list(by_key.get(key, {}).values()) if len(components) == 1 else []
            conflicting = any(c["version"] != item["scan_version"] for c in artifact_choices)
            if artifact_choices and (not item["ready"] or conflicting):
                put(item, artifact_choices, reason="Đối chiếu version với artifact")
            elif item["ready"] and not item["version"] and purl and exact_version(purl.version):
                choice = candidate(item["group"], item["artifact"], purl.version, "high", [
                    evidence("SBOM", "Version đã được khai báo trong PURL.", item["purl"]),
                ])
                choice["purl"] = item["purl"]
                put(item, [choice], reason="Điền version từ PURL")
            elif item["ready"] and purl and not purl.version:
                choice = candidate(item["group"], item["artifact"], item["scan_version"], "high", [
                    evidence("SBOM", "Version cụ thể đã được khai báo trong component.", item["purl"]),
                ])
                qualifiers = "?" + item["purl"].split("?", 1)[1] if "?" in item["purl"] else ""
                if not qualifiers and "#" in item["purl"]:
                    qualifiers = "#" + item["purl"].split("#", 1)[1]
                choice["purl"] += qualifiers
                put(item, [choice], reason="Bổ sung version cho PURL")
            elif not purl and exact_version(item["version"]):
                status, url = registry.get((item["group"], item["artifact"], item["version"]), ("unavailable", ""))
                if status == "found":
                    put(item, [candidate(item["group"], item["artifact"], item["version"], "high", [
                        evidence("Maven Central", "POM xác nhận tọa độ đã khai báo.", url),
                    ])], reason="Bổ sung PURL")
    new = {key: list(choices.values()) for key, choices in by_key.items() if key not in item_by_key}
    for key, choices in new.items():
        put(None, choices, reason="Inventory từ JAR" if artifact_only else "Component có bằng chứng trong JAR")
    return proposals


_RELOC_KEYWORDS = ("shaded", "relocat", "repackaged", "shadow", "thirdparty", "third_party", "bundled", "vendor", "internal")
_POM_XML_PATH = re.compile(r"META-INF/maven/([^/]+)/([^/]+)/pom\.xml\Z")


def _java_version_label(major: int) -> str:
    if major >= 49:
        return f"Java {major - 44} (major {major})"
    if 45 <= major <= 48:
        return f"Java 1.{major - 44} (major {major})"
    return f"major {major}"


def inspect_jar_tree(path: Path, filename: str = "", *, max_entries: int = 25_000) -> dict[str, Any]:
    """Inspect a JAR/WAR archive structure safely without extracting to disk.

    Returns a compact entry list `[path, size]` plus key metadata/relocation highlights so the UI
    can render an interactive file tree and immediately expose missing `pom.properties` or
    relocated/shaded package paths.
    """
    if not path.is_file():
        raise ValueError("Không tìm thấy tệp JAR.")
    try:
        archive = zipfile.ZipFile(path, "r")
    except zipfile.BadZipFile as err:
        raise ValueError("Tệp không phải định dạng ZIP/JAR hợp lệ.") from err

    with archive:
        entries = validate_archive(archive, [MAX_EXPANDED])
        file_entries: list[list[Any]] = []
        pom_props: list[str] = []
        pom_props_contents: dict[str, str] = {}
        pom_xmls: list[str] = []
        nested_jars: list[list[Any]] = []
        manifest_path: str | None = None
        manifest_preview = ""
        class_count = 0
        meta_inf_count = 0
        total_files = 0
        total_uncompressed = 0
        reloc_counts: dict[str, int] = defaultdict(int)
        pkg_counts: dict[str, int] = defaultdict(int)

        for entry in sorted(entries, key=lambda e: e.filename):
            name = entry.filename
            if name.endswith("/"):
                continue
            total_files += 1
            total_uncompressed += entry.file_size
            if len(file_entries) < max_entries:
                file_entries.append([name, entry.file_size])

            lower = name.lower()
            if name.startswith("META-INF/"):
                meta_inf_count += 1
            if lower == "meta-inf/manifest.mf" and manifest_path is None:
                manifest_path = name
                raw_m = archive.read(entry)[:8192]
                manifest_preview = raw_m.decode("utf-8", errors="replace").strip()
            if PROP_PATH.fullmatch(name):
                pom_props.append(name)
                if len(pom_props_contents) < 20 and entry.file_size <= 16_384:
                    pom_props_contents[name] = archive.read(entry).decode("utf-8", errors="replace").strip()
            elif _POM_XML_PATH.fullmatch(name):
                pom_xmls.append(name)
            elif lower.endswith(".jar"):
                nested_jars.append([name, entry.file_size])
            elif lower.endswith(".class"):
                class_count += 1
                parts = name.split("/")[:-1]
                if parts:
                    pkg_key = "/".join(parts[: min(4, len(parts))])
                    pkg_counts[pkg_key] += 1
                    for idx, seg in enumerate(parts):
                        seg_low = seg.lower()
                        if any(kw in seg_low for kw in _RELOC_KEYWORDS):
                            reloc_key = "/".join(parts[: min(idx + 3, len(parts))])
                            reloc_counts[reloc_key] += 1
                            break

        relocated_prefixes = [
            {"prefix": prefix, "class_count": count}
            for prefix, count in sorted(reloc_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:20]
        ]
        top_packages = [
            {"prefix": prefix, "class_count": count}
            for prefix, count in sorted(pkg_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
        ]

    return {
        "filename": filename or path.name,
        "size": path.stat().st_size,
        "summary": {
            "total_files": total_files,
            "class_count": class_count,
            "meta_inf_count": meta_inf_count,
            "nested_jar_count": len(nested_jars),
            "total_uncompressed_size": total_uncompressed,
            "pom_properties": pom_props,
            "pom_properties_contents": pom_props_contents,
            "pom_xmls": pom_xmls,
            "manifest_path": manifest_path,
            "manifest_preview": manifest_preview,
            "nested_jars": nested_jars[:200],
            "relocated_prefixes": relocated_prefixes,
            "top_packages": top_packages,
            "truncated": total_files > max_entries,
        },
        "entries": file_entries,
    }


def inspect_jar_entry(path: Path, member_path: str, *, max_bytes: int = 128 * 1024) -> dict[str, Any]:
    """Read and decode a single entry inside a JAR (text/metadata, decoded .class bytecode, or nested .jar)."""
    if not member_path or member_path.startswith("/") or "\\" in member_path or ".." in PurePosixPath(member_path).parts:
        raise ValueError("Đường dẫn tệp trong JAR không hợp lệ.")
    if not path.is_file():
        raise ValueError("Không tìm thấy tệp JAR.")
    try:
        archive = zipfile.ZipFile(path, "r")
    except zipfile.BadZipFile as err:
        raise ValueError("Tệp không phải định dạng ZIP/JAR hợp lệ.") from err

    with archive:
        try:
            info = archive.getinfo(member_path)
        except KeyError as err:
            raise KeyError("Không tìm thấy tệp trong JAR.") from err
        if info.filename.endswith("/"):
            raise ValueError("Đường dẫn là thư mục, không phải tệp.")

        lower = member_path.lower()
        if lower.endswith(".class"):
            if info.file_size > 8 * 1024 * 1024:
                raise ValueError("Tệp .class quá lớn để giải mã trực tiếp.")
            data = archive.read(info)
            try:
                ci = parse_classfile(data, collect_calls=True)
            except Exception as err:
                return {"kind": "class_error", "path": member_path, "size": info.file_size, "error": str(err)}
            methods = [
                {
                    "name": m.name,
                    "desc": m.desc,
                    "raw_hash": m.raw_hash,
                    "norm_hash": m.norm_hash,
                    "calls_count": len(m.calls),
                    "has_code": m.has_code,
                    "synthetic": m.is_synthetic,
                }
                for _, m in sorted(ci.methods.items(), key=lambda kv: (kv[0][0], kv[0][1]))
            ]
            return {
                "kind": "class",
                "path": member_path,
                "size": info.file_size,
                "class_info": {
                    "internal_name": ci.internal_name,
                    "simple_name": ci.simple_name,
                    "package": ci.package,
                    "major_version": ci.major_version,
                    "java_version": _java_version_label(ci.major_version),
                    "super_name": ci.super_name,
                    "interfaces": ci.interfaces,
                    "is_serializable": ci.is_serializable,
                    "is_interface": ci.is_interface,
                    "norm_class_hash": str(ci.norm_class_hash),
                    "fields_count": len(ci.fields),
                    "methods": methods[:200],
                    "methods_total": len(methods),
                },
            }

        if lower.endswith(".jar"):
            if info.file_size > 64 * 1024 * 1024:
                return {"kind": "binary", "path": member_path, "size": info.file_size, "hex_preview": "(Nested JAR > 64 MB)"}
            data = archive.read(info)
            try:
                with zipfile.ZipFile(io.BytesIO(data), "r") as nested:
                    n_entries = [e for e in sorted(nested.infolist(), key=lambda e: e.filename) if not e.filename.endswith("/")]
                    n_classes = sum(1 for e in n_entries if e.filename.lower().endswith(".class"))
                    n_poms = []
                    for e in n_entries:
                        if PROP_PATH.fullmatch(e.filename) and e.file_size <= 16_384:
                            n_poms.append({"path": e.filename, "content": nested.read(e).decode("utf-8", errors="replace").strip()})
                    return {
                        "kind": "nested_jar",
                        "path": member_path,
                        "size": info.file_size,
                        "inner_file_count": len(n_entries),
                        "inner_class_count": n_classes,
                        "pom_properties": n_poms[:10],
                        "entries_preview": [[e.filename, e.file_size] for e in n_entries[:200]],
                    }
            except zipfile.BadZipFile:
                return {"kind": "binary", "path": member_path, "size": info.file_size, "hex_preview": "(Nested JAR không hợp lệ)"}

        with archive.open(info, "r") as stream:
            raw = stream.read(max_bytes + 1)
        truncated = len(raw) > max_bytes
        if truncated:
            raw = raw[:max_bytes]
        if b"\x00" not in raw[:8192]:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = raw.decode("latin1")
            return {"kind": "text", "path": member_path, "size": info.file_size, "truncated": truncated, "content": text}
        hex_preview = " ".join(f"{b:02x}" for b in raw[:256])
        return {"kind": "binary", "path": member_path, "size": info.file_size, "hex_preview": hex_preview}
