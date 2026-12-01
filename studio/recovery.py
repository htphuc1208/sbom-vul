"""Static Maven/JAR evidence and pluggable fingerprint adapters."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import tempfile
import urllib.error
import urllib.request
import uuid
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from typing import Protocol

from .domain import exact_version, issue, parse_purl, purl_for, valid_part

MAVEN = "https://repo.maven.apache.org/maven2/"
MAX_EXPANDED = 500 * 1024 * 1024
MAX_NESTED = 24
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


def inspect_jar(path: Path, name: str) -> tuple[list[dict], list[dict]]:
    budget = [MAX_EXPANDED]
    warnings = []
    try:
        with zipfile.ZipFile(path) as archive:
            entries = validate_archive(archive, budget)
            result = jar_metadata(archive, entries, name, digest(path))
            nested = [e for e in entries if e.filename.lower().endswith(".jar")]
            if len(nested) > MAX_NESTED:
                warnings.append(issue("JAR_SCOPE", f"Đọc metadata của {MAX_NESTED} trong {len(nested)} JAR lồng."))
            for item in nested[:MAX_NESTED]:
                if item.file_size > 32 * 1024 * 1024:
                    warnings.append(issue("NESTED_SKIPPED", f"JAR lồng vượt giới hạn: {item.filename}"))
                    continue
                try:
                    payload = archive.read(item)
                    with zipfile.ZipFile(io.BytesIO(payload)) as inner:
                        inner_entries = validate_archive(inner, budget)
                        result.extend(jar_metadata(inner, inner_entries, item.filename, hashlib.sha256(payload).hexdigest()))
                except (zipfile.BadZipFile, ValueError, RuntimeError) as err:
                    warnings.append(issue("NESTED_SKIPPED", f"{item.filename}: {err}"))
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as err:
        raise ValueError("Không đọc được cấu trúc JAR.") from err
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


class DockerFingerprint:
    def __init__(self, runtime: Path, profile: str):
        self.runtime = runtime
        self.profile = profile

    def recover(self, artifact: Path, reference: dict) -> list[dict]:
        tools = self.runtime / "java"
        lock = json.loads((tools / "runtime.json").read_text())
        result = []
        sha = digest(artifact)
        for item in reference["references"]:
            if item["jar_sha256"] == sha:
                result.append(candidate(item["group"], item["name"], item["version"], "high", [
                    evidence("SHA-256 tham chiếu", sha, item["url"]),
                ]))
        if result:
            return result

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
            observed, failed = fingerprint_rows(output)

        for item in reference["references"]:
            reference_keys = set(item["hashes"])
            overlap = reference_keys.intersection(observed)
            if len(overlap) < 3 or len(overlap) / len(reference_keys) < 0.10:
                continue
            classes = sorted({name for key in overlap for name in observed[key]})
            match = candidate(item["group"], item["name"], item["version"], "medium", [
                evidence("Bytecode", f"{len(overlap)}/{len(reference_keys)} fingerprint khớp · {failed} mục không xử lý được.",
                         "Kho tham chiếu " + reference["id"]),
                evidence("Class khớp", ", ".join(classes[:30]), self.profile),
            ])
            match["matched"] = len(overlap)
            match["overlap"] = sorted(overlap)
            result.append(match)
        return result


def reference_manifest(runtime: Path, profile: str) -> Path:
    return runtime / "references" / (profile + ".json")


def engine_available(runtime: Path, profile: str) -> bool:
    return (runtime / "java" / "runtime.json").is_file() and reference_manifest(runtime, profile).is_file()


def registry_check(key: tuple[str, str, str]) -> tuple[str, str]:
    group, name, version = key
    prefix = MAVEN + group.replace(".", "/") + "/" + name + "/"
    url = prefix + f"{version}/{name}-{version}.pom" if version else prefix + "maven-metadata.xml"
    try:
        request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "SBOM-Studio/0.1"})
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
                **match, "confidence": "high" if "high" in (old["confidence"], match["confidence"]) else "medium",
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
            "previous": item["version"] if item else None, "reason": reason,
            "candidates": choices, "default": standard,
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
        fingerprints = {tuple(c["overlap"]) for c in choices if c.get("overlap")}
        if fingerprints and any(
            any(tuple(c.get("overlap", [])) in fingerprints for c in other_choices)
            for other, other_choices in new.items() if other != key
        ):
            for c in choices:
                c["evidence"].append(evidence("Giới hạn", "Một định danh khác có cùng fingerprint trong kho tham chiếu."))
            put(None, choices, reason="Định danh cần phân giải")
            proposals[-1]["default"] = None
        else:
            put(None, choices, reason="Inventory từ JAR" if artifact_only else "Component có bằng chứng trong JAR")
    return proposals
