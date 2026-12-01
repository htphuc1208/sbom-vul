"""Offline advisory matching and before/after assessment."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from .domain import purl_for

SEVERITY = {"critical": "Critical", "high": "High", "moderate": "Medium", "medium": "Medium", "low": "Low"}


def coordinate(item: dict) -> tuple[str, str] | None:
    return (item["key"], item["scan_version"]) if item["ready"] else None


def advisory_links(record: dict) -> list[str]:
    links = []
    for entry in record.get("references") or []:
        url = entry.get("url", "")
        try:
            parsed = urlsplit(url)
        except ValueError:
            continue
        if parsed.scheme == "https" and parsed.hostname and entry.get("type") in {"ADVISORY", "FIX"}:
            links.append(url)
    return links[:8]


def scan(binary: Path, snapshot_dir: Path, coordinates: set[tuple[str, str]]) -> dict:
    if not coordinates:
        return {}
    with tempfile.TemporaryDirectory(prefix="studio-osv-") as directory:
        staging = Path(directory) / "inventory.cdx.json"
        components = []
        for key, version in sorted(coordinates):
            group, name = key.split(":", 1)
            components.append({"type": "library", "name": name, "version": version, "purl": purl_for(group, name, version)})
        staging.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}))
        execution = subprocess.run(
            [str(binary), "scan", "source", "--offline", "--all-packages", "--format", "json", "--no-call-analysis=go", "-L", str(staging)],
            cwd=directory, capture_output=True, check=False, timeout=120,
            env={**os.environ, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(snapshot_dir)},
        )
    if execution.returncode not in (0, 1) or b"Loaded Maven local db" not in execution.stderr:
        raise ValueError("OSV-Scanner không đọc được snapshot Maven đã chọn.")
    packages = [p for group in json.loads(execution.stdout).get("results", []) for p in group.get("packages", [])]
    alias_sets = []
    for package in packages:
        for group in package.get("groups") or []:
            members = set(group.get("ids", [])) | set(group.get("aliases", []))
            if not members:
                continue
            adjacent = [known for known in alias_sets if known & members]
            for known in adjacent:
                members.update(known)
                alias_sets.remove(known)
            alias_sets.append(members)
    aliases = {}
    for group in alias_sets:
        canonical = min(group, key=lambda value: (not value.startswith("CVE-"), value))
        aliases.update({value: canonical for value in group})
    result = {}
    for package in packages:
        info = package.get("package", {})
        key = info.get("name")
        version = info.get("version")
        if info.get("ecosystem") != "Maven" or (key, version) not in coordinates:
            continue
        scores = {
            identifier: group.get("max_severity", "")
            for group in package.get("groups") or [] for identifier in group.get("ids", [])
        }
        matched = {}
        for entry in package.get("vulnerabilities") or []:
            osv_id = entry["id"]
            cid = aliases.get(osv_id, osv_id)
            score = scores.get(osv_id)
            fixes = []
            for affected in entry.get("affected") or []:
                if affected.get("package", {}).get("name") != key or affected["package"].get("ecosystem") != "Maven":
                    continue
                for setting in affected.get("ranges") or []:
                    fixes.extend(event["fixed"] for event in setting.get("events", []) if "fixed" in event)
            severity = SEVERITY.get((entry.get("database_specific") or {}).get("severity", "").lower(), "Unknown")
            if score is not None and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", str(score)):
                value = float(score)
                severity = "Critical" if value >= 9 else "High" if value >= 7 else "Medium" if value >= 4 else "Low"
            current = matched.setdefault(cid, {
                "id": cid, "osv_id": osv_id, "title": entry.get("summary", "") or cid, "severity": severity,
                "score": score, "links": [], "fixed": [],
            })
            current["links"] = list(dict.fromkeys([*current["links"], *advisory_links(entry)]))
            current["fixed"] = list(dict.fromkeys([*current["fixed"], *fixes]))
        result[key, version] = list(matched.values())
    return result


def component_index(items: list) -> dict:
    return {c["id"]: c for c in items}


def make_impact(original: list | None, proposed: list, proposals: list, decisions: dict, results: dict) -> dict:
    old_index = component_index(original or [])
    new_index = component_index(proposed)
    findings = []
    candidates = []
    totals = {"before": None if original is None else 0, "after": 0}
    severities = {"before": Counter(), "after": Counter()}
    for component_id in dict.fromkeys([*old_index, *new_index]):
        old = old_index.get(component_id)
        new = new_index.get(component_id)
        old_coordinate = coordinate(old) if old else None
        new_coordinate = coordinate(new) if new else None
        was = {a["id"]: a for a in results.get(old_coordinate, [])}
        now = {a["id"]: a for a in results.get(new_coordinate, [])}
        if original is not None:
            totals["before"] += len(was)
        totals["after"] += len(now)
        severities["before"].update(a["severity"] for a in was.values())
        severities["after"].update(a["severity"] for a in now.values())
        for advisory_id in sorted(was.keys() | now.keys()):
            if original is None:
                status = "No baseline"
            elif advisory_id in was and advisory_id in now:
                status = "Unchanged"
            elif advisory_id in now:
                status = "Newly detected" if old_coordinate is None or old_coordinate in results else "Unassessed"
            elif old_coordinate != new_coordinate and new_coordinate in results:
                status = "Potential false alert"
            else:
                status = "Unassessed"
            findings.append({
                "component": component_id, "name": (new or old)["name"], "advisory": now.get(advisory_id) or was[advisory_id],
                "before": old["scan_version"] if old else None, "after": new["scan_version"] if new else None, "status": status,
            })
        if new and new_coordinate not in results:
            findings.append({
                "component": component_id, "name": new["name"], "advisory": None, "status": "Unassessed",
                "reason": "Thiếu tọa độ Maven chính xác." if new_coordinate is None else "Chưa có kết quả từ OSV.",
            })
    for proposal in proposals:
        decision = decisions.get(proposal["id"], {})
        if len(proposal["candidates"]) < 2 or decision.get("action") in {"accept", "edit", "reject"}:
            continue
        pairs = [(entry["key"], entry["version"]) for entry in proposal["candidates"]]
        seen = {a["id"]: a for coord in pairs for a in results.get(coord, [])}
        for cid, advisory in seen.items():
            evaluated = [None if item not in results else any(a["id"] == cid for a in results[item]) for item in pairs]
            result = "Unassessed" if None in evaluated else "All candidates affected" if all(evaluated) else "Uncertain"
            candidates.append({
                "proposal": proposal["id"], "name": proposal["name"], "advisory": advisory,
                "status": result, "matrix": [
                    {"coordinate": ":".join(item), "affected": value} for item, value in zip(pairs, evaluated)
                ],
            })
    return {
        "totals": totals, "findings": findings, "candidates": candidates, "severity": severities,
        "assessed": {
            "before": sum(coordinate(c) in results for c in original) if original is not None else None,
            "after": sum(coordinate(c) in results for c in proposed),
        },
    }
