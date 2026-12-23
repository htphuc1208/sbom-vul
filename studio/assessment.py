"""Offline multi-scanner advisory matching (OSV-Scanner, Trivy, Grype), Advisory-Equivalence, and VEX impact."""

from __future__ import annotations

import collections
import json
import os
import re
import subprocess
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from sbom_recovery.scanners import GrypeAdapter, OSVScannerAdapter, TrivyAdapter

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


def advisory_row(entry: dict, key: str, identifier: str, score: str | None = None) -> dict:
    """What the interface shows about one OSV entry for library `key`."""
    fixes = [
        event["fixed"]
        for affected in entry.get("affected") or []
        if affected.get("package", {}).get("name") == key and affected["package"].get("ecosystem") == "Maven"
        for setting in affected.get("ranges") or [] for event in setting.get("events", []) if "fixed" in event
    ]
    severity = SEVERITY.get((entry.get("database_specific") or {}).get("severity", "").lower(), "Unknown")
    if score is not None and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", str(score)):
        value = float(score)
        severity = "Critical" if value >= 9 else "High" if value >= 7 else "Medium" if value >= 4 else "Low"
    return {
        "id": identifier, "osv_id": entry["id"], "title": entry.get("summary", "") or identifier, "severity": severity,
        "score": score, "links": advisory_links(entry), "fixed": list(dict.fromkeys(fixes)),
    }


def scanner_availability(runtime: Path) -> dict[str, bool]:
    return {
        "osv": OSVScannerAdapter(runtime / "osv-scanner", runtime / "osv").available(),
        "trivy": TrivyAdapter(runtime / "trivy", runtime / "trivy-cache").available(),
        "grype": GrypeAdapter(runtime / "grype", runtime / "grype-cache").available(),
    }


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
            row = advisory_row(entry, key, cid, scores.get(osv_id))
            current = matched.setdefault(cid, row)
            for field in ("links", "fixed"):
                current[field] = list(dict.fromkeys([*current[field], *row[field]]))
        result[key, version] = list(matched.values())
    return result


def annotate_advisory_equivalence(proposals: list[dict], results: dict[tuple[str, str], list[dict]]) -> None:
    """Partition each proposal's candidate versions into Advisory-Equivalence classes."""
    for prop in proposals:
        cands = prop.get("candidates") or []
        if not cands:
            continue
        pairs = [(c["key"], c["version"]) for c in cands]
        if any(pair not in results for pair in pairs):
            prop["advisory_equivalence"] = "UNASSESSED"
            continue
        buckets: dict[frozenset[str], list[str]] = collections.defaultdict(list)
        for key, ver in pairs:
            ids = frozenset(a["id"] for a in results.get((key, ver), []))
            buckets[ids].append(ver)
        eq_classes = [
            {
                "advisories": sorted(advs),
                "versions": sorted(vs),
                "representative": sorted(vs)[0],
                "advisory_count": len(advs),
            }
            for advs, vs in sorted(buckets.items(), key=lambda it: (-len(it[0]), sorted(it[1])[0]))
        ]
        all_adv = set().union(*(set(a["id"] for a in results.get(p, [])) for p in pairs))
        common_adv = set.intersection(*(set(a["id"] for a in results.get(p, [])) for p in pairs))
        prop["equivalence_classes"] = eq_classes
        prop["common_advisories"] = sorted(common_adv)
        prop["disputed_advisories"] = sorted(all_adv - common_adv)
        if len(pairs) == 1:
            prop["advisory_equivalence"] = "SINGLETON"
        elif len(eq_classes) == 1:
            prop["advisory_equivalence"] = "ADVISORY_EQUIVALENT"
        else:
            prop["advisory_equivalence"] = "ADVISORY_AMBIGUOUS"


def _in_parallel(run: Callable[[str], dict[str, Any]], names: list[str]) -> dict[str, Any]:
    """Each scanner is its own process with its own cache, so different scanners can run side by side."""
    names = list(dict.fromkeys(names))
    if not names:
        return {}
    with ThreadPoolExecutor(max_workers=len(names)) as pool:
        return dict(zip(names, pool.map(run, names)))


def scan_sbom_multi_scanner(
    runtime: Path,
    sbom: dict[str, Any],
    *,
    selected_scanners: list[str] | None = None,
) -> dict[str, Any]:
    """Run real downstream scanners (OSV-Scanner, Trivy, Grype) on a plain CycloneDX SBOM (no VEX)."""
    wanted = selected_scanners or ["osv", "trivy", "grype"]
    adapters = {
        "osv": OSVScannerAdapter(runtime / "osv-scanner", runtime / "osv"),
        "trivy": TrivyAdapter(runtime / "trivy", runtime / "trivy-cache"),
        "grype": GrypeAdapter(runtime / "grype", runtime / "grype-cache"),
    }
    def run(name: str) -> dict[str, Any]:
        adapter = adapters.get(name)
        if not adapter or not adapter.available():
            return {"available": False, "error": f"{name} chưa được cài đặt."}
        try:
            res = adapter.scan_sbom(sbom)
            return {
                "available": True,
                "count": len(res["findings"]),
                "findings": res["findings"],
                "run": res.get("run"),
                "tool": res.get("tool"),
            }
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as err:
            return {"available": True, "error": str(err)[:300], "run": getattr(err, "scan_run", None)}

    return _in_parallel(run, wanted)


def diff_scanner_results(
    before_scanners: dict[str, Any],
    after_scanners: dict[str, Any],
) -> dict[str, Any]:
    """Compute per-scanner Before (pre-recovery) vs After (post-recovery + VEX) CVE diffs."""
    out: dict[str, Any] = {}
    for name in dict.fromkeys([*before_scanners.keys(), *after_scanners.keys()]):
        b = before_scanners.get(name) or {}
        a = after_scanners.get(name) or {}
        if not a.get("available") or a.get("error"):
            out[name] = {
                "available": bool(a.get("available")),
                "error": a.get("error") or b.get("error") or "Chưa cài đặt.",
            }
            continue
        b_findings = b.get("findings") or [] if (b.get("available") and not b.get("error")) else []
        a_findings = a.get("findings") or []
        b_ids = {f["cve_id"] for f in b_findings}
        a_ids = {f["cve_id"] for f in a_findings}
        out[name] = {
            "available": True,
            "before_error": b.get("error"),
            "before_count": len(b_findings),
            "after_no_vex_count": int(a.get("no_vex_count", len(a_findings))),
            "after_confirmed_count": int(a.get("with_vex_confirmed", 0)),
            "after_in_triage_count": int(a.get("with_vex_in_triage", 0)),
            "newly_detected": sorted(a_ids - b_ids),
            "removed_or_suppressed": sorted(b_ids - a_ids),
            "suppressed_by_vex": list(a.get("suppressed_by_vex") or []),
            "unchanged": sorted(b_ids & a_ids),
        }
    return out


def scan_bundle_multi_scanner(
    runtime: Path,
    bundle: dict[str, Any],
    *,
    vex_items: list[dict[str, Any]] | None = None,
    selected_scanners: list[str] | None = None,
) -> dict[str, Any]:
    """Run real downstream scanners (OSV-Scanner, Trivy, Grype) on an emitted SBOM+VEX bundle.

    For each available scanner, runs BOTH without VEX and with VEX (when VEX exists) so the
    UI directly displays the real downstream impact of VEX suppression (and Scanner Consumption Gap).
    """
    wanted = selected_scanners or ["osv", "trivy", "grype"]
    sbom = bundle["sbom"]
    has_vex = bool(bundle.get("cyclonedx_vex") or bundle.get("openvex") or bundle.get("osv_toml"))
    adapters = {
        "osv": OSVScannerAdapter(runtime / "osv-scanner", runtime / "osv"),
        "trivy": TrivyAdapter(runtime / "trivy", runtime / "trivy-cache"),
        "grype": GrypeAdapter(runtime / "grype", runtime / "grype-cache"),
    }

    def run(name: str) -> dict[str, Any]:
        adapter = adapters.get(name)
        if not adapter or not adapter.available():
            return {"available": False, "error": f"{name} chưa được cài đặt."}
        try:
            if name == "osv":
                no_vex = adapter.scan_sbom(sbom, osv_toml=None, vex_items=None)
                with_vex = adapter.scan_sbom(sbom, osv_toml=bundle.get("osv_toml"), vex_items=vex_items) if has_vex else no_vex
            elif name == "trivy":
                no_vex = adapter.scan_sbom(sbom, cyclonedx_vex=None, vex_items=None)
                with_vex = adapter.scan_sbom(sbom, cyclonedx_vex=bundle.get("cyclonedx_vex"), vex_items=vex_items) if has_vex else no_vex
            else:  # grype
                no_vex = adapter.scan_sbom(sbom, openvex=None, vex_items=None)
                with_vex = adapter.scan_sbom(sbom, openvex=bundle.get("openvex"), vex_items=vex_items) if has_vex else no_vex

            before_ids = {f["cve_id"] for f in no_vex["findings"]}
            after_confirmed = [f for f in with_vex["findings"] if f["status"] == "affected"]
            after_triage = [f for f in with_vex["findings"] if f["status"] == "in_triage"]
            after_ids = {f["cve_id"] for f in with_vex["findings"]}
            suppressed = sorted(before_ids - after_ids)

            return {
                "available": True,
                "vex_mechanism": with_vex["vex_mechanism"],
                "no_vex_count": len(no_vex["findings"]),
                "with_vex_confirmed": len(after_confirmed),
                "with_vex_in_triage": len(after_triage),
                "suppressed_by_vex": suppressed,
                "no_vex_findings": no_vex["findings"],
                "findings": with_vex["findings"],
                "tool": no_vex.get("tool"),
                "no_vex_run": no_vex.get("run"),
                "with_vex_run": with_vex.get("run") if has_vex else {"skipped": "không có VEX/config để áp dụng; lượt C dùng lại kết quả B"},
            }
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as err:
            return {"available": True, "error": str(err)[:300], "run": getattr(err, "scan_run", None)}

    return _in_parallel(run, wanted)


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
