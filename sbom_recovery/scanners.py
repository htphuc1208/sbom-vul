"""Unified adapters for real downstream vulnerability scanners and baseline SBOM generators.

Downstream scanners:
  - OSV-Scanner (offline local Maven DB; optional osv-scanner.toml suppression)
  - Trivy       (offline DB cache; native CycloneDX SBOM + CycloneDX VEX / OpenVEX via --vex)
  - Grype       (offline DB cache; CycloneDX SBOM + OpenVEX via --vex)

Baseline SBOM generators (producing CycloneDX JSON fed into the same scanners):
  - MetadataBaseline (pom.properties only)
  - SyftBaseline     (anchore/syft Docker image scanning the JAR file)
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass
class ScannerFinding:
    scanner: str
    cve_id: str
    aliases: list[str]
    component_ga: str
    component_version: str
    purl: str
    severity: str
    status: str  # affected | in_triage | suppressed_by_vex
    vex_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _canonical_ids(vuln_id: str, aliases: list[str] | None = None) -> tuple[str, list[str]]:
    all_ids = [x for x in [vuln_id, *(aliases or [])] if x]
    cves = sorted(x for x in all_ids if x.startswith("CVE-"))
    canonical = cves[0] if cves else (sorted(all_ids)[0] if all_ids else vuln_id)
    return canonical, sorted(set(all_ids))


# --------------------------------------------------------------------------- Run evidence (command / version / DB / raw)

def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _redact_tmp(cmd: list[str], tmp: Path) -> list[str]:
    root = str(tmp)
    return [c.replace(root, "<tmp>") for c in cmd]


def _run_record(cmd: list[str], tmp: Path, proc: subprocess.CompletedProcess | None, inputs: dict[str, str]) -> dict[str, Any]:
    """Evidence of one real scanner invocation: exact argv, input digests, exit code and raw stdout."""
    rec: dict[str, Any] = {
        "command": _redact_tmp(cmd, tmp),
        "inputs_sha256": {name: _sha256_text(text) for name, text in inputs.items()},
        "started_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if proc is not None:
        rec["exit_code"] = proc.returncode
        rec["stderr_tail"] = (proc.stderr or "")[-1500:]
        rec["raw_output"] = proc.stdout or ""
        rec["raw_output_sha256"] = _sha256_text(proc.stdout or "")
    return rec


def _first_line_value(text: str, key: str) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line.lower().startswith(key.lower() + ":"):
            return line.split(":", 1)[1].strip()
    return ""


@functools.lru_cache(maxsize=16)
def _tool_info_cached(kind: str, binary: str, cache: str, stamp: tuple[float, ...]) -> dict[str, Any]:
    info: dict[str, Any] = {"scanner": kind, "binary": Path(binary).name}
    try:
        info["binary_sha256"] = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
    except OSError:
        pass
    try:
        if kind == "trivy":
            out = subprocess.run([binary, "--version", "--cache-dir", cache], capture_output=True, text=True, timeout=30).stdout
            info["version"] = _first_line_value(out, "Version")
            db_part = out.split("Vulnerability DB:", 1)[1] if "Vulnerability DB:" in out else ""
            info["db"] = {
                "schema": _first_line_value(db_part, "Version"),
                "updated_at": _first_line_value(db_part, "UpdatedAt"),
                "downloaded_at": _first_line_value(db_part, "DownloadedAt"),
            }
        elif kind == "grype":
            env = {**os.environ, "GRYPE_DB_CACHE_DIR": cache, "GRYPE_DB_AUTO_UPDATE": "false",
                   "GRYPE_CHECK_FOR_APP_UPDATE": "false", "GRYPE_DB_VALIDATE_AGE": "false"}
            out = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=30, env=env).stdout
            info["version"] = _first_line_value(out, "Version")
            st = subprocess.run([binary, "db", "status"], capture_output=True, text=True, timeout=30, env=env).stdout
            info["db"] = {
                "schema": _first_line_value(st, "Schema"),
                "built": _first_line_value(st, "Built"),
                "source": _first_line_value(st, "From").split("?", 1)[0],
            }
        elif kind == "osv":
            out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=30).stdout
            info["version"] = _first_line_value(out, "osv-scanner version")
            zp = Path(cache) / "osv-scalibr" / "Maven" / "all.zip"
            if zp.is_file():
                info["db"] = {
                    "file": "osv-scalibr/Maven/all.zip",
                    "sha256": hashlib.sha256(zp.read_bytes()).hexdigest(),
                    "modified_utc": datetime.fromtimestamp(zp.stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
    except (OSError, subprocess.SubprocessError) as err:
        info["error"] = str(err)[:200]
    return info


def scanner_tool_info(kind: str, binary: Path, cache_dir: Path) -> dict[str, Any]:
    """Version + DB snapshot of a local scanner (cached per binary/DB modification time)."""
    stamps: list[float] = []
    for p in (binary, cache_dir):
        try:
            stamps.append(p.stat().st_mtime)
        except OSError:
            stamps.append(0.0)
    return dict(_tool_info_cached(kind, str(binary), str(cache_dir), tuple(stamps)))


def _scan_error(message: str, run: dict[str, Any]) -> RuntimeError:
    err = RuntimeError(message)
    err.scan_run = run  # type: ignore[attr-defined]
    return err


def _vex_state_map(vex_items: list[dict[str, Any]] | None) -> dict[tuple[str, str], dict[str, str]]:
    """Map (library, CVE/OSV ID) to its stated status and detail. An affected copy outweighs the others."""
    out: dict[tuple[str, str], dict[str, str]] = {}
    if not vex_items:
        return out
    for item in vex_items:
        state = item.get("state", "")
        detail = item.get("detail", "")
        for vid in (item.get("cve"), item.get("osv_id")):
            key = (item.get("ga") or "", vid or "")
            if vid and out.get(key, {}).get("state") not in ("affected", "exploitable"):
                out[key] = {"state": state, "detail": detail}
    return out


def _apply_triage_annotation(
    findings: list[ScannerFinding],
    vex_map: dict[tuple[str, str], dict[str, str]],
) -> list[ScannerFinding]:
    """Separate confirmed alerts from `in_triage` / `under_investigation` findings.

    Trivy and Grype intentionally keep `in_triage` / `under_investigation` alerts visible
    (they only suppress `not_affected` / `fixed`), so we annotate them explicitly for
    accurate selective-prediction / risk-coverage scoring.
    """
    if not vex_map:
        return findings
    for f in findings:
        for vid in [f.cve_id, *f.aliases]:
            stated = vex_map.get((f.component_ga, vid))
            if stated and stated["state"] in ("in_triage", "under_investigation"):
                f.status = "in_triage"
                f.vex_reason = stated["detail"]
                break
    return findings


def _purl_ga_ver(purl: str) -> tuple[str, str]:
    if not purl or not purl.startswith("pkg:maven/"):
        return ("", "")
    body = purl[len("pkg:maven/") :].split("?", 1)[0].split("#", 1)[0]
    if "@" in body:
        path, ver = body.split("@", 1)
    else:
        path, ver = body, ""
    if "/" in path:
        g, a = path.split("/", 1)
        return (f"{g}:{a}", ver)
    return (path, ver)


class OSVScannerAdapter:
    name = "osv"

    def __init__(self, binary: Path, snapshot_dir: Path):
        self.binary = binary
        self.snapshot_dir = snapshot_dir

    def available(self) -> bool:
        return self.binary.is_file() and (self.snapshot_dir / "osv-scalibr" / "Maven" / "all.zip").is_file()

    def scan_sbom(
        self,
        sbom: dict[str, Any],
        *,
        osv_toml: str | None = None,
        vex_items: list[dict[str, Any]] | None = None,
        timeout: int = 120,
    ) -> dict[str, Any]:
        if not self.available():
            raise RuntimeError("OSV-Scanner binary or offline Maven snapshot is missing.")

        tool = scanner_tool_info(self.name, self.binary, self.snapshot_dir)
        if not sbom.get("components"):
            return {
                "scanner": self.name,
                "vex_applied": False,
                "vex_mechanism": "none (empty SBOM)",
                "findings": [],
                "tool": tool,
                "run": {"skipped": "empty SBOM (scanner not invoked)"},
            }

        with tempfile.TemporaryDirectory(prefix="scan-osv-") as tmp:
            td = Path(tmp)
            sbom_path = td / "bom.cdx.json"
            sbom_text = json.dumps(sbom)
            run_inputs = {"bom.cdx.json": sbom_text}
            sbom_path.write_text(sbom_text, encoding="utf-8")
            cmd = [
                str(self.binary),
                "scan",
                "source",
                "--offline",
                "--all-packages",
                "--format",
                "json",
                "--no-call-analysis=go",
            ]
            if osv_toml and osv_toml.strip():
                cfg = td / "osv-scanner.toml"
                cfg.write_text(osv_toml, encoding="utf-8")
                run_inputs["osv-scanner.toml"] = osv_toml
                cmd.extend(["--config", str(cfg)])
            cmd.extend(["-L", str(sbom_path)])
            proc = subprocess.run(
                cmd,
                cwd=td,
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout,
                env={**os.environ, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(self.snapshot_dir)},
            )
            run = _run_record(cmd, td, proc, run_inputs)
            if proc.returncode == 128 and "No package sources found" in proc.stderr:
                return {
                    "scanner": self.name,
                    "vex_applied": bool(osv_toml and osv_toml.strip()),
                    "vex_mechanism": "osv-scanner.toml" if (osv_toml and osv_toml.strip()) else "none (empty SBOM)",
                    "findings": [],
                    "tool": tool,
                    "run": run,
                }
            if proc.returncode not in (0, 1):
                raise _scan_error(f"OSV-Scanner failed ({proc.returncode}): {proc.stderr[:400]}", run)
            raw = json.loads(proc.stdout) if proc.stdout.strip() else {}

        findings: list[ScannerFinding] = []
        seen: set[tuple[str, str, str]] = set()
        for res in raw.get("results") or []:
            for pkg in res.get("packages") or []:
                info = pkg.get("package") or {}
                ga = info.get("name", "")
                ver = info.get("version", "")
                purl = f"pkg:maven/{ga.replace(':', '/')}@{ver}" if ":" in ga and ver else ""
                for v in pkg.get("vulnerabilities") or []:
                    vid = v.get("id", "")
                    aliases = list(v.get("aliases") or [])
                    cid, all_ids = _canonical_ids(vid, aliases)
                    key = (ga, ver, cid)
                    if key in seen:
                        continue
                    seen.add(key)
                    sev = (v.get("database_specific") or {}).get("severity", "Unknown")
                    findings.append(
                        ScannerFinding(
                            scanner=self.name,
                            cve_id=cid,
                            aliases=all_ids,
                            component_ga=ga,
                            component_version=ver,
                            purl=purl,
                            severity=str(sev),
                            status="affected",
                        )
                    )
        _apply_triage_annotation(findings, _vex_state_map(vex_items))
        return {
            "scanner": self.name,
            "vex_applied": bool(osv_toml and osv_toml.strip()),
            "vex_mechanism": "osv-scanner.toml" if (osv_toml and osv_toml.strip()) else "none (CLI lacks native VEX)",
            "findings": [f.to_dict() for f in findings],
            "tool": tool,
            "run": run,
        }


class TrivyAdapter:
    name = "trivy"

    def __init__(self, binary: Path, cache_dir: Path):
        self.binary = binary
        self.cache_dir = cache_dir

    def available(self) -> bool:
        return self.binary.is_file() and (self.cache_dir / "db" / "trivy.db").is_file()

    def scan_sbom(
        self,
        sbom: dict[str, Any],
        *,
        cyclonedx_vex: dict[str, Any] | None = None,
        openvex: dict[str, Any] | None = None,
        vex_items: list[dict[str, Any]] | None = None,
        timeout: int = 120,
    ) -> dict[str, Any]:
        if not self.available():
            raise RuntimeError("Trivy binary or offline vulnerability DB is missing.")

        tool = scanner_tool_info(self.name, self.binary, self.cache_dir)
        if not sbom.get("components"):
            return {"scanner": self.name, "vex_applied": False, "vex_mechanism": "none (empty SBOM)", "findings": [],
                    "tool": tool, "run": {"skipped": "empty SBOM (scanner not invoked)"}}

        with tempfile.TemporaryDirectory(prefix="scan-trivy-") as tmp:
            td = Path(tmp)
            # Workaround for Trivy v0.76.2 CycloneDX VEX non-determinism defect:
            # When `metadata.component.purl` duplicates a `components[].purl` entry (e.g., an outer
            # JAR like `tika-app` also placed in `components[]`), Trivy's Go map iteration over the
            # VEX dependency graph randomly selects the leaf node (0 deps) ~50% of the time and
            # drops all findings to 0. Stripping the duplicate `purl` from the temporary root
            # wrapper passed to Trivy keeps every component (including outer) scanned deterministically.
            trivy_sbom = sbom
            if cyclonedx_vex or openvex:
                comp_purls = {c.get("purl") for c in (sbom.get("components") or []) if c.get("purl")}
                meta = sbom.get("metadata") or {}
                root_c = meta.get("component") or {}
                if root_c.get("purl") and root_c.get("purl") in comp_purls:
                    trivy_sbom = dict(sbom)
                    new_meta = dict(meta)
                    new_root = dict(root_c)
                    new_root.pop("purl", None)
                    new_root.pop("group", None)
                    new_root["type"] = "application"
                    new_meta["component"] = new_root
                    trivy_sbom["metadata"] = new_meta
            sbom_path = td / "bom.cdx.json"
            sbom_text = json.dumps(trivy_sbom)
            run_inputs = {"bom.cdx.json": sbom_text}
            sbom_path.write_text(sbom_text, encoding="utf-8")
            cmd = [
                str(self.binary),
                "sbom",
                "--cache-dir",
                str(self.cache_dir),
                "--skip-db-update",
                "--offline-scan",
                "--format",
                "json",
                "--quiet",
            ]
            vex_mech = "none"
            if cyclonedx_vex:
                vex_path = td / "bom.vex.cdx.json"
                vex_text = json.dumps(cyclonedx_vex)
                run_inputs["bom.vex.cdx.json"] = vex_text
                vex_path.write_text(vex_text, encoding="utf-8")
                cmd.extend(["--vex", str(vex_path)])
                vex_mech = "cyclonedx-vex"
            elif openvex:
                vex_path = td / "bom.openvex.json"
                vex_text = json.dumps(openvex)
                run_inputs["bom.openvex.json"] = vex_text
                vex_path.write_text(vex_text, encoding="utf-8")
                cmd.extend(["--vex", str(vex_path)])
                vex_mech = "openvex"
            cmd.append(str(sbom_path))
            proc = subprocess.run(cmd, cwd=td, capture_output=True, text=True, check=False, timeout=timeout)
            run = _run_record(cmd, td, proc, run_inputs)
            if trivy_sbom is not sbom:
                run["note"] = "root metadata.component.purl stripped for Trivy (duplicate-root-PURL workaround)"
            if proc.returncode != 0:
                raise _scan_error(f"Trivy failed ({proc.returncode}): {proc.stderr[:400]}", run)
            raw = json.loads(proc.stdout) if proc.stdout.strip() else {}

        findings: list[ScannerFinding] = []
        seen: set[tuple[str, str, str]] = set()
        for res in raw.get("Results") or []:
            for v in res.get("Vulnerabilities") or []:
                vid = v.get("VulnerabilityID", "")
                pkg_id = v.get("PkgIdentifier") or {}
                purl = pkg_id.get("PURL", "")
                ga, ver = _purl_ga_ver(purl)
                if not ga:
                    ga = v.get("PkgName", "")
                if not ver:
                    ver = v.get("InstalledVersion", "")
                cid, all_ids = _canonical_ids(vid, [])
                key = (ga, ver, cid)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    ScannerFinding(
                        scanner=self.name,
                        cve_id=cid,
                        aliases=all_ids,
                        component_ga=ga,
                        component_version=ver,
                        purl=purl,
                        severity=str(v.get("Severity", "UNKNOWN")),
                        status="affected",
                    )
                )
        _apply_triage_annotation(findings, _vex_state_map(vex_items))
        return {
            "scanner": self.name,
            "vex_applied": vex_mech != "none",
            "vex_mechanism": vex_mech,
            "findings": [f.to_dict() for f in findings],
            "tool": tool,
            "run": run,
        }


class GrypeAdapter:
    name = "grype"

    def __init__(self, binary: Path, cache_dir: Path):
        self.binary = binary
        self.cache_dir = cache_dir

    def available(self) -> bool:
        if not self.binary.is_file() or not self.cache_dir.is_dir():
            return False
        return any(self.cache_dir.rglob("vulnerability.db"))

    def scan_sbom(
        self,
        sbom: dict[str, Any],
        *,
        openvex: dict[str, Any] | None = None,
        vex_items: list[dict[str, Any]] | None = None,
        timeout: int = 120,
    ) -> dict[str, Any]:
        if not self.available():
            raise RuntimeError("Grype binary or offline vulnerability DB is missing.")

        tool = scanner_tool_info(self.name, self.binary, self.cache_dir)
        if not sbom.get("components"):
            return {"scanner": self.name, "vex_applied": False, "vex_mechanism": "none (empty SBOM)", "findings": [],
                    "tool": tool, "run": {"skipped": "empty SBOM (scanner not invoked)"}}

        with tempfile.TemporaryDirectory(prefix="scan-grype-") as tmp:
            td = Path(tmp)
            sbom_path = td / "bom.cdx.json"
            sbom_text = json.dumps(sbom)
            run_inputs = {"bom.cdx.json": sbom_text}
            sbom_path.write_text(sbom_text, encoding="utf-8")
            cmd = [
                str(self.binary),
                f"sbom:{sbom_path}",
                "-o",
                "json",
                "-q",
            ]
            vex_mech = "none"
            if openvex:
                vex_path = td / "bom.openvex.json"
                vex_text = json.dumps(openvex)
                run_inputs["bom.openvex.json"] = vex_text
                vex_path.write_text(vex_text, encoding="utf-8")
                cmd.extend(["--vex", str(vex_path)])
                vex_mech = "openvex"
            env = {
                **os.environ,
                "GRYPE_DB_CACHE_DIR": str(self.cache_dir),
                "GRYPE_DB_AUTO_UPDATE": "false",
                "GRYPE_CHECK_FOR_APP_UPDATE": "false",
                "GRYPE_DB_VALIDATE_AGE": "false",
                "GRYPE_DB_VALIDATE_BY_HASH_ON_START": "false",
            }
            proc = subprocess.run(cmd, cwd=td, capture_output=True, text=True, check=False, timeout=timeout, env=env)
            run = _run_record(cmd, td, proc, run_inputs)
            if proc.returncode != 0:
                raise _scan_error(f"Grype failed ({proc.returncode}): {proc.stderr[:400]}", run)
            raw = json.loads(proc.stdout) if proc.stdout.strip() else {}

        findings: list[ScannerFinding] = []
        seen: set[tuple[str, str, str]] = set()
        for match in raw.get("matches") or []:
            v = match.get("vulnerability") or {}
            art = match.get("artifact") or {}
            purl = art.get("purl", "")
            ga, ver = _purl_ga_ver(purl)
            if not ver:
                ver = art.get("version", "")
            if not ga:
                ga = art.get("name", "")
            vid = v.get("id", "")
            rel = [r.get("id", "") for r in (match.get("relatedVulnerabilities") or []) if r.get("id")]
            cid, all_ids = _canonical_ids(vid, rel)
            key = (ga, ver, cid)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                ScannerFinding(
                    scanner=self.name,
                    cve_id=cid,
                    aliases=all_ids,
                    component_ga=ga,
                    component_version=ver,
                    purl=purl,
                    severity=str(v.get("severity", "Unknown")),
                    status="affected",
                )
            )
        _apply_triage_annotation(findings, _vex_state_map(vex_items))
        return {
            "scanner": self.name,
            "vex_applied": vex_mech != "none",
            "vex_mechanism": vex_mech,
            "findings": [f.to_dict() for f in findings],
            "tool": tool,
            "run": run,
        }


def run_syft_sbom(
    jar_path: Path,
    *,
    mount_name: str | None = None,
    image: str = "anchore/syft:latest",
    timeout: int = 120,
) -> dict[str, Any]:
    """Run Anchore Syft via Docker (network-isolated) to generate a baseline CycloneDX JSON SBOM for a JAR.

    `mount_name` preserves standard Maven filenames (e.g. `grpc-netty-shaded-1.72.0.jar`) so Syft is
    not artificially penalized by internal benchmark filenames like `q01.jar` or `g__a__v.jar`.
    """
    jar_abs = jar_path.resolve()
    inner_name = mount_name or jar_abs.name
    cmd = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,size=256m",
        "-v",
        f"{jar_abs}:/input/{inner_name}:ro",
        image,
        "scan",
        f"file:/input/{inner_name}",
        "-o",
        "cyclonedx-json",
        "-q",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=timeout)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"Syft failed on {inner_name} ({proc.returncode}): {proc.stderr[:300]}")
    return json.loads(proc.stdout)
