"""FastAPI entry point for the single-user, loopback SBOM Studio."""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from sbom_recovery import trace as evtrace
from sbom_recovery.emitter import EMISSION_POLICIES, emit_sarif
from sbom_recovery.method_evidence import VexEvidence
from sbom_recovery.ondemand import RESOLVER_VERSION
from sbom_recovery.outer_identity import OuterIdentity

from . import assessment, domain, recovery, research, triage

ROOT = Path(__file__).resolve().parents[1]
DATA = Path(os.environ.get("SBOM_STUDIO_DATA", ROOT / ".studio-data")).resolve()
RUNTIME = DATA / "runtime"
UI = ROOT / "ui"
CORE_VERSION = "v5.1.2"
JAR_MATCHER = "Origin-Aware v5"
MAX_SBOM = 20 * 1024 * 1024
MAX_JAR = 100 * 1024 * 1024
MODES = {"sbom-only", "artifact-assisted", "artifact-only"}
PROFILES = {"norm", "raw", "jnorm"}
ALL_SCANNERS = ("osv", "trivy", "grype")
PAYLOAD_SCHEMA = 2  # 2: versions declared by the JAR are preferred and repackaged variants are grouped
QUICK_PROJECT = "Kiểm tra nhanh"
STEPS = ("Đọc JAR và nhận diện thư viện", "Tra cứu lỗ hổng", "So sánh mã với bản vá", "Chạy scanner")
logger = logging.getLogger(__name__)


_progress: dict[str, dict] = {}  # analysis id -> current step; only meaningful while this process runs it


def report_step(id: str | None, step: int, done: int = 0, total: int = 0) -> None:
    if id:
        started = _progress.get(id, {}).get("started") or time.monotonic()
        _progress[id] = {"step": step, "done": done, "total": total, "started": started}


def progress_of(id: str) -> dict | None:
    current = _progress.get(id)
    if not current:
        return None
    return {"step": current["step"], "steps": list(STEPS), "done": current["done"], "total": current["total"],
            "seconds": int(time.monotonic() - current["started"])}


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def uid() -> str:
    return uuid.uuid4().hex


def json_string(data) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


@contextmanager
def db(*, write: bool = False):
    connection = sqlite3.connect(DATA / "workspace.sqlite", timeout=20)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA foreign_keys=ON")
        if write:
            connection.execute("BEGIN IMMEDIATE")
        yield connection
        if write:
            connection.commit()
    finally:
        connection.close()


def initialize() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    with db() as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, created TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS releases (id TEXT PRIMARY KEY, project TEXT NOT NULL REFERENCES projects(id),
                name TEXT NOT NULL, created TEXT NOT NULL, UNIQUE(project, name));
            CREATE TABLE IF NOT EXISTS analyses (
                id TEXT PRIMARY KEY, release TEXT NOT NULL REFERENCES releases(id), created TEXT NOT NULL,
                status TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 0, config TEXT NOT NULL,
                payload TEXT, decisions TEXT NOT NULL DEFAULT '{}', events TEXT NOT NULL DEFAULT '[]', error TEXT
            );
        """)
        connection.execute("UPDATE analyses SET status='queued' WHERE status='running'")
        connection.commit()


def analysis_row(connection, id: str):
    row = connection.execute("""
        SELECT a.*, r.name AS release_name, p.name AS project_name, p.id AS project_id
        FROM analyses a JOIN releases r ON a.release=r.id JOIN projects p ON r.project=p.id WHERE a.id=?
    """, (id,)).fetchone()
    if not row:
        raise HTTPException(404, "Không tìm thấy lượt phân tích.")
    return dict(row)


def decode_row(row: dict) -> dict:
    for key in ("config", "payload", "decisions", "events"):
        row[key] = json.loads(row[key]) if row[key] else None
    return row


def save_upload(file: UploadFile, suffix: str, maximum: int, *, also: tuple[str, ...] = ()) -> dict:
    name = Path((file.filename or "").replace("\\", "/")).name
    if not name.lower().endswith((suffix, *also)):
        raise HTTPException(422, "Cần tệp " + " hoặc ".join((suffix, *also)) + ".")
    target_dir = DATA / "uploads"
    target_dir.mkdir(exist_ok=True)
    staging = target_dir / (uid() + ".tmp")
    digest = hashlib.sha256()
    try:
        size = 0
        with staging.open("wb") as target:
            while block := file.file.read(1024 * 1024):
                size += len(block)
                if size > maximum:
                    raise HTTPException(413, f"{name} vượt giới hạn dung lượng.")
                digest.update(block)
                target.write(block)
        checksum = digest.hexdigest()
        filename = checksum + suffix
        staging.replace(target_dir / filename)
        return {"name": name[:256], "sha256": checksum, "file": filename, "size": size}
    finally:
        staging.unlink(missing_ok=True)


def current_snapshot() -> dict | None:
    binary = RUNTIME / "osv-scanner"
    path = RUNTIME / "osv" / "osv-scalibr" / "Maven" / "all.zip"
    if not path.is_file() or not binary.is_file():
        return None
    return {"sha256": recovery.digest(path), "scanner_sha256": recovery.digest(binary)}


def freeze_snapshot(snapshot: dict | None) -> dict | None:
    if snapshot is None:
        return None
    root = DATA / "snapshots" / snapshot["sha256"]
    folder = root / "osv-scalibr" / "Maven"
    folder.mkdir(parents=True, exist_ok=True)
    destination = folder / "all.zip"
    if not destination.exists():
        temporary = folder / (uid() + ".tmp")
        try:
            shutil.copyfile(RUNTIME / "osv" / "osv-scalibr" / "Maven" / "all.zip", temporary)
            if recovery.digest(temporary) != snapshot["sha256"]:
                raise HTTPException(503, "Snapshot OSV đang cập nhật. Thử lại sau.")
            temporary.replace(destination)
        finally:
            temporary.unlink(missing_ok=True)
    binaries = DATA / "scanners" / snapshot["scanner_sha256"]
    binaries.mkdir(parents=True, exist_ok=True)
    binary = binaries / "osv-scanner"
    if not binary.exists():
        temporary = binaries / (uid() + ".tmp")
        try:
            shutil.copy2(RUNTIME / "osv-scanner", temporary)
            if recovery.digest(temporary) != snapshot["scanner_sha256"]:
                raise HTTPException(503, "OSV-Scanner đang cập nhật. Thử lại sau.")
            temporary.replace(binary)
        finally:
            temporary.unlink(missing_ok=True)
    return snapshot


# --------------------------------------------------------------------------- Step-by-step evidence (trace)

EVIDENCE_NOT_RECORDED = {
    "recorded": False,
    "message": "Lượt chạy này chưa lưu bằng chứng.",
    "rerun": "Tạo lượt mới với cùng JAR ở mục Phân tích mới, hoặc chạy CLI: "
             "sbom-proof hunt <jar> --dump-dir <thư-mục> (ghi proof-trace.json).",
}
SAMPLE_CLASSES_PER_COMPONENT = 12


def _evidence_base(row: dict, artifact: Path | None, fp_engine, outer, reference_path: Path | None) -> dict:
    """Steps 1–2, recorded once in prepare() from the profile/components the norm engine just produced."""
    doc: dict = {
        "schema": evtrace.SCHEMA,
        "run": evtrace.new_run(
            "studio",
            command=["studio", row["config"].get("workflow", ""), row["config"].get("mode", ""), row["config"].get("engine", "")],
            references=evtrace.reference_files(reference_path, recovery.method_forms_path(RUNTIME)),
        ),
        "analysis": {"id": row["id"], "project": row.get("project_name"), "release": row.get("release_name")},
        "step1": None,
        "components": [],
        "evaluations": 0,
    }
    profile = getattr(fp_engine, "last_profile", None) if fp_engine is not None else None
    if artifact is None:
        doc["step1_note"] = "Lượt này không có JAR đầu vào."
        return doc
    if profile is None:
        doc["step1_note"] = "Engine đã chọn không ghi bằng chứng bytecode (chỉ engine norm của pipeline có trace)."
        return doc
    recovered = list(getattr(fp_engine, "last_recovered", []) or [])
    focus: dict[str, set[str]] = {}
    for comp in recovered:
        for name in (comp.matched_class_names or [])[:SAMPLE_CLASSES_PER_COMPONENT]:
            focus.setdefault(name, set())
    step1 = evtrace.jar_contents(artifact, profile, outer, focus_classes=focus, max_classes=400)
    step1["jar"]["name"] = (row["config"]["inputs"].get("jar") or {}).get("name") or artifact.name
    example = next((n for c in recovered for n in (c.matched_class_names or [])[:1]), None)
    step1["normalization"]["example"] = evtrace.normalized_tokens_example(artifact, example) if example else None
    meta_gas = {":".join(g.split(":")[:2]) for g in (outer.pom_properties if outer else [])}
    declared: dict[str, set[str]] = {}
    for gav in [*(outer.pom_properties if outer else []), *(outer.dependencies_coords if outer else [])]:
        ga, _, ver = gav.rpartition(":")
        if ga:
            declared.setdefault(ga, set()).add(ver)
    doc["step1"] = step1
    doc["components"] = [
        evtrace.component_match(c, db_path=reference_path, profile=profile, declared_gas=meta_gas, declared_versions=declared)
        for c in recovered
    ]
    return doc


def _externalize_raw(res: dict | None, name: str, sink: dict[str, str]) -> None:
    """Move raw scanner stdout out of the stored payload (kept as a file of this evaluation instead)."""
    if not isinstance(res, dict):
        return
    for key, suffix in (("run", ""), ("no_vex_run", "-B"), ("with_vex_run", "-C")):
        run = res.get(key)
        if isinstance(run, dict) and isinstance(run.get("raw_output"), str):
            fname = f"{name}{suffix}.json"
            sink[fname] = run.pop("raw_output")
            run["raw_output_file"] = "raw/" + fname


def _record_evaluation(payload: dict, analysis_id: str | None, revision: int | None, artifact: Path | None,
                       vex_evidence: list, before_sbom: dict, before_scanners: dict,
                       multi_scanner: dict, bundles: dict, decisions: dict,
                       vex_by_mode: dict[str, list] | None = None) -> None:
    """Steps 3–4 for this evaluation; raw outputs and the exact scanned files go to .studio-data/runs/<id>/eNNN/."""
    raw: dict[str, str] = {}
    _externalize_raw_all = [
        ("A", before_scanners),
        *((mode, res) for mode, res in multi_scanner.items()),
    ]
    for label, results in _externalize_raw_all:
        for scanner, res in (results or {}).items():
            _externalize_raw(res, f"{label}-{scanner}", raw)
    doc = payload.get("evidence")
    if doc is None or not analysis_id:
        return
    n = int(doc.get("evaluations") or 0) + 1
    rel = f"e{n:03d}"
    out_dir = DATA / "runs" / analysis_id / rel
    (out_dir / "raw").mkdir(parents=True, exist_ok=True)
    previous = DATA / "runs" / analysis_id / f"e{n - 1:03d}"
    for res in (before_scanners or {}).values():  # A is reused between evaluations; keep its raw output with this one
        fname = ((res or {}).get("run") or {}).get("raw_output_file", "").removeprefix("raw/")
        if fname and fname not in raw and (previous / "raw" / fname).is_file():
            raw[fname] = (previous / "raw" / fname).read_text(encoding="utf-8")
    for fname, text in raw.items():
        (out_dir / "raw" / fname).write_text(text, encoding="utf-8")
    (out_dir / "before.cdx.json").write_text(json.dumps(before_sbom), encoding="utf-8")

    form_info = evtrace.load_form_provenance(recovery.method_forms_path(RUNTIME))
    step3 = []
    for v in vex_evidence:
        info = form_info.get((v.get("ga", ""), v.get("cve", ""))) or form_info.get((v.get("ga", ""), v.get("osv_id", "")))
        if v.get("profile_source") == "on-demand":
            info = {"source": "on-demand", "provenance": None, "signature_methods": [], "fix_classes": []}
        step3.append(evtrace.verdict_evidence(v, profile_info=info, resolution=v.get("resolution")))
    if artifact is not None and doc.get("step1"):
        first = next((m for v in step3 for m in v["methods"]), None)
        if first:
            doc["step1"]["normalization"]["example_verdict_method"] = evtrace.normalized_tokens_example(
                artifact, first["copy"], method=first["method"])

    targets = sorted({(v.get("cve", ""), v.get("ga", "")) for v in vex_evidence})
    step4: dict = {}
    files: dict = {"before.cdx.json": evtrace.output_files(out_dir, ["before.cdx.json"])}
    for mode, results in multi_scanner.items():
        bundle = bundles.get(mode) or {}
        mdir = out_dir / mode
        mdir.mkdir(exist_ok=True)
        (mdir / "bom.cdx.json").write_text(json.dumps(bundle.get("sbom") or {}), encoding="utf-8")
        if bundle.get("cyclonedx_vex"):
            (mdir / "bom.vex.cdx.json").write_text(json.dumps(bundle["cyclonedx_vex"]), encoding="utf-8")
        if bundle.get("openvex"):
            (mdir / "bom.openvex.json").write_text(json.dumps(bundle["openvex"]), encoding="utf-8")
        if bundle.get("osv_toml"):
            (mdir / "osv-scanner.toml").write_text(bundle["osv_toml"], encoding="utf-8")
        vex_objs = [VexEvidence(**{k: x for k, x in v.items() if k in VexEvidence.__dataclass_fields__})
                    for v in (vex_by_mode or {}).get(mode, vex_evidence)]
        (mdir / "results.sarif").write_text(json.dumps(emit_sarif(artifact_uri=(artifact.name if artifact else "artifact"),
                                                                  vex_items=vex_objs)), encoding="utf-8")
        names = ["bom.cdx.json", "bom.vex.cdx.json", "bom.openvex.json", "osv-scanner.toml", "results.sarif"]
        files[mode] = [dict(f, file=f"{mode}/{f['file']}") for f in evtrace.output_files(mdir, names)]
        saved_bom_sha = evtrace.sha256_file(mdir / "bom.cdx.json")
        stages = {}
        for scanner in sorted(set(results) | set(before_scanners)):
            res = results.get(scanner)
            b = c = res
            if isinstance(res, dict) and res.get("available") and not res.get("error"):
                b = {**res, "findings": res.get("no_vex_findings") or [], "run": res.get("no_vex_run")}
                c = {**res, "run": res.get("with_vex_run")}
            stages[scanner] = {"A": before_scanners.get(scanner), "B": b, "C": c}
        changes = evtrace.scanner_changes(stages, targets)
        for scanner, info in changes.items():
            for stage in ("B", "C"):
                run = info["stages"][stage].get("run") or {}
                sha = (run.get("inputs_sha256") or {}).get("bom.cdx.json")
                if sha:
                    info["stages"][stage]["input_is_saved_bom"] = sha == saved_bom_sha
        step4[mode] = {
            "scanners": changes,
            "vex_linkage": evtrace.vex_linkage(bundle.get("sbom") or {}, bundle.get("cyclonedx_vex"), bundle.get("openvex")),
        }

    review = []
    by_ga = {}
    for prop in payload.get("proposals") or []:
        for cand in prop.get("candidates") or []:
            by_ga.setdefault(cand.get("key"), set()).add(prop["id"])
    for ga in sorted({t[1] for t in targets}):
        for pid in sorted(by_ga.get(ga, ())):
            dec = decisions.get(pid)
            review.append({"ga": ga, "proposal": pid, "action": (dec or {}).get("action", "chưa duyệt"),
                           "version": ((dec or {}).get("candidate") or {}).get("version"), "note": (dec or {}).get("note", "")})

    doc["evaluations"] = n
    doc["evaluation"] = {
        "id": rel,
        "created_utc": evtrace.utc_now(),
        "revision": revision,
        "step3": step3,
        "other_cves": [{k: v.get(k) for k in ("cve", "osv_id", "ga", "state", "detail")} for v in payload.get("other_cves") or []],
        "step4": step4,
        "review": review,
        "files": files,
        "raw_files": sorted("raw/" + k for k in raw),
    }
    (out_dir / "proof-trace.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1, default=str), encoding="utf-8")


def prepare(row: dict) -> dict:
    config = row["config"]
    inputs = config["inputs"]
    original = domain.read_document((DATA / "uploads" / inputs["sbom"]["file"]).read_bytes()) if "sbom" in inputs else domain.new_document(row["project_name"], row["release_name"])
    audit = domain.inventory(original)
    items = audit["components"]
    metadata = []
    diagnostics = []
    runtime_used = None
    outer = None
    observed_class_hashes: list[int] = []
    evidence_engine = None
    evidence_reference: Path | None = None

    if "jar" in inputs:
        artifact = DATA / "uploads" / inputs["jar"]["file"]
        try:
            metadata, warnings, outer = recovery.inspect_jar_full(
                artifact, inputs["jar"]["name"], allow_checksum_lookup=bool(config.get("registry"))
            )
            diagnostics.extend(warnings)
        except ValueError as err:
            if "sbom" not in inputs:  # nothing else to check: an empty result would read as "no alerts"
                raise ValueError("Không đọc được tệp này như một JAR. Tệp có thể bị hỏng hoặc sai định dạng.") from err
            diagnostics.append(domain.issue("INVALID_JAR", "Không đọc được tệp JAR, kết quả chỉ dựa trên SBOM."))
        else:
            if config["workflow"] == "recover":
                profile = config["engine"]
                if recovery.engine_available(RUNTIME, profile):
                    try:
                        path = recovery.reference_manifest(RUNTIME, profile)
                        if config["references"] and config["references"] != recovery.digest(path):
                            raise ValueError("Kho tham chiếu đã thay đổi trước khi phân tích.")
                        if profile == "norm":
                            fp_engine = recovery.PurePythonNormFingerprint(RUNTIME)
                            metadata.extend(fp_engine.recover(artifact, path))
                            rinfo = recovery.reference_info(RUNTIME, profile, path=path)
                            reference, size = rinfo["id"], rinfo["count"]
                        else:
                            manifest = json.loads(path.read_text())
                            fp_engine = recovery.DockerFingerprint(RUNTIME, profile)
                            metadata.extend(fp_engine.recover(artifact, manifest))
                            reference, size = manifest["id"], len(manifest["references"])
                        observed_class_hashes = sorted(fp_engine.last_observed_hashes)
                        evidence_engine, evidence_reference = fp_engine, path
                        runtime_used = {
                            "engine": profile, "matcher": JAR_MATCHER, "reference": reference,
                            "reference_file": path.name, "size": size,
                        }
                    except (OSError, ValueError, subprocess.SubprocessError) as err:
                        diagnostics.append(domain.issue("ENGINE_UNAVAILABLE", str(err)))
                else:
                    diagnostics.append(domain.issue("ENGINE_UNAVAILABLE", "Fingerprint chưa được cấu hình. Đã sử dụng metadata JAR."))

    registry = recovery.probe_registry(items) if config["registry"] else {}
    observed = {}
    for result in metadata:
        observed.setdefault(result["key"], set()).add(result["version"])
    for item in items:
        key = (item["group"], item["artifact"], item["scan_version"] or (item["version"] if domain.exact_version(item["version"]) else ""))
        status, url = registry.get(key, ("not_checked", ""))
        item["registry"] = status
        if status == "absent":
            diagnostics.append(domain.issue("REGISTRY_ABSENT", "Tọa độ không có tại Maven Central đã kiểm tra.", item["id"], url))
        elif status == "unavailable":
            diagnostics.append(domain.issue("REGISTRY_UNAVAILABLE", "Chưa xác minh được tọa độ tại Maven Central.", item["id"], url))
        if item["ready"] and item["key"] in observed and item["scan_version"] not in observed[item["key"]]:
            diagnostics.append(domain.issue("ARTIFACT_CONFLICT", "Bằng chứng JAR chỉ ra version khác trong phạm vi đã quan sát.", item["id"]))
    baseline = audit if "sbom" in inputs else None
    supported = not any(issue["code"] == "UNSUPPORTED_FORMAT" for issue in audit["issues"])
    proposals = recovery.suggest(items, metadata, registry, artifact_only=baseline is None) if config["workflow"] == "recover" and supported else []
    recovery.annotate_version_checks(proposals, outer)
    recovery.apply_declared_versions(proposals, outer, artifact_only=baseline is None)
    recovery.group_variants(proposals)
    if baseline is None and config["workflow"] == "audit":
        proposals = []
        diagnostics.append(domain.issue("ARTIFACT_INVENTORY_SCOPE", f"Đã nhận diện {len(observed)} tọa độ Maven từ metadata."))
    audit["issues"].extend(diagnostics)
    try:
        evidence = _evidence_base(row, DATA / "uploads" / inputs["jar"]["file"] if "jar" in inputs else None,
                                  evidence_engine, outer, evidence_reference)
    except Exception:  # evidence must never break the analysis itself
        logger.exception("Evidence trace (steps 1–2) failed for %s", row.get("id"))
        evidence = None
    return {
        "schema": PAYLOAD_SCHEMA,
        "document": original,
        "audit": audit,
        "baseline": baseline is not None,
        "proposals": proposals,
        "runtime": runtime_used,
        "outer_identity": outer.to_dict() if outer else None,
        "vex_evidence": [],
        "observed_hash_count": len(observed_class_hashes),
        "_observed_hashes": observed_class_hashes,
        "evidence": evidence,
    }


def automatic(payload: dict, decisions: dict, events: list) -> None:
    for proposal in payload["proposals"]:
        choices = proposal["candidates"]
        pid = proposal["id"]
        if pid in decisions or len(choices) != 1 or choices[0]["confidence"] != "high":
            continue
        choice = choices[0]
        version_check = choice.get("version_check", {})
        if version_check.get("status") in {"unconfirmed", "conflict"}:
            continue
        decision = {"action": "accept", "candidate": choice, "note": "Áp dụng tự động từ bằng chứng mạnh.", "evidence": version_check.get("detail", "")}
        decisions[pid] = decision
        events.append({"id": pid, "action": "accept", "before": None, "decision": decision, "at": now(), "actor": "automatic"})


def upgrade(payload: dict) -> None:
    """Give a payload stored by an older version the declared versions and variant groups of the current one."""
    if payload.get("schema", 1) >= PAYLOAD_SCHEMA:
        return
    stored = payload.get("outer_identity") or {}
    outer = OuterIdentity(**{k: v for k, v in stored.items() if k in OuterIdentity.__dataclass_fields__}) if stored else None
    recovery.apply_declared_versions(payload["proposals"], outer, artifact_only=not payload["baseline"])
    recovery.group_variants(payload["proposals"])
    payload["schema"] = PAYLOAD_SCHEMA


def _fingerprint(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=sorted).encode()).hexdigest()


def evaluate(payload: dict, decisions: dict, snapshot: dict | None, config: dict | None = None,
             *, analysis_id: str | None = None, revision: int | None = None) -> None:
    config = config or {}
    upgrade(payload)
    proposals = payload["proposals"]
    variants = {
        mode: domain.inventory(domain.build_revision(payload["document"], proposals, decisions, preview=mode == "preview"))
        for mode in ("preview", "approved")
    }
    original = payload["audit"]["components"] if payload["baseline"] else None
    coords = {
        coordinate for inventory in [original or [], *(v["components"] for v in variants.values())]
        for item in inventory if (coordinate := assessment.coordinate(item))
    }
    # Method comparison follows the versions actually in use; the advisory lookup also covers the alternatives.
    in_use = set(coords)
    in_use.update((c["key"], c["version"]) for p in proposals for c in domain.chosen_candidates(p, decisions, preview=True))
    outer_dict = payload.get("outer_identity")
    if outer_dict and outer_dict.get("gav"):
        in_use.add((f"{outer_dict['group']}:{outer_dict['artifact']}", outer_dict["version"]))
    coords = in_use | {
        (item["key"], item["version"]) for p in proposals if not domain.is_inactive_variant(p, decisions) for item in p["candidates"]
    }
    report_step(analysis_id, 1)

    results = {}
    scan_error = None
    osv_zip = None
    if snapshot:
        root = DATA / "snapshots" / snapshot["sha256"]
        binary = DATA / "scanners" / snapshot["scanner_sha256"] / "osv-scanner"
        try:
            if recovery.digest(binary) != snapshot["scanner_sha256"]:
                raise ValueError("Binary OSV-Scanner khác checksum của lượt phân tích.")
            if recovery.digest(root / "osv-scalibr/Maven/all.zip") != snapshot["sha256"]:
                raise ValueError("Snapshot OSV không khớp checksum đã lưu.")
            results = assessment.scan(binary, root, coords)
            osv_zip = root / "osv-scalibr/Maven/all.zip"
        except (OSError, ValueError, subprocess.SubprocessError) as err:
            scan_error = str(err)
    elif coords:
        scan_error = "Chưa cài snapshot OSV Maven."

    # 1) Annotate Advisory-Equivalence classes on all proposals
    assessment.annotate_advisory_equivalence(proposals, results)

    # 2) Run pluggable Method-Level VEX Evidence Engine when a JAR was supplied
    vex_evidence: list[dict] = []
    guessed: dict[str, dict] = {}
    inputs = config.get("inputs") or {}
    if "jar" in inputs:
        artifact = DATA / "uploads" / inputs["jar"]["file"]
        if artifact.is_file():
            retrieved_gas = {c["key"] for p in proposals for c in domain.chosen_candidates(p, decisions, preview=True)}
            if outer_dict and outer_dict.get("gav"):
                retrieved_gas.add(f"{outer_dict['group']}:{outer_dict['artifact']}")
            declared_affected_gas = {key for (key, ver), advs in results.items() if advs and (key, ver) in in_use}
            declared_cves_by_ga: dict[str, set[str]] = {}
            for (key, ver), advs in results.items():
                if advs and (key, ver) in in_use:
                    declared_cves_by_ga.setdefault(key, set()).update(a["id"] for a in advs if a.get("id"))
            class_hashes = set(payload.get("_observed_hashes") or [])
            eng_used = (payload.get("runtime") or {}).get("engine")
            outer_obj = OuterIdentity(**{k: v for k, v in outer_dict.items() if k in OuterIdentity.__dataclass_fields__}) if outer_dict else None
            versions_by_ga: dict[str, set[str]] = {}
            for key, ver in in_use:
                versions_by_ga.setdefault(key, set()).add(ver)
            guesses = {
                p["key"]: (sorted(versions_by_ga[p["key"]]), bounds, (decisions.get(p["id"]) or {}).get("action") in {"accept", "edit"})
                for p in proposals if (bounds := domain.guess_bounds(p)) and domain.chosen_candidates(p, decisions, preview=True)
            }
            if osv_zip and guesses:
                reported: dict[str, set[str]] = {}
                for (key, ver), advs in results.items():
                    if (key, ver) in in_use:
                        reported.setdefault(key, set()).update(i for a in advs for i in (a["id"], a["osv_id"]))
                guessed = recovery.lookup_guessed(RUNTIME, osv_zip, guesses, reported, online=bool(config.get("registry")))
            forms = recovery.method_forms_path(RUNTIME)
            engine_state = (bool(config.get("registry")), recovery.digest(forms) if forms.is_file() else "", RESOLVER_VERSION)
            keys = {
                ga: _fingerprint(ga in retrieved_gas, ga in declared_affected_gas, declared_cves_by_ga.get(ga, set()),
                                 versions_by_ga.get(ga, set()), engine_state, guessed.get(ga))
                for ga in retrieved_gas | declared_cves_by_ga.keys()
            }
            # Same library, version, CVEs and engine give the same verdicts, so a decision about one library
            # (or about an alert) does not repeat the comparison for the others.
            known = payload.get("_vex_keys") or {}
            changed = {ga for ga, key in keys.items() if known.get(ga) != key}
            vex_evidence = [v for v in [*(payload.get("vex_evidence") or []), *(payload.get("other_cves") or [])]
                            if v["ga"] in keys and v["ga"] not in changed]
            if changed:
                report_step(analysis_id, 2)
                vex_evidence += recovery.evaluate_method_vex(
                    RUNTIME,
                    artifact,
                    retrieved_gas & changed,
                    declared_affected_gas=declared_affected_gas,
                    declared_cves_by_ga={ga: cves for ga, cves in declared_cves_by_ga.items() if ga in changed},
                    class_hashes=class_hashes if eng_used != "norm" else None,
                    norm_class_hashes=class_hashes if eng_used == "norm" else None,
                    outer=outer_obj,
                    allow_online_ondemand=bool(config.get("registry")),
                    report=lambda done, total: report_step(analysis_id, 2, done, total),
                    versions_by_ga=versions_by_ga,
                    guessed={ga: found for ga, found in guessed.items() if ga in changed},
                    osv_zip=osv_zip,
                )
                vex_evidence.sort(key=lambda v: (v.get("profile_source") != "curated", v["ga"]))
            payload["_vex_keys"] = keys
    # Far from the guessed version only a proven flaw is an alert; the rest is listed apart and stays out of the files.
    payload["other_cves"] = [v for v in vex_evidence if triage.is_unlikely(v)]
    payload["vex_evidence"] = vex_evidence = [v for v in vex_evidence if not triage.is_unlikely(v)]
    payload["looked_up"] = sorted(guessed)

    # 3) Build pre-recovery baseline SBOM + post-recovery enriched CycloneDX 1.6 + VEX bundles
    #    and run multi-scanner comparison (OSV, Trivy, Grype) on BOTH before and after recovery.
    policy = config.get("emission_policy") or "P4_representative_vex"
    if policy not in EMISSION_POLICIES:
        policy = "P4_representative_vex"
    selected_scanners = config.get("scanners") or [s for s, ok in assessment.scanner_availability(RUNTIME).items() if ok]
    artifact_name = (inputs.get("jar") or {}).get("name") or (inputs.get("sbom") or {}).get("name") or "artifact"

    report_step(analysis_id, 3, 0, 3)
    stored = (payload.get("before_after") or {}).get("before") or {}
    reusable = payload.get("_before_sbom") and set(stored.get("scanners") or {}) == set(selected_scanners) and not any(
        r.get("error") for r in stored["scanners"].values())
    if reusable:  # the input does not depend on review decisions
        before_sbom, before_source, before_scanners = payload["_before_sbom"], stored["source"], stored["scanners"]
    else:
        before_sbom, before_source = domain.build_baseline_sbom(
            payload["document"],
            has_uploaded_sbom=bool(payload["baseline"]),
            artifact_name=artifact_name,
            outer_dict=outer_dict,
        )
        before_scanners = assessment.scan_sbom_multi_scanner(
            RUNTIME,
            before_sbom,
            selected_scanners=selected_scanners,
        )
    before_components = domain.summarize_sbom_components(before_sbom)

    multi_scanner = {}
    after_summary = {}
    bundles: dict[str, dict] = {}
    scan_cache: dict[tuple[str, str, str], dict] = {}
    vex_by_mode = {"preview": vex_evidence, "approved": triage.confirmed_vex(
        vex_evidence, decisions, triage.confirmed_libraries(variants, outer_dict))}
    for position, mode in enumerate(("preview", "approved"), 1):
        report_step(analysis_id, 3, position, 3)
        bundle = domain.build_enriched_bundle(
            payload["document"],
            proposals,
            decisions,
            artifact_name=artifact_name,
            outer_dict=outer_dict,
            vex_dicts=vex_by_mode[mode],
            policy=policy,
            preview=(mode == "preview"),
        )
        bundles[mode] = bundle
        cache_key = (
            json_string(bundle["sbom"].get("components") or []),
            json_string(bundle["sbom"].get("vulnerabilities") or []),
            bundle.get("osv_toml") or "",
        )
        if cache_key in scan_cache:
            ms_res = scan_cache[cache_key]
        else:
            ms_res = assessment.scan_bundle_multi_scanner(
                RUNTIME,
                bundle,
                vex_items=vex_by_mode[mode],
                selected_scanners=selected_scanners,
            )
            scan_cache[cache_key] = ms_res
        multi_scanner[mode] = ms_res
        after_components = domain.summarize_sbom_components(bundle["sbom"])
        after_summary[mode] = {
            "policy": policy,
            "spec_version": bundle["sbom"].get("specVersion", "1.6"),
            "component_count": len(after_components),
            "components": after_components,
            "vex_count": len(vex_by_mode[mode]),
            "has_vex": bool(bundle.get("cyclonedx_vex") or bundle.get("openvex") or bundle.get("osv_toml")),
            "scanners": ms_res,
            "component_diff": domain.diff_sbom_components(before_components, after_components),
            "scanner_diff": assessment.diff_scanner_results(before_scanners, ms_res),
        }

    try:
        _record_evaluation(payload, analysis_id, revision, (DATA / "uploads" / inputs["jar"]["file"]) if "jar" in inputs else None,
                           vex_evidence, before_sbom, before_scanners, multi_scanner, bundles, decisions, vex_by_mode)
    except Exception:  # evidence must never break the analysis itself
        logger.exception("Evidence trace (steps 3–4) failed for %s", analysis_id)
        for results in [before_scanners, *multi_scanner.values()]:
            for res in (results or {}).values():
                _externalize_raw(res, "dropped", {})

    payload["_before_sbom"] = before_sbom
    payload["before_after"] = {
        "before": {
            "source": before_source,
            "spec_version": before_sbom.get("specVersion", "1.6"),
            "component_count": len(before_components),
            "components": before_components,
            "scanners": before_scanners,
        },
        "after": after_summary,
    }
    payload["scan_error"] = scan_error
    payload["emission_policy"] = policy
    payload["variants"] = variants
    payload["multi_scanner"] = multi_scanner
    payload["impact"] = {
        mode: assessment.make_impact(original, v["components"], proposals, decisions, results)
        for mode, v in variants.items()
    }


def worker(stop: threading.Event, signal: threading.Event) -> None:
    while not stop.is_set():
        with db(write=True) as connection:
            queued = connection.execute("SELECT id FROM analyses WHERE status='queued' ORDER BY created LIMIT 1").fetchone()
            if queued:
                id = queued["id"]
                row = decode_row(analysis_row(connection, id))
                connection.execute("UPDATE analyses SET status='running' WHERE id=?", (id,))
        if not queued:
            signal.wait(0.8)
            signal.clear()
            continue
        try:
            config = row["config"]
            payload = row["payload"]
            decisions = row["decisions"]
            events = row["events"]
            if not payload:
                report_step(id, 0)
                payload = prepare(row)
                if config["policy"] == "auto":
                    automatic(payload, decisions, events)
                with db(write=True) as connection:
                    connection.execute("UPDATE analyses SET payload=?, decisions=?, events=?, revision=? WHERE id=?",
                                       (json_string(payload), json_string(decisions), json_string(events), len(events), id))
                row["revision"] = len(events)
            evaluate(payload, decisions, config["snapshot"], config=config, analysis_id=id, revision=row["revision"])
            payload["summary"] = triage.build_view(payload, decisions, config)["summary"]
            with db(write=True) as connection:
                # A decision made while this ran is not in the result yet, so evaluate once more.
                connection.execute(
                    "UPDATE analyses SET payload=?, status=CASE WHEN revision=? THEN 'complete' ELSE 'queued' END, error=NULL WHERE id=?",
                    (json_string(payload), row["revision"], id))
        except Exception as err:
            logger.exception("Analysis %s failed", id)
            message = str(err)[:600] if isinstance(err, ValueError) else "Lượt phân tích gặp lỗi. Xem nhật ký dịch vụ."
            with db(write=True) as connection:
                connection.execute("UPDATE analyses SET status='failed', error=? WHERE id=?", (message, id))
        finally:
            _progress.pop(id, None)


wake = threading.Event()


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize()
    stop = threading.Event()
    thread = threading.Thread(target=worker, args=(stop, wake), name="sbom-analysis", daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        wake.set()
        thread.join(timeout=3)


app = FastAPI(title="SBOM Studio", version="0.2.0", lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"])


@app.middleware("http")
async def local_mutation(request: Request, call_next):
    origin = request.headers.get("origin")
    if request.method not in {"GET", "HEAD", "OPTIONS"} and origin:
        if urlsplit(origin).netloc != request.headers.get("host"):
            return JSONResponse({"detail": "Nguồn yêu cầu không khớp workspace."}, status_code=403)
    return await call_next(request)


class Name(BaseModel):
    name: str = Field(min_length=1, max_length=100)


class Review(BaseModel):
    revision: int
    proposal: str
    action: str
    candidate: int | None = None
    version: str | None = Field(default=None, max_length=200)
    note: str = Field(default="", max_length=2000)
    evidence: str = Field(default="", max_length=1200)


class Decision(BaseModel):
    """One library decision (`proposal`) or one alert decision (`cve` + `ga`)."""

    action: str
    proposal: str | None = None
    cve: str | None = None
    ga: str | None = None
    candidate: int | None = None
    version: str | None = Field(default=None, max_length=200)
    evidence: str = Field(default="", max_length=1200)


class Decisions(BaseModel):
    revision: int
    items: list[Decision] = Field(min_length=1, max_length=1000)
    note: str = Field(default="", max_length=2000)


@app.get("/api/v1/config")
def config():
    return {
        "application": "SBOM Studio",
        "schema": 2,
        "core_version": CORE_VERSION,
        "jar_matcher": JAR_MATCHER,
        "snapshot": current_snapshot(),
        "engines": {profile: recovery.engine_available(RUNTIME, profile) for profile in sorted(PROFILES)},
        "references": {profile: recovery.reference_info(RUNTIME, profile) for profile in sorted(PROFILES)},
        "method_forms": recovery.method_forms_count(RUNTIME),
        "scanners": assessment.scanner_availability(RUNTIME),
        "emission_policies": list(EMISSION_POLICIES),
        "research_suites": research.list_suites(ROOT),
    }


@app.get("/api/v1/workspace")
def workspace():
    with db() as connection:
        found = {table: [dict(row) for row in connection.execute(query)] for table, query in {
            "projects": "SELECT * FROM projects ORDER BY created",
            "releases": "SELECT * FROM releases ORDER BY created DESC",
            "analyses": """SELECT id, release, created, status, revision, json_extract(config, '$.core_version') AS core_version,
                           json_extract(config, '$.inputs.jar.name') AS jar, json_extract(config, '$.inputs.sbom.name') AS sbom,
                           json_extract(payload, '$.summary') AS summary
                           FROM analyses ORDER BY created DESC""",
        }.items()}
    for row in found["analyses"]:
        row["summary"] = json.loads(row["summary"]) if row["summary"] else None
    return found


def insert_named(table: str, name: str, project: str | None = None) -> dict:
    name = name.strip()
    if not name:
        raise HTTPException(422, "Tên không được để trống.")
    record = {"id": uid(), "name": name, "created": now()}
    try:
        with db(write=True) as connection:
            if table == "projects":
                connection.execute("INSERT INTO projects VALUES (:id,:name,:created)", record)
            else:
                record["project"] = project
                connection.execute("INSERT INTO releases VALUES (:id,:project,:name,:created)", record)
    except sqlite3.IntegrityError as err:
        raise HTTPException(409, "Tên đã tồn tại hoặc project không hợp lệ.") from err
    return record


def quick_release(name: str) -> str:
    """Where a file goes when no project was chosen: one shared project, one entry per file name."""
    def find() -> tuple[str | None, str | None]:
        with db() as connection:
            project = connection.execute("SELECT id FROM projects WHERE name=?", (QUICK_PROJECT,)).fetchone()
            release = project and connection.execute(
                "SELECT id FROM releases WHERE project=? AND name=?", (project["id"], name[:100])).fetchone()
        return (project and project["id"]), (release and release["id"])

    project, release = find()
    return release or insert_named("releases", name[:100], project or insert_named("projects", QUICK_PROJECT)["id"])["id"]


@app.post("/api/v1/projects", status_code=201)
def create_project(request: Name):
    return insert_named("projects", request.name)


@app.post("/api/v1/projects/{project}/releases", status_code=201)
def create_release(project: str, request: Name):
    return insert_named("releases", request.name, project)


@app.post("/api/v1/analyses", status_code=202)
def create_analysis(
    release: str = Form(""), mode: str = Form(""), workflow: str = Form("recover"), engine: str = Form("norm"),
    policy: str = Form("review"), emission_policy: str = Form("P4_representative_vex"),
    scanners: str = Form("osv,trivy,grype"), registry: bool = Form(False),
    sbom: UploadFile | None = File(None), jar: UploadFile | None = File(None),
):
    mode = mode or ("artifact-assisted" if sbom and jar else "sbom-only" if sbom else "artifact-only")
    if mode not in MODES or workflow not in {"recover", "audit"} or engine not in PROFILES or policy not in {"review", "auto"}:
        raise HTTPException(422, "Cấu hình phân tích chưa hợp lệ.")
    if emission_policy not in EMISSION_POLICIES:
        raise HTTPException(422, "Chính sách xuất SBOM/VEX chưa hợp lệ.")
    if bool(sbom) != (mode != "artifact-only") or bool(jar) != (mode != "sbom-only"):
        raise HTTPException(422, "Chọn một tệp JAR hoặc SBOM để kiểm tra." if not (sbom or jar) else "Tệp đầu vào chưa khớp chế độ phân tích.")
    if mode == "artifact-only" and workflow == "audit":
        raise HTTPException(422, "JAR-only cần tạo inventory trước khi audit.")
    chosen_scanners = [s.strip() for s in scanners.split(",") if s.strip() in ALL_SCANNERS] or ["osv"]
    if release:
        with db() as connection:
            if not connection.execute("SELECT id FROM releases WHERE id=?", (release,)).fetchone():
                raise HTTPException(404, "Release không tồn tại.")
    inputs = {}
    if sbom:
        inputs["sbom"] = save_upload(sbom, ".json", MAX_SBOM)
    if jar:
        inputs["jar"] = save_upload(jar, ".jar", MAX_JAR, also=(".war",))
    release = release or quick_release((inputs.get("jar") or inputs["sbom"])["name"])
    manifest = recovery.reference_manifest(RUNTIME, engine)
    configuration = {
        "core_version": CORE_VERSION,
        "mode": mode, "workflow": workflow, "engine": engine, "policy": policy,
        "emission_policy": emission_policy, "scanners": chosen_scanners, "registry": registry,
        "inputs": inputs, "snapshot": freeze_snapshot(current_snapshot()),
        "references": recovery.digest(manifest) if manifest.is_file() and jar else None,
    }
    id = uid()
    with db(write=True) as connection:
        connection.execute("INSERT INTO analyses (id, release, created, status, config) VALUES (?,?,?,'queued',?)",
                           (id, release, now(), json_string(configuration)))
    wake.set()
    return {"id": id, "status": "queued"}


class Rerun(BaseModel):
    online: bool | None = None


@app.post("/api/v1/analyses/{id}/rerun", status_code=202)
def rerun(id: str, request: Rerun):
    """New analysis of the same files with the current engine. The reviewer's own decisions carry over."""
    with db() as connection:
        row = decode_row(analysis_row(connection, id))
    configuration = row["config"]
    if any(not (DATA / "uploads" / item["file"]).is_file() for item in configuration["inputs"].values()):
        raise HTTPException(410, "Tệp gốc không còn trong workspace. Tải lại tệp để kiểm tra.")
    manifest = recovery.reference_manifest(RUNTIME, configuration["engine"])
    configuration.update(
        core_version=CORE_VERSION, snapshot=freeze_snapshot(current_snapshot()),
        references=recovery.digest(manifest) if manifest.is_file() and "jar" in configuration["inputs"] else None,
    )
    if request.online is not None:
        configuration["registry"] = request.online
    events = [e for e in row["events"] if e.get("actor") != "automatic"]
    kept = {e["id"] for e in events}
    decisions = {key: value for key, value in row["decisions"].items() if key in kept}
    new = uid()
    with db(write=True) as connection:
        connection.execute(
            "INSERT INTO analyses (id, release, created, status, config, decisions, events) VALUES (?,?,?,'queued',?,?,?)",
            (new, row["release"], now(), json_string(configuration), json_string(decisions), json_string(events)))
    wake.set()
    return {"id": new, "status": "queued"}


@app.get("/api/v1/analyses/{id}/status")
def get_status(id: str):
    with db() as connection:
        row = connection.execute("SELECT status, revision, error FROM analyses WHERE id=?", (id,)).fetchone()
    if not row:
        raise HTTPException(404, "Không tìm thấy lượt phân tích.")
    return {**dict(row), "steps": list(STEPS), "progress": progress_of(id) if row["status"] == "running" else None}


@app.get("/api/v1/analyses/{id}")
def get_analysis(id: str):
    with db() as connection:
        row = decode_row(analysis_row(connection, id))
    row["view"] = None
    if row["payload"]:
        if "before_after" in row["payload"]:
            row["view"] = triage.build_view(row["payload"], row["decisions"], row["config"], status=row["status"])
        row["payload"].pop("_vex_keys", None)
        row["payload"].pop("document", None)
        row["payload"].pop("_observed_hashes", None)
        row["payload"].pop("_before_sbom", None)
        ev = row["payload"].pop("evidence", None)
        row["payload"]["evidence_recorded"] = bool(ev and ev.get("evaluation"))
    return row


@app.get("/api/v1/analyses/{id}/evidence")
def get_evidence(id: str):
    with db() as connection:
        row = decode_row(analysis_row(connection, id))
    ev = (row["payload"] or {}).get("evidence")
    if not ev or not ev.get("evaluation"):
        return dict(EVIDENCE_NOT_RECORDED, status=row["status"])
    return {"recorded": True, "status": row["status"], **ev}


@app.get("/api/v1/analyses/{id}/evidence/files/{name:path}")
def get_evidence_file(id: str, name: str):
    with db() as connection:
        row = decode_row(analysis_row(connection, id))
    ev = (row["payload"] or {}).get("evidence") or {}
    current = (ev.get("evaluation") or {}).get("id")
    if not current:
        raise HTTPException(404, "Lượt chạy này chưa lưu bằng chứng.")
    base = (DATA / "runs" / row["id"] / current).resolve()
    target = (base / name).resolve()
    if base not in target.parents or not target.is_file():
        raise HTTPException(404, "Không có tệp này trong lượt chạy.")
    media = "application/json" if target.suffix in {".json", ".sarif"} else "text/plain; charset=utf-8"
    return FileResponse(target, media_type=media, filename=f"{row['id'][:8]}-{current}-{name.replace('/', '-')}")


def _undo(row: dict, target: str) -> tuple[dict | None, int]:
    events = row["events"]
    undone = {e.get("undoes") for e in events if e["action"] == "undo"}
    index = next((i for i in range(len(events) - 1, -1, -1)
                  if i not in undone and events[i]["id"] == target and events[i]["action"] != "undo"), None)
    if index is None:
        raise HTTPException(409, "Chưa có quyết định để hoàn tác.")
    return events[index]["before"], index


def _decide(row: dict, target: str, action: str, decision: dict | None, reverse: int | None = None) -> None:
    previous = row["decisions"].get(target)
    if decision:
        row["decisions"][target] = decision
    else:
        row["decisions"].pop(target, None)
    row["events"].append({"id": target, "action": action, "before": previous, "decision": decision,
                          "undoes": reverse, "at": now(), "actor": "local"})


def _decide_library(row: dict, item: Decision, note: str, guess_alerts: dict[str, int]) -> None:
    proposal = next((p for p in row["payload"]["proposals"] if p["id"] == item.proposal), None)
    if not proposal:
        raise HTTPException(404, "Không có đề xuất này.")
    if item.action == "undo":
        decision, reverse = _undo(row, item.proposal)
        return _decide(row, item.proposal, "undo", decision, reverse)
    if item.action not in {"accept", "edit", "reject", "defer"}:
        raise HTTPException(422, "Quyết định review không hợp lệ.")
    selected = None
    if item.action in {"accept", "edit"}:
        if guess_alerts.get(item.proposal) and not note.strip():
            raise HTTPException(422, f"Ghi vì sao bạn biết đúng phiên bản: việc này bỏ {guess_alerts[item.proposal]} cảnh báo của các phiên bản khác.")
        if item.candidate is not None and 0 <= item.candidate < len(proposal["candidates"]):
            selected = proposal["candidates"][item.candidate].copy()
        elif proposal["default"]:
            selected = proposal["default"].copy()
        if selected is None:
            raise HTTPException(422, "Chọn một ứng viên trước khi áp dụng.")
        if item.action == "edit":
            if not domain.exact_version(item.version):
                raise HTTPException(422, "Nhập phiên bản Maven cụ thể.")
            selected["version"] = item.version
            purl = domain.parse_purl(selected["purl"])
            selected["purl"] = purl._replace(version=item.version).to_string()
    _decide(row, item.proposal, item.action, {"action": item.action, "candidate": selected, "note": note, "evidence": item.evidence})


def _decide_alert(row: dict, item: Decision, note: str, alerts: dict[str, dict]) -> None:
    target = triage.alert_id(item.cve or "", item.ga or "")
    if target not in alerts:
        raise HTTPException(404, "Không có cảnh báo này trong kết quả.")
    if item.action == "undo":
        decision, reverse = _undo(row, target)
        return _decide(row, target, "undo", decision, reverse)
    if item.action not in {"ignore", "keep"}:
        raise HTTPException(422, "Quyết định review không hợp lệ.")
    if item.action == "ignore" and not alerts[target]["can_ignore"]:
        raise HTTPException(422, "Chưa đủ bằng chứng để bỏ qua cảnh báo này.")
    if item.action == "ignore" and not note.strip():
        raise HTTPException(422, "Ghi lý do bỏ qua để người khác kiểm tra lại được.")
    _decide(row, target, item.action, {"action": item.action, "note": note.strip()})


def _review(id: str, revision: int, items: list[Decision], note: str) -> dict:
    with db(write=True) as connection:
        row = decode_row(analysis_row(connection, id))
        if row["revision"] != revision or "before_after" not in (row["payload"] or {}):
            raise HTTPException(409, "Kết quả vừa thay đổi. Tải lại trang rồi thử lại.")
        view = triage.build_view(row["payload"], row["decisions"], row["config"])
        alerts = {alert["id"]: alert for alert in view["alerts"]}
        for item in items:
            if item.proposal is None:
                _decide_alert(row, item, note, alerts)
            else:
                _decide_library(row, item, note, {lib["id"]: lib["guess_alerts"] for lib in view["libraries"]})
        connection.execute(
            "UPDATE analyses SET decisions=?, events=?, revision=?, status=CASE status WHEN 'running' THEN 'running' ELSE 'queued' END "
            "WHERE id=?",
            (json_string(row["decisions"]), json_string(row["events"]), row["revision"] + 1, id),
        )
    wake.set()
    return {"id": id, "status": "queued", "revision": revision + 1}


@app.post("/api/v1/analyses/{id}/review", status_code=202)
def review(id: str, request: Review):
    item = Decision(proposal=request.proposal, action=request.action, candidate=request.candidate,
                    version=request.version, evidence=request.evidence)
    return _review(id, request.revision, [item], request.note)


@app.post("/api/v1/analyses/{id}/decisions", status_code=202)
def decide(id: str, request: Decisions):
    """Record several library and alert decisions at once, so a bulk action re-runs the scanners once."""
    return _review(id, request.revision, request.items, request.note)


def _baseline_sbom(row: dict) -> tuple[dict, str]:
    payload = row["payload"]
    if payload.get("_before_sbom"):
        src = (payload.get("before_after") or {}).get("before", {}).get("source")
        return payload["_before_sbom"], src or ("uploaded_sbom" if payload.get("baseline") else "jar_metadata_baseline")
    inputs = (row["config"] or {}).get("inputs") or {}
    artifact_name = (inputs.get("jar") or {}).get("name") or (inputs.get("sbom") or {}).get("name") or row["release_name"]
    return domain.build_baseline_sbom(
        payload["document"],
        has_uploaded_sbom=bool(payload.get("baseline")),
        artifact_name=artifact_name,
        outer_dict=payload.get("outer_identity"),
    )


def _vex_for(row: dict, target: str) -> list[dict]:
    vex = row["payload"].get("vex_evidence") or []
    if target == "preview":
        return vex
    libraries = triage.confirmed_libraries(row["payload"]["variants"], row["payload"].get("outer_identity"))
    return triage.confirmed_vex(vex, row["decisions"], libraries)


def _export_bundle(row: dict, target: str) -> dict:
    payload = row["payload"]
    config = row["config"]
    inputs = config.get("inputs") or {}
    artifact_name = (inputs.get("jar") or {}).get("name") or (inputs.get("sbom") or {}).get("name") or row["release_name"]
    policy = config.get("emission_policy") or "P4_representative_vex"
    return domain.build_enriched_bundle(
        payload["document"],
        payload["proposals"],
        row["decisions"],
        artifact_name=artifact_name,
        outer_dict=payload.get("outer_identity"),
        vex_dicts=_vex_for(row, target),
        policy=policy,
        preview=(target == "preview"),
    )


@app.get("/api/v1/analyses/{id}/sbom-diff")
def sbom_diff(id: str, target: str = "preview"):
    with db() as connection:
        row = decode_row(analysis_row(connection, id))
    if row["status"] != "complete" or target not in {"preview", "approved"}:
        raise HTTPException(409, "Chờ kết quả của revision trước khi xem SBOM Trước / Sau.")
    before_sbom, before_source = _baseline_sbom(row)
    bundle = _export_bundle(row, target)
    return {
        "target": target,
        "before_source": before_source,
        "before_sbom": before_sbom,
        "after_sbom": bundle["sbom"],
        "cyclonedx_vex": bundle.get("cyclonedx_vex"),
        "openvex": bundle.get("openvex"),
        "osv_toml": bundle.get("osv_toml"),
    }


def _analysis_jar(row: dict) -> tuple[Path, dict]:
    jar_info = ((row.get("config") or {}).get("inputs") or {}).get("jar")
    if not jar_info:
        raise HTTPException(404, "Lượt phân tích này không có tệp JAR đầu vào.")
    artifact = DATA / "uploads" / jar_info["file"]
    if not artifact.is_file():
        raise HTTPException(404, "Không tìm thấy tệp JAR đã lưu trên đĩa.")
    return artifact, jar_info


@app.get("/api/v1/analyses/{id}/jar-tree")
def analysis_jar_tree(id: str):
    with db() as connection:
        row = decode_row(analysis_row(connection, id))
    artifact, jar_info = _analysis_jar(row)
    try:
        tree = recovery.inspect_jar_tree(artifact, jar_info["name"])
    except ValueError as err:
        raise HTTPException(422, str(err)) from err
    tree["sha256"] = jar_info.get("sha256", "")
    return tree


@app.get("/api/v1/analyses/{id}/jar-entry")
def analysis_jar_entry(id: str, path: str):
    with db() as connection:
        row = decode_row(analysis_row(connection, id))
    artifact, _ = _analysis_jar(row)
    try:
        return recovery.inspect_jar_entry(artifact, path)
    except KeyError as err:
        raise HTTPException(404, str(err)) from err
    except ValueError as err:
        raise HTTPException(422, str(err)) from err


@app.post("/api/v1/inspect-jar-tree")
def inspect_jar_preview(jar: UploadFile = File(...)):
    name = Path((jar.filename or "").replace("\\", "/")).name
    if not name.lower().endswith((".jar", ".war")):
        raise HTTPException(422, "Cần tệp .jar hoặc .war.")
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(prefix="studio-preview-", suffix=".jar", delete=False) as tmp:
            tmp_path = Path(tmp.name)
            size = 0
            while block := jar.file.read(1024 * 1024):
                size += len(block)
                if size > MAX_JAR:
                    raise HTTPException(413, f"{name} vượt giới hạn dung lượng.")
                tmp.write(block)
        return recovery.inspect_jar_tree(tmp_path, name)
    except ValueError as err:
        raise HTTPException(422, str(err)) from err
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


@app.get("/api/v1/analyses/{id}/exports/{kind}")
def export(id: str, kind: str, target: str = "preview"):
    with db() as connection:
        row = decode_row(analysis_row(connection, id))
    if row["status"] != "complete" or target not in {"preview", "approved"}:
        raise HTTPException(409, "Chờ kết quả của revision trước khi xuất.")
    payload = row["payload"]
    if kind == "cyclonedx-before":
        before_sbom, _ = _baseline_sbom(row)
        content, media, suffix = json_string(before_sbom), "application/json", "before.cdx.json"
    elif kind == "cyclonedx":
        bundle = _export_bundle(row, target)
        result = domain.prepare_export(bundle["sbom"])
        problems = domain.inventory(result)["issues"]
        blocking = [issue for issue in problems if issue["code"] in {"SCHEMA", "UNSUPPORTED_FORMAT", "DUPLICATE_REF", "UNRESOLVED_REF"}]
        if blocking:
            raise HTTPException(422, "CycloneDX còn lỗi chặn xuất: " + blocking[0]["detail"])
        content, media, suffix = json_string(result), "application/json", "cdx.json"
    elif kind == "cyclonedx-vex":
        bundle = _export_bundle(row, target)
        vex = bundle.get("cyclonedx_vex") or {
            "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
            "version": 1, "vulnerabilities": [],
        }
        content, media, suffix = json_string(vex), "application/json", "vex.cdx.json"
    elif kind == "openvex":
        bundle = _export_bundle(row, target)
        ov = bundle.get("openvex") or {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://sbom-recovery.local/vex/" + id,
            "author": "sbom-recovery-studio", "version": 1, "statements": [],
        }
        content, media, suffix = json_string(ov), "application/json", "openvex.json"
    elif kind == "osv-toml":
        bundle = _export_bundle(row, target)
        content = bundle.get("osv_toml") or "# No VEX suppressions generated for this analysis.\n"
        media, suffix = "text/plain; charset=utf-8", "osv-scanner.toml"
    elif kind == "sarif":
        inputs = row["config"].get("inputs") or {}
        artifact_name = (inputs.get("jar") or {}).get("name") or (inputs.get("sbom") or {}).get("name") or row["release_name"]
        vex_objs = [
            VexEvidence(**{k: v for k, v in ev.items() if k in VexEvidence.__dataclass_fields__})
            for ev in _vex_for(row, target)
        ]
        sarif = emit_sarif(artifact_uri=artifact_name, vex_items=vex_objs)
        content, media, suffix = json_string(sarif), "application/sarif+json", "sarif"
    elif kind == "review":
        content, media, suffix = json_string({
            "revision": row["revision"], "config": row["config"], "outer_identity": payload.get("outer_identity"),
            "proposals": payload["proposals"], "vex_evidence": payload.get("vex_evidence"), "other_cves": payload.get("other_cves"),
            "decisions": row["decisions"], "history": row["events"],
        }), "application/json", "review.json"
    elif kind == "audit":
        rows = "".join("<tr>" + "".join(f"<td>{html.escape(str(issue[k]))}</td>" for k in ("code", "detail", "path")) + "</tr>"
                       for issue in payload["audit"]["issues"])
        content = ('<!doctype html><meta charset="utf-8"><title>SBOM Audit</title><h1>SBOM Audit</h1>'
                   f'<p>{html.escape(row["project_name"])} · {html.escape(row["release_name"])}</p>'
                   '<table><thead><tr><th>Loại</th><th>Chi tiết</th><th>Vị trí</th></tr></thead><tbody>' + rows + '</tbody></table>')
        media, suffix = "text/html", "audit.html"
    elif kind in {"json", "csv"}:
        impact = payload["impact"][target]
        if kind == "json":
            ba = payload.get("before_after") or {}
            content = json_string({
                "revision": row["revision"], "snapshot": row["config"]["snapshot"], "target": target,
                "emission_policy": payload.get("emission_policy"), "multi_scanner": (payload.get("multi_scanner") or {}).get(target),
                "before_after": {"before": ba.get("before"), "after": (ba.get("after") or {}).get(target)} if ba else None,
                "vex_evidence": payload.get("vex_evidence"), "other_cves": payload.get("other_cves"), **impact,
            })
            media, suffix = "application/json", "findings.json"
        else:
            buffer = io.StringIO()
            writer = csv.writer(buffer)
            writer.writerow(["Component", "Advisory", "Severity", "Status", "Version before", "Version after"])
            for item in [*impact["findings"], *impact["candidates"]]:
                advisory = item["advisory"] or {}
                cells = [item["name"], advisory.get("id"), advisory.get("severity"), item["status"], item.get("before"), item.get("after")]
                writer.writerow([("'" + value) if value and value[0] in "=+-@\t\r" else value for value in cells])
            content, media, suffix = buffer.getvalue(), "text/csv", "findings.csv"
    else:
        raise HTTPException(404, "Không có định dạng báo cáo này.")
    return Response(content, media_type=media, headers={"Content-Disposition": f'attachment; filename="sbom-{id[:8]}.{suffix}"'})


@app.get("/api/v1/sample")
def sample():
    document = domain.new_document("SBOM Studio sample", "1.0.0")
    document["components"] = [
        {"type": "library", "name": "commons-text", "bom-ref": "text",
         "purl": "pkg:maven/org.apache.commons/commons-text@1.9"},
        {"type": "library", "name": "commons-io", "group": "commons-io", "version": "2.6", "bom-ref": "io"},
        {"type": "library", "name": "slf4j-api", "version": "2.0.9", "bom-ref": "slf4j",
         "purl": "pkg:maven/org.slf4j/slf4j-api@2.0.9"},
    ]
    document["dependencies"] = [{"ref": "studio-root", "dependsOn": ["text", "io", "slf4j"]},
                                *[{"ref": ref, "dependsOn": []} for ref in ("text", "io", "slf4j")]]
    return document


@app.get("/api/v1/research")
def score_pilot(method: str = "jnorm", baseline: str = "exact"):
    if method not in research.METHODS or baseline not in research.METHODS:
        raise HTTPException(422, "Chọn phương pháp và baseline đã hỗ trợ.")
    recorded = ROOT / "pilot/results/variants.csv"
    with recorded.open(newline="", encoding="utf-8") as handle:
        return research.metrics(handle, (method, baseline))


@app.get("/api/v1/research/suites")
def list_research_suites():
    return {"suites": research.list_suites(ROOT)}


@app.get("/api/v1/research/suites/{suite_id}")
def get_research_suite(suite_id: str):
    try:
        return research.load_suite(ROOT, suite_id)
    except KeyError as err:
        raise HTTPException(404, "Không tìm thấy bộ benchmark này.") from err
    except FileNotFoundError as err:
        raise HTTPException(404, "Chưa có dữ liệu benchmark. Hãy chạy script đánh giá trước.") from err


@app.get("/api/v1/compare")
def compare_releases(left: str, right: str):
    if left == right:
        raise HTTPException(422, "Chọn hai lượt phân tích khác nhau.")
    with db() as connection:
        first, second = [decode_row(analysis_row(connection, id)) for id in (left, right)]
    if first["project_id"] != second["project_id"]:
        raise HTTPException(422, "Hai lượt phải thuộc cùng project.")
    if any(r["status"] != "complete" for r in (first, second)):
        raise HTTPException(409, "Chờ hai lượt hoàn tất trước khi so sánh.")
    inventories = [r["payload"]["variants"]["approved"]["components"] for r in (first, second)]
    maps = []
    for items in inventories:
        index = {}
        for item in items:
            key = item["key"] or item["name"]
            index.setdefault(key, []).append(item)
        maps.append(index)
    changes = []
    for key in sorted(maps[0].keys() | maps[1].keys()):
        old, new = [index.get(key, []) for index in maps]
        versions = [[c["scan_version"] or c["version"] or "(chưa có version)" for c in items] for items in (old, new)]
        if any(len(items) > 1 for items in (old, new)):
            status = "Ghép nối nhập nhằng"
        elif not old:
            status = "Thêm component"
        elif not new:
            status = "Mất component"
        elif old[0]["ready"] and not new[0]["ready"]:
            status = "Mất dữ liệu quét"
        elif versions[0] != versions[1]:
            status = "Đổi version"
        else:
            continue
        changes.append({"key": key, "left": versions[0], "right": versions[1], "status": status})
    snapshot = second["config"]["snapshot"]
    warning = None
    impacts = [set(), set()]
    if not snapshot:
        warning = "Chưa có snapshot Maven để so sánh advisory."
    else:
        coords = {coordinate for items in inventories for item in items if (coordinate := assessment.coordinate(item))}
        try:
            lookup = assessment.scan(DATA / "scanners" / snapshot["scanner_sha256"] / "osv-scanner",
                                     DATA / "snapshots" / snapshot["sha256"], coords)
            if coords - lookup.keys():
                warning = "Một số tọa độ chưa được OSV đánh giá."
            for i, items in enumerate(inventories):
                for item in items:
                    impacts[i].update((item["key"], a["id"]) for a in lookup.get(assessment.coordinate(item), []))
        except (OSError, ValueError, subprocess.SubprocessError) as err:
            warning = str(err)
    plain = lambda entries: [{"component": key, "advisory": adv} for key, adv in sorted(entries)]
    return {
        "left": left, "right": right, "changes": changes,
        "snapshot": snapshot["sha256"] if snapshot else None, "warning": warning,
        "coverage": {"left": sum(c["ready"] for c in inventories[0]), "right": sum(c["ready"] for c in inventories[1])},
        "new": plain(impacts[1] - impacts[0]), "removed": plain(impacts[0] - impacts[1]),
    }


REVALIDATE = {"Cache-Control": "no-cache"}  # after an update the browser must not keep showing the old interface


@app.get("/")
def home():
    return FileResponse(UI / "index.html", headers=REVALIDATE)


app.mount("/assets", StaticFiles(directory=UI), name="assets")


@app.get("/{asset}")
def assets_from_index(asset: str):
    if asset not in {"styles.css", "app.js"}:
        raise HTTPException(404)
    return FileResponse(UI / asset, headers=REVALIDATE)
