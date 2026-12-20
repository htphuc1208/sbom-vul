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

from sbom_recovery.emitter import EMISSION_POLICIES, emit_sarif
from sbom_recovery.method_evidence import VexEvidence
from sbom_recovery.outer_identity import OuterIdentity

from . import assessment, domain, recovery, research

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
logger = logging.getLogger(__name__)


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


def save_upload(file: UploadFile, suffix: str, maximum: int) -> dict:
    name = Path((file.filename or "").replace("\\", "/")).name
    if not name.lower().endswith(suffix):
        raise HTTPException(422, f"Cần tệp {suffix}.")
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

    if "jar" in inputs:
        artifact = DATA / "uploads" / inputs["jar"]["file"]
        try:
            metadata, warnings, outer = recovery.inspect_jar_full(
                artifact, inputs["jar"]["name"], allow_checksum_lookup=bool(config.get("registry"))
            )
            diagnostics.extend(warnings)
        except ValueError as err:
            diagnostics.append(domain.issue("INVALID_JAR", str(err)))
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
    if baseline is None and config["workflow"] == "audit":
        proposals = []
        diagnostics.append(domain.issue("ARTIFACT_INVENTORY_SCOPE", f"Đã nhận diện {len(observed)} tọa độ Maven từ metadata."))
    audit["issues"].extend(diagnostics)
    return {
        "document": original,
        "audit": audit,
        "baseline": baseline is not None,
        "proposals": proposals,
        "runtime": runtime_used,
        "outer_identity": outer.to_dict() if outer else None,
        "vex_evidence": [],
        "observed_hash_count": len(observed_class_hashes),
        "_observed_hashes": observed_class_hashes,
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


def evaluate(payload: dict, decisions: dict, snapshot: dict | None, config: dict | None = None) -> None:
    config = config or {}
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
    coords.update((item["key"], item["version"]) for p in proposals for item in p["candidates"])
    outer_dict = payload.get("outer_identity")
    if outer_dict and outer_dict.get("gav"):
        coords.add((f"{outer_dict['group']}:{outer_dict['artifact']}", outer_dict["version"]))

    results = {}
    scan_error = None
    if snapshot:
        root = DATA / "snapshots" / snapshot["sha256"]
        binary = DATA / "scanners" / snapshot["scanner_sha256"] / "osv-scanner"
        try:
            if recovery.digest(binary) != snapshot["scanner_sha256"]:
                raise ValueError("Binary OSV-Scanner khác checksum của lượt phân tích.")
            if recovery.digest(root / "osv-scalibr/Maven/all.zip") != snapshot["sha256"]:
                raise ValueError("Snapshot OSV không khớp checksum đã lưu.")
            results = assessment.scan(binary, root, coords)
        except (OSError, ValueError, subprocess.SubprocessError) as err:
            scan_error = str(err)
    elif coords:
        scan_error = "Chưa cài snapshot OSV Maven."

    # 1) Annotate Advisory-Equivalence classes on all proposals
    assessment.annotate_advisory_equivalence(proposals, results)

    # 2) Run pluggable Method-Level VEX Evidence Engine when a JAR was supplied
    vex_evidence: list[dict] = []
    inputs = config.get("inputs") or {}
    if "jar" in inputs:
        artifact = DATA / "uploads" / inputs["jar"]["file"]
        if artifact.is_file():
            retrieved_gas = {c["key"] for p in proposals for c in p.get("candidates", []) if c.get("key")}
            if outer_dict and outer_dict.get("gav"):
                retrieved_gas.add(f"{outer_dict['group']}:{outer_dict['artifact']}")
            declared_affected_gas = {key for (key, _ver), advs in results.items() if advs}
            declared_cves_by_ga: dict[str, set[str]] = {}
            for (key, _ver), advs in results.items():
                if advs:
                    declared_cves_by_ga.setdefault(key, set()).update(a["id"] for a in advs if a.get("id"))
            class_hashes = set(payload.get("_observed_hashes") or [])
            eng_used = (payload.get("runtime") or {}).get("engine")
            outer_obj = OuterIdentity(**{k: v for k, v in outer_dict.items() if k in OuterIdentity.__dataclass_fields__}) if outer_dict else None
            vex_evidence = recovery.evaluate_method_vex(
                RUNTIME,
                artifact,
                retrieved_gas,
                declared_affected_gas=declared_affected_gas,
                declared_cves_by_ga=declared_cves_by_ga,
                class_hashes=class_hashes if eng_used != "norm" else None,
                norm_class_hashes=class_hashes if eng_used == "norm" else None,
                outer=outer_obj,
                allow_online_ondemand=bool(config.get("registry")),
            )
    payload["vex_evidence"] = vex_evidence

    # 3) Build pre-recovery baseline SBOM + post-recovery enriched CycloneDX 1.6 + VEX bundles
    #    and run multi-scanner comparison (OSV, Trivy, Grype) on BOTH before and after recovery.
    policy = config.get("emission_policy") or "P4_representative_vex"
    if policy not in EMISSION_POLICIES:
        policy = "P4_representative_vex"
    selected_scanners = config.get("scanners") or [s for s, ok in assessment.scanner_availability(RUNTIME).items() if ok]
    artifact_name = (inputs.get("jar") or {}).get("name") or (inputs.get("sbom") or {}).get("name") or "artifact"

    before_sbom, before_source = domain.build_baseline_sbom(
        payload["document"],
        has_uploaded_sbom=bool(payload["baseline"]),
        artifact_name=artifact_name,
        outer_dict=outer_dict,
    )
    before_components = domain.summarize_sbom_components(before_sbom)
    before_scanners = assessment.scan_sbom_multi_scanner(
        RUNTIME,
        before_sbom,
        selected_scanners=selected_scanners,
    )

    multi_scanner = {}
    after_summary = {}
    scan_cache: dict[tuple[str, str, str], dict] = {}
    for mode in ("preview", "approved"):
        bundle = domain.build_enriched_bundle(
            payload["document"],
            proposals,
            decisions,
            artifact_name=artifact_name,
            outer_dict=outer_dict,
            vex_dicts=vex_evidence,
            policy=policy,
            preview=(mode == "preview"),
        )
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
                vex_items=vex_evidence,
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
            "vex_count": len(vex_evidence),
            "has_vex": bool(bundle.get("cyclonedx_vex") or bundle.get("openvex") or bundle.get("osv_toml")),
            "scanners": ms_res,
            "component_diff": domain.diff_sbom_components(before_components, after_components),
            "scanner_diff": assessment.diff_scanner_results(before_scanners, ms_res),
        }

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
                payload = prepare(row)
                if config["policy"] == "auto":
                    automatic(payload, decisions, events)
                with db(write=True) as connection:
                    connection.execute("UPDATE analyses SET payload=?, decisions=?, events=?, revision=? WHERE id=?",
                                       (json_string(payload), json_string(decisions), json_string(events), len(events), id))
            evaluate(payload, decisions, config["snapshot"], config=config)
            with db(write=True) as connection:
                connection.execute("UPDATE analyses SET payload=?, status='complete', error=NULL WHERE id=?",
                                   (json_string(payload), id))
        except Exception as err:
            logger.exception("Analysis %s failed", id)
            message = str(err)[:600] if isinstance(err, ValueError) else "Lượt phân tích gặp lỗi. Xem nhật ký dịch vụ."
            with db(write=True) as connection:
                connection.execute("UPDATE analyses SET status='failed', error=? WHERE id=?", (message, id))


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
        return {table: [dict(row) for row in connection.execute(query)] for table, query in {
            "projects": "SELECT * FROM projects ORDER BY created",
            "releases": "SELECT * FROM releases ORDER BY created DESC",
            "analyses": """SELECT id, release, created, status, revision, json_extract(config, '$.core_version') AS core_version
                           FROM analyses ORDER BY created DESC""",
        }.items()}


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


@app.post("/api/v1/projects", status_code=201)
def create_project(request: Name):
    return insert_named("projects", request.name)


@app.post("/api/v1/projects/{project}/releases", status_code=201)
def create_release(project: str, request: Name):
    return insert_named("releases", request.name, project)


@app.post("/api/v1/analyses", status_code=202)
def create_analysis(
    release: str = Form(), mode: str = Form(), workflow: str = Form("recover"), engine: str = Form("norm"),
    policy: str = Form("review"), emission_policy: str = Form("P4_representative_vex"),
    scanners: str = Form("osv,trivy,grype"), registry: bool = Form(False),
    sbom: UploadFile | None = File(None), jar: UploadFile | None = File(None),
):
    if mode not in MODES or workflow not in {"recover", "audit"} or engine not in PROFILES or policy not in {"review", "auto"}:
        raise HTTPException(422, "Cấu hình phân tích chưa hợp lệ.")
    if emission_policy not in EMISSION_POLICIES:
        raise HTTPException(422, "Chính sách xuất SBOM/VEX chưa hợp lệ.")
    if bool(sbom) != (mode != "artifact-only") or bool(jar) != (mode != "sbom-only"):
        raise HTTPException(422, "Tệp đầu vào chưa khớp chế độ phân tích.")
    if mode == "artifact-only" and workflow == "audit":
        raise HTTPException(422, "JAR-only cần tạo inventory trước khi audit.")
    chosen_scanners = [s.strip() for s in scanners.split(",") if s.strip() in ALL_SCANNERS] or ["osv"]
    with db() as connection:
        if not connection.execute("SELECT id FROM releases WHERE id=?", (release,)).fetchone():
            raise HTTPException(404, "Release không tồn tại.")
    inputs = {}
    if sbom:
        inputs["sbom"] = save_upload(sbom, ".json", MAX_SBOM)
    if jar:
        inputs["jar"] = save_upload(jar, ".jar", MAX_JAR)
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


@app.get("/api/v1/analyses/{id}")
def get_analysis(id: str):
    with db() as connection:
        row = decode_row(analysis_row(connection, id))
    if row["payload"]:
        row["payload"].pop("document", None)
        row["payload"].pop("_observed_hashes", None)
        row["payload"].pop("_before_sbom", None)
    return row


@app.post("/api/v1/analyses/{id}/review", status_code=202)
def review(id: str, request: Review):
    with db(write=True) as connection:
        row = decode_row(analysis_row(connection, id))
        if row["status"] != "complete" or row["revision"] != request.revision:
            raise HTTPException(409, "Revision đã đổi hoặc đang được tính lại.")
        proposal = next((p for p in row["payload"]["proposals"] if p["id"] == request.proposal), None)
        if not proposal:
            raise HTTPException(404, "Không có đề xuất này.")
        decisions = row["decisions"]
        events = row["events"]
        previous = decisions.get(request.proposal)
        reverse = None
        if request.action == "undo":
            undone = {e.get("undoes") for e in events if e["action"] == "undo"}
            reverse = next((index for index in range(len(events) - 1, -1, -1)
                            if index not in undone and events[index]["id"] == request.proposal and events[index]["action"] != "undo"), None)
            if reverse is None:
                raise HTTPException(409, "Chưa có quyết định để hoàn tác.")
            decision = events[reverse]["before"]
        elif request.action in {"accept", "edit", "reject", "defer"}:
            selected = None
            if request.action in {"accept", "edit"}:
                if request.candidate is not None and 0 <= request.candidate < len(proposal["candidates"]):
                    selected = proposal["candidates"][request.candidate].copy()
                elif proposal["default"]:
                    selected = proposal["default"].copy()
                if selected is None:
                    raise HTTPException(422, "Chọn một ứng viên trước khi áp dụng.")
                if request.action == "edit":
                    if not domain.exact_version(request.version):
                        raise HTTPException(422, "Nhập phiên bản Maven cụ thể.")
                    selected["version"] = request.version
                    purl = domain.parse_purl(selected["purl"])
                    selected["purl"] = purl._replace(version=request.version).to_string()
            decision = {"action": request.action, "candidate": selected, "note": request.note, "evidence": request.evidence}
        else:
            raise HTTPException(422, "Quyết định review không hợp lệ.")
        if decision:
            decisions[request.proposal] = decision
        else:
            decisions.pop(request.proposal, None)
        events.append({"id": request.proposal, "action": request.action, "before": previous, "decision": decision,
                       "undoes": reverse, "at": now(), "actor": "local"})
        connection.execute(
            "UPDATE analyses SET decisions=?, events=?, revision=?, status='queued' WHERE id=?",
            (json_string(decisions), json_string(events), row["revision"] + 1, id),
        )
    wake.set()
    return {"id": id, "status": "queued"}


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
        vex_dicts=payload.get("vex_evidence") or [],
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
            for ev in (payload.get("vex_evidence") or [])
        ]
        sarif = emit_sarif(artifact_uri=artifact_name, vex_items=vex_objs)
        content, media, suffix = json_string(sarif), "application/sarif+json", "sarif"
    elif kind == "review":
        content, media, suffix = json_string({
            "revision": row["revision"], "config": row["config"], "outer_identity": payload.get("outer_identity"),
            "proposals": payload["proposals"], "vex_evidence": payload.get("vex_evidence"),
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
                "vex_evidence": payload.get("vex_evidence"), **impact,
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


@app.get("/")
def home():
    return FileResponse(UI / "index.html")


app.mount("/assets", StaticFiles(directory=UI), name="assets")


@app.get("/{asset}")
def assets_from_index(asset: str):
    if asset not in {"styles.css", "fixtures.js", "studio.js", "live.js"}:
        raise HTTPException(404)
    return FileResponse(UI / asset)
