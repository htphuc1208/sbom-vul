"""CycloneDX 1.4-1.7 inventory, audit, deterministic revision, and CycloneDX 1.6 + VEX / OpenVEX export."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import uuid
from collections import Counter
from functools import cache
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator
from packageurl import PackageURL
from referencing import Registry, Resource
from referencing.exceptions import Unresolvable

from sbom_recovery.emitter import EMISSION_POLICIES, emit_bundle
from sbom_recovery.matcher import RecoveredComponent
from sbom_recovery.method_evidence import VexEvidence
from sbom_recovery.outer_identity import OuterIdentity

SCHEMAS = Path(__file__).with_name("schemas")
VERSIONS = {"1.4", "1.5", "1.6", "1.7"}
EXACT_VERSION = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._+\-]{0,199}\Z")
COORDINATE_PART = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,199}\Z")


def exact_version(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(EXACT_VERSION.fullmatch(value))
        and value.lower() not in {"unknown", "unspecified", "none", "latest", "release", "null", "n/a"}
        and not value.upper().endswith(("-SNAPSHOT", "+"))
    )


def valid_part(value: Any) -> bool:
    return isinstance(value, str) and bool(COORDINATE_PART.fullmatch(value)) and ".." not in value


def purl_for(group: str, name: str, version: str | None) -> str:
    return PackageURL(type="maven", namespace=group, name=name, version=version).to_string()


def parse_purl(raw: Any) -> PackageURL | None:
    if not isinstance(raw, str):
        return None
    try:
        return PackageURL.from_string(raw)
    except ValueError:
        return None


def list_field(obj: dict, key: str) -> list:
    value = obj.get(key)
    return value if isinstance(value, list) else []


def issue(code: str, detail: str, component: str | None = None, path: str = "") -> dict:
    return {"code": code, "detail": detail, "component": component, "path": path}


@cache
def validator(version: str) -> Draft7Validator:
    resources = {}
    for schema_path in SCHEMAS.glob("*.schema.json"):
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        resource = Resource.from_contents(schema)
        for prefix in ("http://cyclonedx.org/schema/", "https://cyclonedx.org/schema/"):
            resources[prefix + schema_path.name] = resource
        if resource.id():
            resources[resource.id()] = resource
    registry = Registry().with_resources(resources.items())
    uri = "http://cyclonedx.org/schema/bom-" + version + ".schema.json"
    return Draft7Validator(registry.contents(uri), registry=registry)


def validate_document(document: dict) -> list[dict]:
    version = document.get("specVersion")
    if document.get("bomFormat") != "CycloneDX" or not isinstance(version, str) or version not in VERSIONS:
        return [issue("UNSUPPORTED_FORMAT", "Cần CycloneDX JSON 1.4 đến 1.7.")]
    try:
        from itertools import islice

        return [
            issue("SCHEMA", error.message[:380], path="/" + "/".join(map(str, error.absolute_path)))
            for error in islice(validator(version).iter_errors(document), 100)
        ]
    except Unresolvable as err:
        raise RuntimeError("Không tìm thấy schema CycloneDX cục bộ.") from err


def read_document(raw: bytes) -> dict:
    def reject_constant(value: str) -> None:
        raise ValueError("Hằng số JSON không hợp lệ: " + value)

    try:
        document = json.loads(raw, parse_constant=reject_constant)
    except (ValueError, RecursionError) as err:
        raise ValueError("Không đọc được tệp JSON.") from err
    if not isinstance(document, dict):
        raise ValueError("Tài liệu CycloneDX phải là một đối tượng JSON.")
    return document


def identifier(path: tuple) -> str:
    return "c-" + hashlib.sha256(json.dumps(path).encode()).hexdigest()[:18]


def inventory(document: dict) -> dict:
    items: list[dict] = []
    issues = validate_document(document)
    refs: dict[str, list[str]] = {}

    def register(raw: dict, key: str) -> None:
        ref = raw.get("bom-ref")
        if isinstance(ref, str) and ref:
            refs.setdefault(ref, []).append(key)

    def walk(entries: list, path: tuple, depth: int = 0) -> None:
        if depth >= 40:
            issues.append(issue("COMPONENT_DEPTH", "Component lồng vượt quá độ sâu hỗ trợ."))
            return
        for index, raw in enumerate(entries):
            if not isinstance(raw, dict):
                continue
            pointer = (*path, index)
            component_id = identifier(pointer)
            purl = parse_purl(raw.get("purl"))
            version = raw.get("version") if isinstance(raw.get("version"), str) else None
            raw_name = raw.get("name")
            group = raw.get("group") if isinstance(raw.get("group"), str) else None
            name = raw_name if isinstance(raw_name, str) and raw_name else "(thiếu tên)"
            maven = purl is not None and purl.type == "maven"
            keys_match = maven and (not group or purl.namespace == group)
            conflict = bool(purl and purl.version and version and purl.version != version)
            chosen = version or (purl.version if purl else None)
            ready = bool(
                keys_match and not conflict and valid_part(purl.namespace) and valid_part(purl.name)
                and exact_version(chosen)
            )
            result = {
                "id": component_id, "pointer": list(pointer), "ref": raw.get("bom-ref"),
                "name": name, "group": purl.namespace if maven and purl.namespace else group,
                "artifact": purl.name if maven else name, "purl": raw.get("purl"),
                "version": version, "scan_version": chosen if ready else None,
                "key": f"{purl.namespace}:{purl.name}" if maven and valid_part(purl.namespace) and valid_part(purl.name) else None,
                "ready": ready,
            }
            items.append(result)
            register(raw, component_id)
            if not version:
                issues.append(issue("MISSING_VERSION", "Trường version còn trống.", component_id))
            elif not exact_version(version):
                issues.append(issue("INEXACT_VERSION", "Version chưa xác định chính xác.", component_id))
            if not raw.get("purl"):
                issues.append(issue("MISSING_PURL", "Component chưa khai báo PURL.", component_id))
            elif not purl or (maven and not valid_part(purl.namespace)):
                issues.append(issue("INVALID_PURL", "PURL không hợp lệ hoặc thiếu namespace Maven.", component_id))
            elif not maven:
                issues.append(issue("UNSUPPORTED_ECOSYSTEM", f"PURL {purl.type} nằm ngoài phạm vi quét Maven.", component_id))
            elif not keys_match or conflict:
                issues.append(issue("PURL_CONFLICT", "PURL mâu thuẫn với group hoặc version đã khai báo.", component_id))
            walk(list_field(raw, "components"), (*pointer, "components"), depth + 1)

    metadata = document.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else {}
    root = root if isinstance(root, dict) else {}
    register(root, "root")
    walk(list_field(document, "components"), ("components",))
    walk(list_field(root, "components"), ("metadata", "component", "components"))

    def services(entries: list) -> None:
        for entry in entries:
            if isinstance(entry, dict):
                register(entry, "service")
                services(list_field(entry, "services"))

    services(list_field(document, "services"))
    duplicate_counts = Counter(
        (c["key"], c["scan_version"], c["purl"]) for c in items if c["ready"]
    )
    for c in items:
        if c["ready"] and duplicate_counts[(c["key"], c["scan_version"], c["purl"])] > 1:
            issues.append(issue("DUPLICATE_COMPONENT", "Có mục khác cùng tọa độ khai báo.", c["id"]))
    for ref, ids in refs.items():
        if len(ids) > 1:
            for component_id in ids:
                issues.append(issue("DUPLICATE_REF", f"bom-ref bị trùng: {ref}", component_id))
    edges = []
    seen_refs = set()
    for row in list_field(document, "dependencies"):
        if not isinstance(row, dict):
            continue
        source = row.get("ref")
        if not isinstance(source, str) or len(refs.get(source, [])) != 1:
            issues.append(issue("UNRESOLVED_REF", "Không phân giải được ref nguồn của cạnh."))
            continue
        seen_refs.add(source)
        for ref in list_field(row, "dependsOn"):
            if not isinstance(ref, str) or len(refs.get(ref, [])) != 1:
                issues.append(issue("UNRESOLVED_REF", f"Không phân giải được ref phụ thuộc: {ref!s}", refs[source][0]))
                continue
            edges.append({"from": refs[source][0], "to": refs[ref][0], "source": "declared"})
    for c in items:
        ref = c["ref"]
        if not isinstance(ref, str) or ref not in seen_refs:
            issues.append(issue("DEPENDENCIES_UNKNOWN", "Chưa khai báo danh sách phụ thuộc cho mục này.", c["id"]))
    return {"components": items, "issues": issues, "edges": edges, "root": root.get("name") or "Ứng dụng"}


def at_pointer(document: dict, pointer: list) -> dict:
    current = document
    for segment in pointer:
        current = current[segment]
    return current


def new_document(name: str, release: str) -> dict:
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "name": name, "version": release, "bom-ref": "studio-root"}},
        "components": [],
    }


def build_revision(original: dict, proposals: list, decisions: dict, *, preview: bool) -> dict:
    document = copy.deepcopy(original)
    for proposal in proposals:
        decision = decisions.get(proposal["id"])
        if decision and decision["action"] in {"accept", "edit"}:
            candidate = decision["candidate"]
        elif preview and not decision:
            candidate = proposal["default"]
        else:
            continue
        if not candidate:
            continue
        change = {
            "group": candidate["group"], "name": candidate["name"], "version": candidate["version"],
            "purl": candidate["purl"],
        }
        if proposal["pointer"] is None:
            document.setdefault("components", []).append({
                "type": "library", "bom-ref": proposal["component"], **change,
            })
        else:
            component = at_pointer(document, proposal["pointer"])
            existing = parse_purl(component.get("purl"))
            if existing and existing.type == "maven" and (existing.namespace, existing.name) == (candidate["group"], candidate["name"]):
                component.update(version=candidate["version"], purl=existing._replace(version=candidate["version"]).to_string())
            else:
                component.update(change)
    return document


def build_enriched_bundle(
    original: dict,
    proposals: list[dict],
    decisions: dict[str, dict],
    *,
    artifact_name: str,
    outer_dict: dict[str, Any] | None = None,
    vex_dicts: list[dict[str, Any]] | None = None,
    policy: str = "P4_representative_vex",
    preview: bool = False,
) -> dict[str, Any]:
    """Build a full CycloneDX 1.6 + CycloneDX VEX + OpenVEX + OSV-TOML bundle from Studio state.

    Respects human review decisions (accept / edit / reject) and applies the selected uncertainty
    emission policy (P1..P4) for candidate sets and method-level VEX evidence.
    """
    if policy not in EMISSION_POLICIES:
        policy = "P4_representative_vex"

    # Collect existing components from original SBOM (preserving SBOM-assisted baseline)
    base_doc = build_revision(original, proposals, decisions, preview=preview)
    base_inv = inventory(base_doc)

    recovered: list[RecoveredComponent] = []
    seen_gas: set[str] = set()

    # 1) Add proposals (taking into account review decisions & full candidate version sets!)
    for prop in proposals:
        dec = decisions.get(prop["id"])
        if dec and dec["action"] == "reject":
            continue
        if dec and dec["action"] in {"accept", "edit"} and dec.get("candidate"):
            chosen = dec["candidate"]
            cands = [chosen]
        elif preview:
            cands = prop["candidates"]
        else:
            # Approved mode: include accepted/edited proposals only
            continue
        if not cands:
            continue
        first = cands[0]
        ga = first["key"]
        seen_gas.add(ga)
        versions = sorted({c["version"] for c in cands})
        sources = list({e["kind"] for c in cands for e in c.get("evidence", [])})
        rc = RecoveredComponent(
            group=first["group"],
            artifact=first["name"],
            ga=ga,
            candidate_versions=versions,
            matched_classes=int(first.get("matched", 0)),
            reference_classes=int(first.get("reference_classes", 0)),
            containment=float(first.get("containment", 1.0)),
            affinity=float(first.get("affinity", 1.0)),
            certain_in_db=bool(first.get("certain_in_db", len(versions) == 1)),
            sources=["bytecode" if any("Bytecode" in s for s in sources) else "metadata"],
            advisory_equivalence=prop.get("advisory_equivalence", "SINGLETON" if len(versions) == 1 else "UNASSESSED"),
            equivalence_classes=prop.get("equivalence_classes", []),
            disputed_advisories=prop.get("disputed_advisories", []),
            common_advisories=prop.get("common_advisories", []),
            confidence_score=float(first.get("confidence_score", 0.9 if first.get("confidence") == "high" else 0.7)),
        )
        recovered.append(rc)

    # 2) Preserve baseline SBOM components that weren't replaced by proposals
    for item in base_inv["components"]:
        if item["ready"] and item["key"] and item["key"] not in seen_gas:
            seen_gas.add(item["key"])
            recovered.append(
                RecoveredComponent(
                    group=item["group"],
                    artifact=item["artifact"],
                    ga=item["key"],
                    candidate_versions=[item["scan_version"]],
                    matched_classes=0,
                    reference_classes=0,
                    containment=1.0,
                    affinity=1.0,
                    certain_in_db=True,
                    sources=["sbom"],
                    advisory_equivalence="SINGLETON",
                    confidence_score=0.95,
                )
            )

    outer = None
    if outer_dict:
        outer = OuterIdentity(
            gav=outer_dict.get("gav", ""),
            group=outer_dict.get("group", ""),
            artifact=outer_dict.get("artifact", ""),
            version=outer_dict.get("version", ""),
            confidence=outer_dict.get("confidence", "none"),
            tier=outer_dict.get("tier", "none"),
            reason=outer_dict.get("reason", ""),
            is_spring_boot=bool(outer_dict.get("is_spring_boot", False)),
            digests=outer_dict.get("digests", {}),
        )

    vex_items = [
        VexEvidence(
            cve=v["cve"],
            osv_id=v.get("osv_id", v["cve"]),
            ga=v["ga"],
            state=v["state"],
            justification=v.get("justification", ""),
            confidence=float(v.get("confidence", 0.5)),
            vuln_votes=int(v.get("vuln_votes", 0)),
            fixed_votes=int(v.get("fixed_votes", 0)),
            weak_vuln_votes=int(v.get("weak_vuln_votes", 0)),
            present_methods=int(v.get("present_methods", 0)),
            provider=v.get("provider", "bytecode-method-v2"),
            detail=v.get("detail", ""),
            matched_methods=v.get("matched_methods", []),
        )
        for v in (vex_dicts or [])
    ]

    return emit_bundle(
        artifact_name=artifact_name,
        outer=outer,
        components=recovered,
        vex_items=vex_items,
        policy=policy,
    )


def prepare_export(document: dict) -> dict:
    document = copy.deepcopy(document)

    def unsigned(value: Any) -> None:
        if isinstance(value, dict):
            value.pop("signature", None)
            for child in value.values():
                unsigned(child)
        elif isinstance(value, list):
            for child in value:
                unsigned(child)

    unsigned(document)
    document["serialNumber"] = "urn:uuid:" + str(uuid.uuid4())
    document["version"] = 1
    return document
