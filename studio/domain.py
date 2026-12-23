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


def is_inactive_variant(proposal: dict, decisions: dict) -> bool:
    """A repackaged sibling of a library that is already represented; active again once that one is rejected."""
    primary = proposal.get("variant_of")
    return bool(primary) and (decisions.get(primary) or {}).get("action") != "reject"


def is_guess(proposal: dict) -> bool:
    """The version is only the closest match in the reference database: nothing in the JAR states one."""
    return any(c.get("matched") for c in proposal["candidates"]) and not any(
        (c.get("version_check") or {}).get("status") == "confirmed" for c in proposal["candidates"])


def guess_bounds(proposal: dict) -> list[str] | None:
    """The indexed releases just older and newer than a guessed version; the real one can be any release between them."""
    if not is_guess(proposal):
        return None
    return next((list(c["version_bounds"]) for c in proposal["candidates"] if c.get("version_bounds")), None)


def chosen_candidates(proposal: dict, decisions: dict, *, preview: bool) -> list[dict]:
    """Candidates of one proposal that belong in the SBOM.

    A reviewer's decision always wins. Without one, versions the JAR states in its own `pom.properties`
    are part of the input and stay in both SBOMs, so the confirmed SBOM can never list less than the JAR
    itself declares. Everything else is only a suggestion and stays in the preview.
    """
    decision = decisions.get(proposal["id"]) or {}
    if decision.get("action") in {"accept", "edit"}:
        return [decision["candidate"]] if decision.get("candidate") else []
    if decision.get("action") == "reject":
        return []
    declared = proposal.get("declared") or {}
    stated = [c for c in proposal["candidates"] if c["version"] in declared.get("versions", ())]
    if declared.get("auto") and stated:
        return stated
    if not preview or is_inactive_variant(proposal, decisions):
        return []
    return stated or proposal["candidates"]


def build_revision(original: dict, proposals: list, decisions: dict, *, preview: bool) -> dict:
    document = copy.deepcopy(original)
    for proposal in proposals:
        chosen = chosen_candidates(proposal, decisions, preview=preview)
        if len(chosen) > 1 and not proposal.get("declared"):
            chosen = [proposal["default"]] if proposal["default"] else []
        if not chosen:
            continue
        if proposal["pointer"] is None:
            for index, candidate in enumerate(chosen):
                document.setdefault("components", []).append({
                    "type": "library", "bom-ref": proposal["component"] + (f"-{index + 1}" if index else ""),
                    "group": candidate["group"], "name": candidate["name"], "version": candidate["version"],
                    "purl": candidate["purl"],
                })
            continue
        candidate = chosen[0]
        change = {
            "group": candidate["group"], "name": candidate["name"], "version": candidate["version"],
            "purl": candidate["purl"],
        }
        component = at_pointer(document, proposal["pointer"])
        existing = parse_purl(component.get("purl"))
        if existing and existing.type == "maven" and (existing.namespace, existing.name) == (candidate["group"], candidate["name"]):
            component.update(version=candidate["version"], purl=existing._replace(version=candidate["version"]).to_string())
        else:
            component.update(change)
    return document


DEPENDENCIES_KIND = "META-INF/DEPENDENCIES"


def _evidence_sources(cand: dict) -> list[str]:
    """Emitter source tags. A version read from META-INF/DEPENDENCIES must not be presented as a bytecode match."""
    kinds = {e["kind"] for e in cand.get("evidence", [])}
    if any("Bytecode" in k for k in kinds):
        return ["bytecode"]
    return [DEPENDENCIES_KIND] if DEPENDENCIES_KIND in kinds else ["metadata"]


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
        chosen = dec.get("candidate") if dec and dec["action"] in {"accept", "edit"} else None
        cands = chosen_candidates(prop, decisions, preview=preview)
        if not cands:
            continue
        declared = prop.get("declared") or {}
        if not chosen and declared:
            # Versions stated by the JAR are facts, not alternatives: keep each of them.
            for cand in cands:
                seen_gas.add(cand["key"])
                recovered.append(RecoveredComponent(
                    group=cand["group"], artifact=cand["name"], ga=cand["key"], candidate_versions=[cand["version"]],
                    matched_classes=int(cand.get("matched", 0)), reference_classes=int(cand.get("reference_classes", 0)),
                    containment=float(cand.get("containment", 1.0)), affinity=float(cand.get("affinity", 1.0)),
                    certain_in_db=True, sources=_evidence_sources(cand), advisory_equivalence="SINGLETON",
                    confidence_score=float(cand.get("confidence_score", 0.9)),
                ))
            continue
        first = cands[0]
        ga = first["key"]
        seen_gas.add(ga)
        versions = sorted({c["version"] for c in cands})
        sources = list({e["kind"] for c in cands for e in c.get("evidence", [])})
        equivalence_classes = prop.get("equivalence_classes", [])
        equivalence = prop.get("advisory_equivalence", "SINGLETON" if len(versions) == 1 else "UNASSESSED")
        disputed = prop.get("disputed_advisories", [])
        common = prop.get("common_advisories", [])
        if chosen:
            # Emission policies may choose a representative only while the version is unresolved.
            group = next((eq for eq in equivalence_classes if chosen["version"] in eq["versions"]), None)
            equivalence = "SINGLETON" if group else "UNASSESSED"
            equivalence_classes = []
            disputed = []
            common = group["advisories"] if group else []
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
            sources=_evidence_sources(first) if chosen else ["bytecode" if any("Bytecode" in s for s in sources) else "metadata"],
            advisory_equivalence=equivalence,
            equivalence_classes=equivalence_classes,
            disputed_advisories=disputed,
            common_advisories=common,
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
            reachability=v.get("reachability", ""),
            call_chain=v.get("call_chain", []),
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


def build_baseline_sbom(
    original: dict[str, Any],
    *,
    has_uploaded_sbom: bool,
    artifact_name: str,
    outer_dict: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str]:
    """Build the pre-recovery baseline CycloneDX SBOM for before/after comparison.

    - When the user uploaded an SBOM (`artifact-assisted` / `sbom-only`), the baseline IS that
      exact input SBOM (`uploaded_sbom`).
    - When the user uploaded only a JAR (`artifact-only`), build a strict metadata-only CycloneDX
      1.6 SBOM from intrinsic JAR metadata (`pom.properties` + nested JAR `pom.properties`),
      without bytecode recovery or VEX (`jar_metadata_baseline`).
    """
    if has_uploaded_sbom:
        return copy.deepcopy(original), "uploaded_sbom"

    by_ga: dict[str, set[str]] = {}
    if outer_dict:
        for gav in outer_dict.get("pom_properties") or []:
            parts = gav.split(":")
            if len(parts) == 3 and valid_part(parts[0]) and valid_part(parts[1]) and exact_version(parts[2]):
                by_ga.setdefault(f"{parts[0]}:{parts[1]}", set()).add(parts[2])
        for nested in outer_dict.get("nested_jars") or []:
            g, a, v = nested.get("group"), nested.get("artifact"), nested.get("version")
            if valid_part(g) and valid_part(a) and exact_version(v):
                by_ga.setdefault(f"{g}:{a}", set()).add(v)

    meta_comps: list[RecoveredComponent] = []
    for ga, versions in sorted(by_ga.items()):
        g, a = ga.split(":", 1)
        vs = sorted(versions)
        meta_comps.append(
            RecoveredComponent(
                group=g,
                artifact=a,
                ga=ga,
                candidate_versions=vs,
                matched_classes=0,
                reference_classes=0,
                containment=1.0,
                affinity=1.0,
                certain_in_db=len(vs) == 1,
                sources=["pom.properties"],
                advisory_equivalence="SINGLETON" if len(vs) == 1 else "UNASSESSED",
                confidence_score=0.85 if len(vs) == 1 else 0.5,
            )
        )

    outer = None
    if outer_dict:
        intrinsic = outer_dict.get("tier") == "intrinsic" and bool(outer_dict.get("gav"))
        outer = OuterIdentity(
            gav=outer_dict.get("gav", "") if intrinsic else "",
            group=outer_dict.get("group", "") if intrinsic else "",
            artifact=outer_dict.get("artifact", "") if intrinsic else "",
            version=outer_dict.get("version", "") if intrinsic else "",
            confidence=outer_dict.get("confidence", "none") if intrinsic else "none",
            tier="intrinsic" if intrinsic else "none",
            reason=outer_dict.get("reason", "") if intrinsic else "",
            is_spring_boot=bool(outer_dict.get("is_spring_boot", False)),
            digests=outer_dict.get("digests", {}),
        )

    bundle = emit_bundle(
        artifact_name=artifact_name,
        outer=outer,
        components=meta_comps,
        vex_items=[],
        policy="P1_conservative",
    )
    return bundle["sbom"], "jar_metadata_baseline"


def summarize_sbom_components(sbom: dict[str, Any]) -> list[dict[str, Any]]:
    """Return a flat, UI-ready summary of components in any CycloneDX JSON document."""
    out: list[dict[str, Any]] = []

    def walk(entries: list[Any], depth: int = 0) -> None:
        if depth >= 40:
            return
        for raw in entries:
            if not isinstance(raw, dict):
                continue
            purl_str = raw.get("purl") if isinstance(raw.get("purl"), str) else ""
            purl = parse_purl(purl_str)
            version = raw.get("version") if isinstance(raw.get("version"), str) else ""
            group = raw.get("group") if isinstance(raw.get("group"), str) else ""
            name = raw.get("name") if isinstance(raw.get("name"), str) and raw.get("name") else "(thiếu tên)"
            maven = purl is not None and purl.type == "maven"
            eff_group = purl.namespace if maven and purl.namespace else group
            eff_artifact = purl.name if maven and purl.name else name
            eff_version = version or (purl.version if purl and purl.version else "")
            ga = f"{eff_group}:{eff_artifact}" if eff_group else eff_artifact
            ready = bool(
                maven
                and (not group or purl.namespace == group)
                and not (purl.version and version and purl.version != version)
                and valid_part(purl.namespace)
                and valid_part(purl.name)
                and exact_version(eff_version)
            )
            ev = raw.get("evidence") if isinstance(raw.get("evidence"), dict) else {}
            identities = list_field(ev, "identity")
            techniques: list[str] = []
            for ident in identities:
                if isinstance(ident, dict):
                    for m in list_field(ident, "methods"):
                        if isinstance(m, dict) and m.get("technique") and m["technique"] not in techniques:
                            techniques.append(str(m["technique"]))
            pedigree = raw.get("pedigree") if isinstance(raw.get("pedigree"), dict) else {}
            patches = list_field(pedigree, "patches")
            out.append(
                {
                    "group": eff_group,
                    "name": eff_artifact,
                    "ga": ga,
                    "version": eff_version,
                    "purl": purl_str,
                    "bom_ref": raw.get("bom-ref") or "",
                    "ready": ready,
                    "has_evidence": bool(identities),
                    "has_pedigree": bool(patches),
                    "techniques": techniques,
                }
            )
            walk(list_field(raw, "components"), depth + 1)

    walk(list_field(sbom, "components"))
    meta = sbom.get("metadata") if isinstance(sbom.get("metadata"), dict) else {}
    root = meta.get("component") if isinstance(meta.get("component"), dict) else {}
    walk(list_field(root, "components"))
    return out


def diff_sbom_components(
    before_components: list[dict[str, Any]],
    after_components: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compare component lists between pre-recovery and post-recovery SBOMs."""
    before_by_ga: dict[str, list[dict[str, Any]]] = {}
    after_by_ga: dict[str, list[dict[str, Any]]] = {}
    for c in before_components:
        before_by_ga.setdefault(c["ga"], []).append(c)
    for c in after_components:
        after_by_ga.setdefault(c["ga"], []).append(c)

    rows: list[dict[str, Any]] = []
    added = updated = unchanged = removed = 0
    for ga in sorted(before_by_ga.keys() | after_by_ga.keys()):
        b_list = before_by_ga.get(ga, [])
        a_list = after_by_ga.get(ga, [])
        b_vers = sorted({c["version"] for c in b_list if c["version"]})
        a_vers = sorted({c["version"] for c in a_list if c["version"]})
        b_ready = any(c["ready"] for c in b_list)
        a_ready = any(c["ready"] for c in a_list)
        sample = (a_list or b_list)[0]
        if not b_list and a_list:
            status = "added"
            added += 1
        elif b_list and not a_list:
            status = "removed"
            removed += 1
        elif b_vers != a_vers or (not b_ready and a_ready):
            status = "updated"
            updated += 1
        else:
            status = "unchanged"
            unchanged += 1
        rows.append(
            {
                "ga": ga,
                "name": sample["name"],
                "group": sample["group"],
                "before_versions": b_vers,
                "after_versions": a_vers,
                "before_ready": b_ready,
                "after_ready": a_ready,
                "purl": sample["purl"],
                "status": status,
                "has_evidence": any(c.get("has_evidence") for c in a_list),
                "has_pedigree": any(c.get("has_pedigree") for c in a_list),
                "techniques": sorted({t for c in a_list for t in c.get("techniques", [])}),
            }
        )
    return {
        "added_count": added,
        "updated_count": updated,
        "unchanged_count": unchanged,
        "removed_count": removed,
        "rows": rows,
    }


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
