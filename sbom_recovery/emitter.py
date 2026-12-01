"""CycloneDX 1.6 + CycloneDX VEX + OpenVEX + OSV-Scanner TOML emission with 4 uncertainty policies.

Implements the four SBOM/VEX emission policies evaluated end-to-end on real scanners:
  - P1_conservative:           emit the most conservative (highest CVE count) version per GA; no VEX
  - P2_multi_version:          emit one representative version per advisory-equivalence class; no VEX
  - P3_representative_pedigree:emit representative version + evidence.identity + pedigree.patches; no external VEX
  - P4_representative_vex:     emit representative version + evidence.identity + pedigree.patches +
                               embedded CycloneDX VEX + companion CycloneDX VEX (Trivy) +
                               companion OpenVEX (Grype) + OSV-Scanner TOML suppressions
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from packageurl import PackageURL

from .matcher import RecoveredComponent
from .method_evidence import VexEvidence
from .outer_identity import OuterIdentity

EMISSION_POLICIES = (
    "P1_conservative",
    "P2_multi_version",
    "P3_representative_pedigree",
    "P4_representative_vex",
)

# CycloneDX 1.6 valid impact analysis justifications
CDX_JUSTIFICATIONS = {
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
}

# Mapping internal state -> valid CycloneDX 1.6 analysis.state enum
INTERNAL_TO_CDX_STATE = {
    "affected": "exploitable",
    "exploitable": "exploitable",
    "not_affected": "not_affected",
    "resolved": "resolved",
    "resolved_with_pedigree": "resolved_with_pedigree",
    "in_triage": "in_triage",
    "false_positive": "false_positive",
}

# Mapping CycloneDX / internal state -> OpenVEX v0.2.0 status
CDX_TO_OPENVEX_STATUS = {
    "affected": "affected",
    "exploitable": "affected",
    "not_affected": "not_affected",
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
    "in_triage": "under_investigation",
}

CDX_TO_OPENVEX_JUSTIFICATION = {
    "code_not_present": "vulnerable_code_not_present",
    "code_not_reachable": "vulnerable_code_not_in_execute_path",
    "requires_configuration": "vulnerable_code_cannot_be_controlled_by_adversary",
    "protected_at_runtime": "inline_mitigations_already_exist",
}


def purl_for(group: str, artifact: str, version: str | None) -> str:
    return PackageURL(type="maven", namespace=group, name=artifact, version=version).to_string()


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _select_versions(comp: RecoveredComponent, policy: str) -> list[str]:
    """Select which version(s) of a recovered component to emit under the chosen policy."""
    if not comp.candidate_versions:
        return []
    if policy == "P1_conservative":
        # Choose the version with the largest number of known advisories (most conservative)
        if comp.equivalence_classes:
            # equivalence_classes is sorted descending by advisory_count
            return [comp.equivalence_classes[0]["representative"]]
        return [comp.candidate_versions[0]]
    if policy == "P2_multi_version":
        if comp.equivalence_classes:
            return [eq["representative"] for eq in comp.equivalence_classes]
        return list(comp.candidate_versions)
    # P3 and P4: single representative (prefer conservative when ambiguous so VEX can safely suppress FPs,
    # never silently dropping a real CVE)
    if comp.equivalence_classes:
        return [comp.equivalence_classes[0]["representative"]]
    return [comp.candidate_versions[0]]


def _build_evidence_identity(comp: RecoveredComponent) -> list[dict[str, Any]]:
    """Build CycloneDX 1.6 evidence.identity array capturing candidate version set and confidence."""
    entries: list[dict[str, Any]] = []
    # Clamp confidence to [0.0, 1.0] per CycloneDX 1.6 schema
    base_conf = max(0.0, min(1.0, float(comp.confidence_score or 0.5)))
    per_cand_conf = round(base_conf if len(comp.candidate_versions) == 1 else max(0.1, base_conf / len(comp.candidate_versions)), 4)
    for v in comp.candidate_versions:
        methods = []
        if "bytecode" in comp.sources or "bytecode-greedy" in comp.sources or "unshade-exact" in comp.sources:
            methods.append(
                {
                    "technique": "binary-analysis",
                    "confidence": per_cand_conf,
                    "value": f"matched={comp.matched_classes}/{comp.reference_classes} containment={comp.containment:.3f} affinity={comp.affinity:.3f} eq={comp.advisory_equivalence}",
                }
            )
        if "pom.properties" in comp.sources or "metadata" in comp.sources:
            methods.append(
                {
                    "technique": "manifest-analysis",
                    "confidence": 0.9,
                    "value": "META-INF/maven pom.properties",
                }
            )
        if not methods:
            methods.append({"technique": "other", "confidence": per_cand_conf, "value": ",".join(comp.sources) or "recovery"})
        entries.append(
            {
                "field": "purl",
                "confidence": per_cand_conf,
                "concludedValue": purl_for(comp.group, comp.artifact, v),
                "methods": methods,
            }
        )
    return entries


def emit_bundle(
    *,
    artifact_name: str,
    outer: OuterIdentity | None,
    components: list[RecoveredComponent],
    vex_items: list[VexEvidence],
    policy: str = "P4_representative_vex",
    serial_uuid: str | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Emit a complete bundle of CycloneDX 1.6 SBOM + companion VEX artifacts for a given policy.

    Returns:
      {
        "policy": policy,
        "sbom": <CycloneDX 1.6 dict>,
        "cyclonedx_vex": <standalone CycloneDX 1.6 VEX dict | None>,
        "openvex": <OpenVEX v0.2.0 dict | None>,
        "osv_toml": <osv-scanner.toml string | None>,
      }
    """
    if policy not in EMISSION_POLICIES:
        raise ValueError(f"Unsupported emission policy: {policy}")

    ts = timestamp or _utc_now()
    serial = serial_uuid or f"urn:uuid:{uuid.uuid4()}"

    # 1. Build metadata.component (outer distribution)
    if outer and outer.gav:
        root_purl = purl_for(outer.group, outer.artifact, outer.version)
        # Always give metadata.component a distinct bom-ref so it never collides with components[] bom-ref
        root_ref = f"urn:sbom-recovery:distribution:{outer.group}:{outer.artifact}:{outer.version}"
        root_comp: dict[str, Any] = {
            "type": "application" if outer.is_spring_boot else "library",
            "bom-ref": root_ref,
            "group": outer.group,
            "name": outer.artifact,
            "version": outer.version,
            "purl": root_purl,
        }
        if outer.digests.get("sha256"):
            root_comp["hashes"] = [{"alg": "SHA-256", "content": outer.digests["sha256"]}]
    else:
        root_ref = "urn:sbom-recovery:root:" + artifact_name
        root_comp = {
            "type": "application",
            "bom-ref": root_ref,
            "name": artifact_name,
            "version": "unknown",
        }
        if outer and outer.digests.get("sha256"):
            root_comp["hashes"] = [{"alg": "SHA-256", "content": outer.digests["sha256"]}]

    # Index VEX evidence by GA
    vex_by_ga: dict[str, list[VexEvidence]] = {}
    for ev in vex_items:
        vex_by_ga.setdefault(ev.ga, []).append(ev)

    cdx_components: list[dict[str, Any]] = []
    dep_refs: list[str] = []
    comp_refs_by_ga: dict[str, list[str]] = {}
    comp_purls_by_ga: dict[str, list[str]] = {}
    seen_purls: set[str] = set()

    for comp in components:
        chosen_versions = _select_versions(comp, policy)
        for v in chosen_versions:
            purl = purl_for(comp.group, comp.artifact, v)
            if purl in seen_purls:
                continue
            seen_purls.add(purl)
            bom_ref = purl
            entry: dict[str, Any] = {
                "type": "library",
                "bom-ref": bom_ref,
                "group": comp.group,
                "name": comp.artifact,
                "version": v,
                "purl": purl,
            }

            # Add CycloneDX 1.6 evidence.identity & pedigree on P3/P4 (and evidence on P2)
            if policy in ("P2_multi_version", "P3_representative_pedigree", "P4_representative_vex"):
                entry["evidence"] = {"identity": _build_evidence_identity(comp)}

            if policy in ("P3_representative_pedigree", "P4_representative_vex"):
                patches = []
                for ev in vex_by_ga.get(comp.ga, []):
                    if ev.state == "resolved_with_pedigree":
                        patches.append(
                            {
                                "type": "backport",
                                "resolves": [{"type": "security", "id": ev.cve, "description": ev.detail}],
                            }
                        )
                if patches:
                    entry["pedigree"] = {"patches": patches}

            cdx_components.append(entry)
            dep_refs.append(bom_ref)
            comp_refs_by_ga.setdefault(comp.ga, []).append(bom_ref)
            comp_purls_by_ga.setdefault(comp.ga, []).append(purl)

    # Also include outer itself in comp_refs_by_ga if outer matches a VEX GA (e.g. Debian libjackson2-databind)
    if outer and outer.gav:
        outer_ga = f"{outer.group}:{outer.artifact}"
        outer_purl = purl_for(outer.group, outer.artifact, outer.version)
        if outer_purl not in seen_purls:
            # Ensure standalone JARs (like Debian jackson-databind) also appear in components[]
            # because Trivy/Grype/OSV-Scanner scan components[] reliably whereas metadata.component
            # is inconsistently scanned across tools.
            outer_entry: dict[str, Any] = {
                "type": "library",
                "bom-ref": outer_purl,
                "group": outer.group,
                "name": outer.artifact,
                "version": outer.version,
                "purl": outer_purl,
            }
            if policy in ("P3_representative_pedigree", "P4_representative_vex"):
                patches = [
                    {
                        "type": "backport",
                        "resolves": [{"type": "security", "id": ev.cve, "description": ev.detail}],
                    }
                    for ev in vex_by_ga.get(outer_ga, [])
                    if ev.state == "resolved_with_pedigree"
                ]
                if patches:
                    outer_entry["pedigree"] = {"patches": patches}
            # Avoid duplicate bom-ref with metadata.component by giving root a distinct ref
            root_comp["bom-ref"] = f"urn:sbom-recovery:distribution:{outer.group}:{outer.artifact}:{outer.version}"
            root_ref = root_comp["bom-ref"]
            cdx_components.insert(0, outer_entry)
            dep_refs.insert(0, outer_purl)
            comp_refs_by_ga.setdefault(outer_ga, []).append(outer_purl)
            comp_purls_by_ga.setdefault(outer_ga, []).append(outer_purl)

    dependencies = [{"ref": root_ref, "dependsOn": dep_refs}] + [
        {"ref": r, "dependsOn": []} for r in dep_refs
    ]

    sbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "sbom-recovery-studio",
                        "version": "0.2.0",
                    }
                ]
            },
            "component": root_comp,
        },
        "components": cdx_components,
        "dependencies": dependencies,
    }

    cdx_vex_doc: dict[str, Any] | None = None
    openvex_doc: dict[str, Any] | None = None
    osv_toml: str | None = None

    if policy == "P4_representative_vex" and vex_items:
        cdx_vulns: list[dict[str, Any]] = []
        cdx_vex_vulns: list[dict[str, Any]] = []
        openvex_stmts: list[dict[str, Any]] = []
        toml_lines: list[str] = ["# Auto-generated from sbom-recovery method-level VEX evidence\n"]

        serial_uuid_only = serial.removeprefix("urn:uuid:")
        for ev in vex_items:
            refs = comp_refs_by_ga.get(ev.ga, [])
            purls = comp_purls_by_ga.get(ev.ga, [])
            if not refs:
                continue

            # CycloneDX 1.6 valid analysis object (maps internal "affected" -> schema enum "exploitable")
            cdx_state = INTERNAL_TO_CDX_STATE.get(ev.state, "in_triage")
            reach_note = ""
            if getattr(ev, "reachability", ""):
                chain_preview = " -> ".join(ev.call_chain[:6]) if getattr(ev, "call_chain", None) else ""
                reach_note = f" | reachability={ev.reachability}" + (f" ({chain_preview})" if chain_preview else "")
            analysis: dict[str, Any] = {"state": cdx_state, "detail": f"[{ev.provider}] {ev.detail}{reach_note}"}
            if cdx_state == "not_affected" and ev.justification in CDX_JUSTIFICATIONS:
                analysis["justification"] = ev.justification

            # Emit entries for CVE ID (and OSV/GHSA alias if different, so scanners indexing by GHSA match too)
            vuln_ids = [ev.cve]
            if ev.osv_id and ev.osv_id != ev.cve:
                vuln_ids.append(ev.osv_id)

            bom_links = [f"urn:cdx:{serial_uuid_only}/1#{r}" for r in refs]
            for vid in vuln_ids:
                # Embedded SBOM vulnerability entry uses local bom-ref
                cdx_vulns.append(
                    {
                        "id": vid,
                        "source": {"name": "sbom-recovery-method-vex"},
                        "analysis": analysis,
                        "affects": [{"ref": r} for r in refs],
                    }
                )
                # Standalone CycloneDX VEX uses standard CycloneDX BOM-Link (urn:cdx:<uuid>/<ver>#<bom-ref>).
                # Empirically verified on Trivy v0.76.2: standalone CycloneDX VEX must ONLY include
                # suppression statements (not_affected / resolved / resolved_with_pedigree), because
                # placing `exploitable` entries in a standalone CycloneDX --vex file triggers a Trivy
                # defect that suppresses all findings for the target. Full states (including exploitable
                # and in_triage) are preserved in embedded SBOM vulnerabilities[] and in OpenVEX.
                if ev.state in ("not_affected", "resolved_with_pedigree", "resolved"):
                    trivy_analysis = dict(analysis)
                    if ev.state == "resolved_with_pedigree":
                        trivy_analysis["state"] = "not_affected"
                        trivy_analysis["justification"] = "protected_at_runtime"
                        trivy_analysis["detail"] = f"resolved_with_pedigree (backport verified): {analysis['detail']}"
                    cdx_vex_vulns.append(
                        {
                            "id": vid,
                            "analysis": trivy_analysis,
                            "affects": [{"ref": link} for link in bom_links],
                        }
                    )

            # OpenVEX v0.2.0 statement (Grype native VEX format).
            # Empirically verified on Grype v0.122.1: Maven advisories match by GHSA ID and require
            # `products[].subcomponents[].@id` to carry the component PURL (with `products[].@id`
            # matching the root product PURL or component PURL).
            ov_status = CDX_TO_OPENVEX_STATUS.get(ev.state, "under_investigation")
            # For Grype suppression of verified backports, use `not_affected` with justification
            # (Grype suppresses both `not_affected` and `fixed`, and `not_affected` works uniformly across tools).
            if ev.state == "resolved_with_pedigree":
                ov_status = "not_affected"
            product_id = root_comp.get("purl") or (purls[0] if purls else root_ref)
            ov_products = [
                {
                    "@id": product_id,
                    "subcomponents": [{"@id": p} for p in purls],
                }
            ]
            # Also include direct component product entry if product_id differs from purls[0]
            if purls and product_id not in purls:
                ov_products.append({"@id": purls[0], "subcomponents": [{"@id": p} for p in purls]})

            for vid in vuln_ids:
                other_aliases = [x for x in vuln_ids if x != vid]
                stmt: dict[str, Any] = {
                    "vulnerability": {"name": vid, "aliases": other_aliases},
                    "timestamp": ts,
                    "products": ov_products,
                    "status": ov_status,
                    "status_notes": f"[{ev.provider}] ({ev.state}) {ev.detail}",
                }
                if ov_status == "not_affected":
                    stmt["justification"] = CDX_TO_OPENVEX_JUSTIFICATION.get(ev.justification, "vulnerable_code_not_present")
                    stmt["impact_statement"] = ev.detail
                elif ov_status == "fixed":
                    stmt["action_statement"] = f"Patch verified in bytecode ({ev.detail})"
                openvex_stmts.append(stmt)

            # OSV-Scanner TOML suppression for verified not_affected / backported CVEs.
            # Safety guard: OSV-Scanner [[IgnoredVulns]] suppresses a CVE GLOBALLY across the SBOM.
            # Refuse global suppression if multiple versions of the same GA exist in the SBOM OR
            # another VEX item for the same CVE is affected/in_triage (prevents hiding a real alert!).
            if ev.state in ("not_affected", "resolved_with_pedigree", "resolved"):
                same_cve_conflict = any(
                    other is not ev
                    and (other.cve == ev.cve or (ev.osv_id and other.osv_id == ev.osv_id))
                    and other.state in ("affected", "exploitable", "in_triage")
                    for other in vex_items
                )
                multi_ver_same_ga = len(set(purls)) > 1
                if same_cve_conflict or multi_ver_same_ga:
                    toml_lines.append(
                        f"# SKIPPED global suppression for {ev.cve}: "
                        f"{'conflicting state in SBOM' if same_cve_conflict else 'multiple versions of ' + ev.ga + ' present'}\n"
                    )
                else:
                    for vid in vuln_ids:
                        safe_detail = ev.detail.replace('"', "'")
                        toml_lines.append(
                            f'[[IgnoredVulns]]\nid = "{vid}"\nreason = "[{ev.provider}] {ev.state}: {safe_detail}"\n\n'
                        )

        if cdx_vulns:
            sbom["vulnerabilities"] = cdx_vulns
            if cdx_vex_vulns:
                cdx_vex_doc = {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "serialNumber": f"urn:uuid:{uuid.uuid4()}",
                    "version": 1,
                    "metadata": {"timestamp": ts},
                    "vulnerabilities": cdx_vex_vulns,
                }
            openvex_doc = {
                "@context": "https://openvex.dev/ns/v0.2.0",
                "@id": f"https://sbom-recovery.local/vex/{uuid.uuid4()}",
                "author": "sbom-recovery-studio",
                "timestamp": ts,
                "version": 1,
                "statements": openvex_stmts,
            }
            osv_toml = "".join(toml_lines) if any("[[IgnoredVulns]]" in ln for ln in toml_lines) else ""

    return {
        "policy": policy,
        "sbom": sbom,
        "cyclonedx_vex": cdx_vex_doc,
        "openvex": openvex_doc,
        "osv_toml": osv_toml,
    }


def emit_sarif(
    *,
    artifact_uri: str,
    vex_items: list[VexEvidence],
    tool_version: str = "0.3.0",
) -> dict[str, Any]:
    """Emit a valid SARIF 2.1.0 report (compatible with GitHub Code Scanning & VS Code SARIF Viewer).

    - `affected` + reachable/exposed -> level `error`
    - `affected` + `UNREACHABLE_STATIC` -> level `warning` (still visible, lower priority)
    - `in_triage` -> level `note`
    - `resolved_with_pedigree` / `not_affected` -> emitted with SARIF `suppressions[]` so auditors
      have an explicit, machine-readable bytecode proof trail in CI.
    """
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for ev in vex_items:
        rule_id = ev.cve or ev.osv_id or "UNKNOWN-CVE"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": f"JavaBytecodeProof/{rule_id}",
                "shortDescription": {"text": f"Bytecode verification for {rule_id} in {ev.ga}"},
                "fullDescription": {
                    "text": f"Method-level bytecode patch verification and static reachability analysis for {rule_id} ({ev.ga})."
                },
                "helpUri": f"https://osv.dev/vulnerability/{ev.osv_id or rule_id}",
                "properties": {"tags": ["security", "sbom", "vex", "java-bytecode"]},
            }

        reach = getattr(ev, "reachability", "") or ""
        chain = getattr(ev, "call_chain", None) or []
        if ev.state in ("affected", "exploitable"):
            level = "warning" if reach == "UNREACHABLE_STATIC" else "error"
        elif ev.state == "in_triage":
            level = "note"
        else:
            level = "note"

        msg = f"[{ev.state.upper()}] {rule_id} in {ev.ga}: {ev.detail}"
        if reach:
            msg += f" | Reachability: {reach}"
            if chain:
                msg += f" ({' -> '.join(chain[:6])})"

        res_obj: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri},
                    },
                    "logicalLocations": [
                        {
                            "name": ev.ga,
                            "fullyQualifiedName": f"pkg:maven/{ev.ga.replace(':', '/')}",
                            "kind": "package",
                        }
                    ],
                }
            ],
            "properties": {
                "vex_state": ev.state,
                "justification": ev.justification,
                "confidence": ev.confidence,
                "provider": ev.provider,
                "reachability": reach,
                "call_chain": chain,
                "matched_methods": ev.matched_methods[:20],
            },
        }
        if ev.state in ("not_affected", "resolved_with_pedigree", "resolved"):
            res_obj["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": f"[{ev.provider}] {ev.state}: {ev.detail}",
                }
            ]
        results.append(res_obj)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sbom-proof",
                        "version": tool_version,
                        "informationUri": "https://github.com/phucht/recovery_sbom2",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
