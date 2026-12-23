"""`sbom-proof` — Zero-Docker Java Bytecode Proof, Auto-VEX, Static Reachability & Shaded CVE Hunter CLI.

Designed for real AppSec / DevSecOps CI/CD pipelines:
  1. `sbom-proof verify <jar_or_dir>`
       Verifies vulnerability findings from Trivy, Grype, OSV-Scanner (or explicit GA:CVE pairs)
       using on-demand OSV -> GitHub .patch -> Maven Central method bytecode proofs + static
       call-graph reachability, and emits scanner-compatible VEX + CycloneDX 1.6 + SARIF 2.1.0.
  2. `sbom-proof hunt <jar_or_dir>`
       Scans JARs, WARs, Spring Boot `BOOT-INF/lib/*.jar`, or directories with pure-Python
       normalized bytecode fingerprints against a compact watchlist DB to uncover relocated,
       shaded, or minimized dependencies missed by metadata scanners.
  3. `sbom-proof build-watchlist`
       Builds a lightweight SQLite normalized-bytecode watchlist DB from local reference caches
       or top OSV Maven advisories (no Docker / no JDK required).
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from .bytecode import analyze_jar
from .container import extract_java_archives
from .emitter import emit_bundle, emit_sarif
from .matcher import RecoveredComponent, ReferenceEntry, ReferenceIndex, SQLiteReferenceIndex, extract_jar_provenance_full
from .method_evidence import CLEARED_STATES, BytecodeMethodEvidenceProvider, VexEvidence
from .ondemand import (
    OSVCatalog,
    OnDemandMethodVerifier,
    _download_maven_jar,
    advisory_affects_version,
    select_boundary_version_pair,
)
from .outer_identity import inspect_outer_identity
from .reachability import analyze_reachability
from .scanners import GrypeAdapter, OSVScannerAdapter, TrivyAdapter, _purl_ga_ver
from . import trace as evtrace

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RUNTIME = DEFAULT_ROOT / ".studio-data" / "runtime"
DEFAULT_CACHE = Path.home() / ".cache" / "sbom-proof"


def _default_watchlist() -> Path:
    prod = DEFAULT_RUNTIME / "references" / "norm_watchlist_prod.db"
    if prod.is_file():
        return prod
    return DEFAULT_RUNTIME / "references" / "norm_watchlist.db"


def _default_osv_zip() -> Path | None:
    cand = DEFAULT_RUNTIME / "osv" / "osv-scalibr" / "Maven" / "all.zip"
    return cand if cand.is_file() else None


def _default_seed_forms() -> Path | None:
    cand = DEFAULT_RUNTIME / "references" / "method_forms.json"
    return cand if cand.is_file() else None


def _collect_jars(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in (".jar", ".war"))
    raise FileNotFoundError(f"Target not found: {target}")


# --------------------------------------------------------------------------- Scanner report parsers

def parse_trivy_report(path: Path) -> list[dict[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for res in data.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID", "")
            purl = (v.get("PkgIdentifier") or {}).get("PURL", "")
            ga, ver = _purl_ga_ver(purl)
            if not ga:
                ga = v.get("PkgName", "")
            if not ver:
                ver = v.get("InstalledVersion", "")
            if ":" in ga and vid:
                key = (ga, ver, vid)
                if key not in seen:
                    seen.add(key)
                    out.append({"ga": ga, "version": ver, "cve": vid, "scanner": "trivy"})
    return out


def parse_grype_report(path: Path) -> list[dict[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for match in data.get("matches") or []:
        v = match.get("vulnerability") or {}
        art = match.get("artifact") or {}
        ga, ver = _purl_ga_ver(art.get("purl", ""))
        if not ver:
            ver = art.get("version", "")
        vid = v.get("id", "")
        rel = [r.get("id", "") for r in (match.get("relatedVulnerabilities") or []) if r.get("id")]
        cve = next((x for x in [vid, *rel] if x.startswith("CVE-")), vid)
        if ":" in ga and cve:
            key = (ga, ver, cve)
            if key not in seen:
                seen.add(key)
                out.append({"ga": ga, "version": ver, "cve": cve, "osv_id": vid, "scanner": "grype"})
    return out


def parse_osv_report(path: Path) -> list[dict[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for res in data.get("results") or []:
        for pkg in res.get("packages") or []:
            info = pkg.get("package") or {}
            if info.get("ecosystem") != "Maven":
                continue
            ga = info.get("name", "")
            ver = info.get("version", "")
            for v in pkg.get("vulnerabilities") or []:
                vid = v.get("id", "")
                aliases = list(v.get("aliases") or [])
                cve = next((a for a in aliases if a.startswith("CVE-")), vid)
                if ":" in ga and cve:
                    key = (ga, ver, cve)
                    if key not in seen:
                        seen.add(key)
                        out.append({"ga": ga, "version": ver, "cve": cve, "osv_id": vid, "scanner": "osv"})
    return out


def _auto_scan_jar_for_findings(jar_path: Path, runtime: Path, scanner_names: list[str]) -> list[dict[str, str]]:
    """Run local OSV-Scanner/Grype/Trivy on metadata extracted from JAR when user passes --auto-scan."""
    outer = inspect_outer_identity(jar_path, allow_checksum_lookup=False, inspect_nested=True)
    comps: list[RecoveredComponent] = []
    seen_gav: set[str] = set()
    for gav in outer.pom_properties + [n["gav"] for n in outer.nested_jars]:
        if gav in seen_gav or gav.count(":") != 2:
            continue
        seen_gav.add(gav)
        g, a, v = gav.split(":")
        comps.append(
            RecoveredComponent(
                group=g, artifact=a, ga=f"{g}:{a}", candidate_versions=[v],
                matched_classes=0, reference_classes=0, containment=1.0, affinity=1.0,
                certain_in_db=True, sources=["pom.properties"], confidence_score=0.90,
            )
        )
    bundle = emit_bundle(artifact_name=jar_path.name, outer=outer, components=comps, vex_items=[], policy="P1_conservative")
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    adapters = {
        "osv": OSVScannerAdapter(runtime / "osv-scanner", runtime / "osv"),
        "grype": GrypeAdapter(runtime / "grype", runtime / "grype-cache"),
        "trivy": TrivyAdapter(runtime / "trivy", runtime / "trivy-cache"),
    }
    for sname in scanner_names:
        ad = adapters.get(sname)
        if not ad or not ad.available():
            continue
        res = ad.scan_sbom(bundle["sbom"])
        for f in res.get("findings", []):
            ga, ver, cve = f["component_ga"], f["component_version"], f["cve_id"]
            if ":" in ga and cve and (ga, ver, cve) not in seen:
                seen.add((ga, ver, cve))
                osv_id = next((a for a in f.get("aliases", []) if a.startswith("GHSA-")), cve)
                findings.append({"ga": ga, "version": ver, "cve": cve, "osv_id": osv_id, "scanner": sname})
    return findings


def _write_outputs(
    emit_dir: Path,
    *,
    artifact_name: str,
    outer: Any,
    components: list[RecoveredComponent],
    vex_items: list[VexEvidence],
    report_summary: dict[str, Any],
    unchecked: list[VexEvidence] | None = None,
) -> None:
    emit_dir.mkdir(parents=True, exist_ok=True)
    bundle = emit_bundle(
        artifact_name=artifact_name,
        outer=outer,
        components=components,
        vex_items=vex_items,
        policy="P4_representative_vex",
        unchecked=unchecked,
    )
    (emit_dir / "bom.cdx.json").write_text(json.dumps(bundle["sbom"], indent=2), encoding="utf-8")
    for name, content in (("bom.vex.cdx.json", bundle.get("cyclonedx_vex")), ("bom.openvex.json", bundle.get("openvex")),
                          ("osv-scanner.toml", bundle.get("osv_toml"))):
        if content:
            text = content if isinstance(content, str) else json.dumps(content, indent=2)
            (emit_dir / name).write_text(text, encoding="utf-8")
        else:
            (emit_dir / name).unlink(missing_ok=True)  # one from an earlier run would keep hiding its alerts
    sarif = emit_sarif(artifact_uri=artifact_name, vex_items=vex_items)
    (emit_dir / "results.sarif").write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    (emit_dir / "proof-report.json").write_text(json.dumps(report_summary, indent=2), encoding="utf-8")


# --------------------------------------------------------------------------- Subcommand: verify

OUTPUT_FILES = ["bom.cdx.json", "bom.vex.cdx.json", "bom.openvex.json", "osv-scanner.toml", "results.sarif", "proof-report.json"]


def _bundled_versions(outer: Any) -> dict[str, set[str]]:
    """Library -> versions that the JAR's own metadata says are inside it."""
    out: dict[str, set[str]] = {}
    if outer is None:
        return out
    for gav in [outer.gav, *outer.pom_properties, *(n["gav"] for n in outer.nested_jars)]:
        ga, _, ver = (gav or "").rpartition(":")
        if ga.count(":") == 1 and ver:
            out.setdefault(ga, set()).add(ver)
    return out


def _file_label(jar: Path, target: Path) -> str:
    return str(jar.relative_to(target)) if target.is_dir() else jar.name


def _unchecked_copies(
    present: list[tuple[str, str, list[str]]], vex_items: list[VexEvidence], catalog: Any = None
) -> list[VexEvidence]:
    """Copies of a library that share a cleared vulnerability but were not verified themselves.

    `present` lists (file, library, versions) for everything known to be in the scanned files. Without this,
    clearing one file would also hide the alert of another file with the same library.
    """
    checked = {(ev.artifact, ev.ga, i) for ev in vex_items for i in (ev.cve, ev.osv_id) if i}
    cleared = {(ev.cve, ev.osv_id): ev for ev in vex_items if ev.state in CLEARED_STATES}
    out: dict[tuple, VexEvidence] = {}
    for (cve, osv_id), ev in cleared.items():
        adv = catalog.get_advisory(cve or osv_id) if catalog is not None else None
        for artifact, ga, versions in present:
            if {(artifact, ga, cve), (artifact, ga, osv_id)} & checked:
                continue
            if ga != ev.ga and not (adv and any(advisory_affects_version(adv, ga, v) for v in versions)):
                continue
            out.setdefault((artifact, ga, cve, tuple(versions)), VexEvidence(
                cve=cve, osv_id=osv_id, ga=ga, state="in_triage", detail=f"not checked in {artifact}",
                artifact=artifact, component_versions=list(versions),
            ))
    return list(out.values())


def _is_about_this_jar(jar: Path, outer: Any, ga: str, version: str, ev: VexEvidence) -> bool:
    """Whether the library of a finding is in this JAR. A vulnerable verdict always counts."""
    if ev.state == "affected":
        return True
    declared = _bundled_versions(outer).get(ga)
    if declared:
        return not version or version in declared
    if re.match(re.escape(ga.split(":", 1)[1]) + r"-\d", jar.name):
        return True
    return bool(ev.rule) and not ev.rule.startswith("R4_")  # the changed classes were found


def _declared_versions(outer: Any) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    if outer is None:
        return out
    for gav in [*outer.pom_properties, *outer.dependencies_coords]:
        ga, _, ver = gav.rpartition(":")
        if ga:
            out.setdefault(ga, set()).add(ver)
    return out


def _trace_artifact(jp: Path, prof: Any, outer: Any, comps: list[dict[str, Any]], verdicts: list[dict[str, Any]],
                    comp_objs: list[RecoveredComponent]) -> dict[str, Any]:
    """Assemble steps 1–3 for one JAR from what this run already computed."""
    focus: dict[str, set[str]] = {}
    for c in comp_objs:
        for n in c.matched_class_names or []:
            focus.setdefault(n, set())
    example_cls, example_m = None, None
    for v in verdicts:
        for m in v.get("methods") or []:
            focus.setdefault(m["copy"], set()).add(m["method"])
            if example_cls is None:
                example_cls, example_m = m["copy"], m["method"]
    if example_cls is None:
        for c in comp_objs:
            if c.matched_class_names:
                example_cls = c.matched_class_names[0]
                break
    step1 = evtrace.jar_contents(jp, prof, outer, focus_classes=focus)
    step1["normalization"]["example"] = evtrace.normalized_tokens_example(jp, example_cls, method=example_m) if example_cls else None
    return {"jar": step1["jar"], "step1": step1, "components": comps, "verdicts": verdicts}


def _write_trace(trace_doc: dict[str, Any], *, emit_dir: Path | None, dump_dir: Path | None) -> list[Path]:
    written = []
    for d in (emit_dir, dump_dir):
        if d is None:
            continue
        d.mkdir(parents=True, exist_ok=True)
        doc = dict(trace_doc)
        doc["outputs"] = evtrace.output_files(d, OUTPUT_FILES)
        path = d / "proof-trace.json"
        path.write_text(json.dumps(doc, indent=2, default=str), encoding="utf-8")
        written.append(path)
    return written


def cmd_verify(args: argparse.Namespace) -> int:
    target = Path(args.target)
    jars = _collect_jars(target)
    cache_dir = Path(args.cache_dir)
    osv_zip = Path(args.osv_zip) if args.osv_zip else _default_osv_zip()
    seed_forms = Path(args.seed_forms) if args.seed_forms else _default_seed_forms()

    verifier = OnDemandMethodVerifier(
        cache_dir=cache_dir,
        osv_zip=osv_zip,
        seed_forms_path=seed_forms,
        online=not args.offline,
    )

    findings: list[dict[str, str]] = []
    if args.from_trivy:
        findings.extend(parse_trivy_report(Path(args.from_trivy)))
    if args.from_grype:
        findings.extend(parse_grype_report(Path(args.from_grype)))
    if args.from_osv:
        findings.extend(parse_osv_report(Path(args.from_osv)))
    for spec in args.cve or []:
        # Format: group:artifact:CVE-xxxx-yyyy OR group:artifact:version:CVE-xxxx-yyyy
        parts = spec.split(":")
        if len(parts) == 3:
            findings.append({"ga": f"{parts[0]}:{parts[1]}", "version": "", "cve": parts[2], "scanner": "cli"})
        elif len(parts) == 4:
            findings.append({"ga": f"{parts[0]}:{parts[1]}", "version": parts[2], "cve": parts[3], "scanner": "cli"})
        else:
            print(f"[warn] ignoring malformed --cve spec: {spec} (expected group:artifact[:version]:CVE)", file=sys.stderr)

    all_vex: list[VexEvidence] = []
    all_comps: dict[tuple[str, tuple[str, ...]], RecoveredComponent] = {}
    records: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    present: list[tuple[str, str, list[str]]] = []
    first_outer = None
    tracing = bool(args.emit_dir or getattr(args, "dump_dir", None))
    form_info = evtrace.load_form_provenance(seed_forms) if tracing else {}
    trace_artifacts: list[dict[str, Any]] = []

    for jp in jars:
        t0 = time.perf_counter()
        outer = inspect_outer_identity(jp, allow_checksum_lookup=False, inspect_nested=True)
        if first_outer is None:
            first_outer = outer
        label = _file_label(jp, target)
        present.extend((label, ga, sorted(vers)) for ga, vers in _bundled_versions(outer).items())
        jar_findings = list(findings)
        if not jar_findings and args.auto_scan:
            jar_findings = _auto_scan_jar_for_findings(jp, DEFAULT_RUNTIME, args.auto_scan.split(","))
        if not jar_findings:
            print(f"[info] {jp.name}: no input findings supplied (use --from-trivy/--from-grype/--from-osv/--cve/--auto-scan)")
            continue

        # Parse bytecode + call graph once per JAR (single pass!)
        prof = analyze_jar(jp, inspect_nested=True, collect_calls=not args.no_reachability, keep_classes=tracing or not args.no_reachability)
        jar_checks: list[dict[str, Any]] = []

        for f in jar_findings:
            ga, ver, cve = f["ga"], f.get("version", ""), f["cve"]
            ev, res = verifier.verify_finding(
                jp,
                ga,
                cve,
                installed_version=ver,
                declared_affected=True,
                allow_class_absence_clear=args.allow_absence_clear,
                version_confirmed=args.allow_absence_clear and bool(ver),
                jar_obfuscated=prof.obfuscated,
            )
            ev.artifact = label
            declared = sorted(_bundled_versions(outer).get(ga, ()))
            ev.component_versions = [ver] if ver else (declared or res.vuln_versions[:1] or ["unknown"])
            if not args.no_reachability and res.form is not None:
                rr = analyze_reachability(jp, res.form.touched_methods, outer=outer, profile=prof)
                ev.reachability = rr.status
                ev.call_chain = rr.call_chain
            jar_checks.append({
                "jar": jp.name, "ga": ga, "version": ver, "cve": cve, "ev": ev, "res": res,
                "in_jar": _is_about_this_jar(jp, outer, ga, ver, ev),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            })
        checks.extend(jar_checks)
        if tracing:
            jar_verdicts = [evtrace.verdict_evidence(
                c["ev"].to_dict(),
                profile_info=form_info.get((c["ga"], c["ev"].cve)) or form_info.get((c["ga"], c["ev"].osv_id)),
                resolution=c["res"].to_dict(),
            ) for c in jar_checks]
            art = _trace_artifact(jp, prof, outer, [], jar_verdicts, [])
            art["components_note"] = ("Lệnh verify nhận thành phần từ finding đầu vào (--cve/--from-*/--auto-scan), "
                                      "không qua so khớp bytecode; bước 2 không áp dụng.")
            trace_artifacts.append(art)

    # A finding names a library, not a file. Files that do not hold the library say nothing about it, unless no file
    # seems to hold it: then every result is kept, so that the finding does not vanish.
    found = {(c["ga"], c["version"], c["cve"]) for c in checks if c["in_jar"]}
    not_in_jar: list[dict[str, str]] = []
    for c in checks:
        ev, res, ga = c["ev"], c["res"], c["ga"]
        if not c["in_jar"] and (ga, c["version"], c["cve"]) in found:
            not_in_jar.append({"jar": c["jar"], "ga": ga, "version": c["version"], "cve": c["cve"]})
            continue
        all_vex.append(ev)
        key = (ga, tuple(ev.component_versions))
        if key not in all_comps:
            g, a = ga.split(":", 1)
            all_comps[key] = RecoveredComponent(
                group=g, artifact=a, ga=ga, candidate_versions=list(ev.component_versions),
                matched_classes=0, reference_classes=0, containment=1.0, affinity=1.0,
                certain_in_db=bool(c["version"]), sources=["scanner-finding", "bytecode-proof"],
                confidence_score=ev.confidence,
            )
        records.append({
            "jar": c["jar"],
            "ga": ga,
            "version": c["version"],
            "cve": ev.cve,
            "osv_id": ev.osv_id,
            "resolution": res.to_dict(),
            "vex": ev.to_dict(),
            "elapsed_ms": c["elapsed_ms"],
        })
    if not_in_jar:
        print(f"[info] {len(not_in_jar)} check(s) left out: the library of the finding is not in that JAR (listed in proof-report.json)")

    # Print crisp terminal table
    print(f"\n{'JAR':28s} | {'COMPONENT':34s} | {'CVE':16s} | {'PROOF STATE':22s} | {'REACHABILITY':20s}")
    print("-" * 132)
    for r in records:
        v = r["vex"]
        print(
            f"{r['jar'][:28]:28s} | {r['ga'][:34]:34s} | {v['cve'][:16]:16s} | "
            f"{v['state']:22s} | {(v.get('reachability') or '—'):20s}"
        )
        if v.get("call_chain"):
            print(f"    call chain: {' -> '.join(v['call_chain'][:6])}")
        if v["state"] != "affected":
            print(f"    detail: {v['detail']}")

    summary = {
        "command": "verify",
        "target": str(target),
        "total_verified": len(records),
        "counts_by_state": {
            st: sum(1 for r in records if r["vex"]["state"] == st)
            for st in ("affected", "resolved_with_pedigree", "not_affected", "in_triage")
        },
        "library_not_in_jar": not_in_jar,
        "records": records,
    }
    trace_doc = None
    if tracing:
        trace_doc = {
            "schema": evtrace.SCHEMA,
            "run": evtrace.new_run("cli verify", command=sys.argv[1:] or ["verify", str(target)],
                                   references=evtrace.reference_files(None, seed_forms)),
            "artifacts": trace_artifacts,
            "scanners": {"status": "not_run",
                         "reason": "CLI verify không chạy scanner trên SBOM đã bổ sung; xem lượt A/B/C trong SBOM Studio."},
        }
        summary["evidence_trace"] = {"schema": evtrace.SCHEMA, "file": "proof-trace.json", "run_id": trace_doc["run"]["id"]}
    if args.emit_dir:
        _write_outputs(
            Path(args.emit_dir),
            artifact_name=target.name,
            outer=first_outer,
            components=list(all_comps.values()),
            vex_items=all_vex,
            report_summary=summary,
            unchecked=_unchecked_copies(present, all_vex, verifier.catalog),
        )
        print(f"\n[ok] Emitted CycloneDX 1.6 + VEX + SARIF 2.1.0 + proof-report.json to {args.emit_dir}")
    elif args.json:
        print(json.dumps(summary, indent=2))
    if trace_doc is not None:
        for path in _write_trace(trace_doc, emit_dir=Path(args.emit_dir) if args.emit_dir else None,
                                 dump_dir=Path(args.dump_dir) if getattr(args, "dump_dir", None) else None):
            print(f"[ok] Step-by-step evidence: {path} (run {trace_doc['run']['id'][:12]})")

    # Optional CI fail-on-confirmed-affected exit code
    if args.fail_on_affected and any(r["vex"]["state"] == "affected" for r in records):
        return 1
    return 0


# --------------------------------------------------------------------------- Subcommand: hunt

def cmd_hunt(args: argparse.Namespace) -> int:
    target = Path(args.target)
    jars = _collect_jars(target)
    db_path = Path(args.watchlist)
    if not db_path.is_file():
        raise FileNotFoundError(
            f"Watchlist DB not found: {db_path}. Build one first with `sbom-proof build-watchlist --out {db_path}`."
        )

    matcher_mode = getattr(args, "matcher", "origin")
    t_load = time.perf_counter()
    disk_index: SQLiteReferenceIndex | None = None
    ram_index: ReferenceIndex | None = None
    if matcher_mode == "origin":
        try:
            disk_index = ReferenceIndex.open_sqlite(db_path)
            n_refs = len(disk_index.refs)
            n_gas = len(disk_index.ga_tokens)
            backend_lbl = "disk-btree-v2"
        except ValueError:
            ram_index = ReferenceIndex.load_sqlite(db_path)
            n_refs = len(ram_index.entries)
            n_gas = len(ram_index.by_ga)
            backend_lbl = "ram-v1-compat"
    else:
        ram_index = ReferenceIndex.load_sqlite(db_path)
        n_refs = len(ram_index.entries)
        n_gas = len(ram_index.by_ga)
        backend_lbl = "ram-heuristic-v3"
    load_ms = (time.perf_counter() - t_load) * 1000.0
    print(f"[hunt] loaded watchlist {db_path.name} ({n_refs} refs, {n_gas} GAs, {matcher_mode}/{backend_lbl}) in {load_ms:.1f}ms")

    seed_forms = Path(args.seed_forms) if args.seed_forms else _default_seed_forms()
    provider = BytecodeMethodEvidenceProvider.from_json(seed_forms) if (seed_forms and seed_forms.is_file()) else BytecodeMethodEvidenceProvider({})

    all_comps: list[RecoveredComponent] = []
    all_vex: list[VexEvidence] = []
    present: list[tuple[str, str, list[str]]] = []
    hunt_rows: list[dict[str, Any]] = []
    first_outer = None
    tracing = bool(args.emit_dir or getattr(args, "dump_dir", None))
    form_info = evtrace.load_form_provenance(seed_forms) if tracing else {}
    trace_artifacts: list[dict[str, Any]] = []

    try:
        for jp in jars:
            t0 = time.perf_counter()
            outer = inspect_outer_identity(jp, allow_checksum_lookup=False, inspect_nested=True)
            if first_outer is None:
                first_outer = outer
            prof = analyze_jar(jp, inspect_nested=True, collect_calls=not args.no_reachability, keep_classes=tracing or not args.no_reachability)
            if disk_index is not None:
                recovered = disk_index.match_origin_aware(prof.informative_hashes, query_hash_to_names=prof.hash_to_names)
            elif matcher_mode == "origin" and ram_index is not None:
                recovered = ram_index.match_origin_aware(prof.informative_hashes, query_hash_to_names=prof.hash_to_names)
            else:
                assert ram_index is not None
                recovered = ram_index.match_scoped_origin5(prof.norm_hashes, query_hash_to_names=prof.hash_to_names)
            meta_gas = {":".join(g.split(":")[:2]) for g in outer.pom_properties}
            label = _file_label(jp, target)
            present.extend((label, ga, sorted(vers)) for ga, vers in _bundled_versions(outer).items())
            jar_comps: list[dict[str, Any]] = []
            jar_verdicts: list[dict[str, Any]] = []

            for comp in recovered:
                is_hidden = comp.ga not in meta_gas
                evs = provider.evaluate(
                    jp, comp.ga,
                    declared_affected=None,
                    norm_class_hashes=prof.norm_hashes,
                    jar_obfuscated=prof.obfuscated,
                    installed_versions=comp.candidate_versions,
                )
                for ev in evs:
                    ev.artifact, ev.component_versions = label, list(comp.candidate_versions)
                    if not args.no_reachability:
                        form = next((f for f in provider.forms_by_ga.get(comp.ga, []) if f.cve == ev.cve), None)
                        if form:
                            rr = analyze_reachability(jp, form.touched_methods, outer=outer, profile=prof)
                            ev.reachability = rr.status
                            ev.call_chain = rr.call_chain
                    all_vex.append(ev)
                all_comps.append(comp)
                hunt_rows.append({
                    "jar": jp.name,
                    "ga": comp.ga,
                    "candidate_versions": comp.candidate_versions,
                    "matched": f"{comp.matched_classes}/{comp.reference_classes}",
                    "containment": comp.containment,
                    "relocation": comp.relocation_rule,
                    "hidden_from_pom": is_hidden,
                    "vex": [e.to_dict() for e in evs],
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                })
                if tracing:
                    jar_comps.append(evtrace.component_match(
                        comp, db_path=db_path, profile=prof, declared_gas=meta_gas,
                        declared_versions=_declared_versions(outer),
                    ))
                    for e in evs:
                        jar_verdicts.append(evtrace.verdict_evidence(
                            e.to_dict(), profile_info=form_info.get((comp.ga, e.cve)) or form_info.get((comp.ga, e.osv_id)),
                        ))
            if tracing:
                trace_artifacts.append(_trace_artifact(jp, prof, outer, jar_comps, jar_verdicts, recovered))
    finally:
        if disk_index is not None:
            disk_index.close()

    table_rows = []
    for r in hunt_rows:
        vers = ",".join(r["candidate_versions"][:2]) + ("+" if len(r["candidate_versions"]) > 2 else "")
        cve_s = ", ".join(f"{e['cve']}={e['state']}" + (f"({e['reachability']})" if e.get("reachability") else "") for e in r["vex"]) or "—"
        table_rows.append((r["jar"], r["ga"], vers, r["matched"], "YES" if r["hidden_from_pom"] else "no", cve_s))
    # Column widths adapt to content (no truncation); the CVE column is last so it needs no padding.
    heads = ("JAR", "RECOVERED COMPONENT", "VERSIONS", "MATCH", "HIDDEN")
    widths = [max(len(h), *(len(row[i]) for row in table_rows)) if table_rows else len(h) for i, h in enumerate(heads)]
    print("\n" + " | ".join(f"{h:{w}s}" for h, w in zip(heads, widths)) + " | CVE PROOF")
    print("-" * (sum(widths) + 3 * len(widths) + 9))
    for row in table_rows:
        print(" | ".join(f"{c:{w}s}" for c, w in zip(row[:5], widths)) + f" | {row[5]}")

    summary = {"command": "hunt", "target": str(target), "jars_scanned": len(jars), "findings": hunt_rows}
    trace_doc = None
    if tracing:
        trace_doc = {
            "schema": evtrace.SCHEMA,
            "run": evtrace.new_run("cli hunt", command=sys.argv[1:] or ["hunt", str(target)],
                                   references=evtrace.reference_files(db_path, seed_forms)),
            "artifacts": trace_artifacts,
            "scanners": {"status": "not_run",
                         "reason": "CLI hunt không chạy scanner; xem lượt A/B/C trong SBOM Studio."},
        }
        summary["evidence_trace"] = {"schema": evtrace.SCHEMA, "file": "proof-trace.json", "run_id": trace_doc["run"]["id"]}
    if args.emit_dir:
        _write_outputs(
            Path(args.emit_dir),
            artifact_name=target.name,
            outer=first_outer,
            components=all_comps,
            vex_items=all_vex,
            report_summary=summary,
            unchecked=_unchecked_copies(present, all_vex),
        )
        print(f"\n[ok] Emitted CycloneDX 1.6 + VEX + SARIF 2.1.0 to {args.emit_dir}")
    if trace_doc is not None:
        for path in _write_trace(trace_doc, emit_dir=Path(args.emit_dir) if args.emit_dir else None,
                                 dump_dir=Path(args.dump_dir) if getattr(args, "dump_dir", None) else None):
            print(f"[ok] Step-by-step evidence: {path} (run {trace_doc['run']['id'][:12]})")
    return 0


# --------------------------------------------------------------------------- Subcommand: build-watchlist

def cmd_build_watchlist(args: argparse.Namespace) -> int:
    out_db = Path(args.out)
    cache_dir = Path(args.cache_dir)
    entries: list[ReferenceEntry] = []
    seen_gav: set[str] = set()

    # 1. Seed from local corpus / heldout reference JARs if requested (zero network!)
    if args.from_local_refs:
        ref_dirs = [
            DEFAULT_ROOT / "pilot" / "work" / "real_corpus" / "refs",
            DEFAULT_ROOT / "pilot" / "work" / "heldout" / "inputs",
            DEFAULT_ROOT / "pilot" / "work" / "central",
        ]
        for rdir in ref_dirs:
            if not rdir.is_dir():
                continue
            for jp in sorted(rdir.glob("*.jar")):
                if jp.name.startswith("q") or "__" not in jp.name:
                    continue
                parts = jp.name[:-4].split("__")
                if len(parts) != 3:
                    continue
                g, a, v = parts
                gav = f"{g}:{a}:{v}"
                if gav in seen_gav:
                    continue
                seen_gav.add(gav)
                try:
                    prof = analyze_jar(jp, inspect_nested=False)
                except Exception:
                    continue
                if prof.norm_hashes:
                    ts, deps, relocs = extract_jar_provenance_full(jp)
                    entries.append(
                        ReferenceEntry(
                            group=g, artifact=a, version=v,
                            unqualified_hashes=prof.norm_hashes, hash_to_pkg=prof.hash_to_pkg,
                            informative_hashes=prof.informative_hashes,
                            release_timestamp=ts, declared_deps=deps, pom_relocations=relocs,
                        )
                    )
        print(f"[watchlist] indexed {len(entries)} local reference JARs (pure-Python norm)")

    # 2. Optionally expand with top N OSV Maven advisories (boundary vuln + fixed JARs from Maven Central)
    if args.top_osv > 0:
        osv_zip = Path(args.osv_zip) if args.osv_zip else _default_osv_zip()
        cat = OSVCatalog(osv_zip, online=not args.offline)
        advisories = cat.list_advisories_with_commits(limit=args.top_osv * 3)
        added_gas: set[str] = set()
        for item in advisories:
            if len(added_gas) >= args.top_osv:
                break
            ga = item["ga"]
            if ga in added_gas:
                continue
            adv = cat.get_advisory(item["osv_id"])
            if not adv:
                continue
            vuln_vs, fixed_vs = select_boundary_version_pair(adv, ga, cache_dir, online=not args.offline)
            got_any = False
            for v in vuln_vs[:1] + fixed_vs[:1]:
                gav = f"{ga}:{v}"
                if gav in seen_gav:
                    got_any = True
                    continue
                jp = _download_maven_jar(ga, v, cache_dir, online=not args.offline)
                if not jp:
                    continue
                try:
                    prof = analyze_jar(jp, inspect_nested=False)
                except Exception:
                    continue
                if prof.norm_hashes:
                    g, a = ga.split(":", 1)
                    ts, deps, relocs = extract_jar_provenance_full(jp)
                    entries.append(
                        ReferenceEntry(
                            group=g, artifact=a, version=v,
                            unqualified_hashes=prof.norm_hashes, hash_to_pkg=prof.hash_to_pkg,
                            informative_hashes=prof.informative_hashes,
                            release_timestamp=ts, declared_deps=deps, pom_relocations=relocs,
                        )
                    )
                    seen_gav.add(gav)
                    got_any = True
            if got_any:
                added_gas.add(ga)

    idx = ReferenceIndex(entries)
    idx.save_sqlite(out_db, profile="norm", metadata={"ref_count": len(entries), "ga_count": len(idx.by_ga)})
    print(f"[ok] Saved SQLite watchlist DB -> {out_db} ({len(entries)} refs, {len(idx.by_ga)} GAs)")
    return 0


# --------------------------------------------------------------------------- Subcommand: scan-image

def cmd_scan_image(args: argparse.Namespace) -> int:
    """Scan a Docker image ref, OCI/Docker tarball, or unpacked container rootfs for hidden shaded components & CVEs."""
    t_total = time.perf_counter()
    db_path = Path(args.watchlist)
    if not db_path.is_file():
        raise FileNotFoundError(
            f"Watchlist DB not found: {db_path}. Build one first with `sbom-proof build-watchlist --out {db_path}`."
        )

    t_load = time.perf_counter()
    disk_index: SQLiteReferenceIndex | None = None
    ram_index: ReferenceIndex | None = None
    try:
        disk_index = ReferenceIndex.open_sqlite(db_path)
        n_refs, n_gas = len(disk_index.refs), len(disk_index.ga_tokens)
        backend_lbl = "disk-btree-v2"
    except ValueError:
        ram_index = ReferenceIndex.load_sqlite(db_path)
        n_refs, n_gas = len(ram_index.entries), len(ram_index.by_ga)
        backend_lbl = "ram-v1-compat"
    load_ms = round((time.perf_counter() - t_load) * 1000.0, 1)

    osv_zip = Path(args.osv_zip) if args.osv_zip else _default_osv_zip()
    seed_forms = Path(args.seed_forms) if args.seed_forms else _default_seed_forms()
    verifier = OnDemandMethodVerifier(
        cache_dir=Path(args.cache_dir),
        osv_zip=osv_zip,
        seed_forms_path=seed_forms,
        online=not args.offline,
    )

    tmp_dir = Path(tempfile.mkdtemp(prefix="sbom_proof_img_"))
    try:
        t_ext = time.perf_counter()
        extraction = extract_java_archives(args.target, tmp_dir, save_timeout=args.save_timeout)
        extract_ms = round((time.perf_counter() - t_ext) * 1000.0, 1)
        all_archives = extraction.unique_archives
        archives = all_archives[: args.max_jars] if args.max_jars > 0 else all_archives

        # Pass 1: collect image-wide declared metadata GAs & versions across every archive
        outer_by_sha: dict[str, Any] = {}
        image_meta_gas: set[str] = set()
        image_meta_gavs: set[str] = set()
        present: list[tuple[str, str, list[str]]] = []
        for arc in all_archives:
            try:
                outer = inspect_outer_identity(arc.local_path, allow_checksum_lookup=False, inspect_nested=True)
            except Exception:
                continue
            outer_by_sha[arc.sha256] = outer
            label = arc.container_paths[0] if arc.container_paths else arc.sha256
            present.extend((label, ga, sorted(vers)) for ga, vers in _bundled_versions(outer).items())
            for gav in outer.pom_properties + [n["gav"] for n in outer.nested_jars]:
                if gav.count(":") >= 2:
                    g, a, v = gav.split(":", 2)
                    image_meta_gas.add(f"{g}:{a}")
                    image_meta_gavs.add(f"{g}:{a}:{v}")

        # Pass 2: bytecode fingerprint matching + on-demand CVE proof + static CHA reachability
        all_comps: dict[tuple[str, tuple[str, ...]], RecoveredComponent] = {}
        all_vex: list[VexEvidence] = []
        archive_reports: list[dict[str, Any]] = []
        hidden_component_findings: list[dict[str, Any]] = []
        verified_cve_findings: list[dict[str, Any]] = []
        unlikely_vex: list[VexEvidence] = []
        unlikely_cves: list[dict[str, Any]] = []
        first_outer = next(iter(outer_by_sha.values()), None)

        for arc in archives:
            t_arc = time.perf_counter()
            outer = outer_by_sha.get(arc.sha256)
            if outer is None:
                continue
            label = arc.container_paths[0] if arc.container_paths else arc.sha256
            try:
                prof = analyze_jar(
                    arc.local_path,
                    inspect_nested=True,
                    collect_calls=not args.no_reachability,
                    keep_classes=not args.no_reachability,
                )
            except Exception as err:
                archive_reports.append({
                    "sha256": arc.sha256,
                    "container_paths": arc.container_paths,
                    "error": str(err),
                })
                continue

            if not prof.informative_hashes:
                continue

            if disk_index is not None:
                recovered = disk_index.match_origin_aware(prof.informative_hashes, query_hash_to_names=prof.hash_to_names)
            else:
                assert ram_index is not None
                recovered = ram_index.match_origin_aware(prof.informative_hashes, query_hash_to_names=prof.hash_to_names)

            jar_meta_gas = {
                ":".join(gav.split(":")[:2])
                for gav in outer.pom_properties + [n["gav"] for n in outer.nested_jars]
                if ":" in gav
            }

            # Collect the CVEs of every component first, so that the limit per JAR cuts the least likely ones of the
            # whole JAR and not those of whichever library comes last.
            stated = _bundled_versions(outer)
            lookups: list[tuple[RecoveredComponent, str, dict[str, Any], str, list[str]]] = []
            for comp in recovered:
                present.append((label, comp.ga, list(comp.candidate_versions)))
                comp_key = (comp.ga, tuple(comp.candidate_versions))
                if comp_key not in all_comps or comp.matched_classes > all_comps[comp_key].matched_classes:
                    all_comps[comp_key] = comp
                # Run CVE proof on hidden components (or all matched components when --verify-all-cves is set)
                if not args.no_verify_cves and (comp.ga not in jar_meta_gas or args.verify_all_cves):
                    versions = stated.get(comp.ga, set())
                    rows, likely = verifier.advisories_to_check(
                        comp.ga, sorted({*comp.candidate_versions, *versions}), None if versions else comp.version_bounds,
                    )
                    lookups.extend((comp, cve, adv, found_by, likely) for cve, adv, found_by in rows)
            lookups.sort(key=lambda row: ("version", "neighbours", "library").index(row[3]))

            vex_by_ga: dict[str, list[dict[str, Any]]] = {}
            for n, (comp, cve, adv, found_by, likely) in enumerate(lookups):
                if n < args.max_verify_per_jar:
                    affected = [v for v in [*comp.candidate_versions, *reversed(likely)] if advisory_affects_version(adv, comp.ga, v)]
                    ev, res = verifier.verify_finding(
                        arc.local_path,
                        comp.ga,
                        cve,
                        installed_version=(affected or comp.candidate_versions)[0],
                        candidate_versions=comp.candidate_versions,
                        likely_versions=likely,
                        found_by=found_by,
                        declared_affected=True,
                        jar_obfuscated=prof.obfuscated,
                    )
                    if not args.no_reachability and res.form is not None:
                        rr = analyze_reachability(arc.local_path, res.form.touched_methods, outer=outer, profile=prof)
                        ev.reachability = rr.status
                        ev.call_chain = rr.call_chain
                    status, channel = res.status, res.commit_channel
                else:
                    ev = VexEvidence(
                        cve=cve, osv_id=adv.get("id", cve), ga=comp.ga, state="in_triage",
                        detail=f"not checked: this JAR has {len(lookups)} possible CVEs, over the limit of {args.max_verify_per_jar}",
                    )
                    status, channel = "not_checked", ""
                if found_by != "version":
                    ev.detail += f" [the advisory does not cover {', '.join(comp.candidate_versions[:3])}, but that version is only the closest match]"
                ev.artifact, ev.component_versions = label, list(comp.candidate_versions)
                v_rec = {
                    "container_paths": arc.container_paths,
                    "sha256": arc.sha256,
                    "ga": comp.ga,
                    "candidate_versions": comp.candidate_versions[:5],
                    "found_by": found_by,
                    "relocation_rule": comp.relocation_rule,
                    "hidden_in_archive": comp.ga not in jar_meta_gas,
                    "hidden_in_image": comp.ga not in image_meta_gas,
                    "cve": ev.cve,
                    "osv_id": ev.osv_id,
                    "state": ev.state,
                    "confidence": ev.confidence,
                    "evidence_tier": ev.evidence_tier,
                    "reachability": ev.reachability,
                    "call_chain": ev.call_chain[:6],
                    "detail": ev.detail,
                    "resolution_status": status,
                    "commit_channel": channel,
                }
                # Far from the likely version only a proven flaw is an alert. The rest is listed apart, but an
                # undecided one still keeps the alert of another file with the same library.
                if found_by == "library" and ev.state != "affected":
                    unlikely_vex.append(ev)
                    unlikely_cves.append(v_rec)
                else:
                    all_vex.append(ev)
                    vex_by_ga.setdefault(comp.ga, []).append(v_rec)
                    verified_cve_findings.append(v_rec)

            arc_recovered: list[dict[str, Any]] = []
            for comp in recovered:
                hidden_in_archive = comp.ga not in jar_meta_gas
                rec_entry = {
                    "ga": comp.ga,
                    "candidate_versions": comp.candidate_versions[:5],
                    "version_bounds": list(comp.version_bounds) if comp.version_bounds else None,
                    "matched_classes": comp.matched_classes,
                    "reference_classes": comp.reference_classes,
                    "containment": comp.containment,
                    "relocation_rule": comp.relocation_rule,
                    "hidden_in_archive": hidden_in_archive,
                    "hidden_in_image": comp.ga not in image_meta_gas,
                    "vex": vex_by_ga.get(comp.ga, []),
                }
                arc_recovered.append(rec_entry)
                if hidden_in_archive:
                    hidden_component_findings.append({
                        "container_paths": arc.container_paths,
                        "sha256": arc.sha256,
                        **rec_entry,
                    })

            if arc_recovered:
                archive_reports.append({
                    "sha256": arc.sha256,
                    "container_paths": arc.container_paths,
                    "layer_indices": arc.layer_indices,
                    "size_bytes": arc.size_bytes,
                    "class_count": prof.total_classes,
                    "recovered": arc_recovered,
                    "elapsed_ms": round((time.perf_counter() - t_arc) * 1000.0, 1),
                })

        total_ms = round((time.perf_counter() - t_total) * 1000.0, 1)
        not_checked = sum(1 for v in [*verified_cve_findings, *unlikely_cves] if v["resolution_status"] == "not_checked")
        summary: dict[str, Any] = {
            "command": "scan-image",
            "target": str(args.target),
            "watchlist": {"path": str(db_path), "refs": n_refs, "gas": n_gas, "backend": backend_lbl, "load_ms": load_ms},
            "extraction": {
                "kind": extraction.kind,
                "layer_count": extraction.layer_count,
                "total_archive_entries": extraction.total_archive_entries,
                "unique_archives_scanned": len(archives),
                "whiteout_removed": extraction.whiteout_removed,
                "extract_ms": extract_ms,
                "errors": extraction.errors[:20],
            },
            "image_declared_ga_count": len(image_meta_gas),
            "recovered_unique_ga_count": len({comp.ga for comp in all_comps.values()}),
            "hidden_in_archive_count": len(hidden_component_findings),
            "hidden_in_image_count": sum(1 for h in hidden_component_findings if h["hidden_in_image"]),
            "cve_proof_counts": {
                st: sum(1 for v in verified_cve_findings if v["state"] == st)
                for st in ("affected", "resolved_with_pedigree", "not_affected", "in_triage")
            },
            "cves_not_checked": not_checked,
            "hidden_findings": hidden_component_findings,
            "verified_cves": verified_cve_findings,
            "unlikely_cves": unlikely_cves,
            "archives": archive_reports,
            "total_elapsed_ms": total_ms,
        }

        if not args.json:
            print(
                f"[scan-image] {args.target} | layers={extraction.layer_count} "
                f"jars={len(archives)} (whiteout={extraction.whiteout_removed}) "
                f"watchlist={n_gas} GAs ({load_ms}ms) total={total_ms}ms"
            )
            print(
                f"  declared GAs={len(image_meta_gas)} | recovered GAs={summary['recovered_unique_ga_count']} | "
                f"hidden_in_archive={summary['hidden_in_archive_count']} | "
                f"hidden_in_image={summary['hidden_in_image_count']}"
            )
            if unlikely_cves:
                print(f"  {len(unlikely_cves)} more CVEs of these libraries do not fit the likely versions; see unlikely_cves in the report.")
            if not_checked:
                print(f"  [!] {not_checked} possible CVEs were not checked. Raise --max-verify-per-jar (now {args.max_verify_per_jar}) to check them.")
            if verified_cve_findings:
                print(f"\n{'CONTAINER PATH':42s} | {'COMPONENT':30s} | {'CVE':16s} | {'STATE':22s} | {'REACHABILITY':16s}")
                print("-" * 138)
                for v in verified_cve_findings:
                    cp = v["container_paths"][0]
                    if len(cp) > 42:
                        cp = "..." + cp[-39:]
                    print(
                        f"{cp:42s} | {v['ga'][:30]:30s} | {v['cve'][:16]:16s} | "
                        f"{v['state']:22s} | {(v.get('reachability') or '—'):16s}"
                    )

        if args.emit_dir:
            emit_dir = Path(args.emit_dir)
            _write_outputs(
                emit_dir,
                artifact_name=str(args.target),
                outer=first_outer,
                components=list(all_comps.values()),
                vex_items=all_vex,
                report_summary=summary,
                unchecked=[
                    *_unchecked_copies(present, [*all_vex, *unlikely_vex], verifier.catalog),
                    *(ev for ev in unlikely_vex if ev.state == "in_triage"),
                ],
            )
            (emit_dir / "image-audit-report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
            if not args.json:
                print(f"\n[ok] Emitted CycloneDX 1.6 + VEX + OpenVEX + OSV-TOML + SARIF 2.1.0 + image-audit-report.json to {emit_dir}")
        elif args.json:
            print(json.dumps(summary, indent=2))

        if args.fail_on_affected and summary["cve_proof_counts"]["affected"] > 0:
            return 1
        return 0
    finally:
        if disk_index is not None:
            disk_index.close()
        shutil.rmtree(tmp_dir, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sbom-proof",
        description="Zero-Docker Java Bytecode Proof, Auto-VEX, Static Reachability & Shaded CVE Hunter",
    )
    sub = p.add_subparsers(dest="command", required=True)

    # verify
    pv = sub.add_parser("verify", help="Verify Trivy/Grype/OSV findings via on-demand bytecode proof & emit VEX + SARIF")
    pv.add_argument("target", help="Path to a .jar, .war, or directory")
    pv.add_argument("--from-trivy", help="Path to Trivy JSON report")
    pv.add_argument("--from-grype", help="Path to Grype JSON report")
    pv.add_argument("--from-osv", help="Path to OSV-Scanner JSON report")
    pv.add_argument("--auto-scan", help="Comma-separated local scanners to run first (e.g. osv,grype)")
    pv.add_argument("--cve", action="append", help="Explicit finding to verify: group:artifact[:version]:CVE-ID")
    pv.add_argument("--emit-dir", "--out-dir", dest="emit_dir", help="Write CycloneDX 1.6 + VEX + OpenVEX + OSV-TOML + SARIF 2.1.0 to directory")
    pv.add_argument("--cache-dir", default=str(DEFAULT_CACHE), help="Cache directory for patches, Maven JARs, and SQLite forms")
    pv.add_argument("--osv-zip", help="Path to local Maven OSV all.zip snapshot")
    pv.add_argument("--seed-forms", help="Optional curated method_forms.json seed file")
    pv.add_argument("--offline", action="store_true", help="Do not make network requests; use local cache only")
    pv.add_argument("--no-reachability", action="store_true", help="Skip static call-graph reachability analysis")
    pv.add_argument("--allow-absence-clear", action="store_true",
                    help="Accept a missing class as proof that the flaw is gone (code_not_present). Needs the version in "
                         "the finding. Wrong if the class was renamed, so check such results yourself")
    pv.add_argument("--no-absence-clear", action="store_true", help="No effect: this is now the default")
    pv.add_argument("--fail-on-affected", action="store_true", help="Exit 1 if any finding is confirmed affected")
    pv.add_argument("--json", action="store_true", help="Print JSON summary to stdout")
    pv.add_argument("--dump-dir", help="Write proof-trace.json (step-by-step evidence) to this directory")
    pv.set_defaults(func=cmd_verify)

    # hunt
    ph = sub.add_parser("hunt", help="Hunt hidden/relocated/shaded dependencies & CVEs in JAR/WAR/Spring Boot archives")
    ph.add_argument("target", help="Path to a .jar, .war, or directory")
    ph.add_argument("--watchlist", default=str(_default_watchlist()), help="SQLite watchlist DB")
    ph.add_argument("--seed-forms", help="Optional method_forms.json for CVE verification")
    ph.add_argument("--emit-dir", "--out-dir", dest="emit_dir", help="Write CycloneDX 1.6 + VEX + SARIF 2.1.0 to directory")
    ph.add_argument("--matcher", choices=["origin", "heuristic"], default="origin", help="Matcher engine: origin (v5 Origin-Aware + IDF) or heuristic (v3 4-layer baseline)")
    ph.add_argument("--no-reachability", action="store_true")
    ph.add_argument("--dump-dir", help="Write proof-trace.json (step-by-step evidence) to this directory")
    ph.set_defaults(func=cmd_hunt)

    # scan-image
    pi = sub.add_parser("scan-image", help="Scan a Docker image, OCI tarball, or container rootfs for hidden shaded JARs & CVEs")
    pi.add_argument("target", help="Docker image reference (e.g. apache/kafka:3.9.0), OCI/Docker .tar, or rootfs directory")
    pi.add_argument("--watchlist", default=str(_default_watchlist()), help="SQLite watchlist DB (defaults to prod watchlist if present)")
    pi.add_argument("--osv-zip", help="Path to local Maven OSV all.zip snapshot")
    pi.add_argument("--seed-forms", help="Optional curated method_forms.json seed file")
    pi.add_argument("--cache-dir", default=str(DEFAULT_CACHE), help="Cache directory for patches, Maven JARs, and SQLite forms")
    pi.add_argument("--offline", action="store_true", help="Do not make network requests; use local cache only")
    pi.add_argument("--no-verify-cves", action="store_true", help="Skip on-demand CVE bytecode proof synthesis")
    pi.add_argument("--verify-all-cves", action="store_true", help="Verify CVEs on both hidden and metadata-declared components")
    pi.add_argument("--max-verify-per-jar", type=int, default=100, help="Check at most this many CVEs per unique archive; the rest are reported as not checked")
    pi.add_argument("--max-jars", type=int, default=0, help="Optional cap on unique archives scanned (0 = unlimited)")
    pi.add_argument("--save-timeout", type=int, default=300, help="Timeout in seconds for docker save")
    pi.add_argument("--no-reachability", action="store_true", help="Skip static call-graph reachability analysis")
    pi.add_argument("--emit-dir", "--out-dir", dest="emit_dir", help="Write CycloneDX 1.6 + VEX + OpenVEX + OSV-TOML + SARIF 2.1.0 + image-audit-report.json")
    pi.add_argument("--fail-on-affected", action="store_true", help="Exit 1 if any finding is confirmed affected")
    pi.add_argument("--json", action="store_true", help="Print JSON summary to stdout")
    pi.set_defaults(func=cmd_scan_image)

    # build-watchlist
    pb = sub.add_parser("build-watchlist", help="Build a pure-Python normalized bytecode SQLite watchlist DB")
    pb.add_argument("--out", default=str(_default_watchlist()))
    pb.add_argument("--from-local-refs", action="store_true", help="Index cached local reference JARs")
    pb.add_argument("--top-osv", type=int, default=0, help="Also index top N Maven GAs from OSV all.zip")
    pb.add_argument("--osv-zip", help="Path to local Maven OSV all.zip")
    pb.add_argument("--cache-dir", default=str(DEFAULT_CACHE))
    pb.add_argument("--offline", action="store_true")
    pb.set_defaults(func=cmd_build_watchlist)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
