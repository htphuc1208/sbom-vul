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
import sys
import time
from pathlib import Path
from typing import Any

from .bytecode import analyze_jar
from .emitter import emit_bundle, emit_sarif
from .matcher import RecoveredComponent, ReferenceEntry, ReferenceIndex
from .method_evidence import BytecodeMethodEvidenceProvider, VexEvidence
from .ondemand import OSVCatalog, OnDemandMethodVerifier, _download_maven_jar, select_boundary_version_pair
from .outer_identity import inspect_outer_identity
from .reachability import analyze_reachability
from .scanners import GrypeAdapter, OSVScannerAdapter, TrivyAdapter, _purl_ga_ver

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RUNTIME = DEFAULT_ROOT / ".studio-data" / "runtime"
DEFAULT_CACHE = Path.home() / ".cache" / "sbom-proof"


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
) -> None:
    emit_dir.mkdir(parents=True, exist_ok=True)
    bundle = emit_bundle(
        artifact_name=artifact_name,
        outer=outer,
        components=components,
        vex_items=vex_items,
        policy="P4_representative_vex",
    )
    (emit_dir / "bom.cdx.json").write_text(json.dumps(bundle["sbom"], indent=2), encoding="utf-8")
    if bundle.get("cyclonedx_vex"):
        (emit_dir / "bom.vex.cdx.json").write_text(json.dumps(bundle["cyclonedx_vex"], indent=2), encoding="utf-8")
    if bundle.get("openvex"):
        (emit_dir / "bom.openvex.json").write_text(json.dumps(bundle["openvex"], indent=2), encoding="utf-8")
    if bundle.get("osv_toml"):
        (emit_dir / "osv-scanner.toml").write_text(bundle["osv_toml"], encoding="utf-8")
    sarif = emit_sarif(artifact_uri=artifact_name, vex_items=vex_items)
    (emit_dir / "results.sarif").write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    (emit_dir / "proof-report.json").write_text(json.dumps(report_summary, indent=2), encoding="utf-8")


# --------------------------------------------------------------------------- Subcommand: verify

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
    all_comps: dict[str, RecoveredComponent] = {}
    records: list[dict[str, Any]] = []
    first_outer = None

    for jp in jars:
        t0 = time.perf_counter()
        outer = inspect_outer_identity(jp, allow_checksum_lookup=False, inspect_nested=True)
        if first_outer is None:
            first_outer = outer
        jar_findings = list(findings)
        if not jar_findings and args.auto_scan:
            jar_findings = _auto_scan_jar_for_findings(jp, DEFAULT_RUNTIME, args.auto_scan.split(","))
        if not jar_findings:
            print(f"[info] {jp.name}: no input findings supplied (use --from-trivy/--from-grype/--from-osv/--cve/--auto-scan)")
            continue

        # Parse bytecode + call graph once per JAR (single pass!)
        prof = analyze_jar(jp, inspect_nested=True, collect_calls=not args.no_reachability, keep_classes=not args.no_reachability)

        for f in jar_findings:
            ga, ver, cve = f["ga"], f.get("version", ""), f["cve"]
            ev, res = verifier.verify_finding(
                jp,
                ga,
                cve,
                installed_version=ver,
                declared_affected=True,
                allow_class_absence_clear=not args.no_absence_clear,
                jar_obfuscated=prof.obfuscated,
            )
            if not args.no_reachability and res.form is not None:
                rr = analyze_reachability(jp, res.form.touched_methods, outer=outer, profile=prof)
                ev.reachability = rr.status
                ev.call_chain = rr.call_chain
            all_vex.append(ev)
            if ga not in all_comps:
                g, a = ga.split(":", 1)
                all_comps[ga] = RecoveredComponent(
                    group=g, artifact=a, ga=ga,
                    candidate_versions=[ver] if ver else (res.vuln_versions[:1] or ["unknown"]),
                    matched_classes=0, reference_classes=0, containment=1.0, affinity=1.0,
                    certain_in_db=bool(ver), sources=["scanner-finding", "bytecode-proof"],
                    confidence_score=ev.confidence,
                )
            records.append({
                "jar": jp.name,
                "ga": ga,
                "version": ver,
                "cve": ev.cve,
                "osv_id": ev.osv_id,
                "resolution": res.to_dict(),
                "vex": ev.to_dict(),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            })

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
        "records": records,
    }
    if args.emit_dir:
        _write_outputs(
            Path(args.emit_dir),
            artifact_name=target.name,
            outer=first_outer,
            components=list(all_comps.values()),
            vex_items=all_vex,
            report_summary=summary,
        )
        print(f"\n[ok] Emitted CycloneDX 1.6 + VEX + SARIF 2.1.0 + proof-report.json to {args.emit_dir}")
    elif args.json:
        print(json.dumps(summary, indent=2))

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

    t_load = time.perf_counter()
    index = ReferenceIndex.load_sqlite(db_path)
    load_ms = (time.perf_counter() - t_load) * 1000.0
    print(f"[hunt] loaded watchlist {db_path.name} ({len(index.entries)} refs, {len(index.by_ga)} GAs) in {load_ms:.0f}ms")

    seed_forms = Path(args.seed_forms) if args.seed_forms else _default_seed_forms()
    provider = BytecodeMethodEvidenceProvider.from_json(seed_forms) if (seed_forms and seed_forms.is_file()) else BytecodeMethodEvidenceProvider({})

    all_comps: list[RecoveredComponent] = []
    all_vex: list[VexEvidence] = []
    hunt_rows: list[dict[str, Any]] = []
    first_outer = None

    for jp in jars:
        t0 = time.perf_counter()
        outer = inspect_outer_identity(jp, allow_checksum_lookup=False, inspect_nested=True)
        if first_outer is None:
            first_outer = outer
        prof = analyze_jar(jp, inspect_nested=True, collect_calls=not args.no_reachability, keep_classes=not args.no_reachability)
        recovered = index.match_scoped_origin5(prof.norm_hashes, query_hash_to_names=prof.hash_to_names)
        meta_gas = {":".join(g.split(":")[:2]) for g in outer.pom_properties}

        for comp in recovered:
            is_hidden = comp.ga not in meta_gas
            evs = provider.evaluate(
                jp, comp.ga,
                declared_affected=None,
                norm_class_hashes=prof.norm_hashes,
                allow_class_absence_clear=True,
                jar_obfuscated=prof.obfuscated,
            )
            for ev in evs:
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
    if args.emit_dir:
        _write_outputs(
            Path(args.emit_dir),
            artifact_name=target.name,
            outer=first_outer,
            components=all_comps,
            vex_items=all_vex,
            report_summary=summary,
        )
        print(f"\n[ok] Emitted CycloneDX 1.6 + VEX + SARIF 2.1.0 to {args.emit_dir}")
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
                    entries.append(ReferenceEntry(group=g, artifact=a, version=v, unqualified_hashes=prof.norm_hashes, hash_to_pkg=prof.hash_to_pkg))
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
                    entries.append(ReferenceEntry(group=g, artifact=a, version=v, unqualified_hashes=prof.norm_hashes, hash_to_pkg=prof.hash_to_pkg))
                    seen_gav.add(gav)
                    got_any = True
            if got_any:
                added_gas.add(ga)

    idx = ReferenceIndex(entries)
    idx.save_sqlite(out_db, profile="norm", metadata={"ref_count": len(entries), "ga_count": len(idx.by_ga)})
    print(f"[ok] Saved SQLite watchlist DB -> {out_db} ({len(entries)} refs, {len(idx.by_ga)} GAs)")
    return 0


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
    pv.add_argument("--emit-dir", help="Write CycloneDX 1.6 + VEX + OpenVEX + OSV-TOML + SARIF 2.1.0 to directory")
    pv.add_argument("--cache-dir", default=str(DEFAULT_CACHE), help="Cache directory for patches, Maven JARs, and SQLite forms")
    pv.add_argument("--osv-zip", help="Path to local Maven OSV all.zip snapshot")
    pv.add_argument("--seed-forms", help="Optional curated method_forms.json seed file")
    pv.add_argument("--offline", action="store_true", help="Do not make network requests; use local cache only")
    pv.add_argument("--no-reachability", action="store_true", help="Skip static call-graph reachability analysis")
    pv.add_argument("--no-absence-clear", action="store_true", help="Never emit code_not_present when fix classes are absent")
    pv.add_argument("--fail-on-affected", action="store_true", help="Exit 1 if any finding is confirmed affected")
    pv.add_argument("--json", action="store_true", help="Print JSON summary to stdout")
    pv.set_defaults(func=cmd_verify)

    # hunt
    ph = sub.add_parser("hunt", help="Hunt hidden/relocated/shaded dependencies & CVEs in JAR/WAR/Spring Boot archives")
    ph.add_argument("target", help="Path to a .jar, .war, or directory")
    ph.add_argument("--watchlist", default=str(DEFAULT_RUNTIME / "references" / "norm_watchlist.db"), help="SQLite watchlist DB")
    ph.add_argument("--seed-forms", help="Optional method_forms.json for CVE verification")
    ph.add_argument("--emit-dir", help="Write CycloneDX 1.6 + VEX + SARIF 2.1.0 to directory")
    ph.add_argument("--no-reachability", action="store_true")
    ph.set_defaults(func=cmd_hunt)

    # build-watchlist
    pb = sub.add_parser("build-watchlist", help="Build a pure-Python normalized bytecode SQLite watchlist DB")
    pb.add_argument("--out", default=str(DEFAULT_RUNTIME / "references" / "norm_watchlist.db"))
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
