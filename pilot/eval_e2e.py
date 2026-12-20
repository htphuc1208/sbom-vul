#!/usr/bin/env python3
"""End-to-end SBOM (+ VEX) recovery evaluation through real downstream scanners (OSV-Scanner, Trivy, Grype).

Scientific & practical upgrades (v3):
  - Pure-Python normalized bytecode (`--profile norm`, default, zero Docker/JDK) alongside raw Unshade hashes.
  - Strict Zero-Leakage verification (`assert` zero SHA-256 overlap between queries and reference DB).
  - Fair `Syft` invocation using canonical Maven filenames (`artifact-version.jar`).
  - Dual reporting:
      1) Strict Zero-Oracle E2E (`strict_e2e_metrics`): missing component in SBOM = SILENT FN (real scanner output),
         plus Full-SBOM Spurious Component & Control Alert accounting.
      2) Selective Prediction (`classification_metrics`, Risk-Coverage AURC, Paired Intersection, Matched Coverage).
  - Disjoint split reporting on `real` corpus: `real_new` (released JARs disjoint from held-out),
    `synthetic_shade` (source-built Maven Shade + minimizeJar), and `heldout_overlap`.
  - Atomic CSV + JSON + Markdown emission from a single synchronized run.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sbom_recovery.bytecode import analyze_jar  # noqa: E402
from sbom_recovery.emitter import EMISSION_POLICIES, emit_bundle  # noqa: E402
from sbom_recovery.matcher import (  # noqa: E402
    RecoveredComponent,
    ReferenceEntry,
    ReferenceIndex,
    classify_advisory_equivalence,
    extract_jar_provenance_full,
)
from sbom_recovery.method_evidence import (  # noqa: E402
    BytecodeMethodEvidenceProvider,
    MethodSignatureForm,
    VexEvidence,
    build_signature_form,
)
from sbom_recovery.metrics import (  # noqa: E402
    advisory_equivalence_summary,
    classification_metrics,
    compare_at_matched_coverage,
    mcnemar_exact_test,
    paired_intersection_comparison,
    risk_coverage_curve,
    strict_e2e_metrics,
)
from sbom_recovery.outer_identity import OuterIdentity, inspect_outer_identity  # noqa: E402
from sbom_recovery.scanners import (  # noqa: E402
    GrypeAdapter,
    OSVScannerAdapter,
    TrivyAdapter,
    _purl_ga_ver,
    run_syft_sbom,
)

RUNTIME = ROOT / ".studio-data" / "runtime"
RESULTS = ROOT / "pilot" / "results"
WORK = ROOT / "pilot" / "work"
NORM_CACHE_DIR = WORK / "norm_v5_cache"

# Genuinely co-embedded libraries verified from upstream POMs (not spurious hallucinations)
KNOWN_COEMBEDDED_BY_PREFIX: dict[str, set[str]] = {
    "org.apache.flink:flink-shaded-jackson": {"com.fasterxml.jackson.core:jackson-databind", "com.fasterxml.jackson.core:jackson-annotations"},
    "org.apache.tika:tika-app": {"com.fasterxml.jackson.core:jackson-core", "com.fasterxml.jackson.core:jackson-databind", "commons-io:commons-io", "org.apache.commons:commons-compress"},
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def read_tsv(path: Path) -> tuple[set[int], dict[int, str], dict[int, set[str]]]:
    unq: set[int] = set()
    pkgs: dict[int, str] = {}
    names: dict[int, set[str]] = {}
    if not path.is_file():
        return unq, pkgs, names
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) != 4 or not parts[3].lstrip("-").isdigit():
            continue
        h = int(parts[3])
        unq.add(h)
        names.setdefault(h, set()).add(parts[0])
        if "/" in parts[0] and h not in pkgs:
            pkgs[h] = parts[0].rsplit("/", 1)[0]
    return unq, pkgs, names


def load_or_compute_norm(
    jar_path: Path, sha: str = ""
) -> tuple[set[int], set[int], dict[int, str], dict[int, set[str]], bool, int, set[str], set[str]]:
    """Pure-Python PyNorm v5 fingerprint + informative hashes + JAR provenance (cached by SHA-256)."""
    NORM_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    key = sha[:20] if sha else sha256_file(jar_path)[:20]
    cache = NORM_CACHE_DIR / f"{key}.v5_1.json"
    if cache.is_file():
        d = json.loads(cache.read_text(encoding="utf-8"))
        return (
            {int(x) for x in d["hashes"]},
            {int(x) for x in d["info"]},
            {int(k): v for k, v in d["pkgs"].items()},
            {int(k): set(v) for k, v in d["names"].items()},
            bool(d.get("obfuscated", False)),
            int(d.get("ts", 0)),
            set(d.get("deps", ())),
            set(d.get("relocs", ())),
        )
    prof = analyze_jar(jar_path, inspect_nested=True)
    ts, deps, relocs = extract_jar_provenance_full(jar_path)
    payload = {
        "hashes": sorted(prof.norm_hashes),
        "info": sorted(prof.informative_hashes),
        "pkgs": {str(k): v for k, v in prof.hash_to_pkg.items()},
        "names": {str(k): sorted(v)[:5] for k, v in prof.hash_to_names.items()},
        "obfuscated": prof.obfuscated,
        "ts": ts,
        "deps": sorted(deps),
        "relocs": sorted(relocs),
    }
    cache.write_text(json.dumps(payload), encoding="utf-8")
    return prof.norm_hashes, prof.informative_hashes, prof.hash_to_pkg, prof.hash_to_names, prof.obfuscated, ts, deps, relocs


def canonical_jar_name(cohort: str, dist: str, fallback: str) -> str:
    if cohort == "debian":
        return fallback.removeprefix("deb_").replace("__", "-")
    if dist.count(":") == 2:
        _g, a, v = dist.split(":")
        return f"{a}-{v}.jar"
    return fallback


def load_heldout_dataset(*, holdback_exact: bool = False, profile: str = "norm") -> dict[str, Any]:
    plan = json.loads((ROOT / "pilot" / "heldout_cases.json").read_text())
    lock = json.loads((RESULTS / "heldout_lock.json").read_text())
    inputs_dir = WORK / "heldout" / "inputs"
    hashes_dir = WORK / "heldout" / "hashes"
    advisories = lock["advisories"]

    heldback_gavs: set[str] = set()
    if holdback_exact:
        for fam in plan["families"].values():
            ga = fam["coordinate"]
            for v in fam.get("heldback_versions", []):
                heldback_gavs.add(f"{ga}:{v}")

    adv_by_ga_ver: dict[str, dict[str, set[str]]] = {}
    for fam_key, fam in plan["families"].items():
        ga = fam["coordinate"]
        cve = fam["cve"]
        osv_id = fam.get("osv", cve)
        aff = set(advisories[fam_key]["affected"])
        adv_by_ga_ver.setdefault(ga, {})
        for v in fam["reference_versions"]:
            gav = f"{ga}:{v}"
            adv_by_ga_ver[ga][v] = {cve, osv_id} if gav in aff else set()

    raw_entries: list[ReferenceEntry] = []
    norm_entries: list[ReferenceEntry] = []
    ref_shas: set[str] = set()

    for fname, sha in sorted(lock["archives_sha256"].items()):
        if not fname.endswith(".jar") or fname.startswith("q"):
            continue
        parts = fname[:-4].split("__")
        if len(parts) != 3:
            continue
        g, a, v = parts
        gav = f"{g}:{a}:{v}"
        if gav in heldback_gavs:
            continue
        ref_shas.add(sha)
        tsv = hashes_dir / (fname + ".tsv")
        unq, pkgs, _ = read_tsv(tsv)
        if unq:
            raw_entries.append(ReferenceEntry(group=g, artifact=a, version=v, unqualified_hashes=unq, hash_to_pkg=pkgs, jar_sha256=sha))
        jp = inputs_dir / fname
        if profile == "norm" and jp.is_file():
            nh, ih, npkgs, _, _, ts, deps, relocs = load_or_compute_norm(jp, sha)
            if nh:
                norm_entries.append(
                    ReferenceEntry(
                        group=g, artifact=a, version=v, unqualified_hashes=nh, hash_to_pkg=npkgs,
                        jar_sha256=sha, informative_hashes=ih, release_timestamp=ts,
                        declared_deps=deps, pom_relocations=relocs,
                    )
                )

    # Build method signature forms (including normalized method hashes & Serializable guards!)
    forms_by_ga: dict[str, list[MethodSignatureForm]] = {}
    for fam_key, fam in plan["families"].items():
        ga = fam["coordinate"]
        g, a = ga.split(":")
        aff = set(advisories[fam_key]["affected"])
        fix_simple = set(fam.get("fix_classes") or []) | {m["class"].rsplit("/", 1)[-1] for m in fam["methods"]}
        vuln_jars, fixed_jars = [], []
        v_ch: set[int] = set()
        f_ch: set[int] = set()
        for v in fam["reference_versions"]:
            gav = f"{ga}:{v}"
            if gav in heldback_gavs:
                continue
            fname = f"{g}__{a}__{v}.jar"
            jp = inputs_dir / fname
            if not jp.is_file():
                continue
            tsv = hashes_dir / (fname + ".tsv")
            cls_hashes: set[int] = set()
            if tsv.is_file():
                for line in tsv.read_text(encoding="utf-8").splitlines():
                    p = line.split("\t")
                    if len(p) == 4 and p[1] in fix_simple and p[3].lstrip("-").isdigit():
                        cls_hashes.add(int(p[3]))
            if gav in aff:
                vuln_jars.append(jp)
                v_ch |= cls_hashes
            else:
                fixed_jars.append(jp)
                f_ch |= cls_hashes
        if vuln_jars and fixed_jars:
            form = build_signature_form(
                cve=fam["cve"],
                osv_id=fam.get("osv", fam["cve"]),
                ga=ga,
                touched_methods=fam["methods"],
                vuln_jars=vuln_jars,
                fixed_jars=fixed_jars,
                vuln_class_hashes=v_ch,
                fixed_class_hashes=f_ch,
            )
            forms_by_ga.setdefault(ga, []).append(form)

    queries = []
    q_shas: set[str] = set()
    for q in plan["queries"]:
        fam = plan["families"][q["family"]]
        jp = inputs_dir / (q["id"] + ".jar")
        qsha = lock["archives_sha256"].get(q["id"] + ".jar") or sha256_file(jp)
        q_shas.add(qsha)
        queries.append(
            {
                "id": q["id"],
                "jar": jp,
                "tsv": hashes_dir / (q["id"] + ".jar.tsv"),
                "sha256": qsha,
                "canonical_filename": canonical_jar_name(q["cohort"], q["distribution"], jp.name),
                "cohort": q["cohort"],
                "split": "heldout",
                "family": q["family"],
                "target_ga": fam["coordinate"],
                "target_cve": fam["cve"],
                "target_osv": fam.get("osv", fam["cve"]),
                "truth_distribution": q["distribution"],
                "is_maven": q["cohort"] != "debian",
                "has_embedded": q["cohort"] != "debian" and q["state"] != "absent",
                "actual_vulnerable": q["state"] == "affected",
                "state_label": q["state"],
                "truth_source_version": q.get("source_version", ""),
            }
        )

    assert not (q_shas & ref_shas), f"ZERO-LEAKAGE VIOLATION in heldout: {q_shas & ref_shas}"
    raw_idx = ReferenceIndex(raw_entries)
    primary_idx = ReferenceIndex(norm_entries) if (profile == "norm" and norm_entries) else raw_idx

    return {
        "name": "heldout_heldback" if holdback_exact else "heldout",
        "profile": profile,
        "zero_leakage_verified": True,
        "raw_index": raw_idx,
        "index": primary_idx,
        "forms_provider": BytecodeMethodEvidenceProvider(forms_by_ga),
        "adv_by_ga_ver": adv_by_ga_ver,
        "queries": queries,
        "families": plan["families"],
        "advisories": advisories,
    }


def load_real_corpus_dataset(*, profile: str = "norm") -> dict[str, Any]:
    manifest_path = WORK / "real_corpus" / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing real corpus manifest: {manifest_path}. Run pilot/corpus_real.py first.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    adv_by_ga_ver = {ga: {v: set(ids) for v, ids in vm.items()} for ga, vm in manifest.get("adv_by_ga_ver", {}).items()}

    queries = []
    q_shas: set[str] = set()
    for q in manifest.get("queries", []):
        jp = Path(q["jar"])
        qsha = q.get("sha256") or sha256_file(jp)
        q_shas.add(qsha)
        queries.append(
            {
                "id": q["id"],
                "jar": jp,
                "tsv": Path(q["tsv"]),
                "sha256": qsha,
                "canonical_filename": q.get("canonical_filename") or canonical_jar_name(q["cohort"], q.get("truth_distribution", ""), jp.name),
                "cohort": q["cohort"],
                "split": q.get("split", "real_new"),
                "family": q["family"],
                "target_ga": q["target_ga"],
                "target_cve": q["target_cve"],
                "target_osv": q.get("target_osv", q["target_cve"]),
                "truth_distribution": q.get("truth_distribution", ""),
                "is_maven": q["cohort"] != "debian",
                "has_embedded": q.get("has_embedded", False),
                "actual_vulnerable": bool(q["actual_vulnerable"]),
                "state_label": q.get("state_label", "affected" if q["actual_vulnerable"] else "fixed"),
                "truth_source_version": q.get("truth_source_version", ""),
            }
        )

    raw_entries: list[ReferenceEntry] = []
    norm_entries: list[ReferenceEntry] = []
    ref_shas: set[str] = set()
    for r in manifest.get("references", []):
        rsha = r.get("sha256", "")
        if rsha in q_shas:
            continue  # Double guard zero-leakage
        ref_shas.add(rsha)
        tsv = Path(r["tsv"])
        unq, pkgs, _ = read_tsv(tsv)
        if unq:
            raw_entries.append(ReferenceEntry(group=r["group"], artifact=r["artifact"], version=r["version"], unqualified_hashes=unq, hash_to_pkg=pkgs, jar_sha256=rsha))
        jp = Path(r.get("jar", ""))
        if profile == "norm" and jp.is_file():
            nh, ih, npkgs, _, _, ts, deps, relocs = load_or_compute_norm(jp, rsha)
            if nh:
                norm_entries.append(
                    ReferenceEntry(
                        group=r["group"], artifact=r["artifact"], version=r["version"],
                        unqualified_hashes=nh, hash_to_pkg=npkgs, jar_sha256=rsha,
                        informative_hashes=ih, release_timestamp=ts,
                        declared_deps=deps, pom_relocations=relocs,
                    )
                )

    assert not (q_shas & ref_shas), f"ZERO-LEAKAGE VIOLATION in real corpus: {q_shas & ref_shas}"

    # Re-build method forms using v3 build_signature_form (adds norm_forms & Serializable/known-method guards!)
    forms_by_ga: dict[str, list[MethodSignatureForm]] = {}
    for item in manifest.get("method_forms", []):
        f = MethodSignatureForm.from_dict(item)
        forms_by_ga.setdefault(f.ga, []).append(f)

    # Upgrade legacy forms lacking norm_forms using reference JARs in manifest
    refs_by_gav = {f"{r['group']}:{r['artifact']}:{r['version']}": Path(r["jar"]) for r in manifest.get("references", []) if r.get("jar")}
    for fam_key, fam in manifest.get("families", {}).items():
        ga = fam["coordinate"]
        aff = set(manifest.get("advisories", {}).get(fam_key, {}).get("affected", []))
        vj = [refs_by_gav[f"{ga}:{v}"] for v in fam.get("reference_versions", []) if f"{ga}:{v}" in aff and f"{ga}:{v}" in refs_by_gav and refs_by_gav[f"{ga}:{v}"].is_file()]
        fj = [refs_by_gav[f"{ga}:{v}"] for v in fam.get("reference_versions", []) if f"{ga}:{v}" not in aff and f"{ga}:{v}" in refs_by_gav and refs_by_gav[f"{ga}:{v}"].is_file()]
        if vj and fj:
            old_form = next((x for x in forms_by_ga.get(ga, []) if x.cve == fam["cve"]), None)
            v_ch = set(old_form.class_forms.get("vuln", [])) if old_form else set()
            f_ch = set(old_form.class_forms.get("fixed", [])) if old_form else set()
            new_form = build_signature_form(
                cve=fam["cve"], osv_id=fam.get("osv", fam["cve"]), ga=ga,
                touched_methods=fam["methods"], vuln_jars=vj, fixed_jars=fj,
                vuln_class_hashes=v_ch, fixed_class_hashes=f_ch,
            )
            forms_by_ga[ga] = [x for x in forms_by_ga.get(ga, []) if x.cve != fam["cve"]] + [new_form]

    raw_idx = ReferenceIndex(raw_entries)
    primary_idx = ReferenceIndex(norm_entries) if (profile == "norm" and norm_entries) else raw_idx

    return {
        "name": "real",
        "profile": profile,
        "zero_leakage_verified": True,
        "raw_index": raw_idx,
        "index": primary_idx,
        "forms_provider": BytecodeMethodEvidenceProvider(forms_by_ga),
        "adv_by_ga_ver": adv_by_ga_ver,
        "queries": queries,
        "families": manifest.get("families", {}),
        "advisories": manifest.get("advisories", {}),
    }


def load_blind_v5_dataset(*, profile: str = "norm") -> dict[str, Any]:
    """Load strictly unseen Frozen Blind Test corpus (`pilot/work/blind_v5/manifest.json`)."""
    manifest_path = WORK / "blind_v5" / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing blind_v5 manifest: {manifest_path}. Run pilot/corpus_blind_v5.py build first.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    adv_by_ga_ver = {ga: {v: set(ids) for v, ids in vm.items()} for ga, vm in manifest.get("adv_by_ga_ver", {}).items()}
    hashes_dir = WORK / "blind_v5" / "hashes"

    queries = []
    q_shas: set[str] = set()
    for q in manifest.get("queries", []):
        jp = Path(q["jar"])
        qsha = q.get("sha256") or sha256_file(jp)
        q_shas.add(qsha)
        tsv_cand = Path(q["tsv"]) if q.get("tsv") else (hashes_dir / (jp.name + ".tsv"))
        queries.append(
            {
                "id": q["id"],
                "jar": jp,
                "tsv": tsv_cand if tsv_cand.is_file() else Path(""),
                "sha256": qsha,
                "canonical_filename": q.get("canonical_filename") or canonical_jar_name(q["cohort"], q.get("truth_distribution", ""), jp.name),
                "cohort": q["cohort"],
                "split": q.get("split", q["cohort"]),
                "family": q["family"],
                "target_ga": q["target_ga"],
                "target_cve": q["target_cve"],
                "target_osv": q.get("target_osv", q["target_cve"]),
                "truth_distribution": q.get("truth_distribution", ""),
                "is_maven": q["cohort"] != "debian",
                "has_embedded": bool(q.get("has_embedded", False)),
                "actual_vulnerable": bool(q["actual_vulnerable"]),
                "state_label": q.get("state_label", "affected" if q["actual_vulnerable"] else "fixed"),
                "truth_source_version": q.get("truth_source_version", ""),
                "allowed_coembedded": set(q.get("allowed_coembedded", [])),
            }
        )

    raw_entries: list[ReferenceEntry] = []
    norm_entries: list[ReferenceEntry] = []
    ref_shas: set[str] = set()
    for r in manifest.get("references", []):
        rsha = r.get("sha256", "")
        if rsha in q_shas:
            continue
        ref_shas.add(rsha)
        jp = Path(r.get("jar", ""))
        if not jp.is_file():
            continue
        r_tsv = Path(r["tsv"]) if r.get("tsv") else (hashes_dir / (jp.name + ".tsv"))
        if r_tsv.is_file():
            unq, pkgs, _ = read_tsv(r_tsv)
            if unq:
                raw_entries.append(
                    ReferenceEntry(
                        group=r["group"], artifact=r["artifact"], version=r["version"],
                        unqualified_hashes=unq, hash_to_pkg=pkgs, jar_sha256=rsha,
                    )
                )
        nh, ih, npkgs, _, _, ts, deps, relocs = load_or_compute_norm(jp, rsha)
        if nh:
            entry = ReferenceEntry(
                group=r["group"], artifact=r["artifact"], version=r["version"],
                unqualified_hashes=nh, hash_to_pkg=npkgs, jar_sha256=rsha,
                informative_hashes=ih, release_timestamp=ts,
                declared_deps=deps, pom_relocations=relocs,
            )
            norm_entries.append(entry)
            if not r_tsv.is_file():
                raw_entries.append(entry)

    assert not (q_shas & ref_shas), f"ZERO-LEAKAGE VIOLATION in blind_v5: {q_shas & ref_shas}"
    forms_by_ga: dict[str, list[MethodSignatureForm]] = {}
    for item in manifest.get("method_forms", []):
        f = MethodSignatureForm.from_dict(item)
        forms_by_ga.setdefault(f.ga, []).append(f)

    raw_idx = ReferenceIndex(raw_entries)
    idx = ReferenceIndex(norm_entries) if (profile == "norm" and norm_entries) else raw_idx
    return {
        "name": "blind_v5",
        "profile": profile,
        "zero_leakage_verified": True,
        "raw_index": raw_idx,
        "index": idx,
        "forms_provider": BytecodeMethodEvidenceProvider(forms_by_ga),
        "adv_by_ga_ver": adv_by_ga_ver,
        "queries": queries,
        "families": manifest.get("families", {}),
        "advisories": manifest.get("advisories", {}),
    }


def metadata_only_components(outer: OuterIdentity) -> list[RecoveredComponent]:
    by_ga: dict[str, set[str]] = {}
    for gav in outer.pom_properties:
        g, a, v = gav.split(":")
        by_ga.setdefault(f"{g}:{a}", set()).add(v)
    out = []
    for ga, vs in sorted(by_ga.items()):
        g, a = ga.split(":")
        out.append(
            RecoveredComponent(
                group=g, artifact=a, ga=ga, candidate_versions=sorted(vs),
                matched_classes=0, reference_classes=0, containment=1.0, affinity=1.0,
                certain_in_db=len(vs) == 1, sources=["pom.properties"],
                confidence_score=0.85 if len(vs) == 1 else 0.50,
            )
        )
    return out


def merge_metadata_and_bytecode(
    meta_comps: list[RecoveredComponent],
    byte_comps: list[RecoveredComponent],
    adv_by_ga_ver: dict[str, dict[str, set[str]]],
) -> list[RecoveredComponent]:
    by_ga: dict[str, RecoveredComponent] = {c.ga: c for c in byte_comps}
    for mc in meta_comps:
        if mc.ga in by_ga:
            bc = by_ga[mc.ga]
            merged_v = sorted(set(mc.candidate_versions) | set(bc.candidate_versions))
            if len(mc.candidate_versions) == 1 and mc.candidate_versions[0] in bc.candidate_versions:
                bc.candidate_versions = list(mc.candidate_versions)
            else:
                bc.candidate_versions = merged_v
            if "pom.properties" not in bc.sources:
                bc.sources.append("pom.properties")
            bc.confidence_score = round(min(1.0, max(bc.confidence_score, 0.90)), 4)
        else:
            by_ga[mc.ga] = mc

    out = []
    for ga, comp in sorted(by_ga.items()):
        if ga in adv_by_ga_ver:
            classify_advisory_equivalence(comp, adv_by_ga_ver[ga])
        out.append(comp)
    return out


def count_spurious_bytecode_components(
    q: dict[str, Any],
    comps: list[RecoveredComponent],
    meta_gas: set[str],
) -> list[str]:
    """Identify bytecode-added GAs that are NOT legitimate targets, outer distribution, or known co-embedded deps."""
    dist = q.get("truth_distribution", "")
    dist_ga = ":".join(dist.split(":")[:2]) if dist.count(":") == 2 else ""
    allowed = {q["target_ga"], dist_ga} | meta_gas | set(q.get("allowed_coembedded") or ())
    for prefix, extras in KNOWN_COEMBEDDED_BY_PREFIX.items():
        if dist_ga.startswith(prefix):
            allowed |= extras
    return sorted(
        c.ga for c in comps
        if c.ga not in allowed and any(s.startswith(("bytecode", "unshade", "centris")) for s in c.sources)
    )


def scanner_decision_for_target(
    scan_result: dict[str, Any],
    target_cve: str,
    target_osv: str,
    target_ga: str,
    *,
    retrieved_gas: set[str],
    comp_conf_by_ga: dict[str, float] | None = None,
    vex_by_cve: dict[str, VexEvidence] | None = None,
    has_vex: bool = False,
) -> tuple[str, float, str, bool]:
    """Return (decision, confidence, detail, silent_miss) for (JAR, target_cve)."""
    want_ids = {x for x in (target_cve, target_osv) if x}
    matched_findings = [
        f
        for f in scan_result.get("findings", [])
        if (f["cve_id"] in want_ids or bool(set(f.get("aliases", [])) & want_ids))
    ]
    base_conf = (comp_conf_by_ga or {}).get(target_ga, 0.85)
    if matched_findings:
        if any(f["status"] == "affected" for f in matched_findings):
            conf = base_conf
            if has_vex and vex_by_cve and target_cve in vex_by_cve and vex_by_cve[target_cve].state == "affected":
                conf = vex_by_cve[target_cve].confidence
            return ("affected", round(conf, 4), "scanner flagged confirmed alert", False)
        return ("in_triage", 0.30, "scanner alert marked in_triage by VEX", False)

    # Scanner did NOT flag target_cve:
    if has_vex and vex_by_cve and target_cve in vex_by_cve:
        ev = vex_by_cve[target_cve]
        if ev.state in ("not_affected", "resolved_with_pedigree", "resolved"):
            return ("clear", ev.confidence, f"suppressed/cleared by method-VEX ({ev.state})", False)
        if ev.state == "in_triage":
            return ("in_triage", ev.confidence, f"method-VEX abstained ({ev.detail})", False)

    if target_ga in retrieved_gas:
        return ("clear", round(base_conf, 4), "component in SBOM; scanner reported no alert", False)

    # Component absent from SBOM: in real life a scanner silently returns 0 alerts (`silent_miss=True`)!
    return ("in_triage", 0.20, "target component absent from SBOM", True)


def build_adapters(wanted: list[str]) -> dict[str, Any]:
    adapters: dict[str, Any] = {}
    if "osv" in wanted:
        a = OSVScannerAdapter(RUNTIME / "osv-scanner", RUNTIME / "osv")
        if a.available():
            adapters["osv"] = a
    if "trivy" in wanted:
        a = TrivyAdapter(RUNTIME / "trivy", RUNTIME / "trivy-cache")
        if a.available():
            adapters["trivy"] = a
    if "grype" in wanted:
        a = GrypeAdapter(RUNTIME / "grype", RUNTIME / "grype-cache")
        if a.available():
            adapters["grype"] = a
    return adapters


def evaluate_dataset(
    dataset: dict[str, Any],
    adapters: dict[str, Any],
    *,
    include_syft: bool = True,
    syft_cache_dir: Path | None = None,
) -> dict[str, Any]:
    raw_index: ReferenceIndex = dataset["raw_index"]
    index: ReferenceIndex = dataset["index"]
    profile: str = dataset["profile"]
    provider: BytecodeMethodEvidenceProvider = dataset["forms_provider"]
    adv_by_ga_ver = dataset["adv_by_ga_ver"]
    queries = dataset["queries"]

    methods = [
        "B0_metadata",
        *(["B1_syft"] if include_syft else []),
        "B2_unshade",
        "B3_greedy_origin5",
        "B4_centris_birthtime",
        "B5_v3_legacy",
        *EMISSION_POLICIES,
    ]

    preds: dict[str, dict[str, list[dict[str, Any]]]] = {m: {s: [] for s in adapters} for m in methods}
    csv_rows: list[dict[str, Any]] = []
    latency_ms: dict[str, list[float]] = {m: [] for m in methods}

    outer_intrinsic_ok = outer_maven_total = 0
    edge_scoped_ok = edge_greedy_ok = embedded_total = 0
    upstream_scoped_ok = upstream_greedy_ok = upstream_syft_ok = upstream_unshade_ok = upstream_meta_ok = upstream_centris_ok = upstream_v3_ok = 0
    all_eq_components: list[dict[str, Any]] = []
    version_singleton_ok = version_in_set_ok = version_equiv_ok = 0

    if syft_cache_dir:
        syft_cache_dir.mkdir(parents=True, exist_ok=True)

    scan_cache: dict[tuple[str, tuple[str, ...], str], dict[str, Any]] = {}
    pending_jobs: list[tuple[dict[str, Any], str, dict[str, Any], list[dict[str, Any]], dict[str, VexEvidence], list[str]]] = []

    def bundle_cache_key(sname: str, b: dict[str, Any], use_vex: bool, vex_dicts: list[dict[str, Any]]) -> tuple[str, tuple[str, ...], str]:
        purls = tuple(sorted(c.get("purl", c.get("name", "")) for c in (b["sbom"].get("components") or [])))
        if not use_vex or not vex_dicts:
            vhash = ""
        else:
            sig = sorted((v["cve"], v["ga"], v["state"], v.get("justification", "")) for v in vex_dicts)
            vhash = hashlib.sha256(json.dumps(sig).encode()).hexdigest()[:16]
        return (sname, purls, vhash)

    for q in queries:
        jar_path: Path = q["jar"]
        tsv_path: Path = q["tsv"]
        target_ga = q["target_ga"]

        t0 = time.perf_counter()
        outer = inspect_outer_identity(jar_path, allow_checksum_lookup=False)
        t_outer = (time.perf_counter() - t0) * 1000.0

        raw_unq, _, raw_names = read_tsv(tsv_path) if (tsv_path and tsv_path.is_file()) else (set(), {}, {})
        if profile == "norm":
            t0 = time.perf_counter()
            prim_unq, prim_info, _, prim_names, jar_obf, _, _, _ = load_or_compute_norm(jar_path, q["sha256"])
            t_norm = (time.perf_counter() - t0) * 1000.0
            if not raw_unq:
                raw_unq = prim_unq
        else:
            prim_unq, prim_info, prim_names, jar_obf, t_norm = raw_unq, raw_unq, raw_names, False, 0.0

        meta_comps = metadata_only_components(outer)
        meta_gas = {c.ga for c in meta_comps}

        if q["is_maven"]:
            outer_maven_total += 1
            outer_hit = outer.gav == q["truth_distribution"]
            outer_intrinsic_ok += int(outer_hit)
        else:
            outer_hit = False

        # B2_unshade: Unshade exact-100% matching
        t0 = time.perf_counter()
        unshade_comps = merge_metadata_and_bytecode(meta_comps, raw_index.match_exact_unshade(raw_unq), adv_by_ga_ver)
        t_unshade = (time.perf_counter() - t0) * 1000.0 + t_outer

        # B3_greedy_origin5: legacy greedy baseline
        t0 = time.perf_counter()
        greedy_comps = merge_metadata_and_bytecode(meta_comps, index.match_greedy_origin5(prim_unq), adv_by_ga_ver)
        t_greedy = (time.perf_counter() - t0) * 1000.0 + t_outer + t_norm

        # B4_centris_birthtime: faithful CENTRIS (ICSE 2021) pure birth-time baseline
        t0 = time.perf_counter()
        centris_comps = merge_metadata_and_bytecode(meta_comps, index.match_centris_birthtime(prim_info), adv_by_ga_ver)
        t_centris = (time.perf_counter() - t0) * 1000.0 + t_outer + t_norm

        # B5_v3_legacy: legacy v3 4-layer heuristic baseline
        t0 = time.perf_counter()
        v3_comps = merge_metadata_and_bytecode(
            meta_comps, index.match_scoped_origin5(prim_unq, query_hash_to_names=prim_names), adv_by_ga_ver
        )
        t_v3 = (time.perf_counter() - t0) * 1000.0 + t_outer + t_norm

        # Ours v5: Axiomatic Origin-Aware + IDF + Multi-Copy Strict Relocation Coherence
        t0 = time.perf_counter()
        scoped_comps = merge_metadata_and_bytecode(
            meta_comps,
            index.match_origin_aware(prim_info, query_hash_to_names=prim_names),
            adv_by_ga_ver,
        )
        t_scoped = (time.perf_counter() - t0) * 1000.0 + t_outer + t_norm

        # Method-level VEX evidence (obfuscation-guarded, normalized + raw)
        t0 = time.perf_counter()
        vex_items: list[VexEvidence] = []
        retrieved_scoped_gas = {c.ga for c in scoped_comps}
        if outer.gav:
            retrieved_scoped_gas.add(f"{outer.group}:{outer.artifact}")
        for ga in sorted(retrieved_scoped_gas):
            if ga not in provider.forms_by_ga:
                continue
            comp_obj = next((c for c in scoped_comps if c.ga == ga), None)
            decl_aff = False
            if comp_obj and ga in adv_by_ga_ver:
                decl_aff = any(bool(adv_by_ga_ver[ga].get(v)) for v in comp_obj.candidate_versions)
            elif outer.gav and f"{outer.group}:{outer.artifact}" == ga and ga in adv_by_ga_ver:
                decl_aff = bool(adv_by_ga_ver[ga].get(outer.version))
            evs = provider.evaluate(
                jar_path,
                ga,
                declared_affected=decl_aff,
                class_hashes=raw_unq,
                norm_class_hashes=prim_unq if profile == "norm" else None,
                allow_class_absence_clear=True,
                jar_obfuscated=jar_obf,
            )
            vex_items.extend(evs)
        t_vex = (time.perf_counter() - t0) * 1000.0
        vex_by_cve = {ev.cve: ev for ev in vex_items}

        # Fair Syft baseline using canonical Maven filename
        syft_sbom = None
        t_syft = 0.0
        if include_syft:
            cname = q["canonical_filename"]
            safe_c = cname.replace("/", "_")
            cache_file = syft_cache_dir / f"{q['id']}_{safe_c}_{q['sha256'][:10]}.syft.json" if syft_cache_dir else None
            t0 = time.perf_counter()
            if cache_file and cache_file.is_file():
                syft_sbom = json.loads(cache_file.read_text(encoding="utf-8"))
            else:
                syft_sbom = run_syft_sbom(jar_path, mount_name=cname)
                if cache_file:
                    cache_file.write_text(json.dumps(syft_sbom), encoding="utf-8")
            t_syft = (time.perf_counter() - t0) * 1000.0

        # SBOM recovery quality on embedded-upstream queries
        if q["has_embedded"]:
            embedded_total += 1
            upstream_meta_ok += int(any(c.ga == target_ga for c in meta_comps))
            upstream_unshade_ok += int(any(c.ga == target_ga for c in unshade_comps))
            gr_hit = any(c.ga == target_ga for c in greedy_comps)
            sc_comp = next((c for c in scoped_comps if c.ga == target_ga), None)
            sc_hit = sc_comp is not None
            upstream_greedy_ok += int(gr_hit)
            upstream_centris_ok += int(any(c.ga == target_ga for c in centris_comps))
            upstream_v3_ok += int(any(c.ga == target_ga for c in v3_comps))
            upstream_scoped_ok += int(sc_hit)
            edge_greedy_ok += int(outer_hit and gr_hit)
            edge_scoped_ok += int(outer_hit and sc_hit)

            if syft_sbom:
                syft_gas = set()
                for c in syft_sbom.get("components") or []:
                    pga, _ = _purl_ga_ver(c.get("purl", ""))
                    if pga:
                        syft_gas.add(pga)
                    elif c.get("group") and c.get("name"):
                        syft_gas.add(f"{c['group']}:{c['name']}")
                upstream_syft_ok += int(target_ga in syft_gas)

            if sc_comp:
                all_eq_components.append(sc_comp.to_dict())
                truth_v = q["truth_source_version"]
                if truth_v:
                    if truth_v in sc_comp.candidate_versions:
                        version_in_set_ok += 1
                    if sc_comp.candidate_versions == [truth_v]:
                        version_singleton_ok += 1
                    if target_ga in adv_by_ga_ver and truth_v in adv_by_ga_ver[target_ga]:
                        truth_adv = q["target_cve"] in adv_by_ga_ver[target_ga][truth_v]
                        cand_states = {
                            q["target_cve"] in adv_by_ga_ver[target_ga][cv]
                            for cv in sc_comp.candidate_versions
                            if cv in adv_by_ga_ver[target_ga]
                        }
                        if cand_states == {truth_adv}:
                            version_equiv_ok += 1

        # Build SBOM bundles & spurious component lists
        bundles: dict[str, dict[str, Any]] = {}
        spurious_by_m: dict[str, list[str]] = {}

        def _conf_map(comps: list[RecoveredComponent]) -> dict[str, float]:
            return {c.ga: c.confidence_score for c in comps}

        bundles["B0_metadata"] = {
            **emit_bundle(artifact_name=q["id"], outer=outer, components=meta_comps, vex_items=[], policy="P1_conservative"),
            "retrieved_gas": {c.ga for c in meta_comps} | ({f"{outer.group}:{outer.artifact}"} if outer.gav else set()),
            "comp_conf": _conf_map(meta_comps),
        }
        spurious_by_m["B0_metadata"] = []
        latency_ms["B0_metadata"].append(t_outer)

        if include_syft and syft_sbom is not None:
            syft_gas = set()
            for c in syft_sbom.get("components") or []:
                pga, _ = _purl_ga_ver(c.get("purl", ""))
                if pga:
                    syft_gas.add(pga)
                elif c.get("group") and c.get("name"):
                    syft_gas.add(f"{c['group']}:{c['name']}")
            bundles["B1_syft"] = {
                "policy": "syft", "sbom": syft_sbom,
                "cyclonedx_vex": None, "openvex": None, "osv_toml": None,
                "retrieved_gas": syft_gas, "comp_conf": {g: 0.85 for g in syft_gas},
            }
            spurious_by_m["B1_syft"] = []
            latency_ms["B1_syft"].append(t_syft)

        bundles["B2_unshade"] = {
            **emit_bundle(artifact_name=q["id"], outer=outer, components=unshade_comps, vex_items=[], policy="P1_conservative"),
            "retrieved_gas": {c.ga for c in unshade_comps} | ({f"{outer.group}:{outer.artifact}"} if outer.gav else set()),
            "comp_conf": _conf_map(unshade_comps),
        }
        spurious_by_m["B2_unshade"] = count_spurious_bytecode_components(q, unshade_comps, meta_gas)
        latency_ms["B2_unshade"].append(t_unshade)

        bundles["B3_greedy_origin5"] = {
            **emit_bundle(artifact_name=q["id"], outer=outer, components=greedy_comps, vex_items=[], policy="P1_conservative"),
            "retrieved_gas": {c.ga for c in greedy_comps} | ({f"{outer.group}:{outer.artifact}"} if outer.gav else set()),
            "comp_conf": _conf_map(greedy_comps),
        }
        spurious_by_m["B3_greedy_origin5"] = count_spurious_bytecode_components(q, greedy_comps, meta_gas)
        latency_ms["B3_greedy_origin5"].append(t_greedy)

        bundles["B4_centris_birthtime"] = {
            **emit_bundle(artifact_name=q["id"], outer=outer, components=centris_comps, vex_items=[], policy="P1_conservative"),
            "retrieved_gas": {c.ga for c in centris_comps} | ({f"{outer.group}:{outer.artifact}"} if outer.gav else set()),
            "comp_conf": _conf_map(centris_comps),
        }
        spurious_by_m["B4_centris_birthtime"] = count_spurious_bytecode_components(q, centris_comps, meta_gas)
        latency_ms["B4_centris_birthtime"].append(t_centris)

        bundles["B5_v3_legacy"] = {
            **emit_bundle(artifact_name=q["id"], outer=outer, components=v3_comps, vex_items=[], policy="P1_conservative"),
            "retrieved_gas": {c.ga for c in v3_comps} | ({f"{outer.group}:{outer.artifact}"} if outer.gav else set()),
            "comp_conf": _conf_map(v3_comps),
        }
        spurious_by_m["B5_v3_legacy"] = count_spurious_bytecode_components(q, v3_comps, meta_gas)
        latency_ms["B5_v3_legacy"].append(t_v3)

        scoped_spurious = count_spurious_bytecode_components(q, scoped_comps, meta_gas)
        for pol in EMISSION_POLICIES:
            b = emit_bundle(
                artifact_name=q["id"], outer=outer, components=scoped_comps,
                vex_items=vex_items if pol in ("P3_representative_pedigree", "P4_representative_vex") else [],
                policy=pol,
            )
            b["retrieved_gas"] = set(retrieved_scoped_gas)
            b["comp_conf"] = _conf_map(scoped_comps)
            bundles[pol] = b
            spurious_by_m[pol] = scoped_spurious
            latency_ms[pol].append(t_scoped + (t_vex if pol in ("P3_representative_pedigree", "P4_representative_vex") else 0.0))

        vex_dicts = [ev.to_dict() for ev in vex_items]
        for m in methods:
            pending_jobs.append((q, m, bundles[m], vex_dicts, vex_by_cve, spurious_by_m[m]))

    # Execute unique (scanner, sbom, vex) scans concurrently
    unique_tasks: dict[tuple[str, tuple[str, ...], str], tuple[str, dict[str, Any], bool, list[dict[str, Any]]]] = {}
    for _q, m, b, vex_dicts, _vbc, _sp in pending_jobs:
        use_vex = m == "P4_representative_vex"
        for sname in adapters:
            ck = bundle_cache_key(sname, b, use_vex, vex_dicts)
            if ck not in unique_tasks:
                unique_tasks[ck] = (sname, b, use_vex, vex_dicts)

    print(f"[e2e] executing {len(unique_tasks)} unique scanner calls (deduped from {len(pending_jobs) * len(adapters)})...", flush=True)

    def _run_one(item):
        ck, (sname, b, use_vex, vex_dicts) = item
        adapter = adapters[sname]
        if sname == "osv":
            res = adapter.scan_sbom(b["sbom"], osv_toml=b["osv_toml"] if use_vex else None, vex_items=vex_dicts if use_vex else None)
        elif sname == "trivy":
            res = adapter.scan_sbom(b["sbom"], cyclonedx_vex=b["cyclonedx_vex"] if use_vex else None, vex_items=vex_dicts if use_vex else None)
        else:
            res = adapter.scan_sbom(b["sbom"], openvex=b["openvex"] if use_vex else None, vex_items=vex_dicts if use_vex else None)
        return ck, res

    with ThreadPoolExecutor(max_workers=4) as pool:
        for ck, res in pool.map(_run_one, unique_tasks.items()):
            scan_cache[ck] = res

    for q, m, b, vex_dicts, vex_by_cve, sp_list in pending_jobs:
        use_vex = m == "P4_representative_vex"
        target_ga = q["target_ga"]
        target_cve = q["target_cve"]
        target_osv = q["target_osv"]
        for sname in adapters:
            ck = bundle_cache_key(sname, b, use_vex, vex_dicts)
            scan_res = scan_cache[ck]
            decision, conf, detail, silent_miss = scanner_decision_for_target(
                scan_res,
                target_cve,
                target_osv,
                target_ga,
                retrieved_gas=b["retrieved_gas"],
                comp_conf_by_ga=b.get("comp_conf"),
                vex_by_cve=vex_by_cve if use_vex else None,
                has_vex=use_vex,
            )
            total_alerts = sum(1 for f in scan_res.get("findings", []) if f.get("status") == "affected")
            row = {
                "query_id": q["id"],
                "split": q["split"],
                "cohort": q["cohort"],
                "family": q["family"],
                "target_ga": target_ga,
                "target_cve": target_cve,
                "actual": q["actual_vulnerable"],
                "state_label": q["state_label"],
                "method": m,
                "scanner": sname,
                "decision": decision,
                "silent_miss": silent_miss,
                "confidence": conf,
                "spurious_components": len(sp_list),
                "spurious_list": ";".join(sp_list),
                "total_scanner_alerts": total_alerts,
                "detail": detail,
            }
            preds[m][sname].append(row)
            csv_rows.append(row)

    # Aggregate metrics (both Strict Zero-Oracle E2E AND Selective Prediction)
    scanner_summary: dict[str, dict[str, Any]] = {}
    strict_summary: dict[str, dict[str, Any]] = {}
    rc_curves: dict[str, dict[str, Any]] = {}
    matched_cov: dict[str, dict[str, Any]] = {}
    paired_vs_p4: dict[str, dict[str, Any]] = {}
    mcnemar_vs_p4: dict[str, dict[str, Any]] = {}
    consumption_gap: dict[str, Any] = {}

    splits = sorted({q["split"] for q in queries})
    split_metrics: dict[str, dict[str, dict[str, Any]]] = {sp: {} for sp in splits}

    for sname in adapters:
        scanner_summary[sname] = {}
        strict_summary[sname] = {}
        rc_curves[sname] = {}
        matched_cov[sname] = {}
        paired_vs_p4[sname] = {}
        mcnemar_vs_p4[sname] = {}
        for m in methods:
            rows = preds[m][sname]
            scanner_summary[sname][m] = classification_metrics(rows)
            strict_summary[sname][m] = strict_e2e_metrics(rows)
            rc_curves[sname][m] = risk_coverage_curve(rows, fn_weight=2.0, treat_silent_miss_as_clear=True)
            for sp in splits:
                sp_rows = [r for r in rows if r["split"] == sp]
                split_metrics[sp].setdefault(sname, {})[m] = {
                    "strict": strict_e2e_metrics(sp_rows),
                    "selective": classification_metrics(sp_rows),
                }
        for base in [x for x in methods if x.startswith("B") or x == "P3_representative_pedigree"]:
            matched_cov[sname][base] = compare_at_matched_coverage(preds[base][sname], preds["P4_representative_vex"][sname])
            paired_vs_p4[sname][base] = paired_intersection_comparison(preds[base][sname], preds["P4_representative_vex"][sname])
            mcnemar_vs_p4[sname][base] = mcnemar_exact_test(preds[base][sname], preds["P4_representative_vex"][sname])

        p3 = strict_summary[sname]["P3_representative_pedigree"]
        p4 = strict_summary[sname]["P4_representative_vex"]
        consumption_gap[sname] = {
            "p3_pedigree_fp": p3["fp"],
            "p4_vex_fp": p4["fp"],
            "fp_reduced_by_vex": p3["fp"] - p4["fp"],
            "p3_pedigree_fn": p3["fn"],
            "p4_vex_fn": p4["fn"],
            "p3_in_triage": p3["explicit_in_triage"],
            "p4_in_triage": p4["explicit_in_triage"],
        }

    avg_lat = {
        m: {
            "mean_ms": round(sum(vals) / len(vals), 2) if vals else 0.0,
            "p95_ms": round(sorted(vals)[int(0.95 * (len(vals) - 1))], 2) if vals else 0.0,
        }
        for m, vals in latency_ms.items()
    }

    sbom_quality = {
        "maven_queries": outer_maven_total,
        "outer_gav_intrinsic_correct": outer_intrinsic_ok,
        "outer_gav_intrinsic_rate": round(outer_intrinsic_ok / outer_maven_total, 4) if outer_maven_total else 0.0,
        "embedded_queries": embedded_total,
        "upstream_recovered": {
            "B0_metadata": upstream_meta_ok,
            "B1_syft": upstream_syft_ok if include_syft else None,
            "B2_unshade": upstream_unshade_ok,
            "B3_greedy_origin5": upstream_greedy_ok,
            "B4_centris_birthtime": upstream_centris_ok,
            "B5_v3_legacy": upstream_v3_ok,
            "Ours_v5_origin_aware": upstream_scoped_ok,
        },
        "wrapper_shadowing_recovered": upstream_scoped_ok - upstream_greedy_ok,
        "full_edge_correct": {
            "B3_greedy_origin5": edge_greedy_ok,
            "Ours_v5_origin_aware": edge_scoped_ok,
        },
        "version_singleton_correct": version_singleton_ok,
        "version_in_set_correct": version_in_set_ok,
        "version_advisory_equivalent_correct": version_equiv_ok,
        "advisory_equivalence": advisory_equivalence_summary(all_eq_components),
    }

    return {
        "dataset": dataset["name"],
        "profile": profile,
        "zero_leakage_verified": dataset["zero_leakage_verified"],
        "query_count": len(queries),
        "split_counts": {sp: sum(1 for q in queries if q["split"] == sp) for sp in splits},
        "scanners": list(adapters.keys()),
        "methods": methods,
        "sbom_quality": sbom_quality,
        "strict_e2e_metrics": strict_summary,
        "scanner_metrics": scanner_summary,
        "risk_coverage": rc_curves,
        "matched_coverage_vs_P4": matched_cov,
        "paired_vs_P4": paired_vs_p4,
        "mcnemar_vs_P4": mcnemar_vs_p4,
        "split_metrics": split_metrics,
        "scanner_consumption_gap": consumption_gap,
        "latency_ms": avg_lat,
        "csv_rows": csv_rows,
    }


def render_markdown(report: dict[str, Any], heldback_report: dict[str, Any] | None = None) -> str:
    sq = report["sbom_quality"]
    fmt = lambda v: f"{v:.3f}" if isinstance(v, (int, float)) else "—"
    splits_str = ", ".join(f"`{k}`={v}" for k, v in report.get("split_counts", {}).items())
    ds_role = "FROZEN BLIND TEST" if report["dataset"] == "blind_v5" else "DEV / LEGACY BENCHMARK"
    lines = [
        f"# Đánh giá End-to-End Chuẩn v5 (`{ds_role}`, Zero-Oracle, Zero-Leakage) — Tập `{report['dataset']}` ({report['query_count']} JAR)",
        "",
        f"- **Profile bytecode:** `{report['profile']}` (`PyNorm v5` + `Origin-Aware v5` + `PatchEvidence v5`, thuần Python 0 Docker; đối chứng trực tiếp với `Syft`, `Unshade`, `CENTRIS-Java`, `v3 Legacy`).",
        f"- **Kiểm định Zero-Leakage SHA-256:** `{'PASS (0 trùng khớp giữa query và reference DB)' if report.get('zero_leakage_verified') else 'UNVERIFIED'}` · **Phân tách tập:** {splits_str}",
        "",
        "## 1. Chất lượng khôi phục SBOM & Chống ảo giác (Full-SBOM)",
        "",
        f"- **Nhận dạng gói phân phối ngoài (thuần nội tại, phân cấp 3 mức):** `{sq['outer_gav_intrinsic_correct']}/{sq['maven_queries']}` (`{sq['outer_gav_intrinsic_rate']*100:.1f}%`)",
        f"- **Thu hồi thành phần upstream bị nhúng (`/{sq['embedded_queries']}`):** "
        + ", ".join(f"`{k}` = **{v}**" for k, v in sq["upstream_recovered"].items() if v is not None),
        f"- **Hiệu ứng Wrapper Shadowing cứu được (`Ours v5` vs `Greedy`):** `+{sq['wrapper_shadowing_recovered']}` upstream",
        f"- **Quan hệ đủ `GAV gói ngoài → GA upstream`:** `Ours v5` = **{sq['full_edge_correct']['Ours_v5_origin_aware']}/{sq['embedded_queries']}** (so với `Greedy` = {sq['full_edge_correct']['B3_greedy_origin5']}/{sq['embedded_queries']})",
        f"- **Phiên bản & Lớp tương đương Advisory:** Chốt 1 bản đúng = `{sq['version_singleton_correct']}/{sq['embedded_queries']}`, "
        f"Có trong tập ứng viên = `{sq['version_in_set_correct']}/{sq['embedded_queries']}`, "
        f"**Tương đương theo advisory = `{sq['version_advisory_equivalent_correct']}/{sq['embedded_queries']}`**, "
        f"Scan-ready rate = `{sq['advisory_equivalence']['scan_ready_rate']*100:.1f}%` (kích thước tập TB = `{sq['advisory_equivalence']['avg_candidate_set']}`)",
        "",
        "## 2. Kết quả Strict End-to-End (Zero-Oracle — Hành vi thật của Scanner, KHÔNG che Silent FN)",
        "",
        "> **Quy tắc chấm Strict Zero-Oracle:** Nếu một thành phần bị lỗi vắng mặt trong SBOM, scanner ngoài đời trả về 0 cảnh báo → tính thẳng là **FN (`Silent FN`)**, không ẩn vào `in_triage`. Cột `Spurious Comps` đếm tổng số thành phần ảo giác bơm thêm vào SBOM ngoài thành phần hợp lệ.",
        "",
    ]

    for sname in report["scanners"]:
        lines.append(f"### Scanner: `{sname.upper()}`")
        lines.append("")
        lines.append("| Phương pháp | TP | FP | FN (Silent) | Explicit Triage | Precision | Recall | F1 | Error Rate | Zero-Oracle AURC | Spurious Comps |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for m in report["methods"]:
            st = report["strict_e2e_metrics"][sname][m]
            rc = report["risk_coverage"][sname][m]
            lines.append(
                f"| `{m}` | {st['tp']} | {st['fp']} | {st['fn']} ({st['silent_fn']}) | {st['explicit_in_triage']} "
                f"| {fmt(st['precision'])} | {fmt(st['recall'])} | {fmt(st['f1'])} | {fmt(st['error_rate'])} | {fmt(rc['aurc'])} | {st['spurious_components_total']} |"
            )
        lines.append("")

        lines.append(f"**So sánh ghép đôi (Paired Intersection + McNemar Exact Test: `P4 v5` vs Baseline trên `{sname.upper()}`):**")
        lines.append("")
        lines.append("| Baseline | Ca chung | Lỗi Baseline (FP/FN) | Lỗi P4 (FP/FN) | Giảm Risk | McNemar (b/c, p-value) |")
        lines.append("|---|---:|---:|---:|---:|---:|")
        for base, pv in report["paired_vs_P4"][sname].items():
            mc = report.get("mcnemar_vs_P4", {}).get(sname, {}).get(base, {})
            mc_s = f"{mc.get('candidate_wins_b', 0)}/{mc.get('baseline_wins_c', 0)} (p={mc.get('p_value_exact', '—')})"
            lines.append(
                f"| `{base}` | {pv['shared_decisions']} | {pv['baseline_errors']} ({pv['baseline_fp']}/{pv['baseline_fn']}) "
                f"| {pv['candidate_errors']} ({pv['candidate_fp']}/{pv['candidate_fn']}) | {pv['risk_reduction']:+.3f} | {mc_s} |"
            )
        lines.append("")

    # Disjoint Split Breakdown when multiple splits exist (real_new vs synthetic_shade vs heldout_overlap)
    if len(report.get("split_counts", {})) > 1:
        lines.extend([
            "## 3. Phân tách trung thực theo từng tập độc lập (Disjoint Splits — Strict Zero-Oracle trên `OSV` & `GRYPE`)",
            "",
            "Tách riêng **JAR phát hành thật mới (`real_new`)**, **JAR tự build Maven Shade (`synthetic_shade`)**, và **phần trùng tập held-out (`heldout_overlap`)**:",
            "",
        ])
        for sp in sorted(report["split_metrics"].keys()):
            cnt = report["split_counts"][sp]
            lines.append(f"### Split `{sp}` ({cnt} JAR)")
            lines.append("")
            lines.append("| Scanner / Phương pháp | TP | FP | FN (Silent) | Precision | Recall | F1 | Spurious Comps |")
            lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
            for sname in [s for s in ("osv", "grype", "trivy") if s in report["scanners"]]:
                for m in ("B0_metadata", "B1_syft", "B3_greedy_origin5", "B4_centris_birthtime", "B5_v3_legacy", "P3_representative_pedigree", "P4_representative_vex"):
                    if m not in report["split_metrics"][sp].get(sname, {}):
                        continue
                    st = report["split_metrics"][sp][sname][m]["strict"]
                    lines.append(
                        f"| `{sname.upper()}` · `{m}` | {st['tp']} | {st['fp']} | {st['fn']} ({st['silent_fn']}) "
                        f"| {fmt(st['precision'])} | {fmt(st['recall'])} | {fmt(st['f1'])} | {st['spurious_components_total']} |"
                    )
            lines.append("")

    # Scanner Consumption Gap
    lines.extend([
        "## 4. Scanner Consumption Gap (`P3: pedigree` vs `P4: VEX companion`)",
        "",
        "| Scanner | FP với P3 (`pedigree` không VEX) | FP với P4 (`+ VEX`) | FP giảm nhờ VEX | FN (P3 → P4) |",
        "|---|---:|---:|---:|---:|",
    ])
    for sname, gap in report["scanner_consumption_gap"].items():
        lines.append(
            f"| `{sname.upper()}` | {gap['p3_pedigree_fp']} | {gap['p4_vex_fp']} | {gap['fp_reduced_by_vex']:+d} | {gap['p3_pedigree_fn']} → {gap['p4_vex_fn']} |"
        )
    lines.append("")

    # Held-back sensitivity if available
    if heldback_report:
        hsq = heldback_report["sbom_quality"]
        lines.extend([
            "## 5. Độ bền khi rút 16 phiên bản upstream đúng khỏi kho (Held-back Sensitivity)",
            "",
            f"- Chốt duy nhất đúng phiên bản: **`{hsq['version_singleton_correct']}/{hsq['embedded_queries']}`** "
            f"(có trong tập ứng viên: `{hsq['version_in_set_correct']}/{hsq['embedded_queries']}`).",
            f"- Tỉ lệ **tương đương theo advisory**: **`{hsq['version_advisory_equivalent_correct']}/{hsq['embedded_queries']}`**.",
            "",
            "| Scanner (Held-back DB) | TP | FP | FN (Silent) | Precision | Recall | F1 | Zero-Oracle AURC |",
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ])
        for sname in heldback_report["scanners"]:
            st = heldback_report["strict_e2e_metrics"][sname]["P4_representative_vex"]
            rc = heldback_report["risk_coverage"][sname]["P4_representative_vex"]
            lines.append(
                f"| `{sname.upper()}` | {st['tp']} | {st['fp']} | {st['fn']} ({st['silent_fn']}) "
                f"| {fmt(st['precision'])} | {fmt(st['recall'])} | {fmt(st['f1'])} | {fmt(rc['aurc'])} |"
            )
        lines.append("")

    # Latency
    lines.extend([
        "## 6. Chi phí thời gian xử lý (ms / JAR, không tính thời gian chạy scanner ngoài)",
        "",
        "| Phương pháp | Trung bình (ms) | p95 (ms) |",
        "|---|---:|---:|",
    ])
    for m, lat in report["latency_ms"].items():
        lines.append(f"| `{m}` | {lat['mean_ms']} | {lat['p95_ms']} |")

    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", choices=("heldout", "real", "blind_v5"), default="heldout")
    parser.add_argument("--profile", choices=("norm", "raw"), default="norm")
    parser.add_argument("--scanners", default="osv,trivy,grype")
    parser.add_argument("--no-syft", action="store_true")
    parser.add_argument("--with-heldback", action="store_true", help="Also run held-back sensitivity on heldout dataset")
    args = parser.parse_args()

    wanted = [s.strip() for s in args.scanners.split(",") if s.strip()]
    adapters = build_adapters(wanted)
    if not adapters:
        raise SystemExit(f"No requested scanners available in {RUNTIME}: {wanted}")
    print(f"[e2e] dataset={args.dataset} profile={args.profile} scanners={list(adapters.keys())}", flush=True)

    if args.dataset == "heldout":
        dataset = load_heldout_dataset(holdback_exact=False, profile=args.profile)
    elif args.dataset == "real":
        dataset = load_real_corpus_dataset(profile=args.profile)
    else:
        dataset = load_blind_v5_dataset(profile=args.profile)
    syft_cache = WORK / f"syft_cache_{args.dataset}_v3"
    report = evaluate_dataset(dataset, adapters, include_syft=not args.no_syft, syft_cache_dir=syft_cache)

    heldback_report = None
    if args.dataset == "heldout" and args.with_heldback:
        hb_ds = load_heldout_dataset(holdback_exact=True, profile=args.profile)
        heldback_report = evaluate_dataset(hb_ds, adapters, include_syft=False)

    prefix = f"e2e_{args.dataset}"
    csv_rows = report.pop("csv_rows")
    if heldback_report:
        heldback_report.pop("csv_rows", None)
        report["heldback_sensitivity"] = heldback_report

    # Atomic write: CSV, JSON, risk_coverage JSON, and Markdown all come from this single synchronized run!
    (RESULTS / f"{prefix}_summary.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (RESULTS / f"{prefix}_risk_coverage.json").write_text(json.dumps(report["risk_coverage"], indent=2), encoding="utf-8")
    if csv_rows:
        with (RESULTS / f"{prefix}_predictions.csv").open("w", newline="", encoding="utf-8") as fp:
            writer = csv.DictWriter(fp, fieldnames=list(csv_rows[0].keys()))
            writer.writeheader()
            writer.writerows(csv_rows)

    md = render_markdown(report, heldback_report)
    (ROOT / "docs" / f"{prefix}_report.md").write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
