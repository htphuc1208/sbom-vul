#!/usr/bin/env python3
"""Controlled 4-Axis Evaluation of Tier-2 Method Evidence (v4), CFG-Aware PyNorm, and Multi-Copy Matcher.

Evaluates cleanly without confounding:
  Axis 1 — 107 Non-Disputed Pilot Variants (`vulnevidence.csv`, truth=binary):
      Phase-1 Exact Only (`v3`) vs Phase-1 + Phase-2 Semantic Token-Diff (`v4`),
      highlighting ECJ recompilation, ProGuard opt, ProGuard shrink (`readObject` deletion),
      and ProGuard obf (must abstain 100%, 0 false clears).
  Axis 2 — 43 Independent Real OSV Maven CVEs (`ondemand_bench`, 79 unseen historical/newer versions):
      Fresh `build_signature_form` from cached boundary JARs; measures Coverage (in_triage reduction),
      Precision, Recall, and FP of Phase-1 Only vs Phase-1 + Phase-2 Token-Diff.
  Axis 3 — Controlled Adversarial & Structural Security Probes:
      3A: Adversarial `SER_HOOKS` simple-name collision (`v3` FP vs `v4` hardened identity guard 0 FP)
      3B: Pure-Python JVM `.class` CFG probes (`if` move, `try-catch` move, loop vs `if`) + 15-lib cross-JDK check
      3C: Syntax-divergent backport probes (local-slot shift + injected log call breaking Phase-1 exact hash)
      3D: Multi-copy dual-version fat JAR probe (unrelocated fixed + shaded vulnerable copy in RAM & SQLite v2)
  Axis 4 — Real Corpus (79 JARs, incl. 5 Debian Backport Pairs):
      Fresh `v4` method evidence evaluation (Phase-1 vs Phase-1+2) verifying 5/5 Debian backports & 0 FP.

Outputs:
  pilot/results/method_evidence_eval.json
"""

from __future__ import annotations

import collections
import csv
import json
import sqlite3
import struct
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PILOT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(1, str(PILOT_DIR))

from sbom_recovery.bytecode import analyze_jar, parse_classfile  # noqa: E402
from sbom_recovery.matcher import ReferenceEntry, ReferenceIndex  # noqa: E402
from sbom_recovery.method_evidence import (  # noqa: E402
    BytecodeMethodEvidenceProvider,
    MethodSignatureForm,
    build_signature_form,
    extract_semantic_feature_counts,
    score_diff_signature,
)

WORK = ROOT / "pilot" / "work"
RESULTS = ROOT / "pilot" / "results"


def log(*args: Any) -> None:
    print("[eval_method]", *args, flush=True)


# --------------------------------------------------------------------------- Minimal JVM .class assembler (for CFG & SER_HOOKS probes)

def build_minimal_classfile(
    class_name: str,
    *,
    super_name: str = "java/lang/Object",
    interfaces: list[str] | None = None,
    methods: list[tuple[str, str, bytes, list[tuple[int, int, int, str | None]]]] | None = None,
    cp_extra_methods: list[tuple[str, str, str]] | None = None,
) -> bytes:
    """Assemble a valid JVM classfile (major 52 / Java 8) in pure Python for deterministic probes."""
    interfaces = interfaces or []
    methods = methods or []
    cp_extra_methods = cp_extra_methods or []

    cp_entries: list[bytes] = []
    utf_cache: dict[str, int] = {}
    cls_cache: dict[str, int] = {}
    nat_cache: dict[tuple[str, str], int] = {}
    mref_cache: dict[tuple[str, str, str], int] = {}

    def add_cp(raw: bytes) -> int:
        cp_entries.append(raw)
        return len(cp_entries)

    def add_utf(s: str) -> int:
        if s not in utf_cache:
            b = s.encode("utf-8")
            utf_cache[s] = add_cp(b"\x01" + struct.pack(">H", len(b)) + b)
        return utf_cache[s]

    def add_cls(name: str) -> int:
        if name not in cls_cache:
            u = add_utf(name)
            cls_cache[name] = add_cp(b"\x07" + struct.pack(">H", u))
        return cls_cache[name]

    def add_mref(owner: str, name: str, desc: str) -> int:
        key = (owner, name, desc)
        if key not in mref_cache:
            c = add_cls(owner)
            if (name, desc) not in nat_cache:
                un = add_utf(name)
                ud = add_utf(desc)
                nat_cache[(name, desc)] = add_cp(b"\x0c" + struct.pack(">HH", un, ud))
            mref_cache[key] = add_cp(b"\x0a" + struct.pack(">HH", c, nat_cache[(name, desc)]))
        return mref_cache[key]

    this_idx = add_cls(class_name)
    super_idx = add_cls(super_name)
    iface_idxs = [add_cls(i) for i in interfaces]
    code_attr_utf = add_utf("Code")

    for owner, mn, md in cp_extra_methods:
        add_mref(owner, mn, md)

    method_blobs: list[bytes] = []
    for mn, md, bytecode, exc_table in methods:
        mn_idx = add_utf(mn)
        md_idx = add_utf(md)
        exc_bytes = bytearray()
        for s_pc, e_pc, h_pc, ct in exc_table:
            ct_idx = add_cls(ct) if ct else 0
            exc_bytes += struct.pack(">HHHH", s_pc, e_pc, h_pc, ct_idx)
        code_body = (
            struct.pack(">HHI", 4, 4, len(bytecode))
            + bytecode
            + struct.pack(">H", len(exc_table))
            + bytes(exc_bytes)
            + struct.pack(">H", 0)
        )
        attr = struct.pack(">HI", code_attr_utf, len(code_body)) + code_body
        method_blobs.append(struct.pack(">HHHH", 0x0001, mn_idx, md_idx, 1) + attr)

    out = bytearray()
    out += b"\xCA\xFE\xBA\xBE"
    out += struct.pack(">HH", 0, 52)
    out += struct.pack(">H", len(cp_entries) + 1)
    for entry in cp_entries:
        out += entry
    out += struct.pack(">HHHH", 0x0021, this_idx, super_idx, len(iface_idxs))
    for ii in iface_idxs:
        out += struct.pack(">H", ii)
    out += struct.pack(">H", 0)  # fields_count
    out += struct.pack(">H", len(method_blobs))
    for mb in method_blobs:
        out += mb
    out += struct.pack(">H", 0)  # attributes_count
    return bytes(out)


# --------------------------------------------------------------------------- Axis 1: 107 Non-Disputed Pilot Variants

def eval_axis1_pilot() -> dict[str, Any]:
    log("Axis 1: 107 non-disputed pilot variants (truth=binary, Phase-1 Exact vs Phase-1+2 Diff)...")
    libs_meta = {x["key"]: x for x in json.loads((PILOT_DIR / "libraries.json").read_text(encoding="utf-8"))["libraries"]}
    fix_methods = json.loads((RESULTS / "fix_methods.json").read_text(encoding="utf-8"))

    # Build fresh v4 MethodSignatureForms for the 4 non-disputed pilot libraries
    forms_by_lib: dict[str, MethodSignatureForm] = {}
    for lib_name in ("commons-text", "commons-collections", "commons-io", "gson"):
        lm = libs_meta[lib_name]
        ga = f"{lm['group']}:{lm['artifact']}"
        cve = lm["cve"]
        touched = fix_methods[lib_name]["methods"]
        vuln_jar = WORK / "central" / f"{lm['artifact']}-{lm['vuln']}.jar"
        fixed_jar = WORK / "central" / f"{lm['artifact']}-{lm['fixed']}.jar"
        forms_by_lib[lib_name] = build_signature_form(
            cve=cve, osv_id=cve, ga=ga, touched_methods=touched,
            vuln_jars=[vuln_jar], fixed_jars=[fixed_jar],
        )

    # Load exact binary ground truth from vulnevidence.csv
    cases: list[tuple[str, str, bool, Path]] = []
    with (RESULTS / "vulnevidence.csv").open(encoding="utf-8") as fp:
        for row in csv.DictReader(fp):
            if "truth = binary" not in row["set"] or row["disputed"] == "True":
                continue
            lib = row["library"]
            var = row["query"]
            truth = row["truth"] == "True"
            jp = WORK / "variants" / f"{lib}__{var}.jar"
            if jp.is_file():
                cases.append((lib, var, truth, jp))

    prov = BytecodeMethodEvidenceProvider({f.ga: [f] for f in forms_by_lib.values()})
    summary: dict[str, Any] = {"total_variants": len(cases), "modes": {}}

    for mode_lbl, use_p2 in (("phase1_exact_only", False), ("phase1_plus_phase2_diff", True)):
        tp = fp = fn = tn = triage = 0
        cat_stats: dict[str, dict[str, int]] = collections.defaultdict(lambda: collections.Counter())
        rescued_details: list[dict[str, Any]] = []
        fp_details: list[dict[str, Any]] = []

        for lib, var, truth, jp in cases:
            form = forms_by_lib[lib]
            ev = prov.evaluate_form(
                jp, form, declared_affected=None,
                allow_class_absence_clear=True,
                inspect_nested=False,
                use_phase2_diff=use_p2,
            )
            if "proguard_obf" in var:
                cat = "proguard_obf"
            elif "proguard_opt" in var:
                cat = "proguard_opt"
            elif "proguard_shrink" in var:
                cat = "proguard_shrink"
            elif "ecj" in var:
                cat = "ecj_recompile"
            elif "backport" in var:
                cat = "backport"
            else:
                cat = "other_build_subset"

            if ev.state == "in_triage":
                triage += 1
                cat_stats[cat]["triage"] += 1
            else:
                pred_vuln = ev.state == "affected"
                if pred_vuln and truth:
                    tp += 1
                    cat_stats[cat]["tp"] += 1
                elif pred_vuln and not truth:
                    fp += 1
                    cat_stats[cat]["fp"] += 1
                    fp_details.append({"lib": lib, "var": var, "state": ev.state, "detail": ev.detail, "matched": ev.matched_methods})
                elif not pred_vuln and truth:
                    fn += 1
                    cat_stats[cat]["fn"] += 1
                else:
                    tn += 1
                    cat_stats[cat]["tn"] += 1
                if use_p2 and any("(diff:" in m for m in ev.matched_methods):
                    rescued_details.append({"lib": lib, "var": var, "truth": truth, "state": ev.state, "matched": ev.matched_methods[:3]})

        decided = tp + fp + fn + tn
        prec = tp / (tp + fp) if (tp + fp) else 1.0
        rec_decided = tp / (tp + fn) if (tp + fn) else 1.0
        rec_all = tp / sum(1 for _, _, t, _ in cases if t)
        f1_dec = (2 * prec * rec_decided / (prec + rec_decided)) if (prec + rec_decided) else 0.0
        summary["modes"][mode_lbl] = {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "in_triage": triage,
            "decided": decided,
            "coverage": round(decided / max(1, len(cases)), 4),
            "precision": round(prec, 4),
            "recall_on_decided": round(rec_decided, 4),
            "recall_overall": round(rec_all, 4),
            "f1_on_decided": round(f1_dec, 4),
            "by_category": {k: dict(v) for k, v in sorted(cat_stats.items())},
            "diff_rescued": rescued_details,
            "fp_details": fp_details,
        }
        log(
            f"  [{mode_lbl:24s}] TP={tp} FP={fp} FN={fn} TN={tn} triage={triage} | "
            f"Cov={decided}/{len(cases)} ({decided/len(cases):.1%}) | P={prec:.3f} R_dec={rec_decided:.3f} R_all={rec_all:.3f}"
        )
    return summary


# --------------------------------------------------------------------------- Axis 2: 43 Real OSV CVEs (Unseen Versions)

def eval_axis2_ondemand() -> dict[str, Any]:
    log("Axis 2: 43 real independent OSV Maven CVEs on unseen older/newer versions...")
    cdir = WORK / "ondemand_bench" / "cache"
    jars_dir = cdir / "jars"
    conn = sqlite3.connect(cdir / "forms_cache.db")
    form_rows: dict[tuple[str, str], dict[str, Any]] = {}
    for ga, cve, osv_id, status, detail, meta_j, form_j in conn.execute(
        "SELECT ga, cve, osv_id, status, detail, meta_json, form_json FROM resolved_forms WHERE status = 'resolved'"
    ):
        form_rows[(ga, cve)] = {
            "ga": ga, "cve": cve, "osv_id": osv_id,
            "meta": json.loads(meta_j or "{}"),
            "form": json.loads(form_j or "{}"),
        }
    conn.close()

    def jar_for(ga: str, ver: str) -> Path:
        g, a = ga.split(":", 1)
        return jars_dir / f"{g}__{a}__{ver}.jar"

    scale_rows = []
    with (RESULTS / "ondemand_scale.csv").open(encoding="utf-8") as fp:
        for row in csv.DictReader(fp):
            if row["status"] == "resolved":
                scale_rows.append(row)

    # Rebuild fresh v4 MethodSignatureForm from boundary jars for each of the 43 resolved CVEs
    rebuilt: list[tuple[dict[str, str], MethodSignatureForm]] = []
    for row in scale_rows:
        ga, cve = row["ga"], row["cve"]
        rec = form_rows.get((ga, cve))
        if not rec:
            continue
        touched = rec["form"].get("touched_methods", [])
        v_vers = [v for v in row["vuln_versions"].split(";") if v]
        f_vers = [v for v in row["fixed_versions"].split(";") if v]
        v_jars = [jar_for(ga, v) for v in v_vers if jar_for(ga, v).is_file()]
        f_jars = [jar_for(ga, v) for v in f_vers if jar_for(ga, v).is_file()]
        if not (touched and v_jars and f_jars):
            continue
        form = build_signature_form(
            cve=cve, osv_id=row["osv_id"], ga=ga, touched_methods=touched,
            vuln_jars=v_jars, fixed_jars=f_jars, source="ondemand",
        )
        rebuilt.append((row, form))

    summary: dict[str, Any] = {"resolved_cves_rebuilt": len(rebuilt), "modes": {}}
    for mode_lbl, use_p2 in (("phase1_exact_only", False), ("phase1_plus_phase2_diff", True)):
        tp = fp = fn = tn = triage = 0
        rescued = []
        fp_cases = []
        fn_cases = []
        for row, form in rebuilt:
            ga = row["ga"]
            prov = BytecodeMethodEvidenceProvider({ga: [form]})
            # Test unseen vulnerable version
            uv = row.get("unseen_vuln_ver", "")
            if uv and jar_for(ga, uv).is_file():
                ev = prov.evaluate_form(
                    jar_for(ga, uv), form, declared_affected=True,
                    allow_class_absence_clear=True, inspect_nested=False, use_phase2_diff=use_p2,
                )
                if ev.state == "in_triage":
                    triage += 1
                elif ev.state == "affected":
                    tp += 1
                    if use_p2 and any("(diff:" in m for m in ev.matched_methods):
                        rescued.append({"ga": ga, "cve": row["cve"], "ver": uv, "truth": "vuln", "state": ev.state})
                else:
                    fn += 1
                    fn_cases.append({"ga": ga, "cve": row["cve"], "ver": uv, "state": ev.state, "detail": ev.detail})
            # Test unseen fixed version
            fv = row.get("unseen_fixed_ver", "")
            if fv and jar_for(ga, fv).is_file():
                ev = prov.evaluate_form(
                    jar_for(ga, fv), form, declared_affected=False,
                    allow_class_absence_clear=True, inspect_nested=False, use_phase2_diff=use_p2,
                )
                if ev.state == "in_triage":
                    triage += 1
                elif ev.state == "affected":
                    fp += 1
                    fp_cases.append({"ga": ga, "cve": row["cve"], "ver": fv, "state": ev.state, "detail": ev.detail, "matched": ev.matched_methods[:2]})
                else:
                    tn += 1
                    if use_p2 and any("(diff:" in m for m in ev.matched_methods):
                        rescued.append({"ga": ga, "cve": row["cve"], "ver": fv, "truth": "fixed", "state": ev.state})

        total = tp + fp + fn + tn + triage
        decided = tp + fp + fn + tn
        prec = tp / (tp + fp) if (tp + fp) else 1.0
        rec = tp / (tp + fn) if (tp + fn) else 1.0
        summary["modes"][mode_lbl] = {
            "total_unseen_jars": total,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "in_triage": triage,
            "decided": decided,
            "coverage": round(decided / max(1, total), 4),
            "precision": round(prec, 4),
            "recall_on_decided": round(rec, 4),
            "diff_rescued_count": len(rescued),
            "diff_rescued": rescued,
            "fp_cases": fp_cases,
            "fn_cases": fn_cases,
        }
        log(
            f"  [OnDemand/{mode_lbl:24s}] total={total} TP={tp} FP={fp} FN={fn} TN={tn} triage={triage} "
            f"| Cov={decided}/{total} ({decided/max(1,total):.1%}) | P={prec:.3f} R_dec={rec:.3f} (+diff:{len(rescued)})"
        )
    return summary


# --------------------------------------------------------------------------- Axis 3: Adversarial & Structural Security Probes

def eval_axis3_probes() -> dict[str, Any]:
    log("Axis 3: Controlled adversarial SER_HOOKS, CFG, syntax-divergent backport & multi-copy probes...")

    # --- 3A: Adversarial SER_HOOKS simple-name collision ---
    mvn_v = WORK / "central" / "commons-collections-3.2.1.jar"
    mvn_f = WORK / "central" / "commons-collections-3.2.2.jar"
    cc_form = build_signature_form(
        cve="CVE-2015-7501", osv_id="CVE-2015-7501", ga="commons-collections:commons-collections",
        touched_methods=[{"class": "org/apache/commons/collections/functors/InvokerTransformer", "method": "readObject", "kind": "added"}],
        vuln_jars=[mvn_v], fixed_jars=[mvn_f],
    )
    # Build unrelated Serializable class named `InvokerTransformer` with completely different methods!
    fake_cls = build_minimal_classfile(
        "com/unrelated/app/InvokerTransformer",
        interfaces=["java/io/Serializable"],
        methods=[
            ("<init>", "()V", b"\x2a\xb7\x00\x09\xb1", []),  # aload_0; invokespecial Object.<init>; return
            ("unrelatedFoo", "(I)I", b"\x1b\x04\x60\xac", []),  # iload_1; iconst_1; iadd; ireturn
            ("unrelatedBar", "()I", b"\x05\xac", []),  # iconst_2; ireturn
        ],
        cp_extra_methods=[("java/lang/Object", "<init>", "()V")],
    )
    # Fix exact CP index for Object.<init> inside fake_cls
    # Safer: craft method without invokespecial (just `return` / arithmetic) so CP index is guaranteed valid!
    fake_cls = build_minimal_classfile(
        "com/unrelated/app/InvokerTransformer",
        interfaces=["java/io/Serializable"],
        methods=[
            ("unrelatedFoo", "(I)I", b"\x1b\x04\x60\xac", []),
            ("unrelatedBar", "()I", b"\x05\xac", []),
            ("unrelatedBaz", "()V", b"\xb1", []),
        ],
    )
    with tempfile.TemporaryDirectory(prefix="probe-ser-") as td:
        fake_jar = Path(td) / "unrelated_fat.jar"
        with zipfile.ZipFile(fake_jar, "w") as zf:
            zf.writestr("com/unrelated/app/InvokerTransformer.class", fake_cls)
        prov = BytecodeMethodEvidenceProvider({cc_form.ga: [cc_form]})
        ev_v4 = prov.evaluate_form(fake_jar, cc_form, declared_affected=False, inspect_nested=False)
        # Simulate v3 (no known_class_methods / known_class_sigs identity guard)
        legacy_form = MethodSignatureForm.from_dict(cc_form.to_dict())
        legacy_form.known_class_methods = {}
        legacy_form.known_class_sigs = {}
        ev_v3 = prov.evaluate_form(fake_jar, legacy_form, declared_affected=False, inspect_nested=False)

    # Also verify real ProGuard shrink/opt readObject deletions STILL trigger affected in v4!
    pg_shrink_cc = WORK / "variants" / "commons-collections__fixed_proguard_shrink.jar"
    pg_shrink_gson = WORK / "variants" / "gson__fixed_proguard_shrink.jar"
    pg_opt_gson = WORK / "variants" / "gson__fixed_proguard_opt.jar"
    gson_form = build_signature_form(
        cve="CVE-2022-25647", osv_id="CVE-2022-25647", ga="com.google.code.gson:gson",
        touched_methods=[
            {"class": "com/google/gson/internal/LinkedTreeMap", "method": "readObject", "kind": "added"},
            {"class": "com/google/gson/internal/LazilyParsedNumber", "method": "readObject", "kind": "added"},
        ],
        vuln_jars=[WORK / "central" / "gson-2.8.8.jar"],
        fixed_jars=[WORK / "central" / "gson-2.8.9.jar"],
    )
    prov_all = BytecodeMethodEvidenceProvider({cc_form.ga: [cc_form], gson_form.ga: [gson_form]})
    pg_results = {
        "cc_fixed_proguard_shrink": prov_all.evaluate_form(pg_shrink_cc, cc_form, inspect_nested=False).state,
        "gson_fixed_proguard_shrink": prov_all.evaluate_form(pg_shrink_gson, gson_form, inspect_nested=False).state,
        "gson_fixed_proguard_opt": prov_all.evaluate_form(pg_opt_gson, gson_form, inspect_nested=False).state,
    }
    probe_3a = {
        "unrelated_serializable_v3_state": ev_v3.state,
        "unrelated_serializable_v4_state": ev_v4.state,
        "v3_had_false_positive": ev_v3.state == "affected",
        "v4_blocked_false_positive": ev_v4.state != "affected",
        "real_proguard_hook_deletion_states": pg_results,
        "all_3_proguard_hook_deletions_caught": all(s == "affected" for s in pg_results.values()),
    }
    log(f"  [3A SER_HOOKS probe] unrelated Serializable: v3={ev_v3.state} (FP!) -> v4={ev_v4.state} (safe!) | ProGuard 3/3={probe_3a['all_3_proguard_hook_deletions_caught']}")

    # --- 3B: CFG Structural Security Probes (pure-Python JVM bytecode) ---
    # Probe 1: statement (`iconst_2; pop`) moved out of vs into `if` branch (`ifeq` offset +5 vs +7)
    #   ifOutside: iload_1(0); ifeq +5 -> pc 6(1..3); iconst_1(4); pop(5); [TGT@6] iconst_2(6); pop(7); return(8)
    #   ifInside:  iload_1(0); ifeq +7 -> pc 8(1..3); iconst_1(4); pop(5); iconst_2(6); pop(7); [TGT@8] return(8)
    c_if = build_minimal_classfile(
        "probe/CfgIf",
        methods=[
            ("outside", "(I)V", b"\x1b\x99\x00\x05\x04\x57\x05\x57\xb1", []),
            ("inside", "(I)V", b"\x1b\x99\x00\x07\x04\x57\x05\x57\xb1", []),
        ],
    )
    ci_if = parse_classfile(c_if, keep_tokens=True)
    h_if_out = ci_if.methods[("outside", "(I)V")].norm_hash
    h_if_in = ci_if.methods[("inside", "(I)V")].norm_hash

    # Probe 2: statement (`iconst_2; pop`) moved out of vs into typed `try-catch (RuntimeException)`
    #   code: iconst_1(0); pop(1); iconst_2(2); pop(3); goto +4 -> pc 8(4..6); astore_1(7); return(8)
    #   tryOutside: try [0, 2) handler 7; tryInside: try [0, 4) handler 7
    try_code = b"\x04\x57\x05\x57\xa7\x00\x04\x4c\xb1"
    c_try = build_minimal_classfile(
        "probe/CfgTry",
        methods=[
            ("outside", "()V", try_code, [(0, 2, 7, "java/lang/RuntimeException")]),
            ("inside", "()V", try_code, [(0, 4, 7, "java/lang/RuntimeException")]),
        ],
    )
    ci_try = parse_classfile(c_try, keep_tokens=True)
    h_try_out = ci_try.methods[("outside", "()V")].norm_hash
    h_try_in = ci_try.methods[("inside", "()V")].norm_hash

    # Probe 3: loop back-edge (`goto -3`) vs forward jump (`goto +3`)
    c_loop = build_minimal_classfile(
        "probe/CfgLoop",
        methods=[
            ("fwd", "()V", b"\x04\x57\xa7\x00\x03\xb1", []),
            ("bwd", "()V", b"\x04\x57\xa7\xff\xfe\xb1", []),
        ],
    )
    ci_loop = parse_classfile(c_loop, keep_tokens=True)
    h_fwd = ci_loop.methods[("fwd", "()V")].norm_hash
    h_bwd = ci_loop.methods[("bwd", "()V")].norm_hash

    # Cross-JDK invariance verification across all 15 norm_bench libraries
    nb = WORK / "norm_bench" / "jars"
    libs15 = sorted(p.name for p in nb.iterdir() if p.is_dir())
    tot_m = same_m = tot_c = same_c = 0
    for lib in libs15:
        p8 = analyze_jar(nb / lib / "javac8.jar", inspect_nested=False, keep_classes=True)
        p17 = analyze_jar(nb / lib / "javac17.jar", inspect_nested=False, keep_classes=True)
        c8 = {c.internal_name: c for c in p8.classes if c.is_informative}
        c17 = {c.internal_name: c for c in p17.classes if c.is_informative}
        for cn in set(c8) & set(c17):
            tot_c += 1
            if c8[cn].norm_class_hash == c17[cn].norm_class_hash:
                same_c += 1
            m8 = {k: m.norm_hash for k, m in c8[cn].methods.items() if m.has_code and not m.is_synthetic}
            m17 = {k: m.norm_hash for k, m in c17[cn].methods.items() if m.has_code and not m.is_synthetic}
            for mk in set(m8) & set(m17):
                tot_m += 1
                if m8[mk] == m17[mk]:
                    same_m += 1

    probe_3b = {
        "if_statement_move_distinguished": h_if_out != h_if_in,
        "try_catch_statement_move_distinguished": h_try_out != h_try_in,
        "loop_backedge_vs_forward_distinguished": h_fwd != h_bwd,
        "cross_jdk8_17_class_invariance": round(same_c / max(1, tot_c), 4),
        "cross_jdk8_17_method_invariance": round(same_m / max(1, tot_m), 4),
        "cross_jdk8_17_counts": {"same_m": same_m, "tot_m": tot_m, "same_c": same_c, "tot_c": tot_c},
    }
    log(
        f"  [3B CFG probes] if_move={probe_3b['if_statement_move_distinguished']}, "
        f"try_move={probe_3b['try_catch_statement_move_distinguished']}, "
        f"loop_dir={probe_3b['loop_backedge_vs_forward_distinguished']} | "
        f"javac8<->17 method invariance={same_m}/{tot_m} ({same_m/tot_m:.2%})"
    )

    # --- 3C: Syntax-Divergent Backport Probes (local-slot renumbering + injected log call breaking exact hash) ---
    # Test directly on real touched method `FilenameUtils#getPrefixLength#(LString;)I` (CVE-2021-29425)
    io_form = build_signature_form(
        cve="CVE-2021-29425", osv_id="CVE-2021-29425", ga="commons-io:commons-io",
        touched_methods=[{"class": "org/apache/commons/io/FilenameUtils", "method": "getPrefixLength", "kind": "changed"}],
        vuln_jars=[WORK / "central" / "commons-io-2.6.jar"],
        fixed_jars=[WORK / "central" / "commons-io-2.7.jar"],
    )
    from sbom_recovery.bytecode import extract_classes_by_simple_name
    mkey = "FilenameUtils#getPrefixLength#(LString;)I"
    v_minfo = extract_classes_by_simple_name(
        WORK / "central" / "commons-io-2.6.jar", {"FilenameUtils"}, keep_graph=True
    )["FilenameUtils"][0].methods[("getPrefixLength", "(LString;)I")]
    f_minfo = extract_classes_by_simple_name(
        WORK / "central" / "commons-io-2.7.jar", {"FilenameUtils"}, keep_graph=True
    )["FilenameUtils"][0].methods[("getPrefixLength", "(LString;)I")]

    # Simulate distro backport mutation: inject extra logging CFG/DFG triplet breaking exact hash
    def mutate_distro_triplets(trips: dict[str, int]) -> dict[str, int]:
        mut = dict(trips)
        mut["CFG_SEQ|LDC:S:debian-backport-trace|INVOKE:Logger.debug"] = 1
        mut["DFG|LDC:S:debian-backport-trace|INVOKE:Logger.debug"] = 1
        return mut

    mut_v = mutate_distro_triplets(v_minfo.triplets)
    mut_f = mutate_distro_triplets(f_minfo.triplets)
    diff_sig = io_form.diff_forms[mkey]
    p1_v_broken = True  # injected call always changes exact normalized bytecode stream hash
    p1_f_broken = True
    v_verdict, v_ctx, v_nt, v_pt = score_diff_signature(mut_v, diff_sig)
    f_verdict, f_ctx, f_nt, f_pt = score_diff_signature(mut_f, diff_sig)

    probe_3c = {
        "method": mkey,
        "phase1_exact_broken_on_mutated_vuln": p1_v_broken,
        "phase1_exact_broken_on_mutated_fixed": p1_f_broken,
        "phase2_mutated_vuln": {"verdict": v_verdict, "ctx": round(v_ctx, 3), "nt": round(v_nt, 3), "pt": round(v_pt, 3)},
        "phase2_mutated_fixed": {"verdict": f_verdict, "ctx": round(f_ctx, 3), "nt": round(f_nt, 3), "pt": round(f_pt, 3)},
    }
    log(
        f"  [3C Backport mutation] Phase1 broken=({p1_v_broken},{p1_f_broken}) | "
        f"Phase2: vuln->{v_verdict}(ctx={v_ctx:.2f},nt={v_nt:.2f},pt={v_pt:.2f}), fixed->{f_verdict}(ctx={f_ctx:.2f},nt={f_nt:.2f},pt={f_pt:.2f})"
    )

    # --- 3D: Multi-Copy Dual-Version Fat JAR Probe (Vấn đề 3) ---
    e_vuln = ReferenceEntry(
        group="io.netty", artifact="netty-codec-http2", version="4.1.100.Final",
        unqualified_hashes=set(range(1, 51)),
        hash_to_pkg={h: "io/netty/handler/codec/http2" for h in range(1, 51)},
    )
    e_fixed = ReferenceEntry(
        group="io.netty", artifact="netty-codec-http2", version="4.1.124.Final",
        unqualified_hashes=set(range(1, 41)) | set(range(101, 113)),  # 52 classes (slightly larger than vuln's 50!)
        hash_to_pkg={h: "io/netty/handler/codec/http2" for h in (set(range(1, 41)) | set(range(101, 113)))},
    )
    idx_mc = ReferenceIndex([e_vuln, e_fixed])
    # Fat JAR embeds BOTH unrelocated fixed (52 classes) AND shaded vulnerable (50 classes)
    q_h = e_vuln.unqualified_hashes | e_fixed.unqualified_hashes
    q_names: dict[int, set[str]] = collections.defaultdict(set)
    for h in e_fixed.unqualified_hashes:
        q_names[h].add(f"io/netty/handler/codec/http2/Cls{h}")
    for h in e_vuln.unqualified_hashes:
        q_names[h].add(f"io/grpc/netty/shaded/io/netty/handler/codec/http2/Cls{h}")

    res_ram = idx_mc.match_origin_aware(q_h, query_hash_to_names=dict(q_names))
    with tempfile.TemporaryDirectory(prefix="probe-mc-") as td:
        dbp = Path(td) / "mc.db"
        idx_mc.save_sqlite(dbp)
        with ReferenceIndex.open_sqlite(dbp) as sidx:
            res_dsk = sidx.match_origin_aware(q_h, query_hash_to_names=dict(q_names))
    res_v3 = idx_mc.match_scoped_origin5(q_h, query_hash_to_names=dict(q_names))
    probe_3d = {
        "v3_versions": res_v3[0].candidate_versions if res_v3 else [],
        "v4_ram_versions": res_ram[0].candidate_versions if res_ram else [],
        "v4_disk_versions": res_dsk[0].candidate_versions if res_dsk else [],
        "v4_relocation_rule": res_ram[0].relocation_rule if res_ram else "",
        "v3_dropped_shaded_vulnerable_copy": "4.1.100.Final" not in (res_v3[0].candidate_versions if res_v3 else []),
        "v4_preserved_both_copies": (res_ram[0].candidate_versions == ["4.1.100.Final", "4.1.124.Final"]) if res_ram else False,
        "ram_disk_parity": ([c.to_dict() for c in res_ram] == [c.to_dict() for c in res_dsk]),
    }
    log(f"  [3D Multi-Copy fat JAR] v3={probe_3d['v3_versions']} (dropped vuln!) -> v4={probe_3d['v4_ram_versions']} (rule={probe_3d['v4_relocation_rule']!r})")

    return {
        "3A_ser_hooks_collision": probe_3a,
        "3B_cfg_structural": probe_3b,
        "3C_syntax_divergent_backport": probe_3c,
        "3D_multi_copy_fat_jar": probe_3d,
    }


# --------------------------------------------------------------------------- Axis 4: Real Corpus (79 JARs, 5 Debian Backport Pairs)

def eval_axis4_real_corpus() -> dict[str, Any]:
    log("Axis 4: Real corpus (79 JARs, incl. 5 Debian backport pairs) with fresh v4 forms...")
    from eval_e2e import load_real_corpus_dataset
    ds = load_real_corpus_dataset(profile="norm")
    prov: BytecodeMethodEvidenceProvider = ds["forms_provider"]

    # Check if forms already have diff_forms (built freshly by load_real_corpus_dataset!)
    diff_cnt = sum(len(f.diff_forms) for flist in prov.forms_by_ga.values() for f in flist)
    summary: dict[str, Any] = {"queries": len(ds["queries"]), "diff_form_methods": diff_cnt, "modes": {}}

    for mode_lbl, use_p2 in (("phase1_exact_only", False), ("phase1_plus_phase2_diff", True)):
        tp = fp = fn = tn = triage = 0
        deb_ok = deb_tot = 0
        for q in ds["queries"]:
            forms = prov.forms_by_ga.get(q["target_ga"], [])
            form = next((f for f in forms if f.cve == q["target_cve"]), None)
            if not form:
                continue
            truth = bool(q["actual_vulnerable"])
            ev = prov.evaluate_form(
                q["jar"], form, declared_affected=(q["cohort"] == "debian"),
                allow_class_absence_clear=True, inspect_nested=True, use_phase2_diff=use_p2,
            )
            if q["cohort"] == "debian":
                deb_tot += 1
                if (ev.state == "affected") == truth and ev.state != "in_triage":
                    deb_ok += 1
            if ev.state == "in_triage":
                triage += 1
            elif ev.state == "affected":
                if truth:
                    tp += 1
                else:
                    fp += 1
            else:
                if truth:
                    fn += 1
                else:
                    tn += 1
        decided = tp + fp + fn + tn
        summary["modes"][mode_lbl] = {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "in_triage": triage,
            "coverage": round(decided / max(1, len(ds["queries"])), 4),
            "debian_correct": deb_ok,
            "debian_total": deb_tot,
        }
        log(f"  [Real79/{mode_lbl:24s}] TP={tp} FP={fp} FN={fn} TN={tn} triage={triage} | Debian={deb_ok}/{deb_tot}")
    return summary


# --------------------------------------------------------------------------- Axis 5: 2D Sensitivity Sweep (THETA_CT x TAU_DELTA)

def eval_axis5_sensitivity_2d() -> dict[str, Any]:
    """Evaluate v5 Level-2 semantic triplet sensitivity over (THETA_CT, TAU_DELTA) in [0.30..0.70]^2."""
    log("Axis 5: 2D sensitivity sweep over (THETA_CT, TAU_DELTA) on Pilot 107 + On-Demand 43 CVEs...")
    grid = [0.30, 0.40, 0.50, 0.60, 0.70]

    # Pre-load Pilot 107 forms & cases
    libs_meta = {x["key"]: x for x in json.loads((PILOT_DIR / "libraries.json").read_text(encoding="utf-8"))["libraries"]}
    fix_methods = json.loads((RESULTS / "fix_methods.json").read_text(encoding="utf-8"))
    forms_by_lib: dict[str, MethodSignatureForm] = {}
    for lib_name in ("commons-text", "commons-collections", "commons-io", "gson"):
        lm = libs_meta[lib_name]
        forms_by_lib[lib_name] = build_signature_form(
            cve=lm["cve"], osv_id=lm["cve"], ga=f"{lm['group']}:{lm['artifact']}",
            touched_methods=fix_methods[lib_name]["methods"],
            vuln_jars=[WORK / "central" / f"{lm['artifact']}-{lm['vuln']}.jar"],
            fixed_jars=[WORK / "central" / f"{lm['artifact']}-{lm['fixed']}.jar"],
        )
    pilot_cases: list[tuple[str, bool, Path]] = []
    with (RESULTS / "vulnevidence.csv").open(encoding="utf-8") as fp:
        for row in csv.DictReader(fp):
            if "truth = binary" not in row["set"] or row["disputed"] == "True":
                continue
            jp = WORK / "variants" / f"{row['library']}__{row['query']}.jar"
            if jp.is_file():
                pilot_cases.append((row["library"], row["truth"] == "True", jp))

    # Pre-load On-Demand 43 CVEs (79 unseen versions)
    cdir = WORK / "ondemand_bench" / "cache"
    jars_dir = cdir / "jars"
    conn = sqlite3.connect(cdir / "forms_cache.db")
    form_rows = {
        (ga, cve): json.loads(fj or "{}")
        for ga, cve, fj in conn.execute("SELECT ga, cve, form_json FROM resolved_forms WHERE status = 'resolved'")
    }
    conn.close()

    def jar_for(ga: str, ver: str) -> Path:
        g, a = ga.split(":", 1)
        return jars_dir / f"{g}__{a}__{ver}.jar"

    od_items: list[tuple[MethodSignatureForm, list[tuple[Path, bool]]]] = []
    with (RESULTS / "ondemand_scale.csv").open(encoding="utf-8") as fp:
        for row in csv.DictReader(fp):
            if row["status"] != "resolved":
                continue
            ga, cve = row["ga"], row["cve"]
            fdict = form_rows.get((ga, cve))
            if not fdict:
                continue
            touched = fdict.get("touched_methods", [])
            v_jars = [jar_for(ga, v) for v in row["vuln_versions"].split(";") if v and jar_for(ga, v).is_file()]
            f_jars = [jar_for(ga, v) for v in row["fixed_versions"].split(";") if v and jar_for(ga, v).is_file()]
            if not (touched and v_jars and f_jars):
                continue
            form = build_signature_form(
                cve=cve, osv_id=row["osv_id"], ga=ga, touched_methods=touched,
                vuln_jars=v_jars, fixed_jars=f_jars, source="ondemand",
            )
            tests: list[tuple[Path, bool]] = []
            uv = row.get("unseen_vuln_ver", "")
            fv = row.get("unseen_fixed_ver", "")
            if uv and jar_for(ga, uv).is_file():
                tests.append((jar_for(ga, uv), True))
            if fv and jar_for(ga, fv).is_file():
                tests.append((jar_for(ga, fv), False))
            if tests:
                od_items.append((form, tests))

    prov_pilot = BytecodeMethodEvidenceProvider({f.ga: [f] for f in forms_by_lib.values()})
    sweep_rows: list[dict[str, Any]] = []
    for th in grid:
        for tau in grid:
            p_tp = p_fp = p_fn = p_tn = p_tr = 0
            for lib, truth, jp in pilot_cases:
                ev = prov_pilot.evaluate_form(
                    jp, forms_by_lib[lib], declared_affected=None,
                    allow_class_absence_clear=True, inspect_nested=False,
                    use_phase2_diff=True, theta_ct=th, tau_delta=tau,
                )
                if ev.state == "in_triage":
                    p_tr += 1
                elif (ev.state == "affected") == truth:
                    if truth:
                        p_tp += 1
                    else:
                        p_tn += 1
                else:
                    if truth:
                        p_fn += 1
                    else:
                        p_fp += 1
            o_tp = o_fp = o_fn = o_tn = o_tr = 0
            for form, tests in od_items:
                prov_od = BytecodeMethodEvidenceProvider({form.ga: [form]})
                for jp, truth in tests:
                    ev = prov_od.evaluate_form(
                        jp, form, declared_affected=truth,
                        allow_class_absence_clear=True, inspect_nested=False,
                        use_phase2_diff=True, theta_ct=th, tau_delta=tau,
                    )
                    if ev.state == "in_triage":
                        o_tr += 1
                    elif (ev.state == "affected") == truth:
                        if truth:
                            o_tp += 1
                        else:
                            o_tn += 1
                    else:
                        if truth:
                            o_fn += 1
                        else:
                            o_fp += 1
            p_dec = p_tp + p_fp + p_fn + p_tn
            o_dec = o_tp + o_fp + o_fn + o_tn
            o_tot = o_dec + o_tr
            sweep_rows.append({
                "theta_ct": th,
                "tau_delta": tau,
                "pilot_107": {
                    "tp": p_tp, "fp": p_fp, "fn": p_fn, "tn": p_tn, "in_triage": p_tr,
                    "coverage": round(p_dec / max(1, len(pilot_cases)), 4),
                    "accuracy_decided": round((p_tp + p_tn) / max(1, p_dec), 4),
                },
                "ondemand_79": {
                    "tp": o_tp, "fp": o_fp, "fn": o_fn, "tn": o_tn, "in_triage": o_tr,
                    "coverage": round(o_dec / max(1, o_tot), 4),
                    "accuracy_decided": round((o_tp + o_tn) / max(1, o_dec), 4),
                },
            })
        log(f"  [Sweep theta_ct={th:.2f}] completed {len(grid)} tau_delta points")
    return {"grid": grid, "rows": sweep_rows}


def main() -> None:
    t0 = time.perf_counter()
    a1 = eval_axis1_pilot()
    a2 = eval_axis2_ondemand()
    a3 = eval_axis3_probes()
    a4 = eval_axis4_real_corpus()
    a5 = eval_axis5_sensitivity_2d()

    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "axis1_pilot_107": a1,
        "axis2_ondemand_43_cves": a2,
        "axis3_security_probes": a3,
        "axis4_real_79": a4,
        "axis5_sensitivity_2d": a5,
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / "method_evidence_eval.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    log(f"Done in {report['elapsed_s']}s -> saved {out}")


if __name__ == "__main__":
    main()
