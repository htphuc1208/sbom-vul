"""Principled Method-Level Bytecode Patch-Presence Evidence Engine (v5, source of VEX).

Unifies exact normalized bytecode verification (`PyNorm v5`) with lightweight intra-procedural
Bytecode Semantic Graph Triplets (`CFG + DFG`, inspired by VGraph EuroS&P 2020 and Jaralyzer
ICSE 2026) and Class-Context identity verification (Jaralyzer §III-C), governed by ONLY THREE
explicit parameters:
  - `THETA_CT  = 0.50` : Context triplet recall gate $r_{CT} = |T_q \\cap CT| / |CT|$
  - `TAU_DELTA = 0.50` : Symmetric abstention band $[-\\tau, +\\tau]$ on signed score $S \\in [-1, +1]$
  - `THETA_CC  = 0.30` : Class-Context Jaccard gate (Jaralyzer ICSE 2026 published default)

Unified signed patch-delta score (after subtracting shared context $T_q^\\Delta = T_q \\setminus CT$):
  $$S(T_q) = \\begin{cases}
      r_{PT} - r_{NT} & \\text{if } NT \\neq \\emptyset \\land PT \\neq \\emptyset \\\\
      2 r_{PT} - 1    & \\text{if } NT = \\emptyset \\land PT \\neq \\emptyset \\\\
      1 - 2 r_{NT}    & \\text{if } PT = \\emptyset \\land NT \\neq \\emptyset
    \\end{cases}$$
  - When $CT \\neq \\emptyset$ (modified method, identity verified by $r_{CT} \\ge \\theta_{CT}$):
    $S \\ge +\\tau \\Rightarrow \\text{fixed}$, $S \\le -\\tau \\Rightarrow \\text{vulnerable}$, else `abstain`.
  - When $CT = \\emptyset$ (pure fix-added method without pre-patch body):
    one-sided confirmation $S \\ge +\\tau \\Rightarrow \\text{fixed}$, else `abstain`.

Per-copy aggregation (no ad-hoc dataset-specific priority hacks):
  1. Direct method-body evidence (Level-1 Exact Hash > Level-2 Triplet on the same method)
     takes precedence over indirect missing-method absence evidence (`missing_hook`).
  2. Across multiple copies of a class inside one fat JAR, fail-safe semantics hold: any copy
     proven `vulnerable` yields `affected`; all proven `fixed` yields `resolved_with_pedigree`
     (if declared affected) or `not_affected`; conflicting or obfuscated cases yield `in_triage`.
  3. Ordinal `evidence_tier` (`EXACT_HASH`, `SEMANTIC_TRIPLET`, `MISSING_PROTOCOL_HOOK`,
     `CLASS_ABSENCE_VERIFIED`, `ABSTAIN`) replaces arbitrary heuristic confidence formulas.
"""

from __future__ import annotations

import collections
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .bytecode import (
    SER_HOOKS,
    ClassInfo,
    analyze_jar,
    extract_classes_by_simple_name,
    extract_method_triplets,
    parse_classfile,
)

# The ONLY three explicit decision parameters in PatchEvidence v5 (swept in sensitivity evaluation)
THETA_CT = 0.50
TAU_DELTA = 0.50
THETA_CC = 0.30  # Jaralyzer (ICSE 2026 §III-C) published Class-Context threshold


def extract_semantic_feature_counts(norm_tokens: tuple[bytes, ...] | list[bytes]) -> dict[str, int]:
    """Extract pure-Python intra-procedural CFG+DFG semantic graph triplets from PyNorm v5 tokens."""
    return extract_method_triplets(norm_tokens)


def _multiset_intersect(a: dict[str, int], b: dict[str, int]) -> dict[str, int]:
    return {k: min(a[k], b[k]) for k in a.keys() & b.keys()}


def _multiset_sub(a: dict[str, int], b: dict[str, int]) -> dict[str, int]:
    out: dict[str, int] = {}
    for k, va in a.items():
        diff = va - b.get(k, 0)
        if diff > 0:
            out[k] = diff
    return out


def _multiset_overlap_ratio(ref: dict[str, int], obs: dict[str, int]) -> float:
    tot = sum(ref.values())
    if tot <= 0:
        return 0.0
    hit = sum(min(v, obs.get(k, 0)) for k, v in ref.items())
    return hit / tot


def _aggregate_feature_multisets(multisets: list[dict[str, int]]) -> dict[str, int]:
    """Extract version-invariant core feature multiset (intersection across reference releases)."""
    if not multisets:
        return {}
    if len(multisets) == 1:
        return dict(multisets[0])
    common = dict(multisets[0])
    for ms in multisets[1:]:
        common = _multiset_intersect(common, ms)
    if common:
        return common
    merged: dict[str, int] = {}
    for ms in multisets:
        for k, v in ms.items():
            if v > merged.get(k, 0):
                merged[k] = v
    return merged


def score_diff_signature(
    obs_features: dict[str, int],
    diff_sig: dict[str, Any],
    *,
    theta_ct: float = THETA_CT,
    tau_delta: float = TAU_DELTA,
    # Backward-compatible aliases accepted if legacy callers pass old keyword names
    min_ctx: float | None = None,
    min_delta: float | None = None,
    min_margin: float | None = None,
) -> tuple[str, float, float, float]:
    """Evaluate Level-2 Semantic Graph Triplet signature `(CT, NT, PT)` with 2 parameters `(theta_ct, tau_delta)`.

    Returns `(verdict, r_ct, r_nt, r_pt)` where `verdict` is `'vulnerable' | 'fixed' | 'abstain'`.
    """
    eff_ct = theta_ct if min_ctx is None else min_ctx
    eff_tau = tau_delta if min_margin is None else min_margin
    if min_delta is not None and min_margin is None:
        eff_tau = max(0.0, 2.0 * min_delta - 1.0)

    ct: dict[str, int] = diff_sig.get("ct") or {}
    nt: dict[str, int] = diff_sig.get("nt") or {}
    pt: dict[str, int] = diff_sig.get("pt") or {}
    if not obs_features or (not nt and not pt):
        return ("abstain", 0.0, 0.0, 0.0)

    ct_total = sum(ct.values())
    r_ct = _multiset_overlap_ratio(ct, obs_features) if ct_total > 0 else 1.0
    if ct_total > 0 and r_ct < eff_ct:
        return ("abstain", r_ct, 0.0, 0.0)

    nt_total = sum(nt.values())
    pt_total = sum(pt.values())
    obs_delta = _multiset_sub(obs_features, ct) if ct_total > 0 else obs_features
    r_nt = _multiset_overlap_ratio(nt, obs_delta) if nt_total > 0 else 0.0
    r_pt = _multiset_overlap_ratio(pt, obs_delta) if pt_total > 0 else 0.0

    # Unified closed-form signed score S in [-1, +1]
    if nt_total > 0 and pt_total > 0:
        score = r_pt - r_nt
    elif pt_total > 0:
        score = 2.0 * r_pt - 1.0
    else:
        score = 1.0 - 2.0 * r_nt

    if score >= eff_tau:
        return ("fixed", r_ct, r_nt, r_pt)
    # Without pre-patch context (pure fix-added method), failing to match PT cannot prove vulnerable
    if ct_total > 0 and score <= -eff_tau:
        return ("vulnerable", r_ct, r_nt, r_pt)
    return ("abstain", r_ct, r_nt, r_pt)


def _class_constructs(ci: ClassInfo) -> set[str]:
    """Jaralyzer (§III-C) Class Context construct set: non-synthetic non-ctor methods + fields."""
    out: set[str] = set()
    for m in ci.methods.values():
        if m.has_code and not m.is_synthetic and m.name not in ("<init>", "<clinit>"):
            out.add(f"M:{m.name}#{m.desc}")
    for fn, fd in ci.fields:
        out.add(f"F:{fn}#{fd}")
    return out


def parse_methods(data: bytes) -> dict[tuple[str, str], str]:
    ci = parse_classfile(data, collect_calls=False)
    return ci.raw_method_map()


def jar_methods_multi(
    jar: Path,
    simple_names: set[str],
    *,
    inspect_nested: bool = True,
) -> dict[str, list[dict[tuple[str, str], str]]]:
    extracted = extract_classes_by_simple_name(jar, simple_names, inspect_nested=inspect_nested)
    return {sn: [ci.raw_method_map() for ci in cis] for sn, cis in extracted.items()}


@dataclass
class MethodSignatureForm:
    """Precomputed vulnerable-only vs fixed-only method fingerprints & graph triplets for one (GA, CVE)."""

    cve: str
    osv_id: str
    ga: str
    touched_methods: list[dict[str, str]]
    forms: dict[str, dict[str, list[str]]]
    fix_classes: list[str] = field(default_factory=list)
    class_forms: dict[str, list[Any]] = field(default_factory=lambda: {"vuln": [], "fixed": []})
    norm_forms: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    norm_class_forms: dict[str, list[int]] = field(default_factory=lambda: {"vuln": [], "fixed": []})
    known_class_methods: dict[str, list[str]] = field(default_factory=dict)
    known_class_sigs: dict[str, list[str]] = field(default_factory=dict)
    expected_method_counts: dict[str, int] = field(default_factory=dict)
    diff_forms: dict[str, dict[str, dict[str, int]]] = field(default_factory=dict)
    branch_tags: list[str] = field(default_factory=list)
    source: str = "curated"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "MethodSignatureForm":
        return cls(
            cve=data["cve"],
            osv_id=data.get("osv_id", data["cve"]),
            ga=data["ga"],
            touched_methods=data.get("touched_methods", []),
            forms=data.get("forms", {}),
            fix_classes=data.get("fix_classes", []),
            class_forms=data.get("class_forms", {"vuln": [], "fixed": []}),
            norm_forms=data.get("norm_forms", {}),
            norm_class_forms=data.get("norm_class_forms", {"vuln": [], "fixed": []}),
            known_class_methods=data.get("known_class_methods", {}),
            known_class_sigs=data.get("known_class_sigs", {}),
            expected_method_counts=data.get("expected_method_counts", {}),
            diff_forms=data.get("diff_forms", {}),
            branch_tags=data.get("branch_tags", []),
            source=data.get("source", "curated"),
        )


@dataclass
class VexEvidence:
    cve: str
    osv_id: str
    ga: str
    state: str  # affected | resolved_with_pedigree | not_affected | in_triage
    justification: str = ""
    confidence: float = 0.0
    evidence_tier: str = "ABSTAIN"  # EXACT_HASH | SEMANTIC_TRIPLET | MISSING_PROTOCOL_HOOK | CLASS_ABSENCE_VERIFIED | ABSTAIN
    vuln_votes: int = 0
    fixed_votes: int = 0
    weak_vuln_votes: int = 0
    present_methods: int = 0
    provider: str = "bytecode-method-v5"
    detail: str = ""
    matched_methods: list[str] = field(default_factory=list)
    reachability: str = ""
    call_chain: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class EvidenceProvider(Protocol):
    name: str

    def evaluate(
        self,
        jar_path: Path,
        ga: str,
        *,
        declared_affected: bool | None = None,
        class_hashes: set[int] | None = None,
    ) -> list[VexEvidence]: ...


def build_signature_form(
    cve: str,
    osv_id: str,
    ga: str,
    touched_methods: list[dict[str, str]],
    vuln_jars: list[Path],
    fixed_jars: list[Path],
    *,
    vuln_class_hashes: set[int] | None = None,
    fixed_class_hashes: set[int] | None = None,
    branch_tags: list[str] | None = None,
    source: str = "curated",
) -> MethodSignatureForm:
    """Build exact, PyNorm v5, Class-Context, and CFG+DFG Triplet signatures for `(GA, CVE)`."""
    simple_names = {m["class"].rsplit("/", 1)[-1] for m in touched_methods}
    wanted = {(m["class"].rsplit("/", 1)[-1], m["method"]) for m in touched_methods}

    vuln_raw: dict[str, set[str]] = collections.defaultdict(set)
    fixed_raw: dict[str, set[str]] = collections.defaultdict(set)
    vuln_norm: dict[str, set[str]] = collections.defaultdict(set)
    fixed_norm: dict[str, set[str]] = collections.defaultdict(set)
    vuln_feats: dict[str, list[dict[str, int]]] = collections.defaultdict(list)
    fixed_feats: dict[str, list[dict[str, int]]] = collections.defaultdict(list)
    v_norm_cls: set[int] = set()
    f_norm_cls: set[int] = set()
    known_methods_by_cls: dict[str, set[str]] = collections.defaultdict(set)
    known_constructs_by_cls: dict[str, set[str]] = collections.defaultdict(set)
    method_counts_by_cls: dict[str, list[int]] = collections.defaultdict(list)

    for _label, jars, raw_b, norm_b, feat_b, cls_b in (
        ("vuln", vuln_jars, vuln_raw, vuln_norm, vuln_feats, v_norm_cls),
        ("fixed", fixed_jars, fixed_raw, fixed_norm, fixed_feats, f_norm_cls),
    ):
        for jp in jars:
            if not jp.is_file():
                continue
            extracted = extract_classes_by_simple_name(jp, simple_names, inspect_nested=False, keep_graph=True)
            for sn, ci_list in extracted.items():
                for ci in ci_list:
                    cls_b.add(ci.norm_class_hash)
                    non_syn = [m for m in ci.methods.values() if m.has_code and not m.is_synthetic]
                    method_counts_by_cls[sn].append(len(non_syn))
                    for m in non_syn:
                        known_methods_by_cls[sn].add(m.norm_hash)
                    known_constructs_by_cls[sn].update(_class_constructs(ci))
                    for (mname, mdesc), minfo in ci.methods.items():
                        if not minfo.has_code:
                            continue
                        if (sn, mname) in wanted:
                            key = f"{sn}#{mname}#{mdesc}"
                            raw_b[key].add(minfo.raw_hash)
                            norm_b[key].add(minfo.norm_hash)
                            if minfo.triplets:
                                feat_b[key].append(minfo.triplets)

    forms: dict[str, dict[str, list[str]]] = {}
    for key in sorted(vuln_raw.keys() | fixed_raw.keys()):
        v_only = sorted(vuln_raw[key] - fixed_raw[key])
        f_only = sorted(fixed_raw[key] - vuln_raw[key])
        if v_only or f_only:
            forms[key] = {"vuln": v_only, "fixed": f_only}

    norm_forms: dict[str, dict[str, list[str]]] = {}
    for key in sorted(vuln_norm.keys() | fixed_norm.keys()):
        v_only = sorted(vuln_norm[key] - fixed_norm[key])
        f_only = sorted(fixed_norm[key] - vuln_norm[key])
        if v_only or f_only:
            norm_forms[key] = {"vuln": v_only, "fixed": f_only}

    # Level-2 Semantic Graph Triplet signatures `(CT, NT, PT)` only for methods whose normalized
    # bytecode actually differs between vulnerable and fixed releases.
    diff_forms: dict[str, dict[str, dict[str, int]]] = {}
    for key in sorted(vuln_feats.keys() | fixed_feats.keys()):
        if key not in norm_forms:
            continue
        if key in vuln_feats and key in fixed_feats:
            tv = _aggregate_feature_multisets(vuln_feats[key])
            tf = _aggregate_feature_multisets(fixed_feats[key])
            ct = _multiset_intersect(tv, tf)
            nt = _multiset_sub(tv, tf)
            pt = _multiset_sub(tf, tv)
            if nt or pt:
                diff_forms[key] = {"ct": ct, "nt": nt, "pt": pt}
        elif key in fixed_feats and key not in vuln_feats:
            tf = _aggregate_feature_multisets(fixed_feats[key])
            if tf:
                diff_forms[key] = {"ct": {}, "nt": {}, "pt": tf}

    c_vuln = sorted(vuln_class_hashes - (fixed_class_hashes or set())) if vuln_class_hashes else []
    c_fixed = sorted((fixed_class_hashes or set()) - (vuln_class_hashes or set())) if fixed_class_hashes else []
    nc_vuln = sorted(v_norm_cls - f_norm_cls)
    nc_fixed = sorted(f_norm_cls - v_norm_cls)

    return MethodSignatureForm(
        cve=cve,
        osv_id=osv_id,
        ga=ga,
        touched_methods=touched_methods,
        forms=forms,
        fix_classes=sorted(simple_names),
        class_forms={"vuln": c_vuln, "fixed": c_fixed},
        norm_forms=norm_forms,
        norm_class_forms={"vuln": nc_vuln, "fixed": nc_fixed},
        known_class_methods={sn: sorted(hs) for sn, hs in known_methods_by_cls.items()},
        known_class_sigs={sn: sorted(ss) for sn, ss in known_constructs_by_cls.items()},
        expected_method_counts={sn: min(cnts) for sn, cnts in method_counts_by_cls.items() if cnts},
        diff_forms=diff_forms,
        branch_tags=list(branch_tags or []),
        source=source,
    )


class BytecodeMethodEvidenceProvider:
    """Principled pure-Python method-level patch-presence evidence provider (v5)."""

    name = "bytecode-method-v5"

    def __init__(
        self,
        forms_by_ga: dict[str, list[MethodSignatureForm]],
        *,
        theta_ct: float = THETA_CT,
        tau_delta: float = TAU_DELTA,
        theta_cc: float = THETA_CC,
    ):
        self.forms_by_ga = forms_by_ga
        self.theta_ct = theta_ct
        self.tau_delta = tau_delta
        self.theta_cc = theta_cc

    @classmethod
    def from_json(cls, path: Path) -> "BytecodeMethodEvidenceProvider":
        raw = json.loads(path.read_text(encoding="utf-8"))
        by_ga: dict[str, list[MethodSignatureForm]] = collections.defaultdict(list)
        for item in raw.get("forms", []):
            form = MethodSignatureForm.from_dict(item)
            by_ga[form.ga].append(form)
        return cls(dict(by_ga))

    def _class_context_verified(self, sn: str, ci: ClassInfo, form: MethodSignatureForm) -> bool:
        """Jaralyzer (§III-C) Class-Context Jaccard gate: `|Sigma_obs & Sigma_ref| / |Sigma_obs | Sigma_ref| >= theta_cc`."""
        ref_sigs = set(form.known_class_sigs.get(sn, ()))
        if ref_sigs:
            # Handle both v5 (`M:name#desc` / `F:name#desc`) and legacy v4 (`name#desc`) schemas cleanly
            is_v5_schema = any(s.startswith(("M:", "F:")) for s in ref_sigs)
            obs_sigs = (
                _class_constructs(ci)
                if is_v5_schema
                else {
                    f"{m.name}#{m.desc}"
                    for m in ci.methods.values()
                    if m.has_code and not m.is_synthetic and m.name not in ("<init>", "<clinit>")
                }
            )
            union = obs_sigs | ref_sigs
            if union and (len(obs_sigs & ref_sigs) / len(union)) >= self.theta_cc:
                return True
            # Secondary check: normalized body hash overlap for shrunk classes (ProGuard shrink)
            ref_hashes = set(form.known_class_methods.get(sn, ()))
            if ref_hashes:
                obs_hashes = {m.norm_hash for m in ci.methods.values() if m.has_code and not m.is_synthetic}
                if obs_hashes and (len(obs_hashes & ref_hashes) / len(obs_hashes)) >= self.theta_cc:
                    return True
            return False
        ref_hashes = set(form.known_class_methods.get(sn, ()))
        if ref_hashes:
            obs_hashes = {m.norm_hash for m in ci.methods.values() if m.has_code and not m.is_synthetic}
            return bool(obs_hashes) and (len(obs_hashes & ref_hashes) / len(obs_hashes)) >= self.theta_cc
        return True  # No reference class context supplied (legacy synthetic form)

    def _score_single_class(
        self,
        sn: str,
        ci: ClassInfo,
        form: MethodSignatureForm,
        kind_map: dict[tuple[str, str], str],
        *,
        use_phase2_diff: bool = True,
        theta_ct: float | None = None,
        tau_delta: float | None = None,
    ) -> tuple[int, int, int, int, int, int, list[float], list[str]]:
        """Score one specific ClassInfo copy independently.

        Returns `(exact_v, exact_f, triplet_v, triplet_f, missing_hook_v, present_methods, triplet_margins, details)`.
        """
        eff_ct = self.theta_ct if theta_ct is None else theta_ct
        eff_tau = self.tau_delta if tau_delta is None else tau_delta

        exact_v = 0
        exact_f = 0
        triplet_v = 0
        triplet_f = 0
        missing_hook_v = 0
        present_methods = 0
        triplet_margins: list[float] = []
        details: list[str] = []
        seen_names: set[str] = set()

        for (mname, mdesc), minfo in ci.methods.items():
            seen_names.add(mname)
            if not minfo.has_code:
                continue
            key = f"{sn}#{mname}#{mdesc}"
            raw_sig = form.forms.get(key)
            norm_sig = form.norm_forms.get(key)
            diff_sig = form.diff_forms.get(key) if use_phase2_diff else None
            if not raw_sig and not norm_sig and not diff_sig:
                continue
            present_methods += 1
            matched = False
            if raw_sig:
                if minfo.raw_hash in raw_sig["vuln"]:
                    exact_v += 1
                    details.append(f"{ci.internal_name}.{mname}:vulnerable(raw)")
                    matched = True
                elif minfo.raw_hash in raw_sig["fixed"]:
                    exact_f += 1
                    details.append(f"{ci.internal_name}.{mname}:fixed(raw)")
                    matched = True
            if not matched and norm_sig:
                if minfo.norm_hash in norm_sig["vuln"]:
                    exact_v += 1
                    details.append(f"{ci.internal_name}.{mname}:vulnerable(norm)")
                    matched = True
                elif minfo.norm_hash in norm_sig["fixed"]:
                    exact_f += 1
                    details.append(f"{ci.internal_name}.{mname}:fixed(norm)")
                    matched = True
            if not matched and diff_sig:
                obs_feats = minfo.triplets or (extract_method_triplets(minfo.norm_tokens) if minfo.norm_tokens else {})
                if obs_feats:
                    verdict, r_ct, r_nt, r_pt = score_diff_signature(
                        obs_feats, diff_sig, theta_ct=eff_ct, tau_delta=eff_tau
                    )
                    if verdict == "vulnerable":
                        triplet_v += 1
                        triplet_margins.append(abs(r_pt - r_nt) if (diff_sig.get("nt") and diff_sig.get("pt")) else abs(1.0 - 2.0 * r_nt if diff_sig.get("nt") else 2.0 * r_pt - 1.0))
                        details.append(f"{ci.internal_name}.{mname}:vulnerable(triplet:ct={r_ct:.2f},nt={r_nt:.2f},pt={r_pt:.2f})")
                    elif verdict == "fixed":
                        triplet_f += 1
                        triplet_margins.append(abs(r_pt - r_nt) if (diff_sig.get("nt") and diff_sig.get("pt")) else abs(2.0 * r_pt - 1.0 if diff_sig.get("pt") else 1.0 - 2.0 * r_nt))
                        details.append(f"{ci.internal_name}.{mname}:fixed(triplet:ct={r_ct:.2f},nt={r_nt:.2f},pt={r_pt:.2f})")

        # Unified Class-Context Guard (Jaralyzer §III-C, theta_cc = 0.30) for missing JVM serialization hooks
        class_ok = self._class_context_verified(sn, ci, form)
        for (c_sn, mname), kind in kind_map.items():
            if c_sn != sn or kind != "added" or mname in seen_names:
                continue
            has_fixed_sig = any(
                k.startswith(f"{sn}#{mname}#") and v["fixed"]
                for k, v in (form.forms.items() if form.forms else form.norm_forms.items())
            )
            if not has_fixed_sig:
                continue
            if mname in SER_HOOKS and ci.is_serializable and class_ok:
                missing_hook_v += 1
                details.append(f"{ci.internal_name}.{mname}:missing_serializable_hook")

        return exact_v, exact_f, triplet_v, triplet_f, missing_hook_v, present_methods, triplet_margins, details

    def evaluate_form(
        self,
        jar_path: Path,
        form: MethodSignatureForm,
        *,
        declared_affected: bool | None = None,
        class_hashes: set[int] | None = None,
        norm_class_hashes: set[int] | None = None,
        allow_class_absence_clear: bool = False,
        jar_obfuscated: bool | None = None,
        inspect_nested: bool = True,
        use_phase2_diff: bool = True,
        theta_ct: float | None = None,
        tau_delta: float | None = None,
    ) -> VexEvidence:
        simple_names = set(form.fix_classes) or {m["class"].rsplit("/", 1)[-1] for m in form.touched_methods}
        need_graph = bool(use_phase2_diff and form.diff_forms)
        extracted = extract_classes_by_simple_name(
            jar_path, simple_names, inspect_nested=inspect_nested, keep_graph=need_graph
        )
        kind_map = {(m["class"].rsplit("/", 1)[-1], m["method"]): m.get("kind", "changed") for m in form.touched_methods}

        # Clean, symmetric per-copy aggregation:
        #   - Direct method-body evidence (`exact` + `triplet`) outranks indirect absence (`missing_hook`)
        #   - Any vulnerable copy makes the JAR `affected` (multi-copy fail-safe invariant)
        tot_ev = tot_ef = tot_tv = tot_tf = tot_hv = tot_pm = 0
        vuln_exact_copies = 0
        vuln_triplet_copies = 0
        vuln_hook_copies = 0
        fixed_exact_copies = 0
        fixed_triplet_copies = 0
        ambiguous_copies = 0
        all_margins: list[float] = []
        matched_details: list[str] = []
        observed_norm_cls_hashes: set[int] = set()

        for sn in sorted(simple_names):
            for ci in extracted.get(sn, []):
                observed_norm_cls_hashes.add(ci.norm_class_hash)
                ev, ef, tv, tf, hv, pm, margins, det = self._score_single_class(
                    sn,
                    ci,
                    form,
                    kind_map,
                    use_phase2_diff=use_phase2_diff,
                    theta_ct=theta_ct,
                    tau_delta=tau_delta,
                )
                tot_ev += ev
                tot_ef += ef
                tot_tv += tv
                tot_tf += tf
                tot_hv += hv
                tot_pm += pm
                all_margins.extend(margins)
                matched_details.extend(det)

                # Epistemic evidence hierarchy per class copy:
                #   1) Deterministic exact bytecode match (`EXACT_HASH`)
                #   2) Deterministic structural absence of a verified Serializable hook (`MISSING_PROTOCOL_HOOK`)
                #   3) Approximate semantic graph triplet match (`SEMANTIC_TRIPLET`)
                if ev > 0 and ef == 0:
                    vuln_exact_copies += 1
                elif ef > 0 and ev == 0:
                    fixed_exact_copies += 1
                elif ev > 0 and ef > 0:
                    ambiguous_copies += 1
                elif hv > 0:
                    vuln_hook_copies += 1
                elif tv > 0 and tf == 0:
                    vuln_triplet_copies += 1
                elif tf > 0 and tv == 0:
                    fixed_triplet_copies += 1
                elif pm > 0:
                    ambiguous_copies += 1

        avg_margin = (sum(all_margins) / len(all_margins)) if all_margins else 0.5
        triplet_conf = round(0.50 + 0.40 * min(1.0, max(0.0, avg_margin)), 4)

        # 1. Fail-safe: any proven vulnerable copy wins (deterministic exact > deterministic missing hook > triplet)
        if vuln_exact_copies > 0:
            return VexEvidence(
                cve=form.cve,
                osv_id=form.osv_id,
                ga=form.ga,
                state="affected",
                confidence=1.0,
                evidence_tier="EXACT_HASH",
                vuln_votes=tot_ev + tot_tv,
                fixed_votes=tot_ef + tot_tf,
                weak_vuln_votes=tot_hv,
                present_methods=tot_pm,
                provider=self.name,
                detail=f"exact normalized method match ({tot_ev} vulnerable, {tot_ef} fixed)",
                matched_methods=matched_details,
            )

        if vuln_hook_copies > 0 and fixed_exact_copies == 0:
            return VexEvidence(
                cve=form.cve,
                osv_id=form.osv_id,
                ga=form.ga,
                state="affected",
                confidence=0.92,
                evidence_tier="MISSING_PROTOCOL_HOOK",
                vuln_votes=tot_ev + tot_tv,
                fixed_votes=tot_ef + tot_tf,
                weak_vuln_votes=tot_hv,
                present_methods=tot_pm,
                provider=self.name,
                detail=f"missing guarded Serializable hook(s) in verified class ({tot_hv})",
                matched_methods=matched_details,
            )

        if vuln_triplet_copies > 0:
            return VexEvidence(
                cve=form.cve,
                osv_id=form.osv_id,
                ga=form.ga,
                state="affected",
                confidence=triplet_conf,
                evidence_tier="SEMANTIC_TRIPLET",
                vuln_votes=tot_ev + tot_tv,
                fixed_votes=tot_ef + tot_tf,
                weak_vuln_votes=tot_hv,
                present_methods=tot_pm,
                provider=self.name,
                detail=f"semantic graph triplet match ({tot_tv} vulnerable, {tot_tf} fixed)",
                matched_methods=matched_details,
            )

        # 2. Clean fixed match across present copies (no vulnerable or ambiguous copies)
        if (fixed_exact_copies > 0 or fixed_triplet_copies > 0) and ambiguous_copies == 0:
            is_exact = fixed_exact_copies > 0
            tier = "EXACT_HASH" if is_exact else "SEMANTIC_TRIPLET"
            conf = 1.0 if is_exact else triplet_conf
            state = "resolved_with_pedigree" if declared_affected else "not_affected"
            just = "" if state == "resolved_with_pedigree" else "vulnerable_code_not_present"
            kind_lbl = "exact normalized method match" if is_exact else "semantic graph triplet match"
            return VexEvidence(
                cve=form.cve,
                osv_id=form.osv_id,
                ga=form.ga,
                state=state,
                justification=just,
                confidence=conf,
                evidence_tier=tier,
                vuln_votes=0,
                fixed_votes=tot_ef + tot_tf,
                weak_vuln_votes=tot_hv,
                present_methods=tot_pm,
                provider=self.name,
                detail=f"{kind_lbl} (0 vulnerable, {tot_ef + tot_tf} fixed)"
                + (" — backport detected" if state == "resolved_with_pedigree" else ""),
                matched_methods=matched_details,
            )

        # 3. Class-level normalized/raw fallback (exact class identity)
        eff_norm_cls = (norm_class_hashes or set()) | observed_norm_cls_hashes
        if eff_norm_cls and (form.norm_class_forms.get("vuln") or form.norm_class_forms.get("fixed")):
            cv = len(eff_norm_cls & set(form.norm_class_forms.get("vuln", [])))
            cf = len(eff_norm_cls & set(form.norm_class_forms.get("fixed", [])))
            if cv > 0 and cf == 0:
                return VexEvidence(
                    cve=form.cve, osv_id=form.osv_id, ga=form.ga, state="affected",
                    confidence=0.95, evidence_tier="EXACT_HASH", vuln_votes=cv, fixed_votes=0,
                    provider=self.name, detail=f"normalized class fallback ({cv} vulnerable, 0 fixed)",
                )
            if cf > 0 and cv == 0:
                state = "resolved_with_pedigree" if declared_affected else "not_affected"
                return VexEvidence(
                    cve=form.cve, osv_id=form.osv_id, ga=form.ga, state=state,
                    confidence=0.95, evidence_tier="EXACT_HASH", vuln_votes=0, fixed_votes=cf,
                    provider=self.name, detail=f"normalized class fallback (0 vulnerable, {cf} fixed)",
                )

        if class_hashes and (form.class_forms.get("vuln") or form.class_forms.get("fixed")):
            cv = len(class_hashes & set(form.class_forms.get("vuln", [])))
            cf = len(class_hashes & set(form.class_forms.get("fixed", [])))
            if cv > 0 and cf == 0:
                return VexEvidence(
                    cve=form.cve, osv_id=form.osv_id, ga=form.ga, state="affected",
                    confidence=0.95, evidence_tier="EXACT_HASH", vuln_votes=cv, fixed_votes=0,
                    provider=self.name, detail=f"class-level fallback ({cv} vulnerable, 0 fixed)",
                )
            if cf > 0 and cv == 0:
                state = "resolved_with_pedigree" if declared_affected else "not_affected"
                return VexEvidence(
                    cve=form.cve, osv_id=form.osv_id, ga=form.ga, state=state,
                    confidence=0.95, evidence_tier="EXACT_HASH", vuln_votes=0, fixed_votes=cf,
                    provider=self.name, detail=f"class-level fallback (0 vulnerable, {cf} fixed)",
                )

        # 4. Fix classes completely absent from JAR (statistically obfuscation-guarded!)
        if not extracted:
            if allow_class_absence_clear:
                is_obf = jar_obfuscated
                if is_obf is None:
                    try:
                        is_obf = analyze_jar(jar_path, inspect_nested=inspect_nested).obfuscated
                    except Exception:
                        is_obf = True
                if is_obf:
                    return VexEvidence(
                        cve=form.cve,
                        osv_id=form.osv_id,
                        ga=form.ga,
                        state="in_triage",
                        confidence=0.0,
                        evidence_tier="ABSTAIN",
                        provider=self.name,
                        detail="fix class(es) absent, but JAR triggers statistical obfuscation test; refusing code_not_present",
                    )
                return VexEvidence(
                    cve=form.cve,
                    osv_id=form.osv_id,
                    ga=form.ga,
                    state="not_affected",
                    justification="code_not_present",
                    confidence=0.70,
                    evidence_tier="CLASS_ABSENCE_VERIFIED",
                    provider=self.name,
                    detail=f"fix class(es) absent from verified non-obfuscated JAR: {', '.join(sorted(simple_names))}",
                )
            return VexEvidence(
                cve=form.cve,
                osv_id=form.osv_id,
                ga=form.ga,
                state="in_triage",
                confidence=0.0,
                evidence_tier="ABSTAIN",
                provider=self.name,
                detail="fix class(es) absent; conservative abstention",
            )

        # 5. Present but modified/conflicting -> honest abstention
        return VexEvidence(
            cve=form.cve,
            osv_id=form.osv_id,
            ga=form.ga,
            state="in_triage",
            confidence=0.0,
            evidence_tier="ABSTAIN",
            vuln_votes=tot_ev + tot_tv,
            fixed_votes=tot_ef + tot_tf,
            weak_vuln_votes=tot_hv,
            present_methods=tot_pm,
            provider=self.name,
            detail=f"ambiguous/modified method bytecode (ev={tot_ev}, ef={tot_ef}, tv={tot_tv}, tf={tot_tf}, hv={tot_hv}, present={tot_pm}, ambig={ambiguous_copies})",
            matched_methods=matched_details,
        )

    def evaluate(
        self,
        jar_path: Path,
        ga: str,
        *,
        declared_affected: bool | None = None,
        class_hashes: set[int] | None = None,
        norm_class_hashes: set[int] | None = None,
        allow_class_absence_clear: bool = False,
        jar_obfuscated: bool | None = None,
        inspect_nested: bool = True,
    ) -> list[VexEvidence]:
        forms = self.forms_by_ga.get(ga, [])
        return [
            self.evaluate_form(
                jar_path,
                form,
                declared_affected=declared_affected,
                class_hashes=class_hashes,
                norm_class_hashes=norm_class_hashes,
                allow_class_absence_clear=allow_class_absence_clear,
                jar_obfuscated=jar_obfuscated,
                inspect_nested=inspect_nested,
            )
            for form in forms
        ]
