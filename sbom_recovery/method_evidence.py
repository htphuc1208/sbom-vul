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
import re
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


def version_branch(v: str) -> str:
    """Return canonical `(major.minor)` release branch key for multi-branch Maven resolution."""
    nums = re.findall(r"[0-9]+", v)
    if len(nums) >= 2:
        return f"{nums[0]}.{nums[1]}"
    if len(nums) == 1:
        return nums[0]
    return v


def version_key(v: str) -> tuple:
    """Sort key that compares the numeric parts of a version as numbers."""
    return tuple((0, int(p)) if p.isdigit() else (1, p.lower()) for p in re.split(r"([0-9]+)", v) if p)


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
    # Vulnerable reference version -> fix classes it contains. Needed to read a missing class as evidence.
    vuln_ref_classes: dict[str, list[str]] = field(default_factory=dict)
    # Class hashes found in both a vulnerable and a fixed reference: such a class says nothing either way.
    shared_class_hashes: list[int] = field(default_factory=list)
    # For each fixed reference: class -> its copies, each as {method: hash} of the methods the fix commits touch.
    # References that look like a vulnerable one in these methods are left out.
    fixed_ref_methods: list[dict[str, list[dict[str, str]]]] = field(default_factory=list)
    # Fix commits that are known but could not be read. The signature may then miss part of the fix.
    unread_fix_commits: list[str] = field(default_factory=list)
    # With several fix commits: the methods ("Class#method") each of them touches.
    fix_commit_methods: list[list[str]] = field(default_factory=list)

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
            vuln_ref_classes=data.get("vuln_ref_classes", {}),
            shared_class_hashes=data.get("shared_class_hashes", []),
            fixed_ref_methods=data.get("fixed_ref_methods", []),
            unread_fix_commits=data.get("unread_fix_commits", []),
            fix_commit_methods=data.get("fix_commit_methods", []),
        )


def _touched_hashes(extracted: dict[str, list[ClassInfo]], touched_methods: list[dict[str, str]]) -> dict[str, list[dict[str, str]]]:
    """Class -> its distinct copies in a JAR, each as {method: normalized hash} of the touched methods."""
    names: dict[str, set[str]] = collections.defaultdict(set)
    for m in touched_methods:
        names[m["class"].rsplit("/", 1)[-1]].add(m["method"])
    out: dict[str, list[dict[str, str]]] = {}
    for sn, copies in extracted.items():
        found = {
            tuple(sorted((f"{mname}#{mdesc}", info.norm_hash) for (mname, mdesc), info in ci.methods.items()
                         if info.has_code and mname in names[sn]))
            for ci in copies
        }
        if found:
            out[sn] = [dict(copy) for copy in sorted(found)]
    return out


def _complete_fix_commits(form: MethodSignatureForm, trace: list[dict[str, Any]], absent_classes: list[str]) -> int:
    """How many fix commits the JAR has in full: each of their signature methods is there in its fixed state."""
    results: dict[str, set[str]] = collections.defaultdict(set)
    for rec in trace:
        if rec["kind"] in ("method", "signature_method_absent"):
            results[rec["signature_key"].rpartition("#")[0]].add(rec["result"])
    complete = 0
    for methods in form.fix_commit_methods:
        found = [results[m] for m in methods if m in results]
        if found and all(r == {"fixed"} for r in found) and not {m.split("#", 1)[0] for m in methods} & set(absent_classes):
            complete += 1
    return complete


def _signature_classes(form: MethodSignatureForm) -> set[str]:
    """Simple names of the classes the fix changed."""
    return set(form.fix_classes) or {m["class"].rsplit("/", 1)[-1] for m in form.touched_methods}


def absence_is_evidence(
    form: MethodSignatureForm,
    installed_versions: list[str] | None = None,
    installed_ref_classes: dict[str, list[str]] | None = None,
) -> bool:
    """Whether missing fix classes prove that the vulnerable code was removed from the JAR.

    They do only if the official release of the installed version contains those classes. Otherwise that
    release may hold the same bug in differently named classes, or a later release (even the fix itself)
    may have introduced the class. This is known when that release is a reference, when it was read
    separately (`installed_ref_classes`: installed version -> fix classes in its official JAR), or when
    both an older and a newer reference of the same branch contain the classes. Every version the JAR may
    be must qualify; with no known version, every vulnerable reference must. Classes to which the fix
    only added methods may be missing.
    """
    names = _signature_classes(form)
    changed = {m["class"].rsplit("/", 1)[-1] for m in form.touched_methods if m.get("kind", "changed") != "added"}
    only_added = {m["class"].rsplit("/", 1)[-1] for m in form.touched_methods} - changed

    def proves(present: list[str]) -> bool:
        found = names & set(present)
        return bool(found) and names - found <= only_added

    refs = form.vuln_ref_classes
    versions = {v for v in installed_versions or [] if v}
    if not versions:
        return bool(refs) and all(map(proves, refs.values()))
    known = {**refs, **(installed_ref_classes or {})}

    def qualifies(version: str) -> bool:
        if version in known:
            return proves(known[version])
        key = version_key(version)
        branch = sorted((v for v in known if version_branch(v) == version_branch(version)), key=version_key)
        older = [v for v in branch if version_key(v) < key]
        newer = [v for v in branch if version_key(v) > key]
        return bool(older and newer) and proves(known[older[-1]]) and proves(known[newer[0]])

    return all(map(qualifies, versions))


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
    # Evidence trace (read-only record of what the verdict logic observed; never used to decide):
    #   - `rule`: which aggregation branch of `evaluate_form` produced this verdict
    #   - `method_trace`: one record per signature method / class copy that was inspected
    rule: str = ""
    method_trace: list[dict[str, Any]] = field(default_factory=list)
    # Which file and which component versions the verdict is about. A verdict never speaks for another file.
    artifact: str = ""
    component_versions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# States that tell a scanner to drop an alert.
CLEARED_STATES = frozenset({"not_affected", "resolved_with_pedigree", "resolved"})


# Aggregation branches of `evaluate_form`, keyed by the unique `detail` prefix each branch writes.
VERDICT_RULES: tuple[tuple[str, str], ...] = (
    ("exact normalized method match (0 vulnerable", "R2_CLEAN_FIXED_EXACT"),
    ("identical to an official fixed release", "R2_SAME_AS_FIXED_RELEASE"),
    ("semantic graph triplet match (0 vulnerable", "R2_CLEAN_FIXED_TRIPLET"),
    ("exact normalized method match", "R1_ANY_COPY_VULNERABLE_EXACT"),
    ("missing guarded Serializable hook", "R1_MISSING_PROTOCOL_HOOK"),
    ("semantic graph triplet match", "R1_ANY_COPY_VULNERABLE_TRIPLET"),
    ("normalized class fallback", "R3_NORMALIZED_CLASS_FALLBACK"),
    ("class-level fallback", "R3_RAW_CLASS_FALLBACK"),
    ("fix class(es) absent, but JAR triggers statistical obfuscation", "R4_ABSENT_BUT_OBFUSCATED_ABSTAIN"),
    ("fix class(es) absent from verified non-obfuscated JAR", "R4_CLASS_ABSENCE_VERIFIED"),
    ("fix class(es) absent, but no vulnerable release", "R4_ABSENT_UNPROVEN_ABSTAIN"),
    ("fix class(es) absent, but the installed version is not confirmed", "R4_ABSENT_VERSION_UNCONFIRMED_ABSTAIN"),
    ("fix class(es) absent; conservative abstention", "R4_ABSENT_ABSTAIN"),
    ("not cleared because part of the JAR could not be read", "R5_UNREAD_ABSTAIN"),
    ("not cleared because part of the fix could not be read", "R5_FIX_UNREAD_ABSTAIN"),
    ("some fix commits are complete but others are not", "R5_PARTLY_FIXED_ABSTAIN"),
    ("ambiguous/modified method bytecode", "R5_AMBIGUOUS_ABSTAIN"),
    ("earlier fix found, but the advisory lists", "R6_REOPENED_ABSTAIN"),
    ("only similar code, and the likely version", "R6_VERSION_UNSUPPORTED_ABSTAIN"),
)


_ANONYMOUS_RE = re.compile(r"\$\d+(?=[$#])")


def verdict_rule(detail: str) -> str:
    for prefix, rule in VERDICT_RULES:
        if detail.startswith(prefix):
            return rule
    return ""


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
    vuln_versions: list[str] | None = None,
) -> MethodSignatureForm:
    """Build exact, PyNorm v5, Class-Context, and CFG+DFG Triplet signatures for `(GA, CVE)`.

    `vuln_versions` names the release of each entry in `vuln_jars` (file stems are used if omitted).
    """
    if vuln_versions is not None and len(vuln_versions) != len(vuln_jars):
        raise ValueError("vuln_versions must match vuln_jars one to one")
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

    vuln_ref_classes: dict[str, list[str]] = {}
    ref_methods: dict[str, list[dict[str, list[dict[str, str]]]]] = {"vuln": [], "fixed": []}

    for label, jars, raw_b, norm_b, feat_b, cls_b in (
        ("vuln", vuln_jars, vuln_raw, vuln_norm, vuln_feats, v_norm_cls),
        ("fixed", fixed_jars, fixed_raw, fixed_norm, fixed_feats, f_norm_cls),
    ):
        for i, jp in enumerate(jars):
            if not jp.is_file():
                continue
            extracted = extract_classes_by_simple_name(jp, simple_names, inspect_nested=False, keep_graph=True)
            if label == "vuln":
                vuln_ref_classes[vuln_versions[i] if vuln_versions else jp.stem] = sorted(sn for sn, cis in extracted.items() if cis)
            methods = _touched_hashes(extracted, touched_methods)
            if methods and methods not in ref_methods[label]:
                ref_methods[label].append(methods)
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

    # `Outer$1` may be `Outer$2` in the next release because a class was added before it. Code found on the other
    # side under any number of the same outer class is therefore no difference.
    for vuln_side, fixed_side in ((vuln_raw, fixed_raw), (vuln_norm, fixed_norm)):
        by_place: dict[str, tuple[set[str], set[str]]] = collections.defaultdict(lambda: (set(), set()))
        for i, side in enumerate((vuln_side, fixed_side)):
            for key, hashes in side.items():
                by_place[_ANONYMOUS_RE.sub("$*", key)][i].update(hashes)
        for i, side in enumerate((vuln_side, fixed_side)):
            for key in [k for k in side if _ANONYMOUS_RE.search(k)]:
                side[key] = side[key] - by_place[_ANONYMOUS_RE.sub("$*", key)][1 - i]
                if not side[key]:
                    del side[key]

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
        if key not in norm_forms or _ANONYMOUS_RE.search(key):  # anonymous classes only by exact match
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
        vuln_ref_classes=vuln_ref_classes,
        shared_class_hashes=sorted(v_norm_cls & f_norm_cls),
        fixed_ref_methods=[ref for ref in ref_methods["fixed"] if ref not in ref_methods["vuln"]],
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
        trace: list[dict[str, Any]] | None = None,
    ) -> tuple[int, int, int, int, int, int, list[float], list[str], list[str]]:
        """Score one specific ClassInfo copy independently.

        Returns `(exact_v, exact_f, triplet_v, triplet_f, missing_hook_v, present_methods, triplet_margins, details,
        unsettled)`. `unsettled` names the methods of the signature that keep this copy from being shown to be fixed:
        present but like neither side, or kept by the fix but not found here.
        When `trace` is given, appends one observation record per inspected signature method (no effect on scoring).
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
        unsettled: list[str] = []
        seen_names: set[str] = set()
        seen_keys: set[str] = set()
        fixed_names: set[str] = set()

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
            seen_keys.add(key)
            before = (exact_v + triplet_v, exact_f + triplet_f)
            matched = False
            rec: dict[str, Any] | None = None
            if trace is not None:
                rec = {
                    "kind": "method",
                    "copy": ci.internal_name,
                    "origin": ci.origin,
                    "method": mname,
                    "descriptor": mdesc,
                    "raw_descriptor": minfo.raw_desc,
                    "signature_key": key,
                    "observed": {"raw": minfo.raw_hash, "norm": minfo.norm_hash},
                    "reference": {"raw": raw_sig or None, "norm": norm_sig or None, "has_triplet_signature": bool(diff_sig)},
                    "level": "",
                    "result": "no_match",
                }
                trace.append(rec)
            if raw_sig:
                if minfo.raw_hash in raw_sig["vuln"]:
                    exact_v += 1
                    details.append(f"{ci.internal_name}.{mname}:vulnerable(raw)")
                    matched = True
                    if rec is not None:
                        rec.update(level="raw", result="vulnerable")
                elif minfo.raw_hash in raw_sig["fixed"]:
                    exact_f += 1
                    details.append(f"{ci.internal_name}.{mname}:fixed(raw)")
                    matched = True
                    if rec is not None:
                        rec.update(level="raw", result="fixed")
            if not matched and norm_sig:
                if minfo.norm_hash in norm_sig["vuln"]:
                    exact_v += 1
                    details.append(f"{ci.internal_name}.{mname}:vulnerable(norm)")
                    matched = True
                    if rec is not None:
                        rec.update(level="norm", result="vulnerable")
                elif minfo.norm_hash in norm_sig["fixed"]:
                    exact_f += 1
                    details.append(f"{ci.internal_name}.{mname}:fixed(norm)")
                    matched = True
                    if rec is not None:
                        rec.update(level="norm", result="fixed")
            if not matched and diff_sig:
                obs_feats = minfo.triplets or (extract_method_triplets(minfo.norm_tokens) if minfo.norm_tokens else {})
                if rec is not None and not obs_feats:
                    rec.update(level="triplet", result="no_observed_triplets")
                if obs_feats:
                    verdict, r_ct, r_nt, r_pt = score_diff_signature(
                        obs_feats, diff_sig, theta_ct=eff_ct, tau_delta=eff_tau
                    )
                    if rec is not None:
                        rec.update(
                            level="triplet",
                            result=verdict,
                            triplet={"r_ct": round(r_ct, 4), "r_nt": round(r_nt, 4), "r_pt": round(r_pt, 4),
                                     "theta_ct": eff_ct, "tau_delta": eff_tau},
                        )
                    if verdict == "vulnerable":
                        triplet_v += 1
                        triplet_margins.append(abs(r_pt - r_nt) if (diff_sig.get("nt") and diff_sig.get("pt")) else abs(1.0 - 2.0 * r_nt if diff_sig.get("nt") else 2.0 * r_pt - 1.0))
                        details.append(f"{ci.internal_name}.{mname}:vulnerable(triplet:ct={r_ct:.2f},nt={r_nt:.2f},pt={r_pt:.2f})")
                    elif verdict == "fixed":
                        triplet_f += 1
                        triplet_margins.append(abs(r_pt - r_nt) if (diff_sig.get("nt") and diff_sig.get("pt")) else abs(2.0 * r_pt - 1.0 if diff_sig.get("pt") else 1.0 - 2.0 * r_nt))
                        details.append(f"{ci.internal_name}.{mname}:fixed(triplet:ct={r_ct:.2f},nt={r_nt:.2f},pt={r_pt:.2f})")
            if exact_f + triplet_f > before[1]:
                fixed_names.add(mname)
            elif exact_v + triplet_v == before[0]:
                unsettled.append(f"{sn}.{mname}")

        # The fix may have been left out exactly where a method is missing, e.g. because a fork renamed it. Another
        # branch may give the same method other parameters, so one fixed method of that name settles the question.
        fixed_keys = {k for forms in (form.forms, form.norm_forms) for k, v in forms.items() if v.get("fixed")}
        for key in sorted(fixed_keys - seen_keys):
            cls, mname, mdesc = key.split("#", 2)
            if cls != sn or mname in fixed_names:
                continue
            unsettled.append(f"{sn}.{mname} (not found)")
            if trace is not None:
                trace.append({"kind": "signature_method_absent", "copy": ci.internal_name, "origin": ci.origin,
                              "method": mname, "descriptor": mdesc, "signature_key": key, "result": "not_found"})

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
            hook_hit = mname in SER_HOOKS and ci.is_serializable and class_ok
            if trace is not None:
                trace.append({
                    "kind": "added_method_absent",
                    "copy": ci.internal_name,
                    "origin": ci.origin,
                    "method": mname,
                    "is_serialization_hook": mname in SER_HOOKS,
                    "class_serializable": ci.is_serializable,
                    "class_context_verified": class_ok,
                    "result": "missing_serializable_hook" if hook_hit else "not_counted",
                })
            if hook_hit:
                missing_hook_v += 1
                details.append(f"{ci.internal_name}.{mname}:missing_serializable_hook")

        return (exact_v, exact_f, triplet_v, triplet_f, missing_hook_v, present_methods, triplet_margins, details,
                unsettled)

    def evaluate_form(
        self,
        jar_path: Path,
        form: MethodSignatureForm,
        *,
        declared_affected: bool | None = None,
        class_hashes: set[int] | None = None,
        norm_class_hashes: set[int] | None = None,
        allow_class_absence_clear: bool = False,
        version_confirmed: bool = False,
        jar_obfuscated: bool | None = None,
        inspect_nested: bool = True,
        use_phase2_diff: bool = True,
        theta_ct: float | None = None,
        tau_delta: float | None = None,
        installed_versions: list[str] | None = None,
        installed_ref_classes: dict[str, list[str]] | None = None,
    ) -> VexEvidence:
        """Judge one JAR. A cleared state is returned only when everything relevant in the JAR was read.

        A missing class clears a JAR only with both `allow_class_absence_clear` and `version_confirmed`. The second
        states that `installed_versions` is known, not guessed from the bytecode.
        """
        trace: list[dict[str, Any]] = []
        ev = self._evaluate_form_core(
            jar_path,
            form,
            declared_affected=declared_affected,
            class_hashes=class_hashes,
            norm_class_hashes=norm_class_hashes,
            allow_class_absence_clear=allow_class_absence_clear,
            version_confirmed=version_confirmed,
            jar_obfuscated=jar_obfuscated,
            inspect_nested=inspect_nested,
            use_phase2_diff=use_phase2_diff,
            theta_ct=theta_ct,
            tau_delta=tau_delta,
            installed_versions=installed_versions,
            installed_ref_classes=installed_ref_classes,
            trace=trace,
        )
        if ev.state in CLEARED_STATES:
            for part, unread in (("fix", form.unread_fix_commits), ("JAR", self._unread_parts(jar_path, form, inspect_nested))):
                if unread:
                    more = f" and {len(unread) - 3} more" if len(unread) > 3 else ""
                    ev.state, ev.justification, ev.confidence, ev.evidence_tier = "in_triage", "", 0.0, "ABSTAIN"
                    ev.detail = f"not cleared because part of the {part} could not be read ({', '.join(unread[:3])}{more}): {ev.detail}"
                    break
        ev.rule = verdict_rule(ev.detail)
        ev.method_trace = trace
        return ev

    @staticmethod
    def _unread_parts(jar_path: Path, form: MethodSignatureForm, inspect_nested: bool) -> list[str]:
        """Entries that may hold another copy of the changed classes but could not be read."""
        unread: list[str] = []
        try:
            extract_classes_by_simple_name(jar_path, _signature_classes(form), inspect_nested=inspect_nested, unread_out=unread)
        except Exception as err:
            unread.append(f"{jar_path.name}: {err}")
        return unread

    def _evaluate_form_core(
        self,
        jar_path: Path,
        form: MethodSignatureForm,
        *,
        declared_affected: bool | None = None,
        class_hashes: set[int] | None = None,
        norm_class_hashes: set[int] | None = None,
        allow_class_absence_clear: bool = False,
        version_confirmed: bool = False,
        jar_obfuscated: bool | None = None,
        inspect_nested: bool = True,
        use_phase2_diff: bool = True,
        theta_ct: float | None = None,
        tau_delta: float | None = None,
        installed_versions: list[str] | None = None,
        installed_ref_classes: dict[str, list[str]] | None = None,
        trace: list[dict[str, Any]] | None = None,
    ) -> VexEvidence:
        trace = [] if trace is None else trace
        simple_names = _signature_classes(form)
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
        changed_classes = {key.split("#", 1)[0] for forms in (form.forms, form.norm_forms) for key in forms}
        fixed_or_shared = set(form.norm_class_forms.get("fixed", [])) | set(form.shared_class_hashes)
        unproven_copies = 0  # copies of a class the fix changed that nothing shows to be fixed
        # Classes the fix kept but this JAR lacks. Like a missing method, this proves nothing.
        kept_by_fix = {key.split("#", 1)[0] for forms in (form.forms, form.norm_forms) for key, v in forms.items() if v.get("fixed")}
        absent_classes = sorted((kept_by_fix & simple_names) - {sn for sn, copies in extracted.items() if copies})
        unsettled: list[str] = [f"{sn} (class not found)" for sn in absent_classes]

        for sn in sorted(simple_names):
            for ci in extracted.get(sn, []):
                observed_norm_cls_hashes.add(ci.norm_class_hash)
                ev, ef, tv, tf, hv, pm, margins, det, open_methods = self._score_single_class(
                    sn,
                    ci,
                    form,
                    kind_map,
                    use_phase2_diff=use_phase2_diff,
                    theta_ct=theta_ct,
                    tau_delta=tau_delta,
                    trace=trace,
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
                fixed_by_methods = ef + tf > 0 and ev + tv + hv == 0 and not open_methods
                if sn in changed_classes and not fixed_by_methods and ci.norm_class_hash not in fixed_or_shared:
                    unproven_copies += 1
                    unsettled.extend(open_methods)
                if trace is not None:
                    trace.append({
                        "kind": "copy",
                        "copy": ci.internal_name,
                        "origin": ci.origin,
                        "counts": {"exact_vulnerable": ev, "exact_fixed": ef, "triplet_vulnerable": tv,
                                   "triplet_fixed": tf, "missing_hook": hv, "signature_methods_present": pm},
                    })

        avg_margin = (sum(all_margins) / len(all_margins)) if all_margins else 0.5
        triplet_conf = round(0.50 + 0.40 * min(1.0, max(0.0, avg_margin)), 4)

        # Every copy of every class the fix changed is shown to be fixed, method by method. One fixed method is not
        # enough, because a partial backport has that too.
        all_fixed = ambiguous_copies + vuln_triplet_copies + unproven_copies == 0 and not absent_classes

        # The signature mixes release branches, so a fixed release of one branch can resemble the vulnerable side of
        # another. If all methods the fix touches equal those of one fixed release, the JAR has the whole fix.
        if not all_fixed and tot_ef > 0 and tot_ev == 0 and _touched_hashes(extracted, form.touched_methods) in form.fixed_ref_methods:
            state = "resolved_with_pedigree" if declared_affected else "not_affected"
            return VexEvidence(
                cve=form.cve,
                osv_id=form.osv_id,
                ga=form.ga,
                state=state,
                justification="" if state == "resolved_with_pedigree" else "vulnerable_code_not_present",
                confidence=1.0,
                evidence_tier="EXACT_HASH",
                fixed_votes=tot_ef + tot_tf,
                present_methods=tot_pm,
                provider=self.name,
                detail="identical to an official fixed release in every method the fix touches",
                matched_methods=matched_details,
            )

        # A pull request may bundle the fix with unrelated changes, and a vendor backports only the fix (undertow-core
        # 2.2.23.SP2). If the JAR has one linked commit in full but not another, nothing here tells whether the other
        # belongs to the fix. With several copies of a class, one may really be vulnerable, so rule 1 decides there.
        complete = _complete_fix_commits(form, trace, absent_classes)
        if complete and tot_ev + tot_tv + tot_hv > 0 and all(len(copies) == 1 for copies in extracted.values()):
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
                detail=f"some fix commits are complete but others are not ({complete} of {len(form.fix_commit_methods)} complete, "
                       f"{tot_ev + tot_tv + tot_hv} method(s) still in the vulnerable state)",
                matched_methods=matched_details,
            )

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

        # A later release may change part of a fix back, so that one method resembles the vulnerable release while
        # another has the fix (log4j-core 2.24.1). Resemblance is then no proof. With several copies of a class,
        # one of them may really be vulnerable, so there the fail-safe rule stays.
        contradicted = tot_ef + tot_tf > 0 and all(len(copies) == 1 for copies in extracted.values())
        if vuln_triplet_copies > 0 and not contradicted:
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

        # 2. Clean fixed match
        if (fixed_exact_copies > 0 or fixed_triplet_copies > 0) and all_fixed:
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

        # 3. Class-level normalized/raw fallback (exact class identity). One matching class proves a vulnerable
        #    JAR, but not a fixed one: a small helper can equal the fixed release by chance, so every changed
        #    class in the JAR must be shown to be fixed.
        in_jar = not absent_classes if any(extracted.values()) else len(simple_names) == 1
        may_clear = unproven_copies + vuln_triplet_copies == 0 and in_jar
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
            if cf > 0 and cv == 0 and may_clear:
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
            if cf > 0 and cv == 0 and may_clear:
                state = "resolved_with_pedigree" if declared_affected else "not_affected"
                return VexEvidence(
                    cve=form.cve, osv_id=form.osv_id, ga=form.ga, state=state,
                    confidence=0.95, evidence_tier="EXACT_HASH", vuln_votes=0, fixed_votes=cf,
                    provider=self.name, detail=f"class-level fallback (0 vulnerable, {cf} fixed)",
                )

        # 4. Fix classes completely absent from JAR. They may have been renamed, or the JAR may be another library
        #    or version than assumed, so this clears only on request, with a confirmed version and no obfuscation.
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
                if not version_confirmed or not any(installed_versions or []):
                    return VexEvidence(
                        cve=form.cve,
                        osv_id=form.osv_id,
                        ga=form.ga,
                        state="in_triage",
                        confidence=0.0,
                        evidence_tier="ABSTAIN",
                        provider=self.name,
                        detail=f"fix class(es) absent, but the installed version is not confirmed: {', '.join(sorted(simple_names))}",
                    )
                if not absence_is_evidence(form, installed_versions, installed_ref_classes):
                    return VexEvidence(
                        cve=form.cve,
                        osv_id=form.osv_id,
                        ga=form.ga,
                        state="in_triage",
                        confidence=0.0,
                        evidence_tier="ABSTAIN",
                        provider=self.name,
                        detail=f"fix class(es) absent, but no vulnerable release shows that the installed version ever had them: {', '.join(sorted(simple_names))}",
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
            detail=f"ambiguous/modified method bytecode (ev={tot_ev}, ef={tot_ef}, tv={tot_tv}, tf={tot_tf}, hv={tot_hv}, present={tot_pm}, ambig={ambiguous_copies}, unproven={unproven_copies})"
            + (f"; not shown to be fixed: {', '.join(unsettled[:5])}{' ...' if len(unsettled) > 5 else ''}"
               if unsettled and tot_ef + tot_tf > 0 else ""),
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
        version_confirmed: bool = False,
        jar_obfuscated: bool | None = None,
        inspect_nested: bool = True,
        installed_versions: list[str] | None = None,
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
                version_confirmed=version_confirmed,
                jar_obfuscated=jar_obfuscated,
                inspect_nested=inspect_nested,
                installed_versions=installed_versions,
            )
            for form in forms
        ]
