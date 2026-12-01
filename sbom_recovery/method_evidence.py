"""Pluggable method-level bytecode vulnerability evidence engine (source of VEX).

Extracts relocation-safe AND compiler/target-tolerant bytecode fingerprints of fix-touched
methods via pure-Python `sbom_recovery.bytecode` (zero Docker / zero JDK) and decides VEX
analysis states with explicit provenance:
  - affected               (matches vulnerable-only form, or missing security hook on Serializable class)
  - resolved_with_pedigree (matches fixed-only form despite vulnerable coordinate/metadata, e.g. backport)
  - not_affected           (matches fixed-only form, or verified code_not_present on non-obfuscated JAR)
  - in_triage              (ambiguous/modified bytecode, obfuscated JAR, or insufficient evidence)

Safety guarantees:
  1. Per-class-file evaluation: if a fat JAR contains two copies of a class (one vulnerable,
     one patched), the vulnerable copy is reported as `affected` instead of cancelling out.
  2. Weak missing-method guard (`weak_v`): serialization hooks (`readObject`, `writeReplace`, ...)
     only fire when `ClassInfo.is_serializable` is True; non-hook added methods require the class
     to be positively identified as belonging to the library (>= 50% known methods & >= 90% intact).
  3. Obfuscation guard: `allow_class_absence_clear` refuses to emit `code_not_present` if the JAR
     triggers the calibrated 3-signal obfuscation detector.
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
    parse_classfile,
    unq_desc,
    unq_name,
)


def parse_methods(data: bytes) -> dict[tuple[str, str], str]:
    """Return {(method_name, unqualified_descriptor): raw_sha256_prefix16} for backward compatibility."""
    ci = parse_classfile(data, collect_calls=False)
    return ci.raw_method_map()


def jar_methods_multi(
    jar: Path,
    simple_names: set[str],
    *,
    inspect_nested: bool = True,
) -> dict[str, list[dict[tuple[str, str], str]]]:
    """Extract raw method fingerprints for all classes matching simple_names (including nested JARs)."""
    extracted = extract_classes_by_simple_name(jar, simple_names, inspect_nested=inspect_nested)
    return {sn: [ci.raw_method_map() for ci in cis] for sn, cis in extracted.items()}


@dataclass
class MethodSignatureForm:
    """Precomputed vulnerable-only vs fixed-only method fingerprints for one (GA, CVE)."""

    cve: str
    osv_id: str
    ga: str
    touched_methods: list[dict[str, str]]  # [{"class": ..., "method": ..., "kind": "changed"|"added"|"removed"}]
    # Exact relocation-safe hashes: "SimpleClass#method#unq_desc" -> {"vuln": [hashes], "fixed": [hashes]}
    forms: dict[str, dict[str, list[str]]]
    fix_classes: list[str] = field(default_factory=list)
    # Optional fallback class-level hashes: {"vuln": [hashes], "fixed": [hashes]}
    class_forms: dict[str, list[Any]] = field(default_factory=lambda: {"vuln": [], "fixed": []})
    # Compiler/target-tolerant normalized method hashes (same schema as `forms`)
    norm_forms: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    # Normalized class-level fallback hashes
    norm_class_forms: dict[str, list[int]] = field(default_factory=lambda: {"vuln": [], "fixed": []})
    # Known method hashes & method counts per simple class name (for weak_v class-identity guard)
    known_class_methods: dict[str, list[str]] = field(default_factory=dict)
    expected_method_counts: dict[str, int] = field(default_factory=dict)
    source: str = "curated"  # curated | ondemand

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
            expected_method_counts=data.get("expected_method_counts", {}),
            source=data.get("source", "curated"),
        )


@dataclass
class VexEvidence:
    cve: str
    osv_id: str
    ga: str
    state: str  # affected | resolved_with_pedigree | not_affected | in_triage
    justification: str = ""  # CycloneDX justification e.g. code_not_present
    confidence: float = 0.0
    vuln_votes: int = 0
    fixed_votes: int = 0
    weak_vuln_votes: int = 0
    present_methods: int = 0
    provider: str = "bytecode-method-v3"
    detail: str = ""
    matched_methods: list[str] = field(default_factory=list)
    reachability: str = ""  # REACHABLE | REACHABLE_REFLECTION | UNREACHABLE_STATIC | ""
    call_chain: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class EvidenceProvider(Protocol):
    """Pluggable interface for vulnerability evidence generation (e.g. bytecode-method or PPT4J)."""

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
    source: str = "curated",
) -> MethodSignatureForm:
    """Build both exact (relocation-safe) and normalized (compiler-tolerant) method & class forms."""
    simple_names = {m["class"].rsplit("/", 1)[-1] for m in touched_methods}
    wanted = {(m["class"].rsplit("/", 1)[-1], m["method"]) for m in touched_methods}

    vuln_raw: dict[str, set[str]] = collections.defaultdict(set)
    fixed_raw: dict[str, set[str]] = collections.defaultdict(set)
    vuln_norm: dict[str, set[str]] = collections.defaultdict(set)
    fixed_norm: dict[str, set[str]] = collections.defaultdict(set)
    v_norm_cls: set[int] = set()
    f_norm_cls: set[int] = set()
    known_methods_by_cls: dict[str, set[str]] = collections.defaultdict(set)
    method_counts_by_cls: dict[str, list[int]] = collections.defaultdict(list)

    for label, jars, raw_b, norm_b, cls_b in (
        ("vuln", vuln_jars, vuln_raw, vuln_norm, v_norm_cls),
        ("fixed", fixed_jars, fixed_raw, fixed_norm, f_norm_cls),
    ):
        for jp in jars:
            if not jp.is_file():
                continue
            extracted = extract_classes_by_simple_name(jp, simple_names, inspect_nested=False)
            for sn, ci_list in extracted.items():
                for ci in ci_list:
                    cls_b.add(ci.norm_class_hash)
                    non_syn = [m for m in ci.methods.values() if m.has_code and not m.is_synthetic]
                    method_counts_by_cls[sn].append(len(non_syn))
                    for m in non_syn:
                        known_methods_by_cls[sn].add(m.norm_hash)
                    for (mname, mdesc), minfo in ci.methods.items():
                        if not minfo.has_code:
                            continue
                        if (sn, mname) in wanted:
                            key = f"{sn}#{mname}#{mdesc}"
                            raw_b[key].add(minfo.raw_hash)
                            norm_b[key].add(minfo.norm_hash)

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

    c_vuln = sorted(vuln_class_hashes - (fixed_class_hashes or set())) if vuln_class_hashes else []
    c_fixed = sorted((fixed_class_hashes or set()) - (vuln_class_hashes or set())) if fixed_class_hashes else []
    nc_vuln = sorted(v_norm_cls - f_norm_cls)
    nc_fixed = sorted(f_norm_cls - v_norm_cls)

    expected_counts = {sn: min(cnts) for sn, cnts in method_counts_by_cls.items() if cnts}
    known_map = {sn: sorted(hs) for sn, hs in known_methods_by_cls.items()}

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
        known_class_methods=known_map,
        expected_method_counts=expected_counts,
        source=source,
    )


class BytecodeMethodEvidenceProvider:
    """Relocation-safe & compiler-tolerant pure-Python method-level evidence provider."""

    name = "bytecode-method-v3"

    def __init__(self, forms_by_ga: dict[str, list[MethodSignatureForm]]):
        self.forms_by_ga = forms_by_ga

    @classmethod
    def from_json(cls, path: Path) -> "BytecodeMethodEvidenceProvider":
        raw = json.loads(path.read_text(encoding="utf-8"))
        by_ga: dict[str, list[MethodSignatureForm]] = collections.defaultdict(list)
        for item in raw.get("forms", []):
            form = MethodSignatureForm.from_dict(item)
            by_ga[form.ga].append(form)
        return cls(dict(by_ga))

    def _score_single_class(
        self,
        sn: str,
        ci: ClassInfo,
        form: MethodSignatureForm,
        kind_map: dict[tuple[str, str], str],
    ) -> tuple[int, int, int, int, list[str]]:
        """Score one specific ClassInfo copy independently (prevents cross-copy interference in fat JARs)."""
        strong_v = 0
        strong_f = 0
        weak_v = 0
        present_methods = 0
        details: list[str] = []
        seen_names: set[str] = set()

        for (mname, mdesc), minfo in ci.methods.items():
            seen_names.add(mname)
            if not minfo.has_code:
                continue
            key = f"{sn}#{mname}#{mdesc}"
            raw_sig = form.forms.get(key)
            norm_sig = form.norm_forms.get(key)
            if not raw_sig and not norm_sig:
                continue
            present_methods += 1
            matched = False
            if raw_sig:
                if minfo.raw_hash in raw_sig["vuln"]:
                    strong_v += 1
                    details.append(f"{ci.internal_name}.{mname}:vulnerable(raw)")
                    matched = True
                elif minfo.raw_hash in raw_sig["fixed"]:
                    strong_f += 1
                    details.append(f"{ci.internal_name}.{mname}:fixed(raw)")
                    matched = True
            if not matched and norm_sig:
                if minfo.norm_hash in norm_sig["vuln"]:
                    strong_v += 1
                    details.append(f"{ci.internal_name}.{mname}:vulnerable(norm)")
                elif minfo.norm_hash in norm_sig["fixed"]:
                    strong_f += 1
                    details.append(f"{ci.internal_name}.{mname}:fixed(norm)")

        # Guarded weak evidence: fix-added method absent from a present class
        non_syn = [m for m in ci.methods.values() if m.has_code and not m.is_synthetic]
        known_set = set(form.known_class_methods.get(sn, ()))
        exp_cnt = form.expected_method_counts.get(sn, 0)
        known_ratio = (
            sum(1 for m in non_syn if m.norm_hash in known_set) / len(non_syn)
            if (non_syn and known_set)
            else 0.0
        )
        intact = (len(non_syn) >= 0.90 * exp_cnt) if exp_cnt > 0 else False

        for (c_sn, mname), kind in kind_map.items():
            if c_sn != sn or kind != "added" or mname in seen_names:
                continue
            has_fixed_sig = any(
                k.startswith(f"{sn}#{mname}#") and v["fixed"]
                for k, v in (form.forms.items() if form.forms else form.norm_forms.items())
            )
            if not has_fixed_sig:
                continue
            if mname in SER_HOOKS:
                # Guard 1 (restored from Exp 3): serialization hook only applies if class is still Serializable!
                if ci.is_serializable:
                    weak_v += 1
                    details.append(f"{ci.internal_name}.{mname}:missing_serializable_hook")
            else:
                # Guard 2 (restored from Exp 3): non-hook added method requires class to be positively
                # identified as belonging to this library (>= 50% known methods) and intact (>= 90% methods).
                if known_ratio >= 0.50 and intact:
                    weak_v += 1
                    details.append(f"{ci.internal_name}.{mname}:missing_fix_method")

        return strong_v, strong_f, weak_v, present_methods, details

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
    ) -> VexEvidence:
        simple_names = set(form.fix_classes) or {m["class"].rsplit("/", 1)[-1] for m in form.touched_methods}
        extracted = extract_classes_by_simple_name(jar_path, simple_names, inspect_nested=inspect_nested)
        kind_map = {(m["class"].rsplit("/", 1)[-1], m["method"]): m.get("kind", "changed") for m in form.touched_methods}

        # Evaluate each class copy independently; fail-safe: if ANY copy is vulnerable, report affected
        total_v = 0
        total_f = 0
        total_wv = 0
        total_present = 0
        any_copy_vuln = False
        any_copy_weak_vuln = False
        fixed_copies = 0
        ambiguous_copies = 0
        matched_details: list[str] = []
        observed_norm_cls_hashes: set[int] = set()

        for sn in sorted(simple_names):
            for ci in extracted.get(sn, []):
                observed_norm_cls_hashes.add(ci.norm_class_hash)
                sv, sf, wv, pm, det = self._score_single_class(sn, ci, form, kind_map)
                total_v += sv
                total_f += sf
                total_wv += wv
                total_present += pm
                matched_details.extend(det)
                if sv > 0 and sf == 0:
                    any_copy_vuln = True
                elif sf > 0 and sv == 0:
                    # Strong fixed method match beats weak missing-secondary-method heuristic
                    # (e.g., Debian DSA-3407-1 backports readObject without upstream's extra writeObject)
                    fixed_copies += 1
                elif wv > 0 and sf == 0:
                    any_copy_weak_vuln = True
                elif pm > 0:
                    ambiguous_copies += 1

        # 1. Fail-safe: any clearly vulnerable copy wins immediately (even if a second copy is patched)
        if any_copy_vuln:
            conf = min(0.99, 0.85 + 0.04 * total_v)
            return VexEvidence(
                cve=form.cve,
                osv_id=form.osv_id,
                ga=form.ga,
                state="affected",
                confidence=round(conf, 4),
                vuln_votes=total_v,
                fixed_votes=total_f,
                weak_vuln_votes=total_wv,
                present_methods=total_present,
                provider=self.name,
                detail=f"strong method match ({total_v} vulnerable, {total_f} fixed across present copies)",
                matched_methods=matched_details,
            )

        # 2. Weak vulnerable evidence (e.g. ProGuard stripped readObject from Serializable class)
        if any_copy_weak_vuln and fixed_copies == 0:
            return VexEvidence(
                cve=form.cve,
                osv_id=form.osv_id,
                ga=form.ga,
                state="affected",
                confidence=0.78,
                vuln_votes=total_v,
                fixed_votes=0,
                weak_vuln_votes=total_wv,
                present_methods=total_present,
                provider=self.name,
                detail=f"missing guarded fix method(s) in present class ({total_wv})",
                matched_methods=matched_details,
            )

        # 3. Clean fixed match (all scored copies are fixed and zero strong vulnerable signals)
        if fixed_copies > 0 and total_v == 0:
            conf = min(0.99, 0.85 + 0.04 * total_f)
            state = "resolved_with_pedigree" if declared_affected else "not_affected"
            just = "" if state == "resolved_with_pedigree" else "vulnerable_code_not_present"
            return VexEvidence(
                cve=form.cve,
                osv_id=form.osv_id,
                ga=form.ga,
                state=state,
                justification=just,
                confidence=round(conf, 4),
                vuln_votes=0,
                fixed_votes=total_f,
                weak_vuln_votes=total_wv,
                present_methods=total_present,
                provider=self.name,
                detail=f"strong method match (0 vulnerable, {total_f} fixed)"
                + (" — backport detected" if state == "resolved_with_pedigree" else ""),
                matched_methods=matched_details,
            )

        # 4. Fallback to class-level hashes (normalized first, then raw)
        eff_norm_cls = (norm_class_hashes or set()) | observed_norm_cls_hashes
        if eff_norm_cls and (form.norm_class_forms.get("vuln") or form.norm_class_forms.get("fixed")):
            cv = len(eff_norm_cls & set(form.norm_class_forms.get("vuln", [])))
            cf = len(eff_norm_cls & set(form.norm_class_forms.get("fixed", [])))
            if cv > 0 and cf == 0:
                return VexEvidence(
                    cve=form.cve, osv_id=form.osv_id, ga=form.ga, state="affected",
                    confidence=0.80, vuln_votes=cv, fixed_votes=0, provider=self.name,
                    detail=f"normalized class fallback ({cv} vulnerable, 0 fixed)",
                )
            if cf > 0 and cv == 0:
                state = "resolved_with_pedigree" if declared_affected else "not_affected"
                return VexEvidence(
                    cve=form.cve, osv_id=form.osv_id, ga=form.ga, state=state,
                    confidence=0.80, vuln_votes=0, fixed_votes=cf, provider=self.name,
                    detail=f"normalized class fallback (0 vulnerable, {cf} fixed)",
                )

        if class_hashes and (form.class_forms.get("vuln") or form.class_forms.get("fixed")):
            cv = len(class_hashes & set(form.class_forms.get("vuln", [])))
            cf = len(class_hashes & set(form.class_forms.get("fixed", [])))
            if cv > 0 and cf == 0:
                return VexEvidence(
                    cve=form.cve, osv_id=form.osv_id, ga=form.ga, state="affected",
                    confidence=0.80, vuln_votes=cv, fixed_votes=0, provider=self.name,
                    detail=f"class-level fallback ({cv} vulnerable, 0 fixed)",
                )
            if cf > 0 and cv == 0:
                state = "resolved_with_pedigree" if declared_affected else "not_affected"
                return VexEvidence(
                    cve=form.cve, osv_id=form.osv_id, ga=form.ga, state=state,
                    confidence=0.80, vuln_votes=0, fixed_votes=cf, provider=self.name,
                    detail=f"class-level fallback (0 vulnerable, {cf} fixed)",
                )

        # 5. Fix classes completely absent from JAR (obfuscation-guarded!)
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
                        confidence=0.25,
                        provider=self.name,
                        detail="fix class(es) absent, but JAR shows obfuscation signals; refusing code_not_present",
                    )
                return VexEvidence(
                    cve=form.cve,
                    osv_id=form.osv_id,
                    ga=form.ga,
                    state="not_affected",
                    justification="code_not_present",
                    confidence=0.72,
                    provider=self.name,
                    detail=f"fix class(es) absent from verified non-obfuscated JAR: {', '.join(sorted(simple_names))}",
                )
            return VexEvidence(
                cve=form.cve,
                osv_id=form.osv_id,
                ga=form.ga,
                state="in_triage",
                confidence=0.35,
                provider=self.name,
                detail="fix class(es) absent; conservative abstention",
            )

        # 6. Present but modified/conflicting -> honest abstention (in_triage)
        return VexEvidence(
            cve=form.cve,
            osv_id=form.osv_id,
            ga=form.ga,
            state="in_triage",
            confidence=0.30,
            vuln_votes=total_v,
            fixed_votes=total_f,
            weak_vuln_votes=total_wv,
            present_methods=total_present,
            provider=self.name,
            detail=f"ambiguous/modified method bytecode (v={total_v}, f={total_f}, weak_v={total_wv}, present={total_present}, ambig_copies={ambiguous_copies})",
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
