"""Step-by-step evidence trace (`sbom-proof/evidence-trace@1`) shared by the CLI and SBOM Studio.

This module only *serializes* data that the existing pipeline already produced or stored:
  - Step 1 (JAR contents):   `bytecode.analyze_jar` profile + `outer_identity` metadata.
  - Step 2 (library match):  `RecoveredComponent` fields + reference rows already stored in the SQLite watchlist.
  - Step 3 (CVE verdict):    `VexEvidence` (incl. `rule` / `method_trace` recorded inside `evaluate_form`)
                             + the provenance stored next to the signature form.
  - Step 4 (scanners):       the run records returned by `scanners.*Adapter.scan_sbom`.
It never recomputes coverage or verdicts and never decides anything.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import matcher as _matcher
from .bytecode import iter_jar_classes, parse_classfile, unq_name

SCHEMA = "sbom-proof/evidence-trace@1"

# Normalization rules implemented in `bytecode._peephole_normalize` / `parse_classfile` (names as in the module docstring).
NORMALIZATION_RULES = [
    "Bỏ chỉ số constant-pool và bỏ package khỏi tên lớp/descriptor (relocation-safe)",
    "N0: gộp idiom class$ trước JDK 1.5 thành LDC:C:<Tên>",
    "N1: bỏ method/field synthetic và bridge",
    "N3: CharSequence.toString() → Object.toString()",
    "N5: gộp nối chuỗi hằng",
    "N6/N11: Objects.requireNonNull + pop ↔ Object.getClass + pop",
    "N7: kiểu trả về covariant của java.nio.Buffer → Buffer",
    "N9: gộp checkcast trùng liền kề (giữ mọi kiểm tra kiểu thật)",
    "N12: chuỗi StringBuilder (Java 8) ↔ StringConcatFactory (Java 9+), giữ recipe",
    "N14: invokespecial private trong lớp/nestmate → invokevirtual",
    "Step 4: đổi tên slot biến cục bộ theo thứ tự dùng (giữ slot tham số)",
    "Dung sai độ rộng lệnh: ldc/ldc_w, goto/goto_w, nhãn đích CFG, biên try-catch",
]

RULE_TEXT = {
    "R1_ANY_COPY_VULNERABLE_EXACT": "Có ít nhất một bản sao lớp mà method khớp chính xác phía chưa vá → JAR còn lỗi (một bản sao còn lỗi là đủ).",
    "R1_MISSING_PROTOCOL_HOOK": "Lớp Serializable đã xác minh ngữ cảnh nhưng thiếu hook bảo vệ mà bản vá thêm vào → còn lỗi.",
    "R1_ANY_COPY_VULNERABLE_TRIPLET": "Có bản sao khớp triplet CFG/DFG phía chưa vá, không method nào khớp phía đã vá (hoặc JAR có nhiều bản sao của lớp) → còn lỗi.",
    "R2_CLEAN_FIXED_EXACT": "Có đủ mọi lớp bản vá thay đổi; ở mỗi bản sao, mọi method trong chữ ký đều khớp phía đã vá, có method khớp chính xác.",
    "R2_CLEAN_FIXED_TRIPLET": "Có đủ mọi lớp bản vá thay đổi; ở mỗi bản sao, mọi method trong chữ ký đều khớp triplet phía đã vá.",
    "R2_SAME_AS_FIXED_RELEASE": "Mọi method mà các commit vá chạm tới đều trùng hash chuẩn hóa với cùng một bản phát hành chính thức đã vá.",
    "R3_NORMALIZED_CLASS_FALLBACK": "Không quyết được ở mức method; hash lớp chuẩn hóa trùng đúng một phía (muốn kết luận đã vá thì mọi lớp bị bản vá thay đổi có trong JAR đều phải khớp).",
    "R3_RAW_CLASS_FALLBACK": "Không quyết được ở mức method; hash lớp thô trùng đúng một phía (muốn kết luận đã vá thì mọi lớp bị bản vá thay đổi có trong JAR đều phải khớp).",
    "R4_ABSENT_BUT_OBFUSCATED_ABSTAIN": "Không có lớp sửa lỗi, nhưng JAR bị detector đánh dấu obfuscate → không kết luận vắng mã.",
    "R4_CLASS_ABSENCE_VERIFIED": "Người dùng cho phép và phiên bản đã xác nhận: bản phát hành chính thức có lớp này nhưng JAR (đọc đủ, không bị obfuscate) thì không → code_not_present.",
    "R4_ABSENT_VERSION_UNCONFIRMED_ABSTAIN": "Không có lớp sửa lỗi, nhưng phiên bản chỉ là ước lượng → vắng lớp không phải bằng chứng; cần rà soát.",
    "R4_ABSENT_UNPROVEN_ABSTAIN": "Không có lớp sửa lỗi, nhưng không có bản lỗi cùng nhánh nào được biết là chứa lớp đó → vắng lớp không phải bằng chứng; cần rà soát.",
    "R4_ABSENT_ABSTAIN": "Không tìm thấy lớp sửa lỗi. Lớp có thể đã bị bỏ, bị đổi tên, hoặc JAR là thư viện hay phiên bản khác → cần rà soát.",
    "R5_AMBIGUOUS_ABSTAIN": "Method không khớp rõ phía nào, mâu thuẫn, hoặc chỉ một phần bản vá được chứng minh → cần rà soát.",
    "R5_UNREAD_ABSTAIN": "Phần đọc được giống bản đã vá, nhưng có phần của JAR không đọc được → không xóa cảnh báo; cần rà soát.",
    "R5_PARTLY_FIXED_ABSTAIN": "JAR có trọn vẹn một commit vá nhưng commit vá khác thì chưa; không rõ commit kia có thuộc bản vá CVE hay không → cần rà soát.",
    "R5_FIX_UNREAD_ABSTAIN": "Phần đọc được giống bản đã vá, nhưng có commit vá không đọc được nên chữ ký có thể thiếu → cần rà soát.",
    "R6_REOPENED_ABSTAIN": "Có bản vá cũ, nhưng advisory ghi bản này bị lỗi trở lại sau bản vá đó → cần rà soát.",
    "R6_VERSION_UNSUPPORTED_ABSTAIN": "Mã chỉ giống chứ không trùng, mà phiên bản ước lượng cũng không nằm trong khoảng bị lỗi → chưa đủ để kết luận; cần rà soát.",
}

# Why the on-demand path produced no patch profile (no rule ran; verdict stays in_triage).
RESOLUTION_TEXT = {
    "no_advisory": "Không tìm thấy advisory trong OSV → không có hồ sơ bản vá; giữ ở cần rà soát.",
    "no_fix_commit": "Advisory không trỏ tới commit/PR sửa lỗi (OSV, GHSA, NVD, Project KB, Debian) → không dựng được hồ sơ method; giữ ở cần rà soát.",
    "offline_miss": "Chế độ offline và bản vá/JAR tham chiếu chưa có trong cache → không dựng được hồ sơ; giữ ở cần rà soát.",
    "non_method_patch": "Bản vá không sửa thân method Java (cấu hình, tài liệu, build…) → không có chữ ký method; giữ ở cần rà soát.",
    "no_version_pair": "Không xác định được cặp phiên bản lỗi/đã vá để lấy JAR tham chiếu; giữ ở cần rà soát.",
    "jar_download_failed": "Không tải được JAR tham chiếu → không dựng được hồ sơ; giữ ở cần rà soát.",
    "no_discriminative_signature": "Method bị sửa có thân giống nhau ở bản lỗi và bản vá sau chuẩn hóa → không phân biệt được; giữ ở cần rà soát.",
}

STATE_GROUP = {
    "affected": "còn lỗi",
    "resolved_with_pedigree": "đã xử lý / không bị ảnh hưởng",
    "not_affected": "đã xử lý / không bị ảnh hưởng",
    "in_triage": "cần rà soát",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def new_run(producer: str, *, command: list[str] | None = None, references: dict[str, Any] | None = None) -> dict[str, Any]:
    try:
        from importlib.metadata import version as _v

        tool_version = _v("sbom-proof")
    except Exception:
        tool_version = "unknown"
    return {
        "id": uuid.uuid4().hex,
        "created_utc": utc_now(),
        "producer": producer,
        "command": command or [],
        "tool_version": tool_version,
        "references": references or {},
    }


def reference_files(watchlist: Path | None = None, method_forms: Path | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if watchlist and watchlist.is_file():
        out["watchlist"] = {"file": watchlist.name, "sha256": sha256_file(watchlist), "bytes": watchlist.stat().st_size}
        try:
            with sqlite3.connect(f"file:{watchlist}?mode=ro", uri=True) as conn:
                meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
                out["watchlist"]["refs"] = conn.execute("SELECT COUNT(*) FROM refs").fetchone()[0]
                out["watchlist"]["meta"] = {k: meta[k] for k in ("schema_version", "matcher_version", "profile") if k in meta}
        except sqlite3.Error:
            pass
    if method_forms and method_forms.is_file():
        out["method_forms"] = {"file": method_forms.name, "sha256": sha256_file(method_forms)}
    return out


# --------------------------------------------------------------------------- Step 1 — JAR contents

def _method_view(m: Any) -> dict[str, Any]:
    return {"name": m.name, "raw_descriptor": m.raw_desc, "descriptor": m.desc, "raw_hash": m.raw_hash, "norm_hash": m.norm_hash}


def _class_view(ci: Any, *, focus_methods: set[str] | None = None, limit: int = 8) -> dict[str, Any]:
    methods = [m for m in ci.methods.values() if m.has_code]
    if focus_methods:
        methods.sort(key=lambda m: (m.name not in focus_methods, m.name, m.desc))
    else:
        methods.sort(key=lambda m: (m.name, m.desc))
    return {
        "internal_name": ci.internal_name,
        "origin": ci.origin,
        "package": ci.package,
        "normalized_name": unq_name(ci.internal_name),
        "major_version": ci.major_version,
        "norm_class_hash": str(ci.norm_class_hash),
        "methods_with_code": len(methods),
        "methods": [_method_view(m) for m in methods[:limit]],
    }


# JVM opcode mnemonics 0x00–0xC9 (JVMS §6.5), used only to print normalized tokens readably.
_JVM_OPS = (
    "nop aconst_null iconst_m1 iconst_0 iconst_1 iconst_2 iconst_3 iconst_4 iconst_5 lconst_0 lconst_1 fconst_0 "
    "fconst_1 fconst_2 dconst_0 dconst_1 bipush sipush ldc ldc_w ldc2_w iload lload fload dload aload iload_0 "
    "iload_1 iload_2 iload_3 lload_0 lload_1 lload_2 lload_3 fload_0 fload_1 fload_2 fload_3 dload_0 dload_1 "
    "dload_2 dload_3 aload_0 aload_1 aload_2 aload_3 iaload laload faload daload aaload baload caload saload "
    "istore lstore fstore dstore astore istore_0 istore_1 istore_2 istore_3 lstore_0 lstore_1 lstore_2 lstore_3 "
    "fstore_0 fstore_1 fstore_2 fstore_3 dstore_0 dstore_1 dstore_2 dstore_3 astore_0 astore_1 astore_2 astore_3 "
    "iastore lastore fastore dastore aastore bastore castore sastore pop pop2 dup dup_x1 dup_x2 dup2 dup2_x1 "
    "dup2_x2 swap iadd ladd fadd dadd isub lsub fsub dsub imul lmul fmul dmul idiv ldiv fdiv ddiv irem lrem frem "
    "drem ineg lneg fneg dneg ishl lshl ishr lshr iushr lushr iand land ior lor ixor lxor iinc i2l i2f i2d l2i "
    "l2f l2d f2i f2l f2d d2i d2l d2f i2b i2c i2s lcmp fcmpl fcmpg dcmpl dcmpg ifeq ifne iflt ifge ifgt ifle "
    "if_icmpeq if_icmpne if_icmplt if_icmpge if_icmpgt if_icmple if_acmpeq if_acmpne goto jsr ret tableswitch "
    "lookupswitch ireturn lreturn freturn dreturn areturn return getstatic putstatic getfield putfield "
    "invokevirtual invokespecial invokestatic invokeinterface invokedynamic new newarray anewarray arraylength "
    "athrow checkcast instanceof monitorenter monitorexit wide multianewarray ifnull ifnonnull goto_w jsr_w"
).split()


def render_token(tok: bytes | str) -> str:
    """Readable form of one normalized token: opcode-led tokens get their JVMS mnemonic, pseudo-tokens stay as-is."""
    if isinstance(tok, str):
        return tok
    if not tok:
        return ""
    first = tok[0]
    if len(tok) > 1 and 0x20 <= first < 0x7F:
        return tok.decode("utf-8", "replace")  # pseudo-token such as LD:A:P1, LDC:S:..., TGT, TRY_S
    name = _JVM_OPS[first] if first < len(_JVM_OPS) else f"op_{first:#04x}"
    rest = tok[1:].decode("utf-8", "replace")
    return f"{name} {rest}".rstrip()


def normalized_tokens_example(jar_path: Path, internal_name: str, *, method: str | None = None, limit: int = 48) -> dict[str, Any] | None:
    """Re-parse ONE class with the same `parse_classfile` (keep_tokens=True) to show the normalized instruction stream."""
    simple = internal_name.rsplit("/", 1)[-1]
    for canon, raw, origin in iter_jar_classes(jar_path, inspect_nested=True, only_simple_names={simple}):
        try:
            ci = parse_classfile(raw, keep_tokens=True, origin=origin)
        except Exception:
            continue
        if ci.internal_name != internal_name:
            continue
        cands = [m for m in ci.methods.values() if m.has_code and m.norm_tokens]
        if method:
            cands.sort(key=lambda m: m.name != method)
        if not cands:
            return None
        m = cands[0]
        toks = [render_token(t) for t in m.norm_tokens]
        return {
            "class": internal_name,
            "origin": origin,
            "method": m.name,
            "raw_descriptor": m.raw_desc,
            "descriptor": m.desc,
            "raw_hash": m.raw_hash,
            "norm_hash": m.norm_hash,
            "token_count": len(toks),
            "tokens": toks[:limit],
        }
    return None


def jar_contents(
    jar_path: Path,
    profile: Any,
    outer: Any,
    *,
    focus_classes: dict[str, set[str]] | None = None,
    max_classes: int = 80,
) -> dict[str, Any]:
    """Step 1. `focus_classes` maps internal class names to method names worth listing first."""
    focus_classes = focus_classes or {}
    by_name = {ci.internal_name: ci for ci in (profile.classes or [])}
    classes: dict[str, Any] = {}
    for name in list(focus_classes)[:max_classes]:
        ci = by_name.get(name)
        if ci is not None:
            classes[name] = _class_view(ci, focus_methods=focus_classes.get(name))
    obf_stats = dict(profile.obfuscation_stats or {})
    return {
        "jar": {"name": jar_path.name, "sha256": sha256_file(jar_path), "bytes": jar_path.stat().st_size},
        "archive": {
            "class_entries": profile.total_classes,
            "parsed_ok": profile.total_classes - profile.parse_errors,
            "parse_errors": profile.parse_errors,
            "nested_jars_scanned": profile.nested_jars_scanned,
            "nested_jars_truncated": profile.nested_jars_truncated,
            "classes_kept_in_memory": len(profile.classes or []),
        },
        "metadata": outer.to_dict() if outer is not None else None,
        "obfuscation": {
            "detector": "bytecode.detect_obfuscation (Binomial một phía, Bonferroni theo package)",
            "obfuscated": bool(profile.obfuscated),
            "reason": profile.obfuscation_reason,
            "stats": obf_stats,
        },
        "normalization": {
            "engine": "PyNorm v5 (sbom_recovery.bytecode.parse_classfile)",
            "rules_in_code": NORMALIZATION_RULES,
            "per_method_rules_logged": False,
            "note": "Parser không ghi quy tắc nào đã kích hoạt trên từng method; chỉ có tên/descriptor/hash trước và sau chuẩn hóa.",
        },
        "classes": classes,
        "classes_listed": len(classes),
    }


# --------------------------------------------------------------------------- Step 2 — why this library

def _ref_rows(db_path: Path | None, group: str, artifact: str) -> list[dict[str, Any]]:
    if not db_path or not db_path.is_file():
        return []
    try:
        with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
            conn.row_factory = sqlite3.Row
            cols = {r[1] for r in conn.execute("PRAGMA table_info(refs)")}
            rows = conn.execute("SELECT * FROM refs WHERE grp=? AND artifact=?", (group, artifact)).fetchall()
            out = []
            for r in rows:
                d = {k: r[k] for k in r.keys() if k in cols}
                ts = d.get("release_ts")
                if ts:
                    d["release_utc"] = datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%d")
                out.append(d)
            return out
    except sqlite3.Error:
        return []


def _upstream_packages(db_path: Path | None, ref_id: int | None, hashes: list[int]) -> dict[int, str]:
    if not db_path or not ref_id or not hashes:
        return {}
    try:
        with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
            q = ",".join("?" for _ in hashes)
            rows = conn.execute(f"SELECT h, pkg FROM ref_hashes WHERE ref_id=? AND h IN ({q})", (ref_id, *hashes)).fetchall()
            return {int(h): p or "" for h, p in rows}
    except sqlite3.Error:
        return {}


def component_match(comp: Any, *, db_path: Path | None, profile: Any, declared_gas: set[str] | None = None,
                    declared_versions: dict[str, set[str]] | None = None) -> dict[str, Any]:
    """Step 2 for one `RecoveredComponent` (fields exactly as returned by the matcher)."""
    rows = _ref_rows(db_path, comp.group, comp.artifact)
    by_ver = {r["version"]: r for r in rows}
    cands = [by_ver.get(v, {"version": v}) for v in comp.candidate_versions]
    first_ref = by_ver.get(comp.candidate_versions[0]) if comp.candidate_versions else None
    by_name = {ci.internal_name: ci for ci in (profile.classes or [])} if profile is not None else {}
    names = list(comp.matched_class_names or [])
    hashes = [by_name[n].norm_class_hash for n in names if n in by_name]
    up = _upstream_packages(db_path, (first_ref or {}).get("id"), hashes)
    matched = []
    for n in names:
        ci = by_name.get(n)
        h = ci.norm_class_hash if ci is not None else None
        pkg = up.get(h) if h is not None else None
        matched.append({
            "observed": n,
            "origin": ci.origin if ci is not None else None,
            "norm_class_hash": str(h) if h is not None else None,
            "upstream": (f"{pkg}/{n.rsplit('/', 1)[-1]}" if pkg else None),
        })
    declared = sorted((declared_versions or {}).get(comp.ga, set()))
    return {
        "ga": comp.ga,
        "candidate_versions": list(comp.candidate_versions),
        "tied_versions": len(comp.candidate_versions),
        "matched_classes": comp.matched_classes,
        "reference_classes": comp.reference_classes,
        "containment": comp.containment,
        "containment_kind": "C_origin: độ phủ có trọng số IDF trên các lớp gốc (origin) của bản tham chiếu",
        "affinity": comp.affinity,
        "certain_in_db": comp.certain_in_db,
        "relocation_rule": comp.relocation_rule,
        "sources": list(comp.sources),
        "hidden_from_metadata": (comp.ga not in declared_gas) if declared_gas is not None else None,
        "declared_versions_in_jar": declared,
        "thresholds": {
            "MIN_MATCH": _matcher.MIN_MATCH,
            "MIN_CONTAIN": _matcher.MIN_CONTAIN,
            "documented": "tối thiểu 3 lớp và 10% độ phủ có trọng số",
            "matches_documentation": _matcher.MIN_MATCH == 3 and abs(_matcher.MIN_CONTAIN - 0.10) < 1e-12,
            "source": "sbom_recovery.matcher.MIN_MATCH / MIN_CONTAIN",
        },
        "reference_candidates": cands,
        "versions_in_reference_db": sorted(by_ver),
        "matched_class_samples": matched,
        "not_recorded": [
            "Tử số có trọng số IDF của lượt so khớp (chỉ lưu tỉ lệ C_origin).",
            "Ứng viên bị loại và lý do loại (Axiom 1–4) — matcher không lưu khi quét.",
        ],
    }


# --------------------------------------------------------------------------- Step 3 — why this verdict

def load_form_provenance(method_forms: Path | None) -> dict[tuple[str, str], dict[str, Any]]:
    if not method_forms or not method_forms.is_file():
        return {}
    try:
        raw = json.loads(method_forms.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for f in raw.get("forms", []):
        sig = []
        kinds = {(m.get("class", "").rsplit("/", 1)[-1], m.get("method")): m.get("kind", "changed") for m in f.get("touched_methods", [])}
        for key in sorted(set(f.get("forms", {})) | set(f.get("norm_forms", {})) | set(f.get("diff_forms", {}))):
            cls, _, rest = key.partition("#")
            meth, _, desc = rest.partition("#")
            sig.append({"key": key, "class": cls, "method": meth, "descriptor": desc, "kind": kinds.get((cls, meth), "changed")})
        info = {
            "source": f.get("source", ""),
            "fix_classes": f.get("fix_classes", []),
            "touched_methods": f.get("touched_methods", []),
            "signature_methods": sig,
            "provenance": f.get("provenance"),
        }
        out[(f.get("ga", ""), f.get("cve", ""))] = info
        if f.get("osv_id"):
            out[(f.get("ga", ""), f["osv_id"])] = info
    return out


def _rule_text(rule: str, resolution: dict[str, Any] | None) -> str:
    if rule:
        return RULE_TEXT.get(rule, rule)
    status = (resolution or {}).get("status", "")
    if status and status not in ("resolved", "cached"):
        return RESOLUTION_TEXT.get(status, f"Không có hồ sơ bản vá ({status}); giữ ở cần rà soát.")
    return "Lượt chạy này chưa ghi luật verdict."


def verdict_evidence(ev: dict[str, Any], *, profile_info: dict[str, Any] | None = None,
                     resolution: dict[str, Any] | None = None, scope: str = "") -> dict[str, Any]:
    """Step 3 for one `VexEvidence.to_dict()`."""
    rule = ev.get("rule", "")
    trace = ev.get("method_trace") or []
    methods = [t for t in trace if t.get("kind") == "method"]
    copies = [t for t in trace if t.get("kind") == "copy"]
    absent = [t for t in trace if t.get("kind") == "added_method_absent"]
    return {
        "cve": ev.get("cve"),
        "osv_id": ev.get("osv_id"),
        "ga": ev.get("ga"),
        "state": ev.get("state"),
        "group": STATE_GROUP.get(ev.get("state", ""), ev.get("state", "")),
        "justification": ev.get("justification", ""),
        "evidence_tier": ev.get("evidence_tier"),
        "confidence": ev.get("confidence"),
        "votes": {k: ev.get(k) for k in ("vuln_votes", "fixed_votes", "weak_vuln_votes", "present_methods")},
        "detail": ev.get("detail", ""),
        "rule": rule,
        "rule_text": _rule_text(rule, resolution),
        "patch_profile": profile_info,
        "resolution": resolution,
        "copies": copies,
        "methods": methods,
        "absent_added_methods": absent,
        "trace_recorded": bool(trace) or bool(rule),
        "reachability": {
            "status": ev.get("reachability", ""),
            "call_chain": ev.get("call_chain") or [],
            "scope": scope or "Chỉ trong JAR đang xét; không nối classpath ngoài.",
        },
    }


# --------------------------------------------------------------------------- Step 4 — scanner changes

def _stage(res: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize one stored scanner result ({available, findings, run, tool, error}) into a stage status."""
    if res is None:
        return {"status": "not_run", "reason": "Lượt này không chạy scanner."}
    if res.get("available") is False:
        return {"status": "not_run", "reason": res.get("error") or "Scanner không khả dụng."}
    if res.get("error"):
        return {"status": "run_error", "reason": res["error"], "run": res.get("run")}
    run = res.get("run") or {}
    return {"status": "ran", "findings": res.get("findings") or [], "run": run, "tool": res.get("tool"),
            "invoked": not run.get("skipped")}


def _ids(stage: dict[str, Any]) -> set[str]:
    return {f.get("cve_id", "") for f in stage.get("findings") or []}


def target_status(stage: dict[str, Any], cve: str, ga: str | None = None) -> dict[str, Any]:
    if stage["status"] != "ran":
        return {"status": stage["status"], "reason": stage.get("reason", "")}
    hits = []
    for f in stage.get("findings") or []:
        ids = {f.get("cve_id", ""), *(f.get("aliases") or [])}
        if cve in ids and (ga is None or f.get("component_ga") in (ga, "")):
            hits.append(f)
    if not hits:
        return {"status": "target_absent"}
    annotated = [f for f in hits if f.get("status") == "in_triage"]
    return {
        "status": "target_present",
        "components": sorted({f"{f.get('component_ga')}@{f.get('component_version')}" for f in hits}),
        "tool_annotation": "in_triage (chú thích của tool; scanner vẫn báo)" if annotated else "",
    }


def transition(a: dict[str, Any], b: dict[str, Any]) -> str:
    sa, sb = a.get("status"), b.get("status")
    if sa in ("not_run", "run_error") or sb in ("not_run", "run_error"):
        return "không so được (một lượt chưa chạy hoặc lỗi)"
    if sa == "target_absent" and sb == "target_present":
        return "xuất hiện"
    if sa == "target_present" and sb == "target_absent":
        return "biến mất"
    if sa == "target_present" and sb == "target_present":
        return "vẫn còn"
    return "không có ở cả hai lượt"


def scanner_changes(stages: dict[str, dict[str, dict[str, Any] | None]], targets: list[tuple[str, str]]) -> dict[str, Any]:
    """Step 4. `stages[scanner] = {"A": res, "B": res, "C": res}` with each `res` shaped like a stored scanner
    result: A = original input, B = enriched SBOM without VEX/config, C = the same SBOM + approved VEX/config."""
    out: dict[str, Any] = {}
    for scanner, st in stages.items():
        a, b, c = _stage(st.get("A")), _stage(st.get("B")), _stage(st.get("C"))
        rows = []
        for cve, ga in targets:
            ta, tb, tc = target_status(a, cve, ga), target_status(b, cve, ga), target_status(c, cve, ga)
            bc = transition(tb, tc)
            if bc == "biến mất":
                bc = "bị lọc bởi VEX/config"
            elif bc == "không có ở cả hai lượt":
                bc = "không có cảnh báo từ trước (không ghi là đã gỡ)"
            rows.append({"cve": cve, "ga": ga, "A": ta, "B": tb, "C": tc, "A_to_B": transition(ta, tb), "B_to_C": bc})
        summary: dict[str, Any] = {}
        if a["status"] == "ran" and b["status"] == "ran":
            summary["appeared_A_to_B"] = sorted(_ids(b) - _ids(a))
            summary["gone_A_to_B"] = sorted(_ids(a) - _ids(b))
        if b["status"] == "ran" and c["status"] == "ran":
            summary["filtered_B_to_C"] = sorted(_ids(b) - _ids(c))
            summary["tool_annotated_in_triage_C"] = sorted({f.get("cve_id", "") for f in c.get("findings") or [] if f.get("status") == "in_triage"})
        out[scanner] = {
            "stages": {
                k: {kk: vv for kk, vv in sv.items() if kk != "findings"} | {"finding_count": len(sv.get("findings") or [])}
                for k, sv in (("A", a), ("B", b), ("C", c))
            },
            "summary": summary,
            "targets": rows,
        }
    return out


def vex_linkage(sbom: dict[str, Any], cyclonedx_vex: dict[str, Any] | None, openvex: dict[str, Any] | None) -> dict[str, Any]:
    """Check that the companion VEX documents point at the exact BOM / bom-refs / PURLs that were scanned."""
    serial = (sbom.get("serialNumber") or "").removeprefix("urn:uuid:")
    refs = {c.get("bom-ref") for c in sbom.get("components") or [] if c.get("bom-ref")}
    purls = {c.get("purl") for c in sbom.get("components") or [] if c.get("purl")}
    out: dict[str, Any] = {"bom_serial": serial}
    if cyclonedx_vex:
        rows = []
        for v in cyclonedx_vex.get("vulnerabilities") or []:
            for a in v.get("affects") or []:
                ref = a.get("ref", "")
                link_serial, _, bom_ref = ref.removeprefix("urn:cdx:").partition("/")
                bom_ref = bom_ref.split("#", 1)[1] if "#" in bom_ref else bom_ref
                rows.append({"id": v.get("id"), "ref": ref, "serial_matches": link_serial == serial,
                             "bom_ref_exists": bom_ref in refs, "state": (v.get("analysis") or {}).get("state")})
        out["cyclonedx_vex"] = rows
    if openvex:
        rows = []
        for st in openvex.get("statements") or []:
            for prod in st.get("products") or []:
                pid = prod.get("@id", "") if isinstance(prod, dict) else str(prod)
                rows.append({"id": (st.get("vulnerability") or {}).get("name"), "product": pid,
                             "purl_in_bom": pid in purls, "status": st.get("status")})
        out["openvex"] = rows
    return out


def extract_raw(result: dict[str, Any] | None, name: str, sink: dict[str, str]) -> dict[str, Any] | None:
    """Move `result["run"]["raw_output"]` into `sink[name]` and leave a file reference (keeps stored payloads small)."""
    if not isinstance(result, dict):
        return result
    run = result.get("run")
    if isinstance(run, dict) and isinstance(run.get("raw_output"), str):
        sink[name] = run["raw_output"]
        result = dict(result)
        result["run"] = {k: v for k, v in run.items() if k != "raw_output"} | {"raw_output_file": name}
    return result


def output_files(directory: Path, names: list[str]) -> list[dict[str, Any]]:
    out = []
    for n in names:
        p = directory / n
        if p.is_file():
            out.append({"file": n, "sha256": sha256_file(p), "bytes": p.stat().st_size})
    return out
