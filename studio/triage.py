"""Turn one stored analysis into the list a person acts on: fix, review, or safe to ignore.

Nothing is scored here. Every row restates scanner findings and method verdicts already stored in the
payload, and combines them with the reviewer's decisions. Two rules keep the list honest:

* an alert only leaves the open list after a person confirmed it, and only when the verdict clears it
  (one that no scanner reports, listed because the version was a guess, also leaves when a person states the version);
* anything uncertain (no verdict, unsettled library version, disagreeing sources) goes to "review".
"""

from __future__ import annotations

import re
from typing import Any

from . import domain

CLEARED = {"resolved_with_pedigree", "not_affected", "resolved"}
SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Unknown": 4}
REACH_RANK = {"REACHABLE": 0, "REACHABLE_REFLECTION": 1, "LIBRARY_API_EXPOSED": 2, "": 3, "UNKNOWN": 3, "UNREACHABLE_STATIC": 4}
REACH_TEXT = {
    "REACHABLE": "Có đường gọi tới hàm bị lỗi trong JAR này.",
    "REACHABLE_REFLECTION": "Hàm bị lỗi có thể được gọi gián tiếp qua reflection.",
    "LIBRARY_API_EXPOSED": "Hàm bị lỗi nằm sau API công khai của thư viện, ứng dụng dùng nó có thể gọi tới.",
    "UNREACHABLE_STATIC": "Không thấy đường gọi tĩnh tới hàm bị lỗi trong JAR này.",
}
# reason code -> (sentence, can an online lookup settle it?)
REASONS = {
    "offline_miss": ("Chưa tải được bản vá để so sánh", True),
    "jar_download_failed": ("Chưa tải được bản tham chiếu để so sánh", True),
    "no_version_pair": ("Không có cặp phiên bản lỗi và đã vá để so sánh", False),
    "non_method_patch": ("Bản vá không sửa hàm Java nên không so sánh được", False),
    "no_fix_commit": ("Thông báo lỗ hổng không kèm bản vá", True),
    "no_advisory": ("Không tìm thấy thông báo lỗ hổng gốc", False),
    "no_discriminative_signature": ("Bản lỗi và bản vá giống nhau sau khi chuẩn hóa", False),
    "obfuscated": ("JAR bị làm rối tên nên không kết luận được", False),
    "unproven_absence": ("Không thấy lớp chứa lỗi, nhưng chưa đủ để kết luận là an toàn", False),
    "ambiguous": ("Mã không khớp rõ với bản lỗi hay bản đã vá", False),
    "not_compared": ("JAR có quá nhiều lỗ hổng cần xét nên chưa so sánh mã cho cảnh báo này", False),
    "guessed_version": ("Phiên bản chỉ là đoán, bản thật có thể còn lỗi này", False),
    "no_verdict": ("Chưa so sánh được mã cho cảnh báo này", False),
    "version_unsettled": ("Chưa chắc phiên bản thư viện, cần xác nhận trước", False),
    "bytecode_only": ("Mã giống bản còn lỗi nhưng không scanner nào báo", False),
    "input_only": ("Có trong SBOM gốc nhưng không còn sau khi đối chiếu với JAR", False),
    "verdict_changed": ("Kết luận đã thay đổi sau khi bạn xác nhận", False),
    "kept": ("Bạn đã chọn giữ cảnh báo này", False),
}


def is_unlikely(verdict: dict) -> bool:
    """A CVE that covers neither the guessed version nor its neighbours, and that the code does not prove either."""
    return verdict.get("found_by") == "library" and verdict.get("state") != "affected"


def alert_id(cve: str, ga: str) -> str:
    return f"alert:{cve}|{ga}"


def confirmed_vex(vex: list[dict], decisions: dict, libraries: set[str]) -> list[dict]:
    """Verdicts allowed into the confirmed files: about a library listed there, and cleared only by a person."""
    return [
        v for v in vex
        if v.get("ga") in libraries and (
            v.get("state") not in CLEARED
            or (decisions.get(alert_id(v.get("cve", ""), v.get("ga", ""))) or {}).get("action") == "ignore")
    ]


def confirmed_libraries(variants: dict, outer: dict | None) -> set[str]:
    listed = {c["key"] for c in variants["approved"]["components"] if c["key"]}
    return listed | ({f"{outer['group']}:{outer['artifact']}"} if outer and outer.get("gav") else set())


def _numbers(version: str) -> tuple[int, ...]:
    match = re.match(r"\d+(?:\.\d+)*", version or "")
    parts = [int(x) for x in match.group().split(".")] if match else []
    while parts and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def nearest_fix(version: str, fixed: list[str]) -> str:
    current = _numbers(version)
    later = [(_numbers(f), f) for f in fixed if current and _numbers(f) > current]
    return min(later)[1] if later else ""


def upgrades(alerts: list[dict]) -> list[dict]:
    """Per library: how many alerts to fix, and the version that covers all of them when OSV names one for each."""
    libraries: dict[str, list[dict]] = {}
    for alert in alerts:
        if alert["group"] == "fix":
            libraries.setdefault(alert["ga"], []).append(alert)
    return [{
        "ga": ga, "name": rows[0]["name"], "version": rows[0]["version"], "is_outer": rows[0]["is_outer"],
        "hidden": rows[0]["hidden"], "count": len(rows),
        "to": max((r["fixed_in"] for r in rows), key=_numbers) if all(r["fixed_in"] for r in rows) else "",
    } for ga, rows in libraries.items()]


def _severity(value: str) -> str:
    value = (value or "").strip().title()
    value = {"Moderate": "Medium", "Negligible": "Low"}.get(value, value)
    return value if value in SEVERITY_RANK else "Unknown"


def _reason(verdict: dict | None) -> str:
    if verdict is None:
        return "no_verdict"
    status = (verdict.get("resolution") or {}).get("status", "")
    if status in REASONS:
        return status
    if "OBFUSCATED" in verdict.get("rule", ""):
        return "obfuscated"
    if verdict.get("rule", "").startswith("R4_ABSENT"):
        return "unproven_absence"
    return "ambiguous" if verdict.get("rule") or status in {"cached", "resolved"} else "no_verdict"


def _affected_text(verdict: dict) -> str:
    tier = verdict.get("evidence_tier")
    if tier == "MISSING_PROTOCOL_HOOK":
        return "Thiếu đoạn kiểm tra mà bản vá đã thêm vào"
    return "Mã trong JAR trùng với bản còn lỗi" if tier == "EXACT_HASH" else "Mã trong JAR rất giống bản còn lỗi"


def _cleared_text(verdict: dict, version: str) -> str:
    if verdict.get("state") != "not_affected":
        return f"Đã được vá dù số phiên bản vẫn là {version}" if version else "Mã trong JAR trùng với bản đã vá"
    return "Đoạn mã bị lỗi không có trong JAR"


def _proof(verdict: dict | None) -> str:
    if not verdict:
        return ""
    bad, good = int(verdict.get("vuln_votes") or 0), int(verdict.get("fixed_votes") or 0)
    if bad or good:
        parts = [f"{bad} hàm khớp bản còn lỗi", f"{good} hàm khớp bản đã vá"]
        return ", ".join(parts if verdict.get("state") == "affected" else parts[::-1]) + "."
    if verdict.get("state") == "not_affected":
        return "Không tìm thấy lớp chứa lỗi trong JAR."
    return ""


def _libraries(payload: dict, decisions: dict) -> list[dict]:
    proposals = payload.get("proposals") or []
    by_id = {p["id"]: p for p in proposals}
    poms = {g.rpartition(":")[0] for g in (payload.get("outer_identity") or {}).get("pom_properties") or []}
    poms |= {f"{j['group']}:{j['artifact']}" for j in (payload.get("outer_identity") or {}).get("nested_jars") or []}
    rows = []
    for p in proposals:
        decision = decisions.get(p["id"]) or {}
        action = decision.get("action")
        declared = p.get("declared") or {}
        chosen = domain.chosen_candidates(p, decisions, preview=True)
        best = (chosen or p["candidates"])[0]
        conflict = any((c.get("version_check") or {}).get("status") == "conflict" for c in chosen)
        if action in {"accept", "edit"}:
            status = "confirmed"
        elif action == "reject":
            status = "rejected"
        elif declared.get("auto"):
            status = "declared"
        elif domain.is_inactive_variant(p, decisions):
            status = "variant"
        elif len({c["version"] for c in chosen}) > 1 or conflict:
            status = "unsettled"
        else:
            status = "pending"
        matched = max((int(c.get("matched") or 0) for c in p["candidates"]), default=0)
        top = next((c for c in p["candidates"] if int(c.get("matched") or 0) == matched), best)
        rows.append({
            "id": p["id"], "ga": p["key"], "name": p["name"], "status": status, "reason": p["reason"],
            "versions": sorted({c["version"] for c in chosen}) or [best["version"]],
            "version_source": "reviewer" if action in {"accept", "edit"} else declared.get("source") or "bytecode",
            "previous": p.get("previous"),
            "hidden": p["key"] not in poms,
            "unlisted": bool(p.get("unlisted")),
            "matched": matched, "reference_classes": int(top.get("reference_classes") or 0),
            "variant_of": (by_id.get(p.get("variant_of")) or {}).get("key") if status == "variant" else None,
            "guess": status in {"pending", "unsettled"} and domain.is_guess(p), "guess_alerts": 0,
            "candidates": [{
                "version": c["version"], "confidence": c["confidence"],
                "check": (c.get("version_check") or {}).get("status", ""),
                "detail": (c.get("version_check") or {}).get("detail", ""),
                "evidence": [{"kind": e["kind"], "detail": e["detail"]} for e in c.get("evidence", []) if e["kind"] != "SHA-256"],
            } for c in p["candidates"]],
            "action": action, "note": decision.get("note", ""),
        })
    if payload.get("baseline"):  # libraries the uploaded SBOM names and that needed no suggestion
        listed: dict[str, set[str]] = {}
        for c in ((payload.get("variants") or {}).get("preview") or {}).get("components") or []:
            if c["key"] and c["key"] not in {row["ga"] for row in rows}:
                listed.setdefault(c["key"], set()).add(c["scan_version"] or c["version"] or "")
        rows += [{
            "id": "", "ga": ga, "name": ga.rpartition(":")[2], "status": "declared", "reason": "", "versions": sorted(versions),
            "version_source": "sbom", "previous": None, "hidden": False, "unlisted": False, "matched": 0, "reference_classes": 0,
            "variant_of": None, "guess": False, "guess_alerts": 0, "candidates": [], "action": None, "note": "",
        } for ga, versions in sorted(listed.items())]
    return rows


def _advisories(payload: dict) -> dict[tuple[str, str], dict]:
    """Title, severity, fixed versions and links per (library, advisory), keyed by CVE id and by OSV id."""
    out: dict[tuple[str, str], dict] = {}
    for mode in ("preview", "approved"):
        impact = (payload.get("impact") or {}).get(mode) or {}
        keys = {c["id"]: c["key"] for c in ((payload.get("variants") or {}).get(mode) or {}).get("components", [])}
        for item in impact.get("findings") or []:
            adv = item.get("advisory")
            if adv:
                for ident in (adv["id"], adv.get("osv_id")):
                    out.setdefault((keys.get(item["component"], ""), ident), adv)
        names = {p["id"]: p["key"] for p in payload.get("proposals") or []}
        for item in impact.get("candidates") or []:
            for ident in (item["advisory"]["id"], item["advisory"].get("osv_id")):
                out.setdefault((names.get(item["proposal"], ""), ident), item["advisory"])
    return out


def build_view(payload: dict, decisions: dict, config: dict, *, status: str = "complete") -> dict[str, Any]:
    decisions = decisions or {}
    libraries = _libraries(payload, decisions)
    by_ga = {lib["ga"]: lib for lib in libraries}
    advisories = _advisories(payload)
    outer = payload.get("outer_identity") or {}
    outer_ga = f"{outer.get('group')}:{outer.get('artifact')}" if outer.get("gav") else ""
    verdicts: dict[tuple[str, str], dict] = {}
    for v in payload.get("vex_evidence") or []:
        for ident in (v.get("cve"), v.get("osv_id")):
            verdicts.setdefault((v.get("ga", ""), ident), v)
            if v.get("advisory"):
                advisories.setdefault((v["ga"], ident), v["advisory"])

    multi = payload.get("multi_scanner") or {}
    preview, approved = multi.get("preview") or {}, multi.get("approved") or {}
    before = ((payload.get("before_after") or {}).get("before") or {}).get("scanners") or {}
    found: dict[tuple[str, str], dict] = {}

    def add(finding: dict, scanner: str, *, now: bool) -> None:
        key = (finding["cve_id"], finding["component_ga"])
        row = found.setdefault(key, {"scanners": set(), "now": False, "input": False, "version": "", "severity": "Unknown"})
        row["scanners"].add(scanner)
        row["now" if now else "input"] = True
        row["version"] = finding.get("component_version") or row["version"]
        if SEVERITY_RANK[_severity(finding.get("severity", ""))] < SEVERITY_RANK[row["severity"]]:
            row["severity"] = _severity(finding["severity"])

    ran = False
    for name, res in preview.items():
        if res.get("available") and not res.get("error"):
            ran = True
            for f in res.get("no_vex_findings") or []:
                add(f, name, now=True)
    for name, res in before.items():
        if res.get("available") and not res.get("error"):
            for f in res.get("findings") or []:
                add(f, name, now=False)
    if not ran:  # no scanner result to rely on: fall back to the OSV snapshot lookup
        inventory = ((payload.get("variants") or {}).get("preview") or {}).get("components") or []
        keys = {c["id"]: (c["key"], c["scan_version"]) for c in inventory}
        for item in ((payload.get("impact") or {}).get("preview") or {}).get("findings") or []:
            if item.get("advisory"):
                ga, version = keys.get(item["component"], ("", ""))
                add({"cve_id": item["advisory"]["id"], "component_ga": ga, "component_version": version,
                     "severity": item["advisory"]["severity"]}, "osv-snapshot", now=True)
    known = {(ga, ident) for cve, ga in found for ident in (cve,)}
    for v in payload.get("vex_evidence") or []:
        listed = v.get("state") == "affected" or (v.get("found_by") and v["state"] not in CLEARED)
        if listed and not {(v["ga"], v["cve"]), (v["ga"], v.get("osv_id"))} & known:
            found[(v["cve"], v["ga"])] = {"scanners": set(), "now": True, "input": False, "version": "", "severity": "Unknown"}

    alerts = []
    for (cve, ga), hit in found.items():
        lib = by_ga.get(ga)
        if lib and lib["status"] in {"rejected", "variant"}:
            continue
        verdict = verdicts.get((ga, cve))
        adv = advisories.get((ga, cve)) or advisories.get((ga, (verdict or {}).get("osv_id"))) or {}
        decision = decisions.get(alert_id(cve, ga)) or {}
        state = (verdict or {}).get("state", "")
        version = hit["version"] or (", ".join(lib["versions"]) if lib else "")
        unsettled = bool(lib) and lib["status"] == "unsettled"
        code = ""
        if not hit["now"]:
            if lib and lib["action"]:
                continue  # the reviewer changed this library, so the old alert no longer applies
            group, code = "review", "input_only"
        elif decision.get("action") == "ignore" and state not in CLEARED:
            group, code = "review", "verdict_changed"
        elif decision.get("action") == "ignore":
            group = "ignored"
        elif decision.get("action") == "keep":
            group, code = "review", "kept"
        elif state in CLEARED or state == "affected":
            if unsettled:
                group, code = "review", "version_unsettled"
            elif state == "affected" and ran and not hit["scanners"]:
                group, code = "review", "bytecode_only"
            else:
                group = "fix" if state == "affected" else "suggested"
        else:
            group, code = "review", _reason(verdict)
        text, online = REASONS.get(code, ("", False))
        guess = bool((verdict or {}).get("found_by")) and not hit["scanners"]
        why = ""
        if guess and state != "affected" and not decision:
            if lib["guess"]:
                why, code, text = text, "guessed_version", REASONS["guessed_version"][0]
                lib["guess_alerts"] += verdict["found_by"] != "version"
            elif verdict["found_by"] != "version":
                continue  # a person stated the version, and it does not have this flaw
        if not code:
            text = _affected_text(verdict) if group == "fix" else _cleared_text(verdict, version)
        severity = _severity(adv.get("severity", ""))
        fix = nearest_fix(version, adv.get("fixed") or [])
        alerts.append({
            "id": alert_id(cve, ga), "cve": cve, "osv_id": (verdict or {}).get("osv_id") or adv.get("osv_id") or "",
            "ga": ga, "name": ga.rpartition(":")[2], "version": version,
            "group": group, "reason_code": code, "reason": text, "proof": _proof(verdict),
            "can_retry_online": online and not config.get("registry"),
            "can_ignore": state in CLEARED and not unsettled and hit["now"],
            "severity": hit["severity"] if severity == "Unknown" else severity,
            "title": adv.get("title", "") if adv.get("title") != cve else "",
            "links": adv.get("links") or [], "fixed_in": fix, "is_outer": ga == outer_ga,
            "hidden": bool(lib) and lib["hidden"], "library_status": lib["status"] if lib else "input",
            "new": not hit["input"], "scanners": sorted(hit["scanners"]),
            "reachability": (verdict or {}).get("reachability", ""),
            "reach_text": REACH_TEXT.get((verdict or {}).get("reachability", ""), ""),
            "has_verdict": verdict is not None, "note": decision.get("note", ""),
            "guess": guess, "why": why, "possible_versions": adv.get("affected", []) if guess else [],
        })
    alerts.sort(key=lambda a: (SEVERITY_RANK[a["severity"]], REACH_RANK.get(a["reachability"], 3), a["ga"], a["cve"]))

    def count(res: dict | None, field: str) -> int | None:
        if not res or not res.get("available") or res.get("error"):
            return None
        return len(res.get(field) or [])

    groups = {g: sum(a["group"] == g for a in alerts) for g in ("fix", "review", "suggested", "ignored")}
    open_libraries = [lib for lib in libraries if lib["status"] in {"pending", "unsettled"}]
    other: dict[str, list[dict]] = {}
    for v in payload.get("other_cves") or []:
        # A cleared one needs nothing, and a person who states the version settles the undecided ones.
        if v["state"] not in CLEARED and by_ga.get(v["ga"], {}).get("guess") and not {(v["cve"], v["ga"]), (v.get("osv_id"), v["ga"])} & found.keys():
            other.setdefault(v["ga"], []).append(
                {"cve": v["cve"], "severity": v["advisory"]["severity"], "title": v["advisory"]["title"]})
    return {
        "legacy": payload.get("schema", 1) < 2,
        "updating": status in {"queued", "running"},
        "summary": {
            **groups, "open": groups["fix"] + groups["review"] + groups["suggested"],
            "libraries": sum(lib["status"] not in {"rejected", "variant"} for lib in libraries),
            "hidden": sum(lib["hidden"] and lib["status"] not in {"rejected", "variant"} for lib in libraries),
            "unconfirmed_libraries": len(open_libraries),
            "guessed_libraries": sum(lib["guess"] for lib in libraries),
            "guesses_not_looked_up": sum(lib["guess"] and lib["ga"] not in (payload.get("looked_up") or []) for lib in libraries),
            "other": sum(map(len, other.values())),
            "checked": ran,
            "recognized": bool(libraries or ((payload.get("variants") or {}).get("preview") or {}).get("components") or outer_ga),
        },
        "alerts": alerts,
        "other": [{"ga": ga, "name": by_ga[ga]["name"], "versions": by_ga[ga]["versions"],
                   "cves": sorted(rows, key=lambda r: (SEVERITY_RANK[r["severity"]], r["cve"]))} for ga, rows in sorted(other.items())],
        "upgrades": upgrades(alerts),
        "libraries": libraries,
        "scanners": [{
            "name": name, "error": (preview.get(name) or {}).get("error") or "",
            "input": count(before.get(name), "findings"), "all": count(preview.get(name), "no_vex_findings"),
            "suggested": count(preview.get(name), "findings"), "confirmed": count(approved.get(name), "findings"),
        } for name in dict.fromkeys([*before, *preview])],
        "scan_error": payload.get("scan_error"),
        "notes": [i["detail"] for i in (payload.get("audit") or {}).get("issues", [])
                  if i["code"] in {"INVALID_JAR", "ENGINE_UNAVAILABLE", "JAR_SCOPE", "UNSUPPORTED_FORMAT", "SCHEMA"}][:8],
    }
