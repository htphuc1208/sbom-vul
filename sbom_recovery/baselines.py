"""Reference baseline matchers separated from the canonical v5 production engine.

Provides fair, faithful implementations of published & historical matcher baselines for
controlled ablation studies:
  1. `match_exact_unshade`     — Unshade (arXiv:2601.23020, 2026): 100% exact subset inclusion.
  2. `match_centris_birthtime` — CENTRIS (Woo et al., ICSE 2021): pure release birth-time origin
                                 decomposition ($R_r = O_r \\sqcup B_r$ via oldest release timestamp
                                 only, without Maven POM DAG, suffix relocation, or namespace prior)
                                 with CENTRIS containment $\\theta = 0.10$.
  3. `match_greedy_origin5`    — Legacy greedy iterative set-cover baseline (exposes wrapper shadowing).
  4. `match_scoped_origin5`    — Legacy v3 4-layer 15-constant heuristic baseline (historical ablation).
"""

from __future__ import annotations

import collections
import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .matcher import RecoveredComponent, ReferenceIndex

_LEGACY_RELOCATED_SEGMENTS = frozenset({"shaded", "thirdparty", "repackaged", "vendored", "shadow", "relocated"})
_LEGACY_INTERNAL_SEGMENTS = _LEGACY_RELOCATED_SEGMENTS | {"internal"}


def _has_seg(pkg: str, segs: frozenset[str]) -> bool:
    if not pkg:
        return False
    return any(part.lower() in segs for part in pkg.split("/"))


def _legacy_relocation_rewrite(ref_pkg: str, qry_pkg: str) -> tuple[str, str]:
    """Legacy v3 lossy relocation rewrite (preserved strictly for v3 baseline ablation)."""
    if ref_pkg == qry_pkg:
        return ("", "")
    rp = ref_pkg.split("/") if ref_pkg else []
    qp = qry_pkg.split("/") if qry_pkg else []
    k = 0
    limit = min(len(rp), len(qp))
    while k < limit and rp[len(rp) - 1 - k] == qp[len(qp) - 1 - k]:
        k += 1
    r_pre = "/".join(rp[: len(rp) - k])
    q_pre = "/".join(qp[: len(qp) - k])
    if k == 0:
        r_pre = "/".join(rp[:2])
        q_pre = "/".join(qp[:3])
    return (r_pre, q_pre)


def _legacy_affinity(index: "ReferenceIndex", idx: int, matched_hashes: set[int]) -> float:
    entry = index.entries[idx]
    if not entry.hash_to_pkg:
        return 0.0
    segs = {seg for h in matched_hashes for seg in entry.hash_to_pkg.get(h, "").split("/") if seg}
    toks = set(re.split(r"[.\-_]", f"{entry.group}.{entry.artifact}")) - {""}
    if not toks:
        return 0.0
    return round(len(toks & segs) / len(toks), 6)


def _legacy_hits(index: "ReferenceIndex", query_hashes: set[int]) -> dict[int, set[int]]:
    hits: dict[int, set[int]] = collections.defaultdict(set)
    for h in query_hashes:
        for idx in index.by_hash.get(h, ()):
            hits[idx].add(h)
    return hits


def _legacy_coherent_subset(
    index: "ReferenceIndex",
    idx: int,
    matched: set[int],
    query_hash_to_names: dict[int, set[str]] | None,
) -> tuple[set[int], str]:
    if not query_hash_to_names:
        return matched, ""
    entry = index.entries[idx]
    if not entry.hash_to_pkg:
        return matched, ""

    buckets: dict[tuple[str, str], set[int]] = collections.defaultdict(set)
    unscoped: set[int] = set()
    for h in matched:
        rpkg = entry.hash_to_pkg.get(h, "")
        qnames = query_hash_to_names.get(h)
        if not rpkg or not qnames:
            unscoped.add(h)
            continue
        rules_for_h: set[tuple[str, str]] = set()
        for qn in qnames:
            qpkg = qn.rsplit("/", 1)[0] if "/" in qn else ""
            if not qpkg:
                continue
            rules_for_h.add(_legacy_relocation_rewrite(rpkg, qpkg))
        if not rules_for_h:
            unscoped.add(h)
        else:
            for rule in rules_for_h:
                buckets[rule].add(h)

    if not buckets:
        return matched, ""
    best_rule, best_set = max(buckets.items(), key=lambda kv: (len(kv[1]), kv[0] == ("", "")))
    coherent = set(best_set) | unscoped
    rule_str = f"{best_rule[0]} -> {best_rule[1]}" if best_rule != ("", "") else "unrelocated"
    return coherent, rule_str


def _legacy_container_stats(index: "ReferenceIndex") -> tuple[list[int], list[float], set[str]]:
    core_counts: list[int] = []
    shaded_shares: list[float] = []
    for entry in index.entries:
        if entry.hash_to_pkg:
            core = sum(1 for p in entry.hash_to_pkg.values() if not _has_seg(p, _LEGACY_INTERNAL_SEGMENTS))
            shaded = sum(1 for p in entry.hash_to_pkg.values() if _has_seg(p, _LEGACY_RELOCATED_SEGMENTS))
            core_counts.append(core)
            shaded_shares.append(shaded / max(1, len(entry.hash_to_pkg)))
        else:
            core_counts.append(len(entry.unqualified_hashes))
            shaded_shares.append(0.0)

    containers: set[str] = set()
    ga_rep_hashes: dict[str, set[int]] = {}
    for ga, idxs in index.by_ga.items():
        best_idx = max(idxs, key=lambda i: len(index.entries[i].unqualified_hashes))
        ga_rep_hashes[ga] = index.entries[best_idx].unqualified_hashes
        if shaded_shares[best_idx] >= 0.80:
            containers.add(ga)

    for ga_u, hu in ga_rep_hashes.items():
        if len(hu) < 10 or ga_u in containers:
            continue
        overlap_counts: dict[str, int] = collections.Counter()
        for h in hu:
            seen_gas: set[str] = set()
            for idx in index.by_hash.get(h, ()):
                g = index.entries[idx].ga
                if g != ga_u and g not in seen_gas:
                    seen_gas.add(g)
                    overlap_counts[g] += 1
        for ga_w, ov in overlap_counts.items():
            if ov / len(hu) >= 0.80 and len(ga_rep_hashes[ga_w]) > len(hu) * 1.15:
                containers.add(ga_w)
    return core_counts, shaded_shares, containers


def match_exact_unshade(index: "ReferenceIndex", query_unqualified: set[int]) -> list["RecoveredComponent"]:
    """Exact 100% class-set subset matching rule of Unshade (arXiv:2601.23020)."""
    from .matcher import RecoveredComponent

    hits = _legacy_hits(index, query_unqualified)
    per_ga: dict[str, list[int]] = collections.defaultdict(list)
    for idx, m in hits.items():
        ref_u = index.entries[idx].unqualified_hashes
        if ref_u and len(m) == len(ref_u):
            per_ga[index.entries[idx].ga].append(idx)
    out: list[RecoveredComponent] = []
    for ga, idxs in sorted(per_ga.items()):
        first = index.entries[idxs[0]]
        versions = sorted({index.entries[i].version for i in idxs})
        out.append(
            RecoveredComponent(
                group=first.group,
                artifact=first.artifact,
                ga=ga,
                candidate_versions=versions,
                matched_classes=len(first.unqualified_hashes),
                reference_classes=len(first.unqualified_hashes),
                containment=1.0,
                affinity=1.0,
                certain_in_db=len(versions) == 1,
                sources=["unshade-exact"],
                confidence_score=1.0 if len(versions) == 1 else 0.85,
            )
        )
    return out


def match_centris_birthtime(
    index: "ReferenceIndex",
    query_hashes: set[int],
    *,
    min_match: int = 3,
    min_contain: float = 0.10,
    birth_margin_seconds: int = 0,
) -> list["RecoveredComponent"]:
    """Faithful CENTRIS (Woo et al., ICSE 2021) baseline adapted to JVM class fingerprints.

    Decomposes each library's informative classes strictly by earliest release birth-time
    (no Maven POM DAG, no algebraic suffix relocation, no Maven namespace prior, no IDF,
    no relocation-prefix coherence) and matches with CENTRIS containment $\\theta = 0.10$.
    """
    from .matcher import RecoveredComponent

    if not query_hashes:
        return []

    cache_key = ("_centris_bt_cache", birth_margin_seconds)
    cached = getattr(index, "_centris_cache", {}).get(cache_key)
    if cached is None:
        info_by_entry = [e.effective_informative_hashes() for e in index.entries]
        # Earliest observed timestamp per (hash, GA)
        earliest_by_hash_ga: dict[int, dict[str, int]] = collections.defaultdict(dict)
        for i, e in enumerate(index.entries):
            ts = e.release_timestamp
            ga = e.ga
            for h in info_by_entry[i]:
                prev = earliest_by_hash_ga[h].get(ga)
                if prev is None or (ts > 0 and (prev == 0 or ts < prev)):
                    earliest_by_hash_ga[h][ga] = ts

        borrowed_gas: dict[int, set[str]] = {}
        for h, ga_ts in earliest_by_hash_ga.items():
            valid = [(ga, ts) for ga, ts in ga_ts.items() if ts > 0]
            if len(valid) < 2:
                continue
            min_ts = min(ts for _, ts in valid)
            dom = {ga for ga, ts in valid if min_ts + birth_margin_seconds < ts}
            if dom:
                borrowed_gas[h] = dom

        origin_sets: list[set[int]] = []
        origin_by_hash: dict[int, list[int]] = collections.defaultdict(list)
        for i, e in enumerate(index.entries):
            ga = e.ga
            o_set = {h for h in info_by_entry[i] if ga not in borrowed_gas.get(h, ())}
            origin_sets.append(o_set)
            for h in o_set:
                origin_by_hash[h].append(i)
        cached = (origin_sets, dict(origin_by_hash))
        if not hasattr(index, "_centris_cache"):
            index._centris_cache = {}  # type: ignore[attr-defined]
        index._centris_cache[cache_key] = cached  # type: ignore[attr-defined]

    origin_sets, origin_by_hash = cached
    hits: dict[int, set[int]] = collections.defaultdict(set)
    for h in query_hashes:
        for idx in origin_by_hash.get(h, ()):
            hits[idx].add(h)

    per_ga: dict[str, list[tuple[int, set[int], float]]] = collections.defaultdict(list)
    for idx, matched in hits.items():
        o_len = len(origin_sets[idx])
        if o_len < min_match or len(matched) < min_match:
            continue
        cont = len(matched) / o_len
        if cont >= min_contain:
            per_ga[index.entries[idx].ga].append((idx, matched, cont))

    out: list[RecoveredComponent] = []
    for ga, items in sorted(per_ga.items()):
        best_n = max(len(m) for _, m, _ in items)
        top = [(idx, m, c) for idx, m, c in items if len(m) == best_n]
        first = index.entries[top[0][0]]
        vers = sorted({index.entries[idx].version for idx, _, _ in top})
        best_c = max(c for _, _, c in top)
        out.append(
            RecoveredComponent(
                group=first.group,
                artifact=first.artifact,
                ga=ga,
                candidate_versions=vers,
                matched_classes=best_n,
                reference_classes=len(origin_sets[top[0][0]]),
                containment=round(best_c, 6),
                affinity=0.0,
                certain_in_db=len(vers) == 1 and best_c >= 0.95,
                sources=["centris-birthtime"],
                confidence_score=round(min(1.0, best_c), 4),
            )
        )
    return out


def match_greedy_origin5(
    index: "ReferenceIndex",
    query_unqualified: set[int],
    *,
    min_match: int = 3,
    min_contain: float = 0.10,
    band: float = 0.95,
) -> list["RecoveredComponent"]:
    """Legacy greedy origin5 baseline (for wrapper-shadowing comparison)."""
    from .matcher import RecoveredComponent

    remaining = set(query_unqualified)
    out_by_ga: dict[str, RecoveredComponent] = {}
    while remaining:
        hits = _legacy_hits(index, remaining)
        ok = {
            idx: m
            for idx, m in hits.items()
            if index.entries[idx].unqualified_hashes
            and len(m) >= min_match
            and len(m) / len(index.entries[idx].unqualified_hashes) >= min_contain
        }
        if not ok:
            break
        best_n = max(len(m) for m in ok.values())
        floor = best_n * band
        tied = {idx: m for idx, m in ok.items() if len(m) >= floor}
        comp_scores: dict[str, tuple[float, float]] = collections.defaultdict(lambda: (-1.0, -1.0))
        for idx, m in tied.items():
            ga = index.entries[idx].ga
            sc = (_legacy_affinity(index, idx, m), round(len(m) / len(index.entries[idx].unqualified_hashes), 6))
            if sc > comp_scores[ga]:
                comp_scores[ga] = sc
        max_sc = max(comp_scores.values())
        best_gas = {ga for ga, sc in comp_scores.items() if sc == max_sc}
        top_n = max(len(tied[idx]) for idx in tied if index.entries[idx].ga in best_gas)
        winners = [idx for idx in tied if index.entries[idx].ga in best_gas and len(tied[idx]) == top_n]
        for ga in sorted(best_gas):
            w_ga = [idx for idx in winners if index.entries[idx].ga == ga]
            if not w_ga or ga in out_by_ga:
                continue
            first = index.entries[w_ga[0]]
            versions = sorted({index.entries[idx].version for idx in w_ga})
            m_set = ok[w_ga[0]]
            cont = round(len(m_set) / len(first.unqualified_hashes), 6)
            aff = _legacy_affinity(index, w_ga[0], m_set)
            out_by_ga[ga] = RecoveredComponent(
                group=first.group,
                artifact=first.artifact,
                ga=ga,
                candidate_versions=versions,
                matched_classes=len(m_set),
                reference_classes=len(first.unqualified_hashes),
                containment=cont,
                affinity=aff,
                certain_in_db=len(versions) == 1 and cont >= 0.95,
                sources=["bytecode-greedy"],
                confidence_score=round(min(1.0, 0.55 * cont + 0.25 * aff + (0.20 if len(versions) == 1 else 0.05)), 4),
            )
        for idx in winners:
            remaining -= ok[idx]
    return list(out_by_ga.values())


def match_scoped_origin5(
    index: "ReferenceIndex",
    query_unqualified: set[int],
    *,
    query_hash_to_names: dict[int, set[str]] | None = None,
    min_match: int = 3,
    min_contain: float = 0.10,
    band: float = 0.95,
    suppress_partial_containers: bool = True,
) -> list["RecoveredComponent"]:
    """Legacy v3 4-layer heuristic baseline (preserved strictly for historical v3 -> v5 ablation)."""
    from .matcher import RecoveredComponent

    cache = getattr(index, "_v3_container_cache", None)
    if cache is None:
        cache = _legacy_container_stats(index)
        index._v3_container_cache = cache  # type: ignore[attr-defined]
    core_counts, shaded_shares, container_gas = cache

    def _is_relocated_only(idx: int, matched: set[int]) -> bool:
        entry = index.entries[idx]
        if not entry.hash_to_pkg or not matched:
            return False
        total = len(entry.unqualified_hashes)
        if len(matched) / max(1, total) >= 0.85:
            return False
        if core_counts[idx] < 10:
            return False
        core_matched = sum(
            1 for h in matched if h in entry.hash_to_pkg and not _has_seg(entry.hash_to_pkg[h], _LEGACY_INTERNAL_SEGMENTS)
        )
        return core_matched == 0 or (core_matched / len(matched) < 0.05 and core_matched < 3)

    hits = _legacy_hits(index, query_unqualified)
    per_ga: dict[str, list[tuple[int, set[int], str]]] = collections.defaultdict(list)
    for idx, raw_matched in hits.items():
        total = len(index.entries[idx].unqualified_hashes)
        if not total or len(raw_matched) < min_match or (len(raw_matched) / total) < min_contain:
            continue
        coherent, rule_str = _legacy_coherent_subset(index, idx, raw_matched, query_hash_to_names)
        if len(coherent) < min_match or (len(coherent) / total) < min_contain:
            continue
        if _is_relocated_only(idx, coherent):
            continue
        per_ga[index.entries[idx].ga].append((idx, coherent, rule_str))

    if not per_ga:
        return []

    ga_best: dict[str, dict[str, Any]] = {}
    for ga, items in per_ga.items():
        best_count = max(len(m) for _, m, _ in items)
        top_items = [(idx, m, r) for idx, m, r in items if len(m) == best_count]
        union_hashes = set().union(*(m for _, m, _ in top_items))
        best_aff = max(_legacy_affinity(index, idx, m) for idx, m, _ in top_items)
        best_cont = max(len(m) / len(index.entries[idx].unqualified_hashes) for idx, m, _ in top_items)
        best_shaded = min(shaded_shares[idx] for idx, _, _ in top_items)
        ga_best[ga] = {
            "ga": ga,
            "best_count": best_count,
            "top_items": top_items,
            "hashes": union_hashes,
            "affinity": best_aff,
            "containment": round(best_cont, 6),
            "is_container": ga in container_gas,
            "shaded_share": best_shaded,
            "rule_str": top_items[0][2],
        }

    suppressed: set[str] = set()
    gas = list(ga_best.keys())
    for ga_b in gas:
        b = ga_best[ga_b]
        hb = b["hashes"]
        if not hb:
            continue
        for ga_a in gas:
            if ga_a == ga_b:
                continue
            a = ga_best[ga_a]
            ha = a["hashes"]
            if not ha:
                continue
            if len(hb & ha) / len(hb) >= 0.85 and len(hb & ha) / len(ha) >= 0.85 and a["best_count"] >= b["best_count"] * band:
                if (a["affinity"], a["containment"]) > (b["affinity"], b["containment"]):
                    suppressed.add(ga_b)
                    break

    if suppress_partial_containers:
        for ga_b in gas:
            if ga_b in suppressed:
                continue
            b = ga_best[ga_b]
            if not b["is_container"]:
                continue
            hb = b["hashes"]
            if b["shaded_share"] >= 0.80 and b["containment"] < 0.85:
                suppressed.add(ga_b)
                continue
            for ga_a in gas:
                if ga_a == ga_b or ga_a in suppressed:
                    continue
                a = ga_best[ga_a]
                ha = a["hashes"]
                if not ha or not hb:
                    continue
                if len(hb & ha) / len(hb) >= 0.85:
                    if (not a["is_container"]) or (a["containment"] > b["containment"] + 0.05):
                        suppressed.add(ga_b)
                        break

    recovered: list[RecoveredComponent] = []
    for ga, info in sorted(ga_best.items()):
        if ga in suppressed:
            continue
        top_items = info["top_items"]
        first_entry = index.entries[top_items[0][0]]
        versions = sorted({index.entries[idx].version for idx, _, _ in top_items})
        ref_size = len(first_entry.unqualified_hashes)
        matched_n = info["best_count"]
        containment = info["containment"]
        certain_in_db = len(versions) == 1 and containment >= 0.95
        class_names: list[str] = []
        if query_hash_to_names:
            class_names = sorted({n for h in info["hashes"] for n in query_hash_to_names.get(h, ())})[:50]
        conf = round(min(1.0, 0.55 * containment + 0.25 * info["affinity"] + (0.20 if len(versions) == 1 else 0.05)), 4)
        recovered.append(
            RecoveredComponent(
                group=first_entry.group,
                artifact=first_entry.artifact,
                ga=ga,
                candidate_versions=versions,
                matched_classes=matched_n,
                reference_classes=ref_size,
                containment=containment,
                affinity=info["affinity"],
                certain_in_db=certain_in_db,
                sources=["bytecode-v3-legacy"],
                confidence_score=conf,
                matched_class_names=class_names,
                relocation_rule=info["rule_str"],
            )
        )
    return recovered
