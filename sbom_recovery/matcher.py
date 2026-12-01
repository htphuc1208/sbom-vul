"""Per-GA scoped + origin5 matcher with Relocation-Prefix Coherence, Container Suppression, and Advisory-Equivalence.

Key properties:
  1. Per-GA scoped matching prevents nearby wrappers in the reference DB from
     consuming shared class hashes and shadowing embedded upstreams.
  2. Relocation-Prefix Coherence ensures matched classes of a candidate library share
     a consistent relocation rewrite rule (ref_prefix -> query_prefix), preventing
     incoherent cross-library collisions (e.g., commons-lang3 + collections4 + log4j
     accidentally triggering commons-text in fat JARs like tika-app).
  3. Core-vs-Relocated Balance Guard rejects libraries matched exclusively via their
     shaded/internal third-party bundle (e.g., MutabilityDetector/internal/*).
  4. Automatic Container Detection & Asymmetric Wrapper Suppression prevents sibling
     shaded wrappers (flink-shaded-netty, flink-shaded-jackson, hadoop-shaded-protobuf)
     from being hallucinated into unrelated JARs while preserving atomic upstreams.
  5. origin5 (reference-side package affinity + containment within 5% count band)
     suppresses byte-identical repackaged clones (ServiceMix, jcasbin).
  6. SQLite-backed ReferenceStore for fast CLI/Studio startup without re-parsing 30MB JSON.
"""

from __future__ import annotations

import collections
import json
import re
import sqlite3
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

MIN_MATCH = 3
MIN_CONTAIN = 0.10

_RELOCATED_PKG_SEGMENTS = frozenset({"shaded", "thirdparty", "repackaged", "vendored", "shadow", "relocated"})
_INTERNAL_PKG_SEGMENTS = _RELOCATED_PKG_SEGMENTS | {"internal"}


def _has_seg(pkg: str, segs: frozenset[str]) -> bool:
    if not pkg:
        return False
    return any(part.lower() in segs for part in pkg.split("/"))


def _relocation_rewrite(ref_pkg: str, qry_pkg: str) -> tuple[str, str]:
    """Infer minimal (ref_prefix, qry_prefix) package rewrite by stripping shared trailing segments.

    Examples:
      ('org/apache/commons/io/input', 'org/apache/commons/io/input') -> ('', '')
      ('org/apache/commons/text/lookup', 'org/example/shaded/commons/text/lookup') -> ('org/apache', 'org/example/shaded')
      ('io/netty/handler/codec/http2', 'io/grpc/netty/shaded/io/netty/handler/codec/http2') -> ('', 'io/grpc/netty/shaded')
    """
    if ref_pkg == qry_pkg:
        return ("", "")
    rp = ref_pkg.split("/") if ref_pkg else []
    qp = qry_pkg.split("/") if qry_pkg else []
    # Strip matching trailing segments
    k = 0
    limit = min(len(rp), len(qp))
    while k < limit and rp[len(rp) - 1 - k] == qp[len(qp) - 1 - k]:
        k += 1
    r_pre = "/".join(rp[: len(rp) - k])
    q_pre = "/".join(qp[: len(qp) - k])
    # If there is zero common package suffix, group by the top-2 query package prefix so
    # unrelated classes in the same non-matching package don't merge with other unrelated packages,
    # while flat-relocated classes (e.g. a/b/c -> x/y/z) still cohere under x/y.
    if k == 0:
        r_pre = "/".join(rp[:2])
        q_pre = "/".join(qp[:3])
    return (r_pre, q_pre)


@dataclass
class ReferenceEntry:
    group: str
    artifact: str
    version: str
    unqualified_hashes: set[int]
    qualified_hashes: set[int] = field(default_factory=set)
    hash_to_pkg: dict[int, str] = field(default_factory=dict)
    jar_sha256: str = ""
    url: str = ""

    @property
    def ga(self) -> str:
        return f"{self.group}:{self.artifact}"

    @property
    def gav(self) -> str:
        return f"{self.group}:{self.artifact}:{self.version}"


@dataclass
class RecoveredComponent:
    group: str
    artifact: str
    ga: str
    candidate_versions: list[str]
    matched_classes: int
    reference_classes: int
    containment: float
    affinity: float
    certain_in_db: bool
    sources: list[str]  # e.g. ["bytecode", "pom.properties", "dependencies_file"]
    advisory_equivalence: str = "UNASSESSED"  # SINGLETON | ADVISORY_EQUIVALENT | ADVISORY_AMBIGUOUS | UNASSESSED
    equivalence_classes: list[dict[str, Any]] = field(default_factory=list)
    disputed_advisories: list[str] = field(default_factory=list)
    common_advisories: list[str] = field(default_factory=list)
    confidence_score: float = 0.0
    matched_class_names: list[str] = field(default_factory=list)
    relocation_rule: str = ""  # e.g. "org/apache -> org/example/shaded"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ReferenceIndex:
    """In-memory inverted index over reference JAR fingerprints with automatic container detection."""

    def __init__(self, entries: list[ReferenceEntry]):
        self.entries = entries
        self.by_hash: dict[int, list[int]] = collections.defaultdict(list)
        self.by_ga: dict[str, list[int]] = collections.defaultdict(list)
        for idx, entry in enumerate(entries):
            self.by_ga[entry.ga].append(idx)
            for h in entry.unqualified_hashes:
                self.by_hash[h].append(idx)

        # Precompute per-entry core/relocated package ratios and per-GA container status
        self._entry_core_count: list[int] = []
        self._entry_shaded_share: list[float] = []
        for entry in entries:
            if entry.hash_to_pkg:
                core = sum(1 for p in entry.hash_to_pkg.values() if not _has_seg(p, _INTERNAL_PKG_SEGMENTS))
                shaded = sum(1 for p in entry.hash_to_pkg.values() if _has_seg(p, _RELOCATED_PKG_SEGMENTS))
                self._entry_core_count.append(core)
                self._entry_shaded_share.append(shaded / max(1, len(entry.hash_to_pkg)))
            else:
                self._entry_core_count.append(len(entry.unqualified_hashes))
                self._entry_shaded_share.append(0.0)

        self.container_gas: set[str] = self._detect_container_gas()

    def _detect_container_gas(self) -> set[str]:
        """Identify wrapper/container GAs in the DB automatically.

        A GA W is marked as a container if:
          (a) >= 80% of W's classes live under relocated/shaded package segments, OR
          (b) W strictly embeds another GA U in the DB (|H_U| >= 10, |H_W| > 1.15 * |H_U|,
              and |H_U & H_W| / |H_U| >= 0.80).
        """
        containers: set[str] = set()
        ga_rep_hashes: dict[str, set[int]] = {}
        for ga, idxs in self.by_ga.items():
            # Pick representative (largest) entry for GA
            best_idx = max(idxs, key=lambda i: len(self.entries[i].unqualified_hashes))
            ga_rep_hashes[ga] = self.entries[best_idx].unqualified_hashes
            if self._entry_shaded_share[best_idx] >= 0.80:
                containers.add(ga)

        # Check subset containment via inverted index (fast: only inspect co-occurring GAs).
        # Only non-shaded atomic GAs can classify a larger GA as a container (prevents a
        # minimized shaded wrapper like hadoop-shaded-protobuf from tagging protobuf-java as a container).
        for ga_u, hu in ga_rep_hashes.items():
            if len(hu) < 10 or ga_u in containers:
                continue
            overlap_counts: dict[str, int] = collections.Counter()
            for h in hu:
                seen_gas: set[str] = set()
                for idx in self.by_hash.get(h, ()):
                    g = self.entries[idx].ga
                    if g != ga_u and g not in seen_gas:
                        seen_gas.add(g)
                        overlap_counts[g] += 1
            for ga_w, ov in overlap_counts.items():
                if ov / len(hu) >= 0.80:
                    hw = ga_rep_hashes[ga_w]
                    if len(hw) > len(hu) * 1.15:
                        containers.add(ga_w)
        return containers

    def _affinity(self, idx: int, matched_hashes: set[int]) -> float:
        entry = self.entries[idx]
        if not entry.hash_to_pkg:
            return 0.0
        segs = {seg for h in matched_hashes for seg in entry.hash_to_pkg.get(h, "").split("/") if seg}
        toks = set(re.split(r"[.\-_]", f"{entry.group}.{entry.artifact}")) - {""}
        if not toks:
            return 0.0
        return round(len(toks & segs) / len(toks), 6)

    def _hits(self, query_hashes: set[int]) -> dict[int, set[int]]:
        hits: dict[int, set[int]] = collections.defaultdict(set)
        for h in query_hashes:
            for idx in self.by_hash.get(h, ()):
                hits[idx].add(h)
        return hits

    def _coherent_subset(
        self,
        idx: int,
        matched: set[int],
        query_hash_to_names: dict[int, set[str]] | None,
    ) -> tuple[set[int], str]:
        """Keep the largest relocation-coherent subset of matched hashes for entry `idx`.

        When a real library is embedded (unrelocated OR relocated by Shade/Shadow), its classes
        share a single consistent package rewrite rule (ref_prefix -> qry_prefix). Accidental
        cross-library collisions (e.g. commons-lang3 + collections4 + log4j matching tiny classes
        in commons-text) scatter across incompatible rewrite rules and fail to reach min_contain.
        """
        if not query_hash_to_names:
            return matched, ""
        entry = self.entries[idx]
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
                rules_for_h.add(_relocation_rewrite(rpkg, qpkg))
            if not rules_for_h:
                unscoped.add(h)
            else:
                for rule in rules_for_h:
                    buckets[rule].add(h)

        if not buckets:
            return matched, ""

        # Merge compatible rules that share the exact same non-empty (r_pre, q_pre) or identity
        best_rule, best_set = max(buckets.items(), key=lambda kv: (len(kv[1]), kv[0] == ("", "")))
        # Also include unscoped hashes (e.g. default-package classes) only if best_set is non-trivial
        coherent = set(best_set) | unscoped
        rule_str = f"{best_rule[0]} -> {best_rule[1]}" if best_rule != ("", "") else "unrelocated"
        return coherent, rule_str

    def _is_relocated_only_collision(self, idx: int, matched: set[int]) -> bool:
        """Reject libraries matched exclusively through their shaded/internal bundled dependencies."""
        entry = self.entries[idx]
        if not entry.hash_to_pkg or not matched:
            return False
        total = len(entry.unqualified_hashes)
        cont = len(matched) / max(1, total)
        if cont >= 0.85:
            return False
        core_total = self._entry_core_count[idx]
        if core_total < 10:
            return False
        core_matched = sum(
            1 for h in matched if h in entry.hash_to_pkg and not _has_seg(entry.hash_to_pkg[h], _INTERNAL_PKG_SEGMENTS)
        )
        # Library has >= 10 core classes of its own, yet < 5% of matched classes are core (e.g. MutabilityDetector/internal/*)
        return core_matched == 0 or (core_matched / len(matched) < 0.05 and core_matched < 3)

    def match_scoped_origin5(
        self,
        query_unqualified: set[int],
        *,
        query_hash_to_names: dict[int, set[str]] | None = None,
        min_match: int = MIN_MATCH,
        min_contain: float = MIN_CONTAIN,
        band: float = 0.95,
        suppress_partial_containers: bool = True,
    ) -> list[RecoveredComponent]:
        """Per-GA scoped matching with Relocation-Prefix Coherence, Core-vs-Relocated Guard,
        Container Suppression, and origin5 clone deduplication.
        """
        hits = self._hits(query_unqualified)
        per_ga: dict[str, list[tuple[int, set[int], str]]] = collections.defaultdict(list)
        for idx, raw_matched in hits.items():
            total = len(self.entries[idx].unqualified_hashes)
            if not total or len(raw_matched) < min_match or (len(raw_matched) / total) < min_contain:
                continue
            coherent, rule_str = self._coherent_subset(idx, raw_matched, query_hash_to_names)
            if len(coherent) < min_match or (len(coherent) / total) < min_contain:
                continue
            if self._is_relocated_only_collision(idx, coherent):
                continue
            per_ga[self.entries[idx].ga].append((idx, coherent, rule_str))

        if not per_ga:
            return []

        # Summarize best score per GA
        ga_best: dict[str, dict[str, Any]] = {}
        for ga, items in per_ga.items():
            best_count = max(len(m) for _, m, _ in items)
            top_items = [(idx, m, r) for idx, m, r in items if len(m) == best_count]
            union_hashes = set().union(*(m for _, m, _ in top_items))
            best_aff = max(self._affinity(idx, m) for idx, m, _ in top_items)
            best_cont = max(len(m) / len(self.entries[idx].unqualified_hashes) for idx, m, _ in top_items)
            best_shaded = min(self._entry_shaded_share[idx] for idx, _, _ in top_items)
            ga_best[ga] = {
                "ga": ga,
                "best_count": best_count,
                "top_items": top_items,
                "hashes": union_hashes,
                "affinity": best_aff,
                "containment": round(best_cont, 6),
                "is_container": ga in self.container_gas,
                "shaded_share": best_shaded,
                "rule_str": top_items[0][2],
            }

        suppressed: set[str] = set()
        gas = list(ga_best.keys())

        # Step 2a: Suppress byte-identical repackaged clones (ServiceMix, jcasbin) via 2-way overlap + origin5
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
                overlap_b = len(hb & ha) / len(hb)
                overlap_a = len(hb & ha) / len(ha)
                if overlap_b >= 0.85 and overlap_a >= 0.85 and a["best_count"] >= b["best_count"] * band:
                    if (a["affinity"], a["containment"]) > (b["affinity"], b["containment"]):
                        suppressed.add(ga_b)
                        break

        # Step 2b: Asymmetric suppression of partial/redundant shaded containers
        # (NEVER suppresses atomic upstreams — protects anti-wrapper-shadowing!)
        if suppress_partial_containers:
            for ga_b in gas:
                if ga_b in suppressed:
                    continue
                b = ga_best[ga_b]
                if not b["is_container"]:
                    continue
                hb = b["hashes"]
                # Rule i: A pure shaded wrapper (>= 80% /shaded/ or /thirdparty/) with partial containment < 0.85
                # is a transitive sibling collision (e.g. flink-shaded-netty in grpc-netty-shaded,
                # flink-shaded-jackson in tika-app, hadoop-shaded-protobuf in deb-protobuf).
                if b["shaded_share"] >= 0.80 and b["containment"] < 0.85:
                    suppressed.add(ga_b)
                    continue
                # Rule ii: A container whose matched hashes are >= 85% covered by another strictly
                # higher-containment candidate (e.g. flink-shaded-netty covered by grpc-netty-shaded,
                # or hadoop-shaded-protobuf covered by protobuf-java) is redundant.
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
            first_entry = self.entries[top_items[0][0]]
            versions = sorted({self.entries[idx].version for idx, _, _ in top_items})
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
                    sources=["bytecode"],
                    confidence_score=conf,
                    matched_class_names=class_names,
                    relocation_rule=info["rule_str"],
                )
            )
        return recovered

    def match_greedy_origin5(
        self,
        query_unqualified: set[int],
        *,
        min_match: int = MIN_MATCH,
        min_contain: float = MIN_CONTAIN,
        band: float = 0.95,
    ) -> list[RecoveredComponent]:
        """Legacy greedy origin5 baseline (for wrapper-shadowing comparison)."""
        remaining = set(query_unqualified)
        out_by_ga: dict[str, RecoveredComponent] = {}
        while remaining:
            hits = self._hits(remaining)
            ok = {
                idx: m
                for idx, m in hits.items()
                if self.entries[idx].unqualified_hashes
                and len(m) >= min_match
                and len(m) / len(self.entries[idx].unqualified_hashes) >= min_contain
            }
            if not ok:
                break
            best_n = max(len(m) for m in ok.values())
            floor = best_n * band
            tied = {idx: m for idx, m in ok.items() if len(m) >= floor}
            comp_scores: dict[str, tuple[float, float]] = collections.defaultdict(lambda: (-1.0, -1.0))
            for idx, m in tied.items():
                ga = self.entries[idx].ga
                sc = (self._affinity(idx, m), round(len(m) / len(self.entries[idx].unqualified_hashes), 6))
                if sc > comp_scores[ga]:
                    comp_scores[ga] = sc
            max_sc = max(comp_scores.values())
            best_gas = {ga for ga, sc in comp_scores.items() if sc == max_sc}
            top_n = max(len(tied[idx]) for idx in tied if self.entries[idx].ga in best_gas)
            winners = [idx for idx in tied if self.entries[idx].ga in best_gas and len(tied[idx]) == top_n]
            for ga in sorted(best_gas):
                w_ga = [idx for idx in winners if self.entries[idx].ga == ga]
                if not w_ga or ga in out_by_ga:
                    continue
                first = self.entries[w_ga[0]]
                versions = sorted({self.entries[idx].version for idx in w_ga})
                m_set = ok[w_ga[0]]
                cont = round(len(m_set) / len(first.unqualified_hashes), 6)
                aff = self._affinity(w_ga[0], m_set)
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

    def match_exact_unshade(self, query_unqualified: set[int]) -> list[RecoveredComponent]:
        """Exact 100%-class matching rule of Unshade (`qualified_hashes <@ ?` / unqualified)."""
        hits = self._hits(query_unqualified)
        per_ga: dict[str, list[int]] = collections.defaultdict(list)
        for idx, m in hits.items():
            ref_u = self.entries[idx].unqualified_hashes
            if ref_u and len(m) == len(ref_u):
                per_ga[self.entries[idx].ga].append(idx)
        out: list[RecoveredComponent] = []
        for ga, idxs in sorted(per_ga.items()):
            first = self.entries[idxs[0]]
            versions = sorted({self.entries[i].version for i in idxs})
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

    def save_sqlite(self, db_path: Path, *, profile: str = "norm", metadata: dict[str, Any] | None = None) -> None:
        """Persist ReferenceIndex into a compact SQLite file for fast CLI/Studio startup."""
        db_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = db_path.with_suffix(db_path.suffix + ".tmp")
        tmp.unlink(missing_ok=True)
        conn = sqlite3.connect(tmp)
        try:
            conn.executescript(
                """
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
                CREATE TABLE refs (
                    id INTEGER PRIMARY KEY,
                    grp TEXT NOT NULL,
                    artifact TEXT NOT NULL,
                    version TEXT NOT NULL,
                    jar_sha256 TEXT,
                    url TEXT
                );
                CREATE TABLE ref_hashes (
                    ref_id INTEGER NOT NULL,
                    h INTEGER NOT NULL,
                    pkg TEXT
                );
                CREATE INDEX idx_ref_hashes_ref ON ref_hashes(ref_id);
                """
            )
            conn.execute("INSERT INTO meta VALUES (?, ?)", ("profile", profile))
            if metadata:
                conn.execute("INSERT INTO meta VALUES (?, ?)", ("metadata", json.dumps(metadata)))
            for idx, e in enumerate(self.entries):
                conn.execute(
                    "INSERT INTO refs VALUES (?, ?, ?, ?, ?, ?)",
                    (idx, e.group, e.artifact, e.version, e.jar_sha256, e.url),
                )
                rows = [(idx, h, e.hash_to_pkg.get(h, "")) for h in e.unqualified_hashes]
                conn.executemany("INSERT INTO ref_hashes VALUES (?, ?, ?)", rows)
            conn.commit()
        finally:
            conn.close()
        tmp.replace(db_path)

    @classmethod
    def load_sqlite(cls, db_path: Path) -> "ReferenceIndex":
        """Load ReferenceIndex quickly from a SQLite watchlist/reference DB."""
        conn = sqlite3.connect(db_path)
        try:
            refs_raw = conn.execute("SELECT id, grp, artifact, version, jar_sha256, url FROM refs ORDER BY id").fetchall()
            hashes_by_id: dict[int, set[int]] = collections.defaultdict(set)
            pkgs_by_id: dict[int, dict[int, str]] = collections.defaultdict(dict)
            for ref_id, h, pkg in conn.execute("SELECT ref_id, h, pkg FROM ref_hashes"):
                hashes_by_id[ref_id].add(h)
                if pkg:
                    pkgs_by_id[ref_id][h] = pkg
            entries = [
                ReferenceEntry(
                    group=g,
                    artifact=a,
                    version=v,
                    unqualified_hashes=hashes_by_id[rid],
                    hash_to_pkg=pkgs_by_id[rid],
                    jar_sha256=sha or "",
                    url=url or "",
                )
                for rid, g, a, v, sha, url in refs_raw
                if hashes_by_id[rid]
            ]
        finally:
            conn.close()
        return cls(entries)


def classify_advisory_equivalence(
    component: RecoveredComponent,
    advisories_by_version: dict[str, set[str]],
) -> RecoveredComponent:
    """Partition candidate_versions into advisory-equivalence classes at the active snapshot.

    advisories_by_version maps version -> set of advisory/CVE IDs affecting (ga, version).
    """
    versions = component.candidate_versions
    if not versions:
        component.advisory_equivalence = "UNASSESSED"
        return component

    if any(v not in advisories_by_version for v in versions):
        component.advisory_equivalence = "UNASSESSED"
        return component

    buckets: dict[frozenset[str], list[str]] = collections.defaultdict(list)
    for v in versions:
        buckets[frozenset(advisories_by_version[v])].append(v)

    eq_classes = [
        {
            "advisories": sorted(adv_set),
            "versions": sorted(vs),
            "representative": sorted(vs)[0],
            "advisory_count": len(adv_set),
        }
        for adv_set, vs in sorted(buckets.items(), key=lambda item: (-len(item[0]), sorted(item[1])[0]))
    ]
    all_advs = set().union(*(advisories_by_version[v] for v in versions))
    common_advs = set.intersection(*(advisories_by_version[v] for v in versions))
    disputed_advs = all_advs - common_advs

    component.equivalence_classes = eq_classes
    component.common_advisories = sorted(common_advs)
    component.disputed_advisories = sorted(disputed_advs)

    if len(versions) == 1:
        component.advisory_equivalence = "SINGLETON"
    elif len(eq_classes) == 1:
        component.advisory_equivalence = "ADVISORY_EQUIVALENT"
    else:
        component.advisory_equivalence = "ADVISORY_AMBIGUOUS"
    return component
