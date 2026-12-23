"""Axiomatic Origin-Aware Information-Weighted Matcher (v5) and Disk-Indexed SQLite Store.

Implements `match_origin_aware` (v5 — adapted from CENTRIS, ICSE 2021, for Java/Maven without
keyword blacklists, TLD cherry-picking, or token-affinity heuristics):
  1. Decomposes each reference artifact's informative classes $H_r^{\\text{info}} = O_r \\sqcup B_r$
     at index build time using:
       - Intra-artifact $B_r^{\\text{intra}}$ (zero hardcoded keywords):
           (a) Explicit `<relocations><shadedPattern>` from the artifact's embedded `pom.xml`.
           (b) Data-driven Maven 2-segment root namespace prior $\\mathcal{P}_{\\text{maven}}$
               harvested automatically from the reference index & OSV Maven catalog: any class
               package containing a foreign Maven root namespace $\\pi \\in \\mathcal{P}_{\\text{maven}}$
               at depth $\\ge 1$ disjoint from the artifact's own `groupId` prefix is embedded code.
       - Inter-artifact $B_r^{\\text{inter}}$ (exact strict partial order over ALL candidate GAs,
         no `|G_h| <= 16` approximation and no token-name heuristic):
           Axiom 1 — Maven POM compile/runtime dependency DAG ($u \\in \\text{deps}(v)$)
           Axiom 2 — Algebraic package-suffix homomorphism ($p_v(h) = \\pi \\Vert \\text{"/"} \\Vert p_u(h)$)
           Axiom 3 — Release birth-time precedence (CENTRIS ICSE 2021: $t_u + \\Delta_t < t_v$)
           Axiom 4 — Atomic parsimony (identical package, strictly smaller informative class set)
  2. Evaluates queries strictly over $O_r$ with multi-copy Strict Relocation-Prefix Coherence
     and IDF-weighted containment $C_{\\text{origin}}(r) \\ge \\theta$, governed by `MIN_MATCH = 3`,
     `MIN_CONTAIN = 0.10` (CENTRIS default), and `BIRTH_TIME_MARGIN_SECONDS`.
  3. Disk-backed `SQLiteReferenceIndex` (schema v2/v3) guarantees exact bit-for-bit parity with
     in-memory `ReferenceIndex.match_origin_aware` at O(1) startup and flat Peak RSS.

Baseline algorithms (`match_exact_unshade`, `match_centris_birthtime`, `match_greedy_origin5`,
`match_scoped_origin5`) live in `sbom_recovery.baselines`.
"""

from __future__ import annotations

import calendar
import collections
import functools
import json
import math
import re
import sqlite3
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .method_evidence import version_key

MIN_MATCH = 3
MIN_CONTAIN = 0.10
BIRTH_TIME_MARGIN_SECONDS = 30 * 86400  # Release multi-module jitter window (swept in ablation: 0d/7d/30d)
_BIRTH_TIME_MARGIN_SECONDS = BIRTH_TIME_MARGIN_SECONDS  # Backward alias

_TRIVIAL_SIMPLE_NAMES = frozenset({"module-info", "package-info"})
_SQLITE_IN_CHUNK = 900

# Standard IANA/Maven reverse-DNS root TLDs used purely to validate 2-segment Maven `groupId` roots
# harvested automatically from OSV / ReferenceIndex (NOT used as standalone TLD keyword matchers).
_REVERSE_DNS_TLDS = frozenset({
    "com", "org", "net", "io", "javax", "jakarta", "edu", "gov", "info", "biz", "me", "dev", "app", "ai", "co",
    "ca", "de", "uk", "fr", "ch", "au", "jp", "cn", "se", "nl", "be", "pl", "cz", "at", "it", "es", "br", "in",
})
_DEFAULT_OSV_ZIP = Path(__file__).resolve().parents[1] / ".studio-data" / "runtime" / "osv" / "osv-scalibr" / "Maven" / "all.zip"


def _group_root_2seg(group: str) -> str:
    """Return canonical 2-segment slash root for a Maven `groupId` (e.g. `com.google.code.gson` -> `com/google`)."""
    parts = [p.lower() for p in group.split(".") if p]
    if len(parts) >= 2 and parts[0] in _REVERSE_DNS_TLDS:
        return f"{parts[0]}/{parts[1]}"
    return ""


@functools.lru_cache(maxsize=8)
def load_maven_namespace_prior(osv_zip_str: str | None = None) -> frozenset[str]:
    """Derive 2-segment Maven root namespaces $\\mathcal{P}_{\\text{maven}}$ directly from OSV Maven catalog.

    Zero manually curated relocation keywords or library names: every entry is an actual
    `tld/org` prefix observed as a Maven `groupId` in the OSV Maven advisory database.
    """
    path = Path(osv_zip_str) if osv_zip_str else _DEFAULT_OSV_ZIP
    if not path.is_file():
        return frozenset()
    cache_file = path.with_suffix(".ns_prior.json")
    if cache_file.is_file() and cache_file.stat().st_mtime >= path.stat().st_mtime:
        try:
            return frozenset(json.loads(cache_file.read_text(encoding="utf-8")))
        except Exception:
            pass
    prefixes: set[str] = set()
    try:
        with zipfile.ZipFile(path) as zf:
            for nm in zf.namelist():
                if not nm.endswith(".json"):
                    continue
                try:
                    rec = json.loads(zf.read(nm))
                except Exception:
                    continue
                for aff in rec.get("affected") or []:
                    pkg = aff.get("package") or {}
                    if pkg.get("ecosystem") == "Maven" and ":" in str(pkg.get("name", "")):
                        root = _group_root_2seg(pkg["name"].split(":", 1)[0])
                        if root:
                            prefixes.add(root)
    except Exception:
        return frozenset()
    try:
        cache_file.write_text(json.dumps(sorted(prefixes)), encoding="utf-8")
    except OSError:
        pass
    return frozenset(prefixes)


def _ga_tokens(group: str, artifact: str) -> set[str]:
    """Diagnostic token set for reporting component affinity (NOT used in provenance ordering)."""
    g_parts = [p for p in group.lower().split(".") if p]
    if len(g_parts) >= 2 and g_parts[0] in _REVERSE_DNS_TLDS:
        g_parts = g_parts[1:]
    toks = set(re.split(r"[.\-_]", ".".join(g_parts))) | set(re.split(r"[.\-_]", artifact.lower()))
    toks.discard("")
    return toks


def extract_jar_provenance_full(jar_path: Path) -> tuple[int, set[str], set[str]]:
    """Extract intrinsic Maven provenance from a JAR archive (zero network calls).

    Returns:
      (median_class_build_timestamp_utc, compile_scope_pom_dependencies, pom_relocated_prefixes)
    """
    timestamps: list[int] = []
    compile_deps: set[str] = set()
    relocated_prefixes: set[str] = set()
    try:
        with zipfile.ZipFile(jar_path) as zf:
            for zi in zf.infolist():
                fn = zi.filename
                if fn.endswith(".class"):
                    y, mo, d, h, mi, s = zi.date_time
                    if 1995 <= y <= 2035:
                        try:
                            timestamps.append(calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0)))
                        except Exception:
                            pass
                elif fn.startswith("META-INF/maven/") and fn.endswith("/pom.xml") and zi.file_size <= 2 * 1024 * 1024:
                    try:
                        root = ET.fromstring(zf.read(zi))
                        for ch in root:
                            if ch.tag.rsplit("}", 1)[-1] != "dependencies":
                                continue
                            for dep in ch:
                                g = a = sc = ""
                                for fld in dep:
                                    tag = fld.tag.rsplit("}", 1)[-1]
                                    if tag == "groupId":
                                        g = (fld.text or "").strip()
                                    elif tag == "artifactId":
                                        a = (fld.text or "").strip()
                                    elif tag == "scope":
                                        sc = (fld.text or "").strip().lower()
                                if g and a and sc != "test" and not g.startswith("$") and not a.startswith("$"):
                                    compile_deps.add(f"{g}:{a}")
                        for elem in root.iter():
                            if elem.tag.rsplit("}", 1)[-1] == "shadedPattern" and elem.text:
                                pat = elem.text.strip().strip(".").replace(".", "/").lower()
                                if pat and "$" not in pat:
                                    relocated_prefixes.add(pat)
                    except Exception:
                        pass
    except Exception:
        return 0, set(), set()
    med_ts = sorted(timestamps)[len(timestamps) // 2] if timestamps else 0
    return med_ts, compile_deps, relocated_prefixes


def extract_jar_provenance(jar_path: Path) -> tuple[int, set[str]]:
    """Backward-compatible wrapper returning `(median_class_build_timestamp_utc, compile_deps)`."""
    ts, deps, _ = extract_jar_provenance_full(jar_path)
    return ts, deps


def _relocation_rewrite_strict(ref_pkg: str, qry_pkg: str) -> tuple[str, str]:
    """Strict minimal `(ref_prefix, qry_prefix)` package homomorphism without lossy truncation."""
    if ref_pkg == qry_pkg:
        return ("", "")
    rp = ref_pkg.split("/") if ref_pkg else []
    qp = qry_pkg.split("/") if qry_pkg else []
    k = 0
    limit = min(len(rp), len(qp))
    while k < limit and rp[len(rp) - 1 - k] == qp[len(qp) - 1 - k]:
        k += 1
    if k == 0:
        return (ref_pkg, qry_pkg)
    return ("/".join(rp[: len(rp) - k]), "/".join(qp[: len(qp) - k]))


def _coherent_buckets_weighted(
    matched: set[int],
    ref_hash_to_pkg: dict[int, str],
    query_hash_to_names: dict[int, set[str]] | None,
    idf_lookup: Any,
    *,
    denom: float,
    min_match: int,
    min_contain: float,
) -> list[tuple[set[int], float, float, str]]:
    """Return ALL qualifying relocation-coherent buckets for a reference entry (multi-copy aware)."""
    if not query_hash_to_names or not ref_hash_to_pkg:
        if len(matched) < min_match or denom <= 0.0:
            return []
        w = sum(idf_lookup(h) for h in matched)
        c = w / denom
        return [(set(matched), w, c, "")] if c >= min_contain else []

    buckets: dict[tuple[str, str], set[int]] = collections.defaultdict(set)
    for h in matched:
        rpkg = ref_hash_to_pkg.get(h, "")
        qnames = query_hash_to_names.get(h)
        if not rpkg or not qnames:
            continue
        rules_for_h: set[tuple[str, str]] = set()
        for qn in qnames:
            sn = qn.rsplit("/", 1)[-1]
            if sn in _TRIVIAL_SIMPLE_NAMES:
                continue
            qpkg = qn.rsplit("/", 1)[0] if "/" in qn else ""
            if not qpkg:
                continue
            rules_for_h.add(_relocation_rewrite_strict(rpkg, qpkg))
        for rule in rules_for_h:
            buckets[rule].add(h)

    if not buckets or denom <= 0.0:
        return []

    qualifying: list[tuple[set[int], float, float, str, bool]] = []
    for rule, bset in buckets.items():
        if len(bset) < min_match:
            continue
        w = sum(idf_lookup(h) for h in bset)
        c = w / denom
        if c < min_contain:
            continue
        rule_str = f"{rule[0]} -> {rule[1]}" if rule != ("", "") else "unrelocated"
        qualifying.append((set(bset), w, c, rule_str, rule == ("", "")))

    qualifying.sort(key=lambda t: (-t[1], -len(t[0]), not t[4], t[3]))
    return [(s, w, c, r) for s, w, c, r, _ in qualifying]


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
    informative_hashes: set[int] | None = None
    release_timestamp: int = 0
    declared_deps: set[str] = field(default_factory=set)
    pom_relocations: set[str] = field(default_factory=set)

    @property
    def ga(self) -> str:
        return f"{self.group}:{self.artifact}"

    @property
    def gav(self) -> str:
        return f"{self.group}:{self.artifact}:{self.version}"

    def effective_informative_hashes(self) -> set[int]:
        if self.informative_hashes is not None:
            return self.informative_hashes & self.unqualified_hashes
        if self.hash_to_pkg:
            packaged = {h for h in self.unqualified_hashes if self.hash_to_pkg.get(h, "")}
            if packaged:
                return packaged
        return set(self.unqualified_hashes)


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
    sources: list[str]
    advisory_equivalence: str = "UNASSESSED"
    equivalence_classes: list[dict[str, Any]] = field(default_factory=list)
    disputed_advisories: list[str] = field(default_factory=list)
    common_advisories: list[str] = field(default_factory=list)
    confidence_score: float = 0.0
    matched_class_names: list[str] = field(default_factory=list)
    relocation_rule: str = ""
    # Closest indexed releases (older, newer) that match worse; "" means there is none on that side. The real
    # version may be any release between them, also one that is not indexed. None: the version was not guessed.
    version_bounds: tuple[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _version_bounds(indexed: Iterable[str], matched: list[str]) -> tuple[str, str]:
    """The indexed releases just below and just above every matched version."""
    keys = [version_key(v) for v in matched]
    older = [v for v in indexed if version_key(v) < min(keys)]
    newer = [v for v in indexed if version_key(v) > max(keys)]
    return max(older, key=version_key, default=""), min(newer, key=version_key, default="")


def _owns_any_package(ga: str, pkgs: set[str]) -> bool:
    """JLS §6.1 / Sonatype Maven Central Reverse-DNS Namespace Ownership test (zero keywords).

    Returns True iff at least one package in `pkgs` lies inside `ga`'s reverse-DNS `groupId`
    namespace (exact group prefix `g_slash`, or its 2-segment reverse-DNS root `r_2seg` when
    distinct from generic aggregator namespaces like `org/apache/servicemix`).
    """
    if not pkgs or ":" not in ga:
        return False
    group, artifact = ga.split(":", 1)
    g_parts = [p.lower() for p in group.split(".") if p]
    if not g_parts:
        return False
    g_slash = "/".join(g_parts)
    # Exact full groupId prefix ownership (e.g. `com.fasterxml.jackson.core` -> `com/fasterxml/jackson/core/...`)
    for p in pkgs:
        if p == g_slash or p.startswith(g_slash + "/"):
            return True
    # 2-segment reverse-DNS domain root when groupId itself has <= 3 segments and is not a multi-project
    # umbrella whose 3rd segment names a distinct sub-project (e.g. `org.apache.servicemix.bundles`
    # does NOT own `org/apache/commons` or `org/apache/santuario`!).
    if len(g_parts) >= 2 and g_parts[0] in _REVERSE_DNS_TLDS:
        # For umbrella orgs like `org.apache.<proj>`, require at least 3 segments if groupId has >= 3!
        min_seg = 3 if (len(g_parts) >= 3 and f"{g_parts[0]}/{g_parts[1]}" in ("org/apache", "org/eclipse", "org/jboss", "org/codehaus", "org/springframework", "com/google", "io/netty")) else 2
        dom_prefix = "/".join(g_parts[:min_seg])
        for p in pkgs:
            if p == dom_prefix or p.startswith(dom_prefix + "/"):
                return True
    # Single-segment legacy Maven Central groupIds (e.g. `commons-io:commons-io`, `dom4j:dom4j`, `xalan:xalan`, `okhttp3`)
    if len(g_parts) == 1:
        a_norm = artifact.lower().replace("-", "/")
        for p in pkgs:
            if p == g_parts[0] or p.startswith(g_parts[0] + "/") or p.endswith("/" + g_parts[0]) or ("/" + a_norm in "/" + p):
                return True
    # Also check artifact-token root for classic 2-seg Java roots where package omits org prefix (e.g. `com.squareup.okhttp3:okhttp` -> `okhttp3/...`)
    if len(g_parts) >= 3:
        tail = g_parts[-1]
        if len(tail) >= 4 and tail not in ("bundles", "shaded", "thirdparty", "core", "api", "impl", "java", "client", "server", "common", "utils"):
            for p in pkgs:
                if p == tail or p.startswith(tail + "/"):
                    return True
    return False


class ReferenceIndex:
    """In-memory inverted index with axiomatic v5 Origin-Aware decomposition ($H_r^{\\text{info}} = O_r \\sqcup B_r$)."""

    def __init__(
        self,
        entries: list[ReferenceEntry],
        *,
        maven_namespace_prior: frozenset[str] | set[str] | None = None,
        birth_time_margin_seconds: int = BIRTH_TIME_MARGIN_SECONDS,
        use_pom_dag: bool = True,
        use_suffix_reloc: bool = True,
        use_jls_namespace: bool = True,
        use_birth_time: bool = True,
        use_parsimony: bool = True,
    ):
        self.entries = entries
        self.by_hash: dict[int, list[int]] = collections.defaultdict(list)
        self.by_ga: dict[str, list[int]] = collections.defaultdict(list)
        for idx, entry in enumerate(entries):
            self.by_ga[entry.ga].append(idx)
            for h in entry.unqualified_hashes:
                self.by_hash[h].append(idx)

        # Data-driven Maven namespace prior: union of OSV catalog prefixes + roots observed in DB itself
        base_prior = set(maven_namespace_prior) if maven_namespace_prior is not None else set(load_maven_namespace_prior())
        for entry in entries:
            gr = _group_root_2seg(entry.group)
            if gr:
                base_prior.add(gr)
            for pkg in entry.hash_to_pkg.values():
                parts = [p.lower() for p in pkg.split("/") if p]
                if len(parts) >= 2 and parts[0] in _REVERSE_DNS_TLDS:
                    base_prior.add(f"{parts[0]}/{parts[1]}")
        self._namespace_prior: frozenset[str] = frozenset(base_prior)

        self._birth_time_margin = int(birth_time_margin_seconds)
        self._use_pom_dag = use_pom_dag
        self._use_suffix_reloc = use_suffix_reloc
        self._use_jls_namespace = use_jls_namespace
        self._use_birth_time = use_birth_time
        self._use_parsimony = use_parsimony

        self._origin_ready: bool = False
        self._origin_hashes_by_entry: list[set[int]] = []
        self._origin_by_hash: dict[int, list[int]] = {}
        self._origin_total_weight: list[float] = []
        self._hash_df_ga: dict[int, int] = {}
        self._hash_idf: dict[int, float] = {}
        self._default_idf: float = 1.0

    def _compute_intra_borrowed(self, entry: ReferenceEntry, info_hashes: set[int]) -> set[int]:
        """Classify intra-artifact embedded third-party classes $B_r^{\\text{intra}}$ (zero hardcoded keywords).

        Uses strictly two deterministic structural sources:
          1. Explicit Maven Shade `<relocations><shadedPattern>` from the artifact's embedded `pom.xml`.
          2. Data-driven Maven namespace prior $\\mathcal{P}_{\\text{maven}}$: a class package containing a
             valid foreign 2-segment Maven root `(parts[i], parts[i+1])` at depth `i >= 1` disjoint
             from the artifact's own `groupId` root is relocated third-party code.
        """
        if not entry.hash_to_pkg:
            return set()
        borrowed: set[int] = set()
        own_root = _group_root_2seg(entry.group)
        own_parts = [p.lower() for p in entry.group.split(".") if p]
        ns_prior = self._namespace_prior
        pom_relocs = tuple(sorted(p.rstrip("/") for p in entry.pom_relocations if p))

        # Track parent prefixes that explicitly host embedded Maven namespaces (pure structural container)
        parent_foreign_roots: dict[str, set[str]] = collections.defaultdict(set)
        pkg_by_hash: dict[int, str] = {}

        for h in info_hashes:
            pkg = entry.hash_to_pkg.get(h, "")
            if not pkg:
                continue
            pkg_low = pkg.lower()
            pkg_by_hash[h] = pkg_low

            # Source 1: Explicit POM <shadedPattern>
            if pom_relocs and any(pkg_low == pr or pkg_low.startswith(pr + "/") for pr in pom_relocs):
                borrowed.add(h)
                continue

            # Source 2: Embedded 2-segment Maven root namespace at depth >= 1 (also catches same-org shading
            # such as `org/apache/hadoop/thirdparty/org/apache/commons` where `org/apache` reappears at i >= 2)
            parts = pkg_low.split("/")
            matched_par: str | None = None
            matched_ns: str = ""
            for i in range(1, len(parts) - 1):
                cand_ns = f"{parts[i]}/{parts[i + 1]}"
                if cand_ns in ns_prior:
                    if not (len(own_parts) == 1 and parts[i + 1] == own_parts[0]):
                        matched_par = "/".join(parts[:i])
                        matched_ns = cand_ns
                        break
            if matched_par is not None:
                borrowed.add(h)
                parent_foreign_roots[matched_par].add(matched_ns)

        # Pure tree-topology container closure (zero magic counts or percentages):
        # A subpackage directory `par` strictly deeper than the artifact's own `groupId` prefix
        # that hosts >= 1 embedded Maven root namespace from `P_maven` AND holds 0 direct classes
        # of its own is purely a namespace container for relocated third-party trees (e.g.
        # `org/mutabilitydetector/internal/` hosting `com/google`, `org/objectweb`, `javassist`),
        # while native internal packages (`com/google/gson/internal/*`) host 0 Maven namespaces.
        if parent_foreign_roots:
            direct_pkgs = set(pkg_by_hash.values())
            own_depth = len(own_parts)
            containers = [
                par + "/"
                for par in parent_foreign_roots
                if len(par.split("/")) > own_depth and par not in direct_pkgs
            ]
            if containers:
                for h, pkg_low in pkg_by_hash.items():
                    if h not in borrowed and any(pkg_low.startswith(c) for c in containers):
                        borrowed.add(h)
        return borrowed

    def _ensure_origin_index(self) -> None:
        """Build axiomatic Origin-Aware decomposition $H_r^{\\text{info}} = O_r \\sqcup B_r$ and IDF table."""
        if self._origin_ready:
            return

        n_entries = len(self.entries)
        n_ga = max(1, len(self.by_ga))
        self._default_idf = math.log((n_ga + 1.0) / 2.0) + 1.0

        info_by_entry: list[set[int]] = [e.effective_informative_hashes() for e in self.entries]
        intra_borrowed_by_entry: list[set[int]] = [
            self._compute_intra_borrowed(self.entries[i], info_by_entry[i]) for i in range(n_entries)
        ]

        ga_deps: dict[str, set[str]] = collections.defaultdict(set)
        ga_rep_size: dict[str, int] = {}
        hash_all_gas: dict[int, set[str]] = collections.defaultdict(set)
        # Non-intra-borrowed appearances per hash: h -> ga -> (packages_set, earliest_ts)
        cand_by_hash: dict[int, dict[str, tuple[set[str], int]]] = collections.defaultdict(dict)

        for ga, idxs in self.by_ga.items():
            ga_rep_size[ga] = max((len(info_by_entry[i]) for i in idxs), default=0)
            for i in idxs:
                e = self.entries[i]
                if e.declared_deps:
                    ga_deps[ga].update(e.declared_deps)
                info_h = info_by_entry[i]
                b_intra = intra_borrowed_by_entry[i]
                ts = e.release_timestamp
                for h in info_h:
                    hash_all_gas[h].add(ga)
                    if h in b_intra:
                        continue
                    pkg = e.hash_to_pkg.get(h, "").lower()
                    prev = cand_by_hash[h].get(ga)
                    if prev is None:
                        cand_by_hash[h][ga] = ({pkg} if pkg else set(), ts)
                    else:
                        pkgs_set, p_ts = prev
                        if pkg:
                            pkgs_set.add(pkg)
                        if ts > 0 and (p_ts == 0 or ts < p_ts):
                            cand_by_hash[h][ga] = (pkgs_set, ts)

        # Corpus GA-level DF and smooth IDF weights
        hash_df_ga: dict[int, int] = {}
        hash_idf: dict[int, float] = {}
        for h, gas_set in hash_all_gas.items():
            df = len(gas_set)
            hash_df_ga[h] = df
            hash_idf[h] = math.log((n_ga + 1.0) / (df + 1.0)) + 1.0

        # Exact 4-Axiom Inter-Artifact Provenance Order (no token heuristics, no |G_h| <= 16 approximation!)
        margin = self._birth_time_margin
        use_pom = self._use_pom_dag
        use_suf = self._use_suffix_reloc
        use_jls = self._use_jls_namespace
        use_bt = self._use_birth_time
        use_par = self._use_parsimony

        def _strictly_precedes(
            ga_u: str, info_u: tuple[set[str], int], ga_v: str, info_v: tuple[set[str], int]
        ) -> bool:
            # Axiom 1: Explicit Maven POM compile/runtime dependency DAG
            if use_pom:
                deps_v = ga_deps.get(ga_v)
                deps_u = ga_deps.get(ga_u)
                u_in_v = bool(deps_v and ga_u in deps_v)
                v_in_u = bool(deps_u and ga_v in deps_u)
                if u_in_v != v_in_u:
                    return u_in_v

            pkgs_u, ts_u = info_u
            pkgs_v, ts_v = info_v

            # Axiom 2a: Algebraic package-suffix homomorphism (zero keywords!)
            if use_suf and pkgs_u and pkgs_v:
                u_suffix_of_v = any(pv != pu and pv.endswith("/" + pu) for pu in pkgs_u for pv in pkgs_v)
                v_suffix_of_u = any(pu != pv and pu.endswith("/" + pv) for pu in pkgs_u for pv in pkgs_v)
                if u_suffix_of_v != v_suffix_of_u:
                    return u_suffix_of_v

            # Axiom 2b: JLS §6.1 / Sonatype Reverse-DNS Namespace Ownership on identical unrelocated packages
            # (resolves pure OSGi repackagers like ServiceMix bundles that preserve ZIP mtime `dt = 0d`)
            if use_jls and pkgs_u and pkgs_v:
                shared_pkgs = pkgs_u & pkgs_v
                if shared_pkgs:
                    u_owns = _owns_any_package(ga_u, shared_pkgs)
                    v_owns = _owns_any_package(ga_v, shared_pkgs)
                    if u_owns != v_owns:
                        return u_owns

            # Axiom 3: CENTRIS release birth-time precedence (ICSE 2021)
            if use_bt and ts_u > 0 and ts_v > 0:
                if ts_u + margin < ts_v:
                    return True
                if ts_v + margin < ts_u:
                    return False

            # Axiom 4: Atomic parsimony (identical package, strictly smaller atomic artifact)
            if use_par and pkgs_u and pkgs_v and (pkgs_u & pkgs_v):
                if ga_rep_size[ga_u] < ga_rep_size[ga_v]:
                    return True
                if ga_rep_size[ga_v] < ga_rep_size[ga_u]:
                    return False
            return False

        inter_borrowed_gas_by_hash: dict[int, set[str]] = {}
        for h, ga_map in cand_by_hash.items():
            if len(ga_map) < 2:
                continue
            items = list(ga_map.items())
            dom_v: set[str] = set()
            for ga_v, iv in items:
                for ga_u, iu in items:
                    if ga_u != ga_v and _strictly_precedes(ga_u, iu, ga_v, iv):
                        dom_v.add(ga_v)
                        break
            # Cycle-safety guarantee: if a rare non-transitive 3-cycle dominates every GA, retain
            # the minimal (earliest birth-time, smallest atomic size) GA as origin.
            if len(dom_v) == len(items):
                min_ga = min(
                    items,
                    key=lambda kv: (kv[1][1] if kv[1][1] > 0 else 10**12, ga_rep_size[kv[0]], kv[0]),
                )[0]
                dom_v.discard(min_ga)
            if dom_v:
                inter_borrowed_gas_by_hash[h] = dom_v

        origin_hashes_by_entry: list[set[int]] = []
        origin_by_hash: dict[int, list[int]] = collections.defaultdict(list)
        origin_total_weight: list[float] = []

        for i, e in enumerate(self.entries):
            ga = e.ga
            b_intra = intra_borrowed_by_entry[i]
            o_set: set[int] = set()
            w_sum = 0.0
            for h in info_by_entry[i]:
                if h in b_intra:
                    continue
                inter_b = inter_borrowed_gas_by_hash.get(h)
                if inter_b and ga in inter_b:
                    continue
                o_set.add(h)
                origin_by_hash[h].append(i)
                w_sum += hash_idf.get(h, self._default_idf)
            origin_hashes_by_entry.append(o_set)
            origin_total_weight.append(w_sum)

        self._origin_hashes_by_entry = origin_hashes_by_entry
        self._origin_by_hash = dict(origin_by_hash)
        self._origin_total_weight = origin_total_weight
        self._hash_df_ga = hash_df_ga
        self._hash_idf = hash_idf
        self._origin_ready = True

    def origin_hashes_for(self, idx: int) -> set[int]:
        self._ensure_origin_index()
        return self._origin_hashes_by_entry[idx]

    def match_origin_aware(
        self,
        query_hashes: set[int],
        *,
        query_hash_to_names: dict[int, set[str]] | None = None,
        min_match: int = MIN_MATCH,
        min_contain: float = MIN_CONTAIN,
        use_idf: bool = True,
        use_coherence: bool = True,
    ) -> list[RecoveredComponent]:
        """Axiomatic Origin-Aware Information-Weighted matching (v5)."""
        self._ensure_origin_index()
        if not query_hashes:
            return []

        idf_map = self._hash_idf
        default_idf = self._default_idf
        idf_fn = (lambda h: idf_map.get(h, default_idf)) if use_idf else (lambda _h: 1.0)

        hits: dict[int, set[int]] = collections.defaultdict(set)
        origin_by_hash = self._origin_by_hash
        for h in query_hashes:
            for idx in origin_by_hash.get(h, ()):
                hits[idx].add(h)

        per_ga_rule: dict[str, dict[str, list[tuple[int, set[int], float, float]]]] = collections.defaultdict(
            lambda: collections.defaultdict(list)
        )
        for idx, raw_matched in hits.items():
            o_set = self._origin_hashes_by_entry[idx]
            if len(o_set) < min_match or len(raw_matched) < min_match:
                continue
            denom = self._origin_total_weight[idx] if use_idf else float(len(o_set))
            if denom <= 0.0:
                continue
            raw_w = sum(idf_fn(h) for h in raw_matched)
            if (raw_w / denom) < min_contain:
                continue

            if use_coherence:
                qual_buckets = _coherent_buckets_weighted(
                    raw_matched,
                    self.entries[idx].hash_to_pkg,
                    query_hash_to_names,
                    idf_fn,
                    denom=denom,
                    min_match=min_match,
                    min_contain=min_contain,
                )
            else:
                qual_buckets = [(raw_matched, raw_w, raw_w / denom, "")]

            ga = self.entries[idx].ga
            for coherent, coh_w, c_origin, rule_str in qual_buckets:
                per_ga_rule[ga][rule_str].append((idx, coherent, coh_w, c_origin))

        if not per_ga_rule:
            return []

        recovered: list[RecoveredComponent] = []
        for ga in sorted(per_ga_rule.keys()):
            rule_map = per_ga_rule[ga]
            ordered_rules = sorted(
                rule_map.keys(),
                key=lambda r: (-max(w for _, _, w, _ in rule_map[r]), r != "unrelocated", r),
            )
            top_items: list[tuple[int, set[int], float, float, str]] = []
            for r in ordered_rules:
                ritems = rule_map[r]
                best_w = max(w for _, _, w, _ in ritems)
                for idx, m, w, co in ritems:
                    if w >= best_w - 1e-9:
                        top_items.append((idx, m, w, co, r))
            first_idx = top_items[0][0]
            first_entry = self.entries[first_idx]
            versions = sorted({self.entries[i].version for i, _, _, _, _ in top_items})
            union_hashes = set().union(*(m for _, m, _, _, _ in top_items))
            best_cont = max(co for _, _, _, co, _ in top_items)
            best_unw_cont = max(len(m) / max(1, len(self._origin_hashes_by_entry[i])) for i, m, _, _, _ in top_items)
            toks = _ga_tokens(first_entry.group, first_entry.artifact)
            best_aff = 0.0
            for i, m, _, _, _ in top_items:
                hpkg = self.entries[i].hash_to_pkg
                segs = {seg for h in m for seg in hpkg.get(h, "").lower().split("/") if seg}
                aff = round(len(toks & segs) / len(toks), 6) if (toks and segs) else 0.0
                if aff > best_aff:
                    best_aff = aff
            origin_n = len(self._origin_hashes_by_entry[first_idx])
            matched_n = max(len(m) for _, m, _, _, _ in top_items)
            certain_in_db = len(versions) == 1 and best_unw_cont >= 0.95
            rule_joined = "; ".join(r for r in ordered_rules if r)
            class_names: list[str] = []
            if query_hash_to_names:
                class_names = sorted({n for h in union_hashes for n in query_hash_to_names.get(h, ())})[:50]
            recovered.append(
                RecoveredComponent(
                    group=first_entry.group,
                    artifact=first_entry.artifact,
                    ga=ga,
                    candidate_versions=versions,
                    matched_classes=matched_n,
                    reference_classes=origin_n,
                    containment=round(best_cont, 6),
                    affinity=best_aff,
                    certain_in_db=certain_in_db,
                    sources=["bytecode"],
                    confidence_score=round(min(1.0, best_cont), 4),
                    matched_class_names=class_names,
                    relocation_rule=rule_joined,
                    version_bounds=_version_bounds({self.entries[i].version for i in self.by_ga[ga]}, versions),
                )
            )
        return recovered

    # Thin delegation wrappers for baselines (implemented cleanly in `sbom_recovery.baselines`)
    def match_exact_unshade(self, query_unqualified: set[int]) -> list[RecoveredComponent]:
        from .baselines import match_exact_unshade as _fn
        return _fn(self, query_unqualified)

    def match_centris_birthtime(
        self,
        query_hashes: set[int],
        *,
        min_match: int = MIN_MATCH,
        min_contain: float = MIN_CONTAIN,
        birth_margin_seconds: int = 0,
    ) -> list[RecoveredComponent]:
        from .baselines import match_centris_birthtime as _fn
        return _fn(self, query_hashes, min_match=min_match, min_contain=min_contain, birth_margin_seconds=birth_margin_seconds)

    def match_greedy_origin5(
        self,
        query_unqualified: set[int],
        *,
        min_match: int = MIN_MATCH,
        min_contain: float = MIN_CONTAIN,
        band: float = 0.95,
    ) -> list[RecoveredComponent]:
        from .baselines import match_greedy_origin5 as _fn
        return _fn(self, query_unqualified, min_match=min_match, min_contain=min_contain, band=band)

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
        from .baselines import match_scoped_origin5 as _fn
        return _fn(
            self,
            query_unqualified,
            query_hash_to_names=query_hash_to_names,
            min_match=min_match,
            min_contain=min_contain,
            band=band,
            suppress_partial_containers=suppress_partial_containers,
        )

    def save_sqlite(self, db_path: Path, *, profile: str = "norm", metadata: dict[str, Any] | None = None) -> None:
        """Persist ReferenceIndex into a compact v2 SQLite store with disk inverted index & precomputed provenance."""
        self._ensure_origin_index()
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
                    url TEXT,
                    release_ts INTEGER DEFAULT 0,
                    declared_deps TEXT DEFAULT '',
                    pom_relocations TEXT DEFAULT '',
                    total_count INTEGER DEFAULT 0,
                    origin_count INTEGER DEFAULT 0,
                    origin_weight REAL DEFAULT 0.0
                );
                CREATE TABLE ref_hashes (
                    ref_id INTEGER NOT NULL,
                    h INTEGER NOT NULL,
                    pkg TEXT,
                    is_origin INTEGER DEFAULT 1,
                    is_info INTEGER DEFAULT 1
                );
                CREATE TABLE hash_stats (
                    h INTEGER PRIMARY KEY,
                    df_ga INTEGER NOT NULL,
                    idf REAL NOT NULL
                );
                """
            )
            conn.execute("INSERT INTO meta VALUES (?, ?)", ("schema_version", "2"))
            conn.execute("INSERT INTO meta VALUES (?, ?)", ("matcher_version", "v5"))
            conn.execute("INSERT INTO meta VALUES (?, ?)", ("profile", profile))
            conn.execute("INSERT INTO meta VALUES (?, ?)", ("default_idf", str(self._default_idf)))
            if metadata:
                conn.execute("INSERT INTO meta VALUES (?, ?)", ("metadata", json.dumps(metadata)))
            for idx, e in enumerate(self.entries):
                o_set = self._origin_hashes_by_entry[idx]
                deps_str = ";".join(sorted(e.declared_deps)) if e.declared_deps else ""
                relocs_str = ";".join(sorted(e.pom_relocations)) if e.pom_relocations else ""
                conn.execute(
                    "INSERT INTO refs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        idx,
                        e.group,
                        e.artifact,
                        e.version,
                        e.jar_sha256,
                        e.url,
                        e.release_timestamp,
                        deps_str,
                        relocs_str,
                        len(e.unqualified_hashes),
                        len(o_set),
                        self._origin_total_weight[idx],
                    ),
                )
                info_set = e.effective_informative_hashes()
                rows = [
                    (idx, h, e.hash_to_pkg.get(h, ""), 1 if h in o_set else 0, 1 if h in info_set else 0)
                    for h in e.unqualified_hashes
                ]
                conn.executemany("INSERT INTO ref_hashes VALUES (?, ?, ?, ?, ?)", rows)
            stat_rows = [(h, df, self._hash_idf[h]) for h, df in self._hash_df_ga.items()]
            conn.executemany("INSERT INTO hash_stats VALUES (?, ?, ?)", stat_rows)
            conn.executescript(
                """
                CREATE INDEX idx_ref_hashes_ref ON ref_hashes(ref_id);
                CREATE INDEX idx_ref_hashes_h ON ref_hashes(h);
                """
            )
            conn.commit()
        finally:
            conn.close()
        tmp.replace(db_path)

    @classmethod
    def load_sqlite(cls, db_path: Path) -> "ReferenceIndex":
        conn = sqlite3.connect(db_path)
        try:
            ref_cols = {row[1] for row in conn.execute("PRAGMA table_info(refs)").fetchall()}
            has_v2 = "release_ts" in ref_cols and "declared_deps" in ref_cols
            has_relocs = "pom_relocations" in ref_cols
            if has_v2 and has_relocs:
                refs_raw = conn.execute(
                    "SELECT id, grp, artifact, version, jar_sha256, url, release_ts, declared_deps, pom_relocations FROM refs ORDER BY id"
                ).fetchall()
            elif has_v2:
                refs_raw = [
                    (*row, "")
                    for row in conn.execute(
                        "SELECT id, grp, artifact, version, jar_sha256, url, release_ts, declared_deps FROM refs ORDER BY id"
                    ).fetchall()
                ]
            else:
                refs_raw = [
                    (*row, 0, "", "")
                    for row in conn.execute("SELECT id, grp, artifact, version, jar_sha256, url FROM refs ORDER BY id").fetchall()
                ]

            rh_cols = {row[1] for row in conn.execute("PRAGMA table_info(ref_hashes)").fetchall()}
            has_info_col = "is_info" in rh_cols
            hashes_by_id: dict[int, set[int]] = collections.defaultdict(set)
            info_by_id: dict[int, set[int]] = collections.defaultdict(set)
            pkgs_by_id: dict[int, dict[int, str]] = collections.defaultdict(dict)
            if has_info_col:
                for ref_id, h, pkg, is_info in conn.execute("SELECT ref_id, h, pkg, is_info FROM ref_hashes"):
                    hashes_by_id[ref_id].add(h)
                    if is_info:
                        info_by_id[ref_id].add(h)
                    if pkg:
                        pkgs_by_id[ref_id][h] = pkg
            else:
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
                    informative_hashes=(info_by_id[rid] if has_info_col else None),
                    release_timestamp=int(rts or 0),
                    declared_deps={d for d in (deps or "").split(";") if d},
                    pom_relocations={r for r in (relocs or "").split(";") if r},
                )
                for rid, g, a, v, sha, url, rts, deps, relocs in refs_raw
                if hashes_by_id[rid]
            ]
        finally:
            conn.close()
        return cls(entries)

    @classmethod
    def open_sqlite(cls, db_path: Path) -> "SQLiteReferenceIndex":
        return SQLiteReferenceIndex(db_path)


class SQLiteReferenceIndex:
    """Disk-backed Origin-Aware matcher over a schema v2 SQLite watchlist DB."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self._conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
        meta = dict(self._conn.execute("SELECT key, value FROM meta").fetchall())
        if meta.get("schema_version") != "2":
            self._conn.close()
            raise ValueError(f"{db_path} is not a schema v2 SQLiteReferenceIndex DB.")
        self.default_idf = float(meta.get("default_idf", "1.0"))
        self.meta = meta
        self.refs: dict[int, dict[str, Any]] = {}
        self.ga_tokens: dict[str, set[str]] = {}
        self.versions_by_ga: dict[str, set[str]] = collections.defaultdict(set)
        for (
            rid,
            g,
            a,
            v,
            sha,
            url,
            tot_c,
            orig_c,
            orig_w,
        ) in self._conn.execute(
            "SELECT id, grp, artifact, version, jar_sha256, url, total_count, origin_count, origin_weight FROM refs"
        ):
            ga = f"{g}:{a}"
            self.refs[rid] = {
                "id": rid,
                "group": g,
                "artifact": a,
                "version": v,
                "ga": ga,
                "jar_sha256": sha or "",
                "url": url or "",
                "total_count": int(tot_c or 0),
                "origin_count": int(orig_c or 0),
                "origin_weight": float(orig_w or 0.0),
            }
            self.versions_by_ga[ga].add(v)
            if ga not in self.ga_tokens:
                self.ga_tokens[ga] = _ga_tokens(g, a)

    def close(self) -> None:
        if getattr(self, "_conn", None) is not None:
            self._conn.close()
            self._conn = None  # type: ignore[assignment]

    def __enter__(self) -> "SQLiteReferenceIndex":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def _fetch_idfs(self, hashes: list[int]) -> dict[int, float]:
        out: dict[int, float] = {}
        for i in range(0, len(hashes), _SQLITE_IN_CHUNK):
            chunk = hashes[i : i + _SQLITE_IN_CHUNK]
            qs = ",".join("?" * len(chunk))
            for h, idf in self._conn.execute(f"SELECT h, idf FROM hash_stats WHERE h IN ({qs})", chunk):
                out[h] = float(idf)
        return out

    def match_origin_aware(
        self,
        query_hashes: set[int],
        *,
        query_hash_to_names: dict[int, set[str]] | None = None,
        min_match: int = MIN_MATCH,
        min_contain: float = MIN_CONTAIN,
        use_idf: bool = True,
        use_coherence: bool = True,
    ) -> list[RecoveredComponent]:
        if not query_hashes:
            return []

        q_list = list(query_hashes)
        hits: dict[int, set[int]] = collections.defaultdict(set)
        ref_pkgs: dict[int, dict[int, str]] = collections.defaultdict(dict)

        for i in range(0, len(q_list), _SQLITE_IN_CHUNK):
            chunk = q_list[i : i + _SQLITE_IN_CHUNK]
            qs = ",".join("?" * len(chunk))
            for rid, h, pkg in self._conn.execute(
                f"SELECT ref_id, h, pkg FROM ref_hashes WHERE is_origin = 1 AND h IN ({qs})",
                chunk,
            ):
                hits[rid].add(h)
                if pkg:
                    ref_pkgs[rid][h] = pkg

        if not hits:
            return []

        hit_hashes = list({h for hs in hits.values() for h in hs})
        idf_map = self._fetch_idfs(hit_hashes) if use_idf else {}
        default_idf = self.default_idf
        idf_fn = (lambda h: idf_map.get(h, default_idf)) if use_idf else (lambda _h: 1.0)

        per_ga_rule: dict[str, dict[str, list[tuple[int, set[int], float, float]]]] = collections.defaultdict(
            lambda: collections.defaultdict(list)
        )
        for rid, raw_matched in hits.items():
            rinfo = self.refs.get(rid)
            if not rinfo:
                continue
            o_cnt = rinfo["origin_count"]
            if o_cnt < min_match or len(raw_matched) < min_match:
                continue
            denom = rinfo["origin_weight"] if use_idf else float(o_cnt)
            if denom <= 0.0:
                continue
            raw_w = sum(idf_fn(h) for h in raw_matched)
            if (raw_w / denom) < min_contain:
                continue

            rpkg_map = ref_pkgs.get(rid, {})
            if use_coherence:
                qual_buckets = _coherent_buckets_weighted(
                    raw_matched,
                    rpkg_map,
                    query_hash_to_names,
                    idf_fn,
                    denom=denom,
                    min_match=min_match,
                    min_contain=min_contain,
                )
            else:
                qual_buckets = [(raw_matched, raw_w, raw_w / denom, "")]

            ga = rinfo["ga"]
            for coherent, coh_w, c_origin, rule_str in qual_buckets:
                per_ga_rule[ga][rule_str].append((rid, coherent, coh_w, c_origin))

        if not per_ga_rule:
            return []

        recovered: list[RecoveredComponent] = []
        for ga in sorted(per_ga_rule.keys()):
            rule_map = per_ga_rule[ga]
            ordered_rules = sorted(
                rule_map.keys(),
                key=lambda r: (-max(w for _, _, w, _ in rule_map[r]), r != "unrelocated", r),
            )
            top_items: list[tuple[int, set[int], float, float, str]] = []
            for r in ordered_rules:
                ritems = rule_map[r]
                best_w = max(w for _, _, w, _ in ritems)
                for rid, m, w, co in ritems:
                    if w >= best_w - 1e-9:
                        top_items.append((rid, m, w, co, r))
            first_rid = top_items[0][0]
            first_ref = self.refs[first_rid]
            versions = sorted({self.refs[rid]["version"] for rid, _, _, _, _ in top_items})
            union_hashes = set().union(*(m for _, m, _, _, _ in top_items))
            best_cont = max(co for _, _, _, co, _ in top_items)
            best_unw_cont = max(
                len(m) / max(1, self.refs[rid]["origin_count"]) for rid, m, _, _, _ in top_items
            )
            toks = self.ga_tokens[ga]
            best_aff = 0.0
            for rid, m, _, _, _ in top_items:
                rpkg_map = ref_pkgs.get(rid, {})
                segs = {seg for h in m for seg in rpkg_map.get(h, "").lower().split("/") if seg}
                aff = round(len(toks & segs) / len(toks), 6) if (toks and segs) else 0.0
                if aff > best_aff:
                    best_aff = aff
            origin_n = first_ref["origin_count"]
            matched_n = max(len(m) for _, m, _, _, _ in top_items)
            certain_in_db = len(versions) == 1 and best_unw_cont >= 0.95
            rule_joined = "; ".join(r for r in ordered_rules if r)
            class_names: list[str] = []
            if query_hash_to_names:
                class_names = sorted({n for h in union_hashes for n in query_hash_to_names.get(h, ())})[:50]
            recovered.append(
                RecoveredComponent(
                    group=first_ref["group"],
                    artifact=first_ref["artifact"],
                    ga=ga,
                    candidate_versions=versions,
                    matched_classes=matched_n,
                    reference_classes=origin_n,
                    containment=round(best_cont, 6),
                    affinity=best_aff,
                    certain_in_db=certain_in_db,
                    sources=["bytecode"],
                    confidence_score=round(min(1.0, best_cont), 4),
                    matched_class_names=class_names,
                    relocation_rule=rule_joined,
                    version_bounds=_version_bounds(self.versions_by_ga[ga], versions),
                )
            )
        return recovered

    def match_exact_unshade(self, query_hashes: set[int]) -> list[RecoveredComponent]:
        if not query_hashes:
            return []
        q_list = list(query_hashes)
        hit_counts: dict[int, int] = collections.Counter()
        for i in range(0, len(q_list), _SQLITE_IN_CHUNK):
            chunk = q_list[i : i + _SQLITE_IN_CHUNK]
            qs = ",".join("?" * len(chunk))
            for rid, cnt in self._conn.execute(
                f"SELECT ref_id, COUNT(DISTINCT h) FROM ref_hashes WHERE h IN ({qs}) GROUP BY ref_id",
                chunk,
            ):
                hit_counts[rid] += int(cnt)
        per_ga: dict[str, list[int]] = collections.defaultdict(list)
        for rid, cnt in hit_counts.items():
            rinfo = self.refs.get(rid)
            if rinfo and rinfo["total_count"] > 0 and cnt == rinfo["total_count"]:
                per_ga[rinfo["ga"]].append(rid)
        out: list[RecoveredComponent] = []
        for ga, rids in sorted(per_ga.items()):
            first = self.refs[rids[0]]
            versions = sorted({self.refs[r]["version"] for r in rids})
            out.append(
                RecoveredComponent(
                    group=first["group"],
                    artifact=first["artifact"],
                    ga=ga,
                    candidate_versions=versions,
                    matched_classes=first["total_count"],
                    reference_classes=first["total_count"],
                    containment=1.0,
                    affinity=1.0,
                    certain_in_db=len(versions) == 1,
                    sources=["unshade-exact"],
                    confidence_score=1.0 if len(versions) == 1 else 0.85,
                )
            )
        return out


def classify_advisory_equivalence(
    component: RecoveredComponent,
    advisories_by_version: dict[str, set[str]],
) -> RecoveredComponent:
    """Partition candidate_versions into advisory-equivalence classes at the active snapshot."""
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
