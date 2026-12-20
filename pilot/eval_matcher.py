#!/usr/bin/env python3
"""Controlled 4-Metric Evaluation of Origin-Aware Information-Weighted Matching (v4) vs v3 4-Layer Heuristic Baseline.

Holds the bytecode normalizer 100% fixed (`PyNorm v4`) and evaluates across four independent axes:
  Metric 1 — Controlled Component-Wise Ablation on `heldout` (30 JARs) & `real` (79 JARs):
      Exact Unshade -> Greedy origin5 -> v3 Scoped bare -> +Coherence -> +CoreGuard -> +CloneDedup
      -> v3 Full (+ContainerSuppression, 15 constants) vs v4 Origin-Aware (2 params, no IDF / +IDF),
      under BOTH narrow 90-GA DB (exposing closed-world sibling fork) and realistic DB (+commons-lang3),
      plus 100% bit-for-bit RAM vs Disk `SQLiteReferenceIndex` parity verification.
  Metric 2 — Independent Family-Disjoint Stress Test (ZERO overlap with heldout/real design set):
      2A: 60 unseen ServiceMix bundle <-> upstream pairs + 100 unseen distractors (`exp2`)
      2B: 10 unseen library families (`norm_bench`: javac17, reloc8, non-keyword relocation,
          15%/25%/50% minimized subsets, 3-lib shaded fat JARs) + Gson internal-only CVE probe
      2C: 200 unseen random negative Maven Central JARs (`exp2/random`)
      2D: True wrapper presence test (real wrappers with own code $O_w \\neq \\emptyset$: jcasbin,
          MutabilityDetector, flink-streaming-java) verifying non-suppression of genuinely present wrappers
  Metric 3 — Threshold Sensitivity Curves (`MIN_CONTAIN` in [0.05..0.25], `MIN_MATCH` in [2..5]):
      Demonstrating wide stability plateau without brittle threshold tuning.
  Metric 4 — Scalability Benchmark (150 -> 1,000 -> 5,000 Reference JARs):
      Fresh isolated subprocess measurements of DB build time, DB size, cold-start startup latency,
      query latency (small shaded JAR & 10k-class tika-app fat JAR), and kernel Peak RSS (`VmHWM` MB),
      comparing legacy RAM `ReferenceIndex.load_sqlite()` vs disk-indexed `SQLiteReferenceIndex`.

Outputs:
  pilot/results/matcher_eval.json
"""

from __future__ import annotations

import collections
import hashlib
import json
import random
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PILOT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(1, str(PILOT_DIR))

from eval_e2e import (  # noqa: E402
    count_spurious_bytecode_components,
    load_heldout_dataset,
    load_real_corpus_dataset,
    metadata_only_components,
)
from sbom_recovery.baselines import (  # noqa: E402
    _legacy_affinity,
    _legacy_coherent_subset,
    _legacy_container_stats,
    _legacy_hits,
    _has_seg,
    _LEGACY_INTERNAL_SEGMENTS,
)
from sbom_recovery.bytecode import analyze_jar  # noqa: E402
from sbom_recovery.matcher import (  # noqa: E402
    RecoveredComponent,
    ReferenceEntry,
    ReferenceIndex,
    extract_jar_provenance_full,
)
from sbom_recovery.outer_identity import inspect_outer_identity  # noqa: E402

WORK = ROOT / "pilot" / "work"
CACHE_DIR = WORK / "norm_v5_cache"
RESULTS = ROOT / "pilot" / "results"


def log(*args: Any) -> None:
    print("[eval_matcher]", *args, flush=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def load_v4_cached(
    jar_path: Path,
    sha: str = "",
    *,
    inspect_nested: bool = False,
) -> tuple[set[int], set[int], dict[int, str], dict[int, set[str]], int, set[str], set[str]]:
    """Load or compute PyNorm v5 hashes + informative hashes + JAR provenance (cached by SHA-256)."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    if not sha:
        sha = sha256_file(jar_path)
    tag = "n" if inspect_nested else "f"
    cf = CACHE_DIR / f"{sha[:20]}_{tag}.json"
    if cf.is_file():
        d = json.loads(cf.read_text(encoding="utf-8"))
        return (
            set(d["norm"]),
            set(d["info"]),
            {int(k): v for k, v in d["pkgs"].items()},
            {int(k): set(v) for k, v in d["names"].items()},
            int(d.get("ts", 0)),
            set(d.get("deps", ())),
            set(d.get("relocs", ())),
        )
    prof = analyze_jar(jar_path, inspect_nested=inspect_nested)
    ts, deps, relocs = extract_jar_provenance_full(jar_path)
    payload = {
        "norm": sorted(prof.norm_hashes),
        "info": sorted(prof.informative_hashes),
        "pkgs": {str(k): v for k, v in prof.hash_to_pkg.items()},
        "names": {str(k): sorted(v)[:5] for k, v in prof.hash_to_names.items()},
        "ts": ts,
        "deps": sorted(deps),
        "relocs": sorted(relocs),
    }
    cf.write_text(json.dumps(payload), encoding="utf-8")
    return prof.norm_hashes, prof.informative_hashes, prof.hash_to_pkg, prof.hash_to_names, ts, deps, relocs


def make_entry_from_jar(g: str, a: str, v: str, jp: Path, sha: str = "") -> ReferenceEntry | None:
    if not jp.is_file():
        return None
    if not sha:
        sha = sha256_file(jp)
    try:
        nh, ih, pk, _nm, ts, deps, relocs = load_v4_cached(jp, sha, inspect_nested=False)
    except Exception:
        return None
    if not nh:
        return None
    return ReferenceEntry(
        group=g,
        artifact=a,
        version=v,
        unqualified_hashes=nh,
        hash_to_pkg=pk,
        jar_sha256=sha,
        informative_hashes=ih,
        release_timestamp=ts,
        declared_deps=deps,
        pom_relocations=relocs,
    )


def run_v3_ablation_variant(
    ix: ReferenceIndex,
    h: set[int],
    n: dict[int, set[str]],
    *,
    use_coh: bool,
    use_core: bool,
    use_clone: bool,
    use_cont: bool,
    min_match: int = 3,
    min_contain: float = 0.10,
) -> list[RecoveredComponent]:
    """Exact step-by-step ablation of the 4 post-filter layers in v3 `match_scoped_origin5`."""
    core_counts, shaded_shares, container_gas = _legacy_container_stats(ix)
    hits = _legacy_hits(ix, h)
    per_ga: dict[str, list[tuple[int, set[int], str]]] = collections.defaultdict(list)
    for i, rm in hits.items():
        tot = len(ix.entries[i].unqualified_hashes)
        if not tot or len(rm) < min_match or len(rm) / tot < min_contain:
            continue
        if use_coh:
            m, r = _legacy_coherent_subset(ix, i, rm, n)
            if len(m) < min_match or len(m) / tot < min_contain:
                continue
        else:
            m, r = rm, ""
        if use_core:
            hp = ix.entries[i].hash_to_pkg
            if hp and core_counts[i] >= 5:
                m_core = sum(1 for hh in m if not _has_seg(hp.get(hh, ""), _LEGACY_INTERNAL_SEGMENTS))
                if m_core == 0:
                    continue
        per_ga[ix.entries[i].ga].append((i, m, r))

    ga_best: dict[str, dict[str, Any]] = {}
    for ga, items in per_ga.items():
        bc = max(len(m) for _, m, _ in items)
        top = [(i, m, r) for i, m, r in items if len(m) == bc]
        ga_best[ga] = {
            "best_count": bc,
            "hashes": set().union(*(m for _, m, _ in top)),
            "affinity": max(_legacy_affinity(ix, i, m) for i, m, _ in top),
            "containment": max(len(m) / len(ix.entries[i].unqualified_hashes) for i, m, _ in top),
            "is_container": ga in container_gas,
            "shaded_share": min(shaded_shares[i] for i, _, _ in top),
            "top": top,
        }

    sup: set[str] = set()
    gas = list(ga_best.keys())
    if use_clone:
        for gb in gas:
            hb = ga_best[gb]["hashes"]
            for ga in gas:
                if ga == gb:
                    continue
                ha = ga_best[ga]["hashes"]
                if (
                    hb
                    and ha
                    and len(hb & ha) / len(hb) >= 0.85
                    and len(hb & ha) / len(ha) >= 0.85
                    and ga_best[ga]["best_count"] >= ga_best[gb]["best_count"] * 0.95
                ):
                    if (ga_best[ga]["affinity"], ga_best[ga]["containment"]) > (
                        ga_best[gb]["affinity"],
                        ga_best[gb]["containment"],
                    ):
                        sup.add(gb)
                        break

    if use_cont:
        for gb in gas:
            if gb in sup or not ga_best[gb]["is_container"]:
                continue
            hb = ga_best[gb]["hashes"]
            if ga_best[gb]["shaded_share"] >= 0.80 and ga_best[gb]["containment"] < 0.85:
                sup.add(gb)
                continue
            for ga in gas:
                if ga == gb or ga in sup:
                    continue
                ha = ga_best[ga]["hashes"]
                if hb and ha and len(hb & ha) / len(hb) >= 0.85:
                    if (not ga_best[ga]["is_container"]) or (
                        ga_best[ga]["containment"] > ga_best[gb]["containment"] + 0.05
                    ):
                        sup.add(gb)
                        break

    out: list[RecoveredComponent] = []
    for ga, info in sorted(ga_best.items()):
        if ga in sup:
            continue
        top = info["top"]
        e0 = ix.entries[top[0][0]]
        vers = sorted({ix.entries[i].version for i, _, _ in top})
        out.append(
            RecoveredComponent(
                group=e0.group,
                artifact=e0.artifact,
                ga=ga,
                candidate_versions=vers,
                matched_classes=info["best_count"],
                reference_classes=len(e0.unqualified_hashes),
                containment=round(info["containment"], 6),
                affinity=info["affinity"],
                certain_in_db=len(vers) == 1 and info["containment"] >= 0.95,
                sources=["bytecode"],
                relocation_rule=top[0][2],
            )
        )
    return out


# --------------------------------------------------------------------------- Metric 1: Legacy Ablation

def eval_metric1_ablation() -> dict[str, Any]:
    log("Metric 1: Controlled component-wise ablation on heldout (30) & real (79)...")
    sha_to_jar: dict[str, Path] = {}
    for d in (WORK / "heldout" / "refs", WORK / "heldout" / "inputs", WORK / "real_corpus" / "refs"):
        if not d.is_dir():
            continue
        for p in d.rglob("*.jar"):
            sha_to_jar[sha256_file(p)] = p

    def enrich_ds(ds: dict[str, Any]) -> tuple[list[ReferenceEntry], list[tuple[dict[str, Any], set[int], set[int], dict[int, set[str]], set[str]]]]:
        entries: list[ReferenceEntry] = []
        for e in ds["index"].entries:
            jp = sha_to_jar.get(e.jar_sha256)
            if jp and jp.is_file():
                nh, ih, pk, _nm, ts, deps, relocs = load_v4_cached(jp, e.jar_sha256, inspect_nested=False)
                entries.append(
                    ReferenceEntry(
                        group=e.group, artifact=e.artifact, version=e.version,
                        unqualified_hashes=nh, hash_to_pkg=pk, jar_sha256=e.jar_sha256, url=e.url,
                        informative_hashes=ih, release_timestamp=ts, declared_deps=deps, pom_relocations=relocs,
                    )
                )
            else:
                entries.append(e)
        qdata = []
        for q in ds["queries"]:
            nh, ih, _pk, nm, _ts, _dp, _rl = load_v4_cached(q["jar"], q["sha256"], inspect_nested=True)
            outer = inspect_outer_identity(q["jar"], allow_checksum_lookup=False, inspect_nested=True)
            mg = {c.ga for c in metadata_only_components(outer)}
            qdata.append((q, nh, ih, nm, mg))
        return entries, qdata

    def score_dataset(
        name: str,
        entries: list[ReferenceEntry],
        qdata: list[tuple[dict[str, Any], set[int], set[int], dict[int, set[str]], set[str]]],
        *,
        ignore_gas: set[str] | None = None,
    ) -> dict[str, Any]:
        ignore_gas = ignore_gas or set()
        idx = ReferenceIndex(entries)

        # Verify 100% RAM vs Disk SQLiteReferenceIndex parity across ALL queries
        parity_mismatches = 0
        with tempfile.TemporaryDirectory(prefix="eval-m1-") as td:
            dbp = Path(td) / "refs_v2.db"
            idx.save_sqlite(dbp, profile="norm")
            with ReferenceIndex.open_sqlite(dbp) as sidx:
                for q, _nh, ih, nm, _mg in qdata:
                    c_ram = [c.to_dict() for c in idx.match_origin_aware(ih, query_hash_to_names=nm)]
                    c_dsk = [c.to_dict() for c in sidx.match_origin_aware(ih, query_hash_to_names=nm)]
                    if c_ram != c_dsk:
                        parity_mismatches += 1

        idx_no_pom = ReferenceIndex(entries, use_pom_dag=False)
        idx_no_suf = ReferenceIndex(entries, use_suffix_reloc=False)
        idx_no_bt = ReferenceIndex(entries, use_birth_time=False)
        idx_bt_0d = ReferenceIndex(entries, birth_time_margin_seconds=0)
        idx_bt_7d = ReferenceIndex(entries, birth_time_margin_seconds=7 * 86400)
        idx_no_par = ReferenceIndex(entries, use_parsimony=False)

        variants = [
            ("0_exact_unshade", 0, lambda nh, ih, nm: idx.match_exact_unshade(nh)),
            ("1_centris_birthtime", 2, lambda nh, ih, nm: idx.match_centris_birthtime(ih)),
            ("1b_greedy_origin5", 3, lambda nh, ih, nm: idx.match_greedy_origin5(nh)),
            ("2_v3_scoped_bare", 2, lambda nh, ih, nm: run_v3_ablation_variant(idx, nh, nm, use_coh=False, use_core=False, use_clone=False, use_cont=False)),
            ("3_v3_plus_coherence", 2, lambda nh, ih, nm: run_v3_ablation_variant(idx, nh, nm, use_coh=True, use_core=False, use_clone=False, use_cont=False)),
            ("4_v3_plus_core_guard", 6, lambda nh, ih, nm: run_v3_ablation_variant(idx, nh, nm, use_coh=True, use_core=True, use_clone=False, use_cont=False)),
            ("5_v3_plus_clone_dedup", 8, lambda nh, ih, nm: run_v3_ablation_variant(idx, nh, nm, use_coh=True, use_core=True, use_clone=True, use_cont=False)),
            ("6_v3_full_4layers", 15, lambda nh, ih, nm: idx.match_scoped_origin5(nh, query_hash_to_names=nm)),
            ("7_v5_origin_no_coh", 3, lambda nh, ih, nm: idx.match_origin_aware(ih, query_hash_to_names=nm, use_idf=True, use_coherence=False)),
            ("8_v5_origin_no_idf", 3, lambda nh, ih, nm: idx.match_origin_aware(ih, query_hash_to_names=nm, use_idf=False, use_coherence=True)),
            ("8a_v5_no_pom_dag", 3, lambda nh, ih, nm: idx_no_pom.match_origin_aware(ih, query_hash_to_names=nm)),
            ("8b_v5_no_suffix_reloc", 3, lambda nh, ih, nm: idx_no_suf.match_origin_aware(ih, query_hash_to_names=nm)),
            ("8c_v5_no_birth_time", 2, lambda nh, ih, nm: idx_no_bt.match_origin_aware(ih, query_hash_to_names=nm)),
            ("8d_v5_birthtime_0d", 3, lambda nh, ih, nm: idx_bt_0d.match_origin_aware(ih, query_hash_to_names=nm)),
            ("8e_v5_birthtime_7d", 3, lambda nh, ih, nm: idx_bt_7d.match_origin_aware(ih, query_hash_to_names=nm)),
            ("8f_v5_no_parsimony", 3, lambda nh, ih, nm: idx_no_par.match_origin_aware(ih, query_hash_to_names=nm)),
            ("9_v5_origin_idf_full", 3, lambda nh, ih, nm: idx.match_origin_aware(ih, query_hash_to_names=nm, use_idf=True, use_coherence=True)),
        ]

        rows = []
        for vname, n_params, fn in variants:
            emb_tot = emb_rec_bc = emb_rec_merged = 0
            ver_single = ver_inset = 0
            cand_sizes: list[int] = []
            spurious_tot = spurious_jars = 0
            sp_counter: collections.Counter[str] = collections.Counter()
            for q, nh, ih, nm, mg in qdata:
                comps = fn(nh, ih, nm)
                by_ga = {c.ga: c for c in comps}
                if q["has_embedded"]:
                    emb_tot += 1
                    tga = q["target_ga"]
                    tver = q.get("truth_source_version", "")
                    if tga in by_ga:
                        emb_rec_bc += 1
                        emb_rec_merged += 1
                        vs = by_ga[tga].candidate_versions
                        cand_sizes.append(len(vs))
                        if tver and tver in vs:
                            ver_inset += 1
                            if len(vs) == 1:
                                ver_single += 1
                    elif tga in mg:
                        emb_rec_merged += 1
                sp = [x for x in count_spurious_bytecode_components(q, comps, mg) if x not in ignore_gas]
                if sp:
                    spurious_tot += len(sp)
                    spurious_jars += 1
                    sp_counter.update(sp)
            rows.append({
                "variant": vname,
                "num_params": n_params,
                "embedded_total": emb_tot,
                "embedded_recall_bytecode": emb_rec_bc,
                "embedded_recall_with_pom": emb_rec_merged,
                "version_singleton_exact": ver_single,
                "version_in_set": ver_inset,
                "avg_candidate_set": round(statistics.mean(cand_sizes), 3) if cand_sizes else 0.0,
                "spurious_total": spurious_tot,
                "spurious_jars": spurious_jars,
                "top_spurious": dict(sp_counter.most_common(6)),
            })
            log(
                f"  [{name}] {vname:24s} | params={n_params:2d} | emb={emb_rec_bc:2d}/{emb_tot:2d} (+pom:{emb_rec_merged:2d}) "
                f"| ver_in={ver_inset:2d} (1v:{ver_single:2d}) | spurious={spurious_tot:2d} ({spurious_jars:2d} JARs)"
            )
        return {
            "dataset": name,
            "queries": len(qdata),
            "refs": len(idx.entries),
            "gas": len(idx.by_ga),
            "ram_vs_sqlite_parity_mismatches": parity_mismatches,
            "variants": rows,
        }

    ds_h = load_heldout_dataset(profile="norm")
    h_entries, h_qdata = enrich_ds(ds_h)
    res_h = score_dataset("heldout_30", h_entries, h_qdata)

    ds_r = load_real_corpus_dataset(profile="norm")
    r_entries, r_qdata = enrich_ds(ds_r)
    res_r_narrow = score_dataset("real_79_narrow_db", r_entries, r_qdata)

    # Realistic DB: add foundation library commons-lang3 (already on disk in central/)
    lang3_jar = WORK / "central" / "commons-lang3-3.12.0.jar"
    lang3_entry = make_entry_from_jar("org.apache.commons", "commons-lang3", "3.12.0", lang3_jar)
    r_entries_plus = r_entries + ([lang3_entry] if lang3_entry else [])
    res_r_real = score_dataset(
        "real_79_with_lang3_db",
        r_entries_plus,
        r_qdata,
        ignore_gas={"org.apache.commons:commons-lang3"},
    )
    return {
        "heldout_30": res_h,
        "real_79_narrow_db": res_r_narrow,
        "real_79_with_lang3_db": res_r_real,
        "_cache": (h_entries, h_qdata, r_entries_plus, r_qdata),
    }


# --------------------------------------------------------------------------- Metric 2: Family-Disjoint Stress Test

def eval_metric2_independent(r_entries_plus: list[ReferenceEntry]) -> dict[str, Any]:
    log("Metric 2: Independent family-disjoint stress tests (ServiceMix, norm_bench, negatives, true wrappers)...")
    exp2_dir = WORK / "exp2" / "jars"
    exp2_manifest = json.loads((WORK / "exp2" / "queries.json").read_text(encoding="utf-8"))

    # --- 2A: 60 unseen ServiceMix bundles + 60 unseen upstreams + 100 unseen distractors ---
    smx_bundles = [x for x in exp2_manifest if x.get("kind") == "smx-bundle"]
    smx_upstreams = [x for x in exp2_manifest if x.get("kind") == "smx-upstream"]
    rand_items = [x for x in exp2_manifest if x.get("kind") == "random"]

    smx_db_entries: list[ReferenceEntry] = []
    smx_up_queries: list[tuple[str, set[int], set[int], dict[int, set[str]]]] = []
    smx_bun_queries: list[tuple[str, str, set[int], set[int], dict[int, set[str]]]] = []

    indexed_up_gas: set[str] = set()
    for item in smx_upstreams:
        jp = exp2_dir / item["jar"]
        ent = make_entry_from_jar(item["g"], item["a"], item["v"], jp)
        if ent and len(ent.effective_informative_hashes()) >= 3:
            smx_db_entries.append(ent)
            indexed_up_gas.add(ent.ga)
            nh, ih, _pk, nm, _ts, _dp, _rl = load_v4_cached(jp, ent.jar_sha256, inspect_nested=False)
            smx_up_queries.append((ent.ga, nh, ih, nm))

    indexed_bun_gas: set[str] = set()
    for item in smx_bundles:
        jp = exp2_dir / item["jar"]
        up_g, up_a, _up_v = item["upstream"]
        up_ga = f"{up_g}:{up_a}"
        if up_ga not in indexed_up_gas:
            continue
        ent = make_entry_from_jar(item["g"], item["a"], item["v"], jp)
        if ent and len(ent.effective_informative_hashes()) >= 3:
            smx_db_entries.append(ent)
            indexed_bun_gas.add(ent.ga)
            nh, ih, _pk, nm, _ts, _dp, _rl = load_v4_cached(jp, ent.jar_sha256, inspect_nested=False)
            smx_bun_queries.append((up_ga, ent.ga, nh, ih, nm))

    # Add 100 unseen random distractors to ServiceMix DB; reserve remaining 200 for 2C negative test!
    dist_added = 0
    neg_pool = []
    for item in rand_items:
        jp = exp2_dir / item["jar"]
        if not jp.is_file():
            continue
        ga = f"{item['g']}:{item['a']}"
        if dist_added < 100 and ga not in indexed_up_gas and ga not in indexed_bun_gas:
            ent = make_entry_from_jar(item["g"], item["a"], item["v"], jp)
            if ent and len(ent.effective_informative_hashes()) >= 5:
                smx_db_entries.append(ent)
                dist_added += 1
                continue
        neg_pool.append(item)

    smx_idx = ReferenceIndex(smx_db_entries)
    res_2a: dict[str, Any] = {
        "db_refs": len(smx_idx.entries),
        "db_gas": len(smx_idx.by_ga),
        "bundle_queries": len(smx_bun_queries),
        "upstream_queries": len(smx_up_queries),
        "methods": {},
    }
    for mname, fn in [
        ("centris_birthtime", lambda nh, ih, nm: smx_idx.match_centris_birthtime(ih)),
        ("greedy_origin5", lambda nh, ih, nm: smx_idx.match_greedy_origin5(nh)),
        ("v3_scoped_origin5", lambda nh, ih, nm: smx_idx.match_scoped_origin5(nh, query_hash_to_names=nm)),
        ("v5_origin_aware", lambda nh, ih, nm: smx_idx.match_origin_aware(ih, query_hash_to_names=nm)),
    ]:
        bun_up_rec = bun_clean = bun_spurious = bun_self_hits = 0
        up_rec = up_clean = up_spurious = 0
        for up_ga, bun_ga, nh, ih, nm in smx_bun_queries:
            gas = {c.ga for c in fn(nh, ih, nm)}
            if up_ga in gas:
                bun_up_rec += 1
            extra = gas - {up_ga}
            if bun_ga in extra:
                bun_self_hits += 1
            if not extra:
                bun_clean += 1
            bun_spurious += len(extra)
        for up_ga, nh, ih, nm in smx_up_queries:
            gas = {c.ga for c in fn(nh, ih, nm)}
            if up_ga in gas:
                up_rec += 1
            extra = gas - {up_ga}
            if not extra:
                up_clean += 1
            up_spurious += len(extra)
        res_2a["methods"][mname] = {
            "bundle_upstream_recall": bun_up_rec,
            "bundle_exact_clean": bun_clean,
            "bundle_spurious_total": bun_spurious,
            "bundle_self_hits": bun_self_hits,
            "bundle_other_spurious": bun_spurious - bun_self_hits,
            "upstream_recall": up_rec,
            "upstream_exact_clean": up_clean,
            "upstream_spurious_clones": up_spurious,
        }
        log(
            f"  [2A ServiceMix/{mname:18s}] bundle->upstream={bun_up_rec}/{len(smx_bun_queries)} "
            f"(clean={bun_clean}, self={bun_self_hits}, other={bun_spurious - bun_self_hits}) | "
            f"upstream->self={up_rec}/{len(smx_up_queries)} (sp={up_spurious})"
        )

    # --- 2B: 10 Unseen Library Families (norm_bench) + Arbitrary Non-Keyword Relocation + Minimized + Gson Internal Probe ---
    nb_manifest = json.loads((WORK / "norm_bench" / "manifest.json").read_text(encoding="utf-8"))
    nb_jars = WORK / "norm_bench" / "jars"
    disjoint_keys = [
        "commons-codec", "commons-csv", "commons-cli", "commons-lang3",
        "commons-net", "jsoup", "org-json", "slf4j-api", "commons-dbutils", "jackson-core",
    ]
    nb_by_key = {x["key"]: x for x in nb_manifest}

    nb_entries: list[ReferenceEntry] = []
    # Index javac8 references for 10 unseen families + commons-text + gson + 50 random distractors
    for key in disjoint_keys + ["commons-text", "gson"]:
        meta = nb_by_key[key]
        g, a = meta["ga"].split(":", 1)
        jp = nb_jars / key / "javac8.jar"
        ent = make_entry_from_jar(g, a, meta["version"], jp)
        if ent:
            # Attach real POM deps & build timestamp from original Maven JAR when present
            orig_jp = WORK / "central" / f"{key}-{meta['version']}.jar"
            if orig_jp.is_file():
                ts, deps, relocs = extract_jar_provenance_full(orig_jp)
                ent.release_timestamp = ts
                ent.declared_deps = deps
                ent.pom_relocations = relocs
            nb_entries.append(ent)
    # Add 50 distractors from smx_db_entries
    for ent in smx_db_entries[-50:]:
        if ent.ga not in {e.ga for e in nb_entries}:
            nb_entries.append(ent)

    nb_idx = ReferenceIndex(nb_entries)
    rng = random.Random(42)

    def _remap_names(nm: dict[int, set[str]], old_root: str, new_root: str) -> dict[int, set[str]]:
        out: dict[int, set[str]] = {}
        for h, ns in nm.items():
            out[h] = {
                (new_root + n[len(old_root) :]) if n.startswith(old_root) else f"{new_root}/{n}"
                for n in ns
            }
        return out

    # Prepare 2B test scenarios
    scen_2b: dict[str, list[tuple[set[str], set[int], set[int], dict[int, set[str]]]]] = collections.defaultdict(list)
    for key in disjoint_keys:
        meta = nb_by_key[key]
        ga = meta["ga"]
        old_pkg = meta["pkg"].replace(".", "/")
        for var in ("javac17", "reloc8"):
            jp = nb_jars / key / f"{var}.jar"
            if jp.is_file():
                nh, ih, _pk, nm, _ts, _dp, _rl = load_v4_cached(jp, inspect_nested=False)
                scen_2b[var].append(({ga}, nh, ih, nm))

        # Arbitrary non-keyword relocation (`com/vendor/myapp/mod_<key>/...` — NO `shaded` keyword!)
        jp8 = nb_jars / key / "javac8.jar"
        nh8, ih8, _pk8, nm8, _ts8, _dp8, _rl8 = load_v4_cached(jp8, inspect_nested=False)
        nm_nokw = _remap_names(nm8, old_pkg, f"com/vendor/myapp/mod_{key.replace('-', '_')}")
        scen_2b["reloc_no_keyword"].append(({ga}, nh8, ih8, nm_nokw))

        # Partial minimized subsets (15%, 25%, 50% of informative classes, 3 seeds each)
        ih_list = sorted(ih8)
        for frac, lbl in ((0.15, "subset_15pct"), (0.25, "subset_25pct"), (0.50, "subset_50pct")):
            if len(ih_list) < 20 and frac == 0.15:
                continue  # 15% of <20 classes is <3 classes (below MIN_MATCH)
            k_sub = max(3, int(round(len(ih_list) * frac)))
            for _seed in range(3):
                sub = set(rng.sample(ih_list, min(k_sub, len(ih_list))))
                sub_nm = {h: nm_nokw[h] for h in sub if h in nm_nokw}
                scen_2b[lbl].append(({ga}, sub, sub, sub_nm))

    # Multi-library fat JARs (3 libraries relocated together under non-keyword prefix, incl. commons-lang3 -> test no commons-text FP!)
    fat_triples = [
        ("commons-lang3", "commons-codec", "jsoup"),
        ("commons-lang3", "commons-net", "jackson-core"),
        ("commons-lang3", "commons-dbutils", "commons-cli"),
        ("commons-codec", "commons-csv", "org-json"),
    ]
    for triple in fat_triples:
        comb_nh: set[int] = set()
        comb_ih: set[int] = set()
        comb_nm: dict[int, set[str]] = collections.defaultdict(set)
        expected: set[str] = set()
        for key in triple:
            meta = nb_by_key[key]
            expected.add(meta["ga"])
            jp8 = nb_jars / key / "javac8.jar"
            nh, ih, _pk, nm, _ts, _dp, _rl = load_v4_cached(jp8, inspect_nested=False)
            old_pkg = meta["pkg"].replace(".", "/")
            rm = _remap_names(nm, old_pkg, f"com/vendor/bundle/{key.replace('-', '_')}")
            comb_nh |= nh
            comb_ih |= ih
            for h, ns in rm.items():
                comb_nm[h].update(ns)
        scen_2b["multi_3lib_fat_nonkw"].append((expected, comb_nh, comb_ih, dict(comb_nm)))

    # Gson Internal-Only CVE Probe (ONLY classes in `com/google/gson/internal/*` where CVE-2022-25647 LinkedTreeMap lives!)
    gson_jp = nb_jars / "gson" / "javac8.jar"
    g_nh, g_ih, g_pk, g_nm, _gts, _gdp, _grl = load_v4_cached(gson_jp, inspect_nested=False)
    g_int_ih = {h for h in g_ih if g_pk.get(h, "").startswith("com/google/gson/internal")}
    g_int_nm = {h: g_nm[h] for h in g_int_ih if h in g_nm}
    scen_2b["gson_internal_only_probe"].append(({"com.google.code.gson:gson"}, g_int_ih, g_int_ih, g_int_nm))

    res_2b: dict[str, Any] = {"db_refs": len(nb_idx.entries), "scenarios": {}}
    for sc_name, cases in scen_2b.items():
        sc_res = {}
        for mname, fn in [
            ("v3_scoped_origin5", lambda nh, ih, nm: nb_idx.match_scoped_origin5(nh, query_hash_to_names=nm)),
            ("v4_origin_aware", lambda nh, ih, nm: nb_idx.match_origin_aware(ih, query_hash_to_names=nm)),
        ]:
            tot_exp = rec_exp = fp_tot = 0
            for exp_gas, nh, ih, nm in cases:
                got = {c.ga for c in fn(nh, ih, nm)}
                tot_exp += len(exp_gas)
                rec_exp += len(exp_gas & got)
                fp_tot += len(got - exp_gas)
            sc_res[mname] = {"expected": tot_exp, "recovered": rec_exp, "spurious": fp_tot}
        res_2b["scenarios"][sc_name] = sc_res
        log(
            f"  [2B {sc_name:24s}] v3={sc_res['v3_scoped_origin5']['recovered']}/{sc_res['v3_scoped_origin5']['expected']} "
            f"(sp={sc_res['v3_scoped_origin5']['spurious']}) | "
            f"v4={sc_res['v4_origin_aware']['recovered']}/{sc_res['v4_origin_aware']['expected']} "
            f"(sp={sc_res['v4_origin_aware']['spurious']})"
        )

    # --- 2C: 200 Unseen Random Negative Maven Central JARs against realistic DB ---
    real_idx_plus = ReferenceIndex(r_entries_plus)
    real_db_gas = set(real_idx_plus.by_ga.keys())
    neg_queries = []
    for item in neg_pool:
        if len(neg_queries) >= 200:
            break
        ga = f"{item['g']}:{item['a']}"
        if ga in real_db_gas:
            continue
        jp = exp2_dir / item["jar"]
        if not jp.is_file():
            continue
        try:
            nh, ih, _pk, nm, _ts, _dp, _rl = load_v4_cached(jp, inspect_nested=False)
        except Exception:
            continue
        if len(ih) < 3:
            continue
        neg_queries.append((ga, jp.name, nh, ih, nm))

    res_2c: dict[str, Any] = {"negative_jars": len(neg_queries), "methods": {}}
    for mname, fn in [
        ("v3_scoped_origin5", lambda nh, ih, nm: real_idx_plus.match_scoped_origin5(nh, query_hash_to_names=nm)),
        ("v4_origin_aware", lambda nh, ih, nm: real_idx_plus.match_origin_aware(ih, query_hash_to_names=nm)),
    ]:
        fp_jars = 0
        fp_comps = 0
        fp_examples = []
        for ga, jname, nh, ih, nm in neg_queries:
            comps = fn(nh, ih, nm)
            if comps:
                fp_jars += 1
                fp_comps += len(comps)
                if len(fp_examples) < 10:
                    fp_examples.append({"query": jname, "matched": [c.ga for c in comps]})
        res_2c["methods"][mname] = {
            "fp_jars": fp_jars,
            "fp_components": fp_comps,
            "zero_fp_rate": round(1.0 - (fp_jars / max(1, len(neg_queries))), 4),
            "examples": fp_examples,
        }
        log(f"  [2C Negatives/{mname:18s}] {len(neg_queries)} unseen JARs -> fp_jars={fp_jars}, fp_comps={fp_comps}")

    # --- 2D: True Wrapper Presence Test (real wrappers with own code $O_w \neq \emptyset$) ---
    scaling_dir = WORK / "scaling" / "jars"
    wrapper_cases = [
        (
            "org.casbin:jcasbin",
            "commons-io:commons-io",
            scaling_dir / "org.casbin__jcasbin__1.4.0.jar",
            WORK / "central" / "commons-io-2.6.jar",
        ),
        (
            "org.mutabilitydetector:MutabilityDetector",
            "org.slf4j:slf4j-api",
            scaling_dir / "org.mutabilitydetector__MutabilityDetector__0.10.6.jar",
            WORK / "real_corpus" / "m2" / "org" / "slf4j" / "slf4j-api" / "1.7.36" / "slf4j-api-1.7.36.jar",
        ),
        (
            "org.apache.flink:flink-streaming-java_2.10",
            "com.fasterxml.jackson.core:jackson-core",
            scaling_dir / "org.apache.flink__flink-streaming-java_2.10__1.3.3.jar",
            WORK / "norm_bench" / "jars" / "jackson-core" / "javac8.jar",
        ),
    ]
    res_2d = []
    for w_ga, u_ga, w_jar, u_jar in wrapper_cases:
        if not (w_jar.is_file() and u_jar.is_file()):
            continue
        wg, wa = w_ga.split(":", 1)
        ug, ua = u_ga.split(":", 1)
        e_w = make_entry_from_jar(wg, wa, "1.0", w_jar)
        e_u = make_entry_from_jar(ug, ua, "1.0", u_jar)
        if not (e_w and e_u):
            continue
        tw_idx = ReferenceIndex([e_w, e_u])
        w_nh, w_ih, _wpk, w_nm, _wts, _wdp, _wrl = load_v4_cached(w_jar, e_w.jar_sha256, inspect_nested=False)
        u_nh, u_ih, _upk, u_nm, _uts, _udp, _url = load_v4_cached(u_jar, e_u.jar_sha256, inspect_nested=False)

        v3_on_w = sorted(c.ga for c in tw_idx.match_scoped_origin5(w_nh, query_hash_to_names=w_nm))
        v4_on_w = sorted(c.ga for c in tw_idx.match_origin_aware(w_ih, query_hash_to_names=w_nm))
        v3_on_u = sorted(c.ga for c in tw_idx.match_scoped_origin5(u_nh, query_hash_to_names=u_nm))
        v4_on_u = sorted(c.ga for c in tw_idx.match_origin_aware(u_ih, query_hash_to_names=u_nm))
        row = {
            "wrapper_ga": w_ga,
            "upstream_ga": u_ga,
            "wrapper_origin_classes": len(tw_idx.origin_hashes_for(0)),
            "wrapper_total_info_classes": len(e_w.effective_informative_hashes()),
            "query_wrapper_v3": v3_on_w,
            "query_wrapper_v4": v4_on_w,
            "query_upstream_only_v3": v3_on_u,
            "query_upstream_only_v4": v4_on_u,
        }
        res_2d.append(row)
        log(
            f"  [2D TrueWrapper {w_ga}] |O_w|={row['wrapper_origin_classes']}/{row['wrapper_total_info_classes']} | "
            f"on_wrapper: v3={v3_on_w} vs v4={v4_on_w} | on_upstream_only: v3={v3_on_u} vs v4={v4_on_u}"
        )

    return {
        "2A_servicemix_unseen": res_2a,
        "2B_norm_bench_disjoint": res_2b,
        "2C_random_negatives": res_2c,
        "2D_true_wrapper_presence": res_2d,
        "_smx_cache": (smx_idx, smx_bun_queries),
    }


# --------------------------------------------------------------------------- Metric 3: Threshold Sensitivity

def eval_metric3_sensitivity(
    h_entries: list[ReferenceEntry],
    h_qdata: list[Any],
    r_entries_plus: list[ReferenceEntry],
    r_qdata: list[Any],
    smx_idx: ReferenceIndex,
    smx_bun_queries: list[Any],
) -> dict[str, Any]:
    log("Metric 3: Threshold sensitivity sweep (MIN_CONTAIN & MIN_MATCH)...")
    h_idx = ReferenceIndex(h_entries)
    r_idx = ReferenceIndex(r_entries_plus)

    thetas = [0.05, 0.08, 0.10, 0.12, 0.15, 0.20, 0.25]
    k_mins = [2, 3, 4, 5]

    def eval_point(theta: float, k_min: int) -> dict[str, Any]:
        out = {}
        for mname in ("v3", "v4"):
            h_rec = h_sp = r_rec = r_sp = s_rec = s_sp = 0
            for q, nh, ih, nm, mg in h_qdata:
                comps = (
                    h_idx.match_scoped_origin5(nh, query_hash_to_names=nm, min_match=k_min, min_contain=theta)
                    if mname == "v3"
                    else h_idx.match_origin_aware(ih, query_hash_to_names=nm, min_match=k_min, min_contain=theta)
                )
                if q["has_embedded"] and q["target_ga"] in {c.ga for c in comps}:
                    h_rec += 1
                h_sp += len(count_spurious_bytecode_components(q, comps, mg))
            for q, nh, ih, nm, mg in r_qdata:
                comps = (
                    r_idx.match_scoped_origin5(nh, query_hash_to_names=nm, min_match=k_min, min_contain=theta)
                    if mname == "v3"
                    else r_idx.match_origin_aware(ih, query_hash_to_names=nm, min_match=k_min, min_contain=theta)
                )
                if q["has_embedded"] and q["target_ga"] in {c.ga for c in comps}:
                    r_rec += 1
                r_sp += len([x for x in count_spurious_bytecode_components(q, comps, mg) if x != "org.apache.commons:commons-lang3"])
            for up_ga, _bun_ga, nh, ih, nm in smx_bun_queries:
                comps = (
                    smx_idx.match_scoped_origin5(nh, query_hash_to_names=nm, min_match=k_min, min_contain=theta)
                    if mname == "v3"
                    else smx_idx.match_origin_aware(ih, query_hash_to_names=nm, min_match=k_min, min_contain=theta)
                )
                gas = {c.ga for c in comps}
                if up_ga in gas:
                    s_rec += 1
                s_sp += len(gas - {up_ga})
            out[mname] = {
                "heldout_rec": h_rec,
                "heldout_sp": h_sp,
                "real_rec": r_rec,
                "real_sp": r_sp,
                "smx_rec": s_rec,
                "smx_sp": s_sp,
            }
        return out

    theta_sweep = []
    for th in thetas:
        pt = eval_point(th, 3)
        theta_sweep.append({"theta": th, "min_match": 3, **pt})
        log(
            f"  [theta={th:.2f}, k=3] v3: H={pt['v3']['heldout_rec']}/20(sp={pt['v3']['heldout_sp']}) "
            f"R={pt['v3']['real_rec']}/52(sp={pt['v3']['real_sp']}) SMX={pt['v3']['smx_rec']}/{len(smx_bun_queries)}(sp={pt['v3']['smx_sp']}) | "
            f"v4: H={pt['v4']['heldout_rec']}/20(sp={pt['v4']['heldout_sp']}) "
            f"R={pt['v4']['real_rec']}/52(sp={pt['v4']['real_sp']}) SMX={pt['v4']['smx_rec']}/{len(smx_bun_queries)}(sp={pt['v4']['smx_sp']})"
        )

    k_sweep = []
    for km in k_mins:
        pt = eval_point(0.10, km)
        k_sweep.append({"theta": 0.10, "min_match": km, **pt})
        log(
            f"  [theta=0.10, k={km}] v3: H={pt['v3']['heldout_rec']}/20(sp={pt['v3']['heldout_sp']}) "
            f"R={pt['v3']['real_rec']}/52(sp={pt['v3']['real_sp']}) | "
            f"v4: H={pt['v4']['heldout_rec']}/20(sp={pt['v4']['heldout_sp']}) "
            f"R={pt['v4']['real_rec']}/52(sp={pt['v4']['real_sp']})"
        )

    return {"theta_sweep": theta_sweep, "min_match_sweep": k_sweep}


# --------------------------------------------------------------------------- Metric 4: Scalability (150 -> 1,000 -> 5,000)

_SUBPROC_PROBE = r"""
import json, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from sbom_recovery.matcher import ReferenceIndex

mode = sys.argv[2]
db_path = Path(sys.argv[3])
q_file = Path(sys.argv[4])

q_data = json.loads(q_file.read_text(encoding="utf-8"))
q_small_h = set(q_data["small"]["info"])
q_small_nh = set(q_data["small"]["norm"])
q_small_nm = {int(k): set(v) for k, v in q_data["small"]["names"].items()}
q_big_h = set(q_data["big"]["info"])
q_big_nh = set(q_data["big"]["norm"])
q_big_nm = {int(k): set(v) for k, v in q_data["big"]["names"].items()}

def vmhwm_mb():
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("VmHWM:"):
            return round(int(line.split()[1]) / 1024.0, 2)
    return -1.0

t0 = time.perf_counter()
if mode == "ram_v3":
    idx = ReferenceIndex.load_sqlite(db_path)
    startup_ms = (time.perf_counter() - t0) * 1000.0
    t1 = time.perf_counter()
    c1 = idx.match_scoped_origin5(q_small_nh, query_hash_to_names=q_small_nm)
    q_small_ms = (time.perf_counter() - t1) * 1000.0
    t2 = time.perf_counter()
    c2 = idx.match_scoped_origin5(q_big_nh, query_hash_to_names=q_big_nm)
    q_big_ms = (time.perf_counter() - t2) * 1000.0
elif mode == "disk_v4":
    idx = ReferenceIndex.open_sqlite(db_path)
    startup_ms = (time.perf_counter() - t0) * 1000.0
    t1 = time.perf_counter()
    c1 = idx.match_origin_aware(q_small_h, query_hash_to_names=q_small_nm)
    q_small_ms = (time.perf_counter() - t1) * 1000.0
    t2 = time.perf_counter()
    c2 = idx.match_origin_aware(q_big_h, query_hash_to_names=q_big_nm)
    q_big_ms = (time.perf_counter() - t2) * 1000.0
    idx.close()
else:
    raise ValueError(mode)

print(json.dumps({
    "mode": mode,
    "startup_ms": round(startup_ms, 2),
    "query_small_ms": round(q_small_ms, 2),
    "query_big_ms": round(q_big_ms, 2),
    "small_hits": len(c1),
    "big_hits": len(c2),
    "peak_rss_mb": vmhwm_mb(),
}))
"""


def eval_metric4_scalability(r_entries_plus: list[ReferenceEntry]) -> dict[str, Any]:
    log("Metric 4: Scalability benchmark (150 -> 1,000 -> 5,000 JARs, isolated subprocesses with kernel VmHWM)...")
    # Gather up to 1,000 REAL Maven Central JARs already on disk (`real` + `scaling` + `exp2`)
    pool: list[ReferenceEntry] = list(r_entries_plus)
    seen_gav = {e.gav for e in pool}

    scaling_manifest = json.loads((WORK / "scaling" / "refs.json").read_text(encoding="utf-8"))
    scaling_dir = WORK / "scaling" / "jars"
    for item in scaling_manifest:
        if len(pool) >= 1000:
            break
        gav = f"{item['g']}:{item['a']}:{item['v']}"
        if gav in seen_gav:
            continue
        jp = scaling_dir / item["jar"]
        ent = make_entry_from_jar(item["g"], item["a"], item["v"], jp)
        if ent:
            pool.append(ent)
            seen_gav.add(gav)

    if len(pool) < 1000:
        exp2_manifest = json.loads((WORK / "exp2" / "queries.json").read_text(encoding="utf-8"))
        exp2_dir = WORK / "exp2" / "jars"
        for item in exp2_manifest:
            if len(pool) >= 1000:
                break
            gav = f"{item['g']}:{item['a']}:{item['v']}"
            if gav in seen_gav:
                continue
            jp = exp2_dir / item["jar"]
            ent = make_entry_from_jar(item["g"], item["a"], item["v"], jp)
            if ent:
                pool.append(ent)
                seen_gav.add(gav)

    log(f"  Real unique Maven JAR pool loaded: {len(pool)} JARs")

    # Prepare 2 representative query payloads: small shaded JAR (flink-shaded-netty) & giant 10k-class fat JAR (tika-app)
    q_small_jar = WORK / "heldout" / "inputs" / "q07.jar"
    q_big_jar = WORK / "heldout" / "inputs" / "q11.jar"
    if not q_big_jar.is_file():
        q_big_jar = next((WORK / "real_corpus" / "jars").glob("*tika-app*.jar"))
    s_nh, s_ih, _spk, s_nm, _sts, _sdp, _srl = load_v4_cached(q_small_jar, inspect_nested=True)
    b_nh, b_ih, _bpk, b_nm, _bts, _bdp, _brl = load_v4_cached(q_big_jar, inspect_nested=True)

    results = []
    with tempfile.TemporaryDirectory(prefix="eval-scale-") as td:
        q_file = Path(td) / "queries.json"
        q_file.write_text(
            json.dumps({
                "small": {"norm": sorted(s_nh), "info": sorted(s_ih), "names": {str(k): sorted(v)[:5] for k, v in s_nm.items()}},
                "big": {"norm": sorted(b_nh), "info": sorted(b_ih), "names": {str(k): sorted(v)[:5] for k, v in b_nm.items()}},
            }),
            encoding="utf-8",
        )

        for target_n in (150, 1000, 5000):
            if target_n <= len(pool):
                sub_entries = pool[:target_n]
                real_n = target_n
            else:
                # Replicate the 1,000 real JARs into versioned releases with shifted unique hash space per shard
                # (preserves exact real class-count distribution, package layout, and multi-version sharing)
                sub_entries = list(pool)
                real_n = len(pool)
                shard = 1
                while len(sub_entries) < target_n:
                    salt = shard * 0x9E3779B97F4A7C15
                    for e in pool:
                        if len(sub_entries) >= target_n:
                            break
                        # Mask to signed 64-bit integer
                        def _shift(h: int) -> int:
                            x = (h ^ salt) & 0xFFFFFFFFFFFFFFFF
                            return x - (1 << 64) if x >= (1 << 63) else x
                        sh_unq = {_shift(h) for h in e.unqualified_hashes}
                        sh_inf = {_shift(h) for h in e.effective_informative_hashes()}
                        sh_pkg = {_shift(h): p for h, p in e.hash_to_pkg.items()}
                        sub_entries.append(
                            ReferenceEntry(
                                group=f"shard{shard}.{e.group}",
                                artifact=e.artifact,
                                version=e.version,
                                unqualified_hashes=sh_unq,
                                hash_to_pkg=sh_pkg,
                                informative_hashes=sh_inf,
                                release_timestamp=e.release_timestamp,
                                declared_deps=set(),
                            )
                        )
                    shard += 1

            db_path = Path(td) / f"db_{target_n}.sqlite"
            t_build = time.perf_counter()
            idx = ReferenceIndex(sub_entries)
            idx.save_sqlite(db_path, profile="norm")
            build_s = round(time.perf_counter() - t_build, 2)
            db_mb = round(db_path.stat().st_size / (1024.0 * 1024.0), 2)
            total_hashes = sum(len(e.unqualified_hashes) for e in sub_entries)
            del idx

            mode_res = {}
            for mode in ("ram_v3", "disk_v4"):
                runs = []
                for _ in range(3):
                    proc = subprocess.run(
                        [sys.executable, "-c", _SUBPROC_PROBE, str(ROOT), mode, str(db_path), str(q_file)],
                        capture_output=True, text=True, check=True,
                    )
                    runs.append(json.loads(proc.stdout.strip()))
                mode_res[mode] = {
                    "startup_ms_median": round(statistics.median(r["startup_ms"] for r in runs), 2),
                    "query_small_ms_median": round(statistics.median(r["query_small_ms"] for r in runs), 2),
                    "query_big_ms_median": round(statistics.median(r["query_big_ms"] for r in runs), 2),
                    "peak_rss_mb_median": round(statistics.median(r["peak_rss_mb"] for r in runs), 2),
                    "small_hits": runs[0]["small_hits"],
                    "big_hits": runs[0]["big_hits"],
                }
            entry = {
                "target_refs": target_n,
                "real_unique_refs": real_n,
                "total_class_rows": total_hashes,
                "db_size_mb": db_mb,
                "build_time_s": build_s,
                **mode_res,
            }
            results.append(entry)
            log(
                f"  [Scale N={target_n:4d}, {db_mb:5.1f}MB, {total_hashes:7d} rows] "
                f"RAM_v3: start={mode_res['ram_v3']['startup_ms_median']:7.1f}ms, q_big={mode_res['ram_v3']['query_big_ms_median']:5.1f}ms, RSS={mode_res['ram_v3']['peak_rss_mb_median']:6.1f}MB | "
                f"DISK_v4: start={mode_res['disk_v4']['startup_ms_median']:5.1f}ms, q_big={mode_res['disk_v4']['query_big_ms_median']:5.1f}ms, RSS={mode_res['disk_v4']['peak_rss_mb_median']:5.1f}MB"
            )
    return {"small_query_classes": len(s_ih), "big_query_classes": len(b_ih), "scales": results}


def main() -> None:
    t0 = time.perf_counter()
    m1 = eval_metric1_ablation()
    h_entries, h_qdata, r_entries_plus, r_qdata = m1.pop("_cache")

    m2 = eval_metric2_independent(r_entries_plus)
    smx_idx, smx_bun_queries = m2.pop("_smx_cache")

    m3 = eval_metric3_sensitivity(h_entries, h_qdata, r_entries_plus, r_qdata, smx_idx, smx_bun_queries)
    m4 = eval_metric4_scalability(r_entries_plus)

    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "metric1_ablation": m1,
        "metric2_independent": m2,
        "metric3_sensitivity": m3,
        "metric4_scalability": m4,
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    out_path = RESULTS / "matcher_eval.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    log(f"Done in {report['elapsed_s']}s -> saved {out_path}")


if __name__ == "__main__":
    main()
