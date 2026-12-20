#!/usr/bin/env python3
"""Freeze v5 `sbom_recovery/` source code & runtime parameters into a SHA-256 manifest.

Must be executed BEFORE running any Frozen Blind Test (`blind_v5`, `blind_v5_ondemand`, `vul4j_baselines`).
Can also be invoked with `--verify` afterward to prove zero post-blind edits to `sbom_recovery/`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sbom_recovery import bytecode, container, matcher, method_evidence, ondemand, outer_identity, reachability  # noqa: E402

MANIFEST_PATH = ROOT / "pilot" / "results" / "v5_freeze_manifest.json"


def manifest_path_for_tag(tag: str) -> Path:
    return ROOT / "pilot" / "results" / f"{tag}_freeze_manifest.json"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def collect_snapshot(tag: str = "v5") -> dict[str, Any]:
    try:
        git_head = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    except Exception:
        git_head = "unknown"

    files: dict[str, str] = {}
    for p in sorted((ROOT / "sbom_recovery").glob("*.py")):
        files[str(p.relative_to(ROOT))] = sha256_file(p)

    # Reflect exact runtime parameters directly from imported v5 modules (zero drift!)
    params = {
        "bytecode": {
            "OBF_NULL_P0_CLASS": bytecode.OBF_NULL_P0_CLASS,
            "OBF_NULL_P0_MEMBER": bytecode.OBF_NULL_P0_MEMBER,
            "OBF_NULL_P0_TEMPLATE": bytecode.OBF_NULL_P0_TEMPLATE,
            "OBF_ALPHA": bytecode.OBF_ALPHA,
            "MAX_NESTED_JARS": bytecode.MAX_NESTED_JARS,
        },
        "matcher": {
            "MIN_MATCH": matcher.MIN_MATCH,
            "MIN_CONTAIN": matcher.MIN_CONTAIN,
            "BIRTH_TIME_MARGIN_SECONDS": matcher.BIRTH_TIME_MARGIN_SECONDS,
            "maven_namespace_prior_size": len(matcher.load_maven_namespace_prior()),
            "jls_reverse_dns_axiom_2b": True,
        },
        "method_evidence": {
            "THETA_CT": method_evidence.THETA_CT,
            "TAU_DELTA": method_evidence.TAU_DELTA,
            "THETA_CC": method_evidence.THETA_CC,
            "SER_HOOKS": sorted(bytecode.SER_HOOKS),
        },
        "ondemand": {
            "MAX_BRANCH_PAIRS": ondemand.MAX_BRANCH_PAIRS,
            "thread_local_tree_sitter": True,
            "multi_channel_commit_discovery": ["osv_direct", "osv_gitbox", "ghsa_api", "nvd_api"],
        },
        "container": {
            "JAVA_ARCHIVE_EXTS": sorted(container.JAVA_ARCHIVE_EXTS),
            "MAX_ARCHIVE_BYTES": container.MAX_ARCHIVE_BYTES,
        },
        "outer_identity": {
            "rule_hierarchy": ["A1_checksum", "A2_pom_hierarchy_3_rules", "A3_manifest_hint_only"],
        },
        "reachability": {
            "entry_annotations_count": len(reachability._ENTRY_ANNOTATIONS),
            "reflection_sinks_count": len(reachability._REFLECTION_SINKS),
            "max_bfs_nodes": reachability._MAX_BFS_NODES,
        },
    }

    combined_hash = hashlib.sha256(
        json.dumps(files, sort_keys=True).encode("utf-8")
    ).hexdigest()

    return {
        "version": f"{tag}-scientific",
        "frozen_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "git_head": git_head,
        "core_sha256_bundle": combined_hash,
        "core_files_sha256": files,
        "runtime_parameters": params,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", default="v5", help="Manifest version tag (e.g. v5 or v5.1)")
    parser.add_argument("--verify", action="store_true", help="Verify current sbom_recovery/*.py matches frozen manifest")
    args = parser.parse_args()

    mpath = manifest_path_for_tag(args.tag)
    snap = collect_snapshot(tag=args.tag)
    if args.verify:
        if not mpath.is_file():
            print(f"[FAIL] Freeze manifest missing: {mpath}", file=sys.stderr)
            raise SystemExit(1)
        frozen = json.loads(mpath.read_text(encoding="utf-8"))
        mismatches = []
        for k, v in frozen["core_files_sha256"].items():
            cur = snap["core_files_sha256"].get(k)
            if cur != v:
                mismatches.append((k, v, cur))
        extra = set(snap["core_files_sha256"]) - set(frozen["core_files_sha256"])
        if mismatches or extra:
            print(f"[FAIL] Freeze violation detected in sbom_recovery/ vs {mpath.name}!", file=sys.stderr)
            for k, old, cur in mismatches:
                print(f"  CHANGED: {k} frozen={old[:12]} current={str(cur)[:12]}", file=sys.stderr)
            for k in sorted(extra):
                print(f"  ADDED:   {k}", file=sys.stderr)
            raise SystemExit(1)
        print(f"[OK] Freeze verified ({args.tag}): all {len(frozen['core_files_sha256'])} sbom_recovery/*.py files match manifest ({frozen['core_sha256_bundle'][:16]} @ {frozen['frozen_utc']})")
        return

    mpath.parent.mkdir(parents=True, exist_ok=True)
    mpath.write_text(json.dumps(snap, indent=2), encoding="utf-8")
    print(f"[FROZEN] Wrote {mpath} ({len(snap['core_files_sha256'])} files, bundle={snap['core_sha256_bundle'][:16]})")


if __name__ == "__main__":
    main()
