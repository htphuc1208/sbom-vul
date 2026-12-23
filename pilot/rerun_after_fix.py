#!/usr/bin/env python3
"""Re-run the published studies on identical inputs with the committed engine ("old"), with defects D1 and D2
fixed ("new"), with D1-D5 fixed ("fix2"), and with D1-D16 and the audit findings fixed ("audit").

Each arm lives in its own tree under pilot/work/rerun_after_fix/<arm>/ with its own code, results, docs and
signature databases, so published files are never written. All arms share one cache of downloads.

  .studio-venv/bin/python pilot/rerun_after_fix.py <arm> s1|s2|s3|s4|scale|blind|blind_manifest|method|e2e_<dataset>

The algorithm-freeze check cannot pass after a fix, so it is replaced by a record of the code hash used.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BASE = REPO / "pilot" / "work" / "rerun_after_fix"
ARM, STUDY = sys.argv[1], sys.argv[2]
ROOT = BASE / ARM
sys.path[:0] = [str(ROOT), str(ROOT / "pilot")]

import sbom_recovery.method_evidence as me  # noqa: E402

assert Path(me.__file__).is_relative_to(ROOT), me.__file__
CODE_SHA = hashlib.sha256(b"".join(p.read_bytes() for p in sorted((ROOT / "sbom_recovery").glob("*.py")))).hexdigest()
OSV_ZIP = ROOT / ".studio-data/runtime/osv/osv-scalibr/Maven/all.zip"

if ARM != "old":
    # The evaluation scripts predate `vuln_versions`; read the versions from the reference file names.
    _build = me.build_signature_form

    def _with_versions(*a, **k):
        if k.get("vuln_versions") is None:
            art = k["ga"].split(":")[1]
            vs = []
            for jar in k["vuln_jars"]:
                m = re.search(re.escape(art) + r"(?:__|-)(\d.*)\.jar$", Path(jar).name)
                if not m:
                    raise ValueError(f"no version in {jar}")
                vs.append(m[1])
            k["vuln_versions"] = vs
        return _build(*a, **k)

    me.build_signature_form = _with_versions

import sbom_recovery.ondemand as od  # noqa: E402


class _Threading:
    """The engine names temporary downloads after the thread id, which forked worker processes share."""

    Lock = threading.Lock

    @staticmethod
    def get_ident() -> str:
        return f"{os.getpid()}-{threading.get_ident()}"


od.threading = _Threading


def verifier(cache: Path) -> "od.OnDemandMethodVerifier":
    return od.OnDemandMethodVerifier(cache_dir=cache, osv_zip=OSV_ZIP, seed_forms_path=None, online=True)


def run_script(name: str, argv: list[str]) -> None:
    """Run a study script's own main() inside the sandbox."""
    import importlib

    mod = importlib.import_module(name)
    assert Path(mod.__file__).is_relative_to(ROOT)
    for fn in ("verify_v51_freeze",):
        if hasattr(mod, fn):
            setattr(mod, fn, lambda: {"core_sha256_bundle": CODE_SHA, "frozen_utc": f"NOT FROZEN: {ARM}-code rerun"})
    if name in ("census_study1_ondemand_1000", "eval_ondemand_scale"):  # workers are module-level functions
        mod.ThreadPoolExecutor = ProcessPoolExecutor  # same work, real CPU parallelism
    sys.argv = [name, *argv]
    try:
        mod.main()
    except UnboundLocalError as err:
        # eval_ondemand_scale.py uses its Markdown text before building it; results are already saved by then
        if name != "eval_ondemand_scale" or "'md'" not in str(err):
            raise
        print("known script bug after saving results:", err)


def pin_sample(csv_file: Path) -> None:
    """Draw exactly the published CVEs: the pool of eligible advisories has changed size since then."""
    import csv

    want = {(r["osv_id"], r["ga"]) for r in csv.DictReader(csv_file.open(encoding="utf-8"))}
    listing = od.OSVCatalog.list_advisories_with_commits

    def pinned(self, limit=None):
        got = [x for x in listing(self) if (x["osv_id"], x["ga"]) in want]
        assert len(got) == len(want), (len(got), len(want))
        return got

    od.OSVCatalog.list_advisories_with_commits = pinned


def extra(cands: list[str]) -> dict:
    """The fixed engine accepts every version a tied component may have; the old one has no such input."""
    return {"candidate_versions": cands} if ARM != "old" else {}


def _verify(job: dict) -> dict:
    ver = verifier(Path(job["cache"]))
    kw = {"jar_obfuscated": job["obf"]} if "obf" in job else {}
    ev, res = ver.verify_finding(
        Path(job["jar"]), job["ga"], job["cve"], installed_version=job["ver"], declared_affected=True,
        allow_class_absence_clear=job["absence"] and ARM != "audit",  # `hunt` and `scan-image` no longer accept it
        **kw, **(extra(job["cands"]) if job.get("cands") else {}),
    )
    return {**job, "state": ev.state, "detail": ev.detail, "status": res.status,
            "vuln_versions": res.vuln_versions, "fixed_versions": res.fixed_versions}


def _profile(jar: str) -> tuple[str, bool, list, str]:
    """Obfuscation flag and recovered components, to confirm that recovery itself has not moved."""
    from sbom_recovery.bytecode import analyze_jar
    from sbom_recovery.matcher import ReferenceIndex

    prof = analyze_jar(Path(jar), inspect_nested=True, collect_calls=False, keep_classes=False)
    idx = ReferenceIndex.open_sqlite(REPO / ".studio-data/runtime/references/norm_watchlist_prod.db")
    try:
        rec = idx.match_origin_aware(prof.informative_hashes, query_hash_to_names=prof.hash_to_names)
    finally:
        idx.close()
    return jar, prof.obfuscated, [[c.ga, list(c.candidate_versions)] for c in rec], ""


def run_jobs(jobs: list[dict], out: str, workers: int = 3) -> None:
    t = time.time()
    # one (library, CVE) group per worker, in published order, so a cached signature is built for the same first version
    groups: dict[tuple, list[int]] = {}
    for i, j in enumerate(jobs):
        groups.setdefault((j["ga"], j["cve"]), []).append(i)
    rows: list = [None] * len(jobs)
    with ProcessPoolExecutor(workers) as ex:
        for idxs, res in zip(groups.values(), ex.map(_verify_group, [[jobs[i] for i in g] for g in groups.values()])):
            for i, r in zip(idxs, res):
                rows[i] = r
    (ROOT / "pilot/results" / out).write_text(json.dumps({"code_sha256": CODE_SHA, "arm": ARM, "rows": rows}, indent=1))
    print(out, len(rows), "rows", round(time.time() - t), "s")


def _verify_group(g: list[dict]) -> list[dict]:
    return [_verify(j) for j in g]


def profiles(jars: list[str]) -> dict[str, tuple[bool, dict]]:
    f = BASE / "profiles.json"  # independent of the fix: both arms have the same bytecode.py and matcher.py
    have = json.loads(f.read_text()) if f.is_file() else {}
    todo = [j for j in dict.fromkeys(jars) if j not in have]
    with ProcessPoolExecutor(2) as ex:
        for jar, obf, comps, _ in ex.map(_profile, todo):
            have[jar] = [obf, comps]
    tmp = f.with_suffix(f".{ARM}.{STUDY}")
    tmp.write_text(json.dumps(have))
    tmp.replace(f)
    return {j: (have[j][0], dict(have[j][1])) for j in jars}


def main() -> None:
    work = ROOT / "pilot" / "work"
    pub = REPO / "pilot" / "results"
    for c in ("census_s1/cache", "census_s2/ondemand_cache", "ondemand_bench/cache", "blind_v5_ondemand_cache",
              "blind_v5/ondemand_cache"):
        verifier(work / c)  # create the databases before any worker process competes for them
    if STUDY == "s1":
        run_script("census_study1_ondemand_1000", ["--workers", sys.argv[3] if len(sys.argv) > 3 else "3"])
    elif STUDY == "scale":
        pin_sample(pub / "ondemand_scale.csv")
        run_script("eval_ondemand_scale", ["--workers", "2"])
    elif STUDY == "blind":
        pin_sample(pub / "blind_v5_ondemand.csv")
        run_script("eval_ondemand_scale", [
            "--workers", "2", "--seed", "20261210", "--exclude-from", str(pub / "ondemand_scale.csv"),
            "--out-prefix", "blind_v5_ondemand", "--cache-dir", str(work / "blind_v5_ondemand_cache")])
    elif STUDY == "s2":
        pairs = json.loads((pub / "census_s2_debian_auto.json").read_text())["pairs"]
        run_jobs([{"pair_id": p["pair_id"], "role": r, "jar": p[f"{r}_jar"], "ga": p["ga"], "cve": p["cve"],
                   "ver": p["upstream_version"], "absence": False, "published": p[f"{r}_v51_state"],
                   "cache": str(work / "census_s2/ondemand_cache")} for p in pairs for r in ("pre", "post")], "s2_verdicts.json")
    elif STUDY == "s3":
        recs = [json.loads(x) for x in (REPO / "pilot/work/census_s3/results.jsonl").read_text().splitlines() if x.strip()]
        recs = [r for r in recs if r["hidden_cve_proofs"]]
        prof = profiles([r["jar_path"] for r in recs])
        if "--profiles-only" in sys.argv:
            return
        run_jobs([{"jar": r["jar_path"], "gav": r["gav"], "ga": p["ga"], "cve": p["cve"], "ver": p["candidate_versions"][0],
                   "cands": prof[r["jar_path"]][1].get(p["ga"]) or p["candidate_versions"], "obf": prof[r["jar_path"]][0],
                   "same_recovery": (prof[r["jar_path"]][1].get(p["ga"]) or [])[:4] == p["candidate_versions"],
                   "absence": True, "published": p["state"], "published_detail": p["detail"],
                   "missed_by_all": p["missed_by_all_scanners"], "cache": str(work / "census_s1/cache")}
                  for r in recs for p in r["hidden_cve_proofs"]], "s3_verdicts.json")
    elif STUDY == "s4":
        jobs, lost = [], []
        # "fix2" and "audit" judge the JAR that holds the alerted version; the others repeat the published choice
        choice = {(i, ga, ver, old): new for i, ga, ver, old, new, *_ in json.loads((BASE / "jar_choice.json").read_text())} if ARM in ("fix2", "audit") else {}
        for line in (REPO / "pilot/work/census_s4/docker_22_results.jsonl").read_text().splitlines():
            r = json.loads(line)
            if r["status"] != "ok":
                continue
            d = BASE / "docker_jars" / re.sub(r"[^\w.-]", "_", r["requested"])
            for kind, rows in (("hidden", r["hidden_shaded"]["findings"]), ("alert", r["alert_fatigue_reduction"]["rows"])):
                for f in rows:
                    path = f["container_paths"][0] if kind == "hidden" else f["container_path"]
                    if kind == "alert":
                        judged = path
                        path = choice.get((r["requested"], f["ga"], f["version"], path), path)
                        if path is None:
                            print("no JAR in", r["requested"], "holds", f["ga"], f["version"])
                            continue
                    jar = d / path.strip("/").replace("/", "__")
                    if not jar.is_file():
                        lost.append((r["requested"], path))
                        continue
                    if kind == "hidden" and hashlib.sha256(jar.read_bytes()).hexdigest() != f["sha256"]:
                        raise SystemExit(f"{jar} is not the JAR that was audited")
                    j = {"image": r["requested"], "kind": kind, "path": path, "jar": str(jar), "ga": f["ga"], "cve": f["cve"],
                         "absence": True, "published": f["state"], "published_detail": f["detail"],
                         "cache": str(work / "census_s1/cache")}
                    if kind == "hidden":
                        j |= {"ver": f["candidate_versions"][0], "stored": f["candidate_versions"],
                              "missed_by_all": f["missed_by_all_scanners_cve"]}
                    else:
                        j |= {"ver": f["version"], "cands": [f["version"]], "published_path": judged}
                    jobs.append(j)
        print("jobs", len(jobs), "missing JARs", sorted(set(lost)))
        prof = profiles([j["jar"] for j in jobs if j["kind"] == "hidden"])
        for j in jobs:
            if j["kind"] == "hidden":
                obf, comps = prof[j["jar"]]
                j |= {"obf": obf, "cands": comps.get(j["ga"]) or j["stored"],
                      "same_recovery": (comps.get(j["ga"]) or [])[:4] == j["stored"]}
        run_jobs(jobs, "s4_verdicts.json")
    elif STUDY == "blind_manifest":
        # The blind corpus stores ready-made signatures; rebuild them with this arm's code.
        src = json.loads((REPO / "pilot/work/blind_v5/manifest.json").read_text())
        seeds = REPO / ".studio-data" / ("runtime/references/method_forms.json" if ARM != "old" else
                                         "backups/method-forms-rebuild-20261222/method_forms.before-rebuild.json")
        seed = {(f["ga"], f["cve"]): f for f in json.loads(seeds.read_text())["forms"]}
        ver, forms = verifier(work / "blind_v5/ondemand_cache"), []
        for f in src["method_forms"]:
            res = ver.resolve_form(f["ga"], f["osv_id"])
            got = res.form.to_dict() if res.form else seed.get((f["ga"], f["cve"]))
            print(f["ga"], f["cve"], res.status, "on-demand" if res.form else "seed" if got else "MISSING",
                  "| branches", f.get("branch_tags"), "->", (got or {}).get("branch_tags"))
            if got:
                forms.append(got)
        src["method_forms"] = forms
        dst = work / "blind_v5/manifest.json"
        dst.unlink(missing_ok=True)  # a link to the original
        dst.write_text(json.dumps(src, indent=2))
    elif STUDY == "method":
        run_script("eval_method_evidence", [])
    elif STUDY.startswith("e2e_"):
        ds = STUDY[4:]
        run_script("eval_e2e", ["--dataset", ds, *(["--with-heldback"] if ds == "heldout" else [])])
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
