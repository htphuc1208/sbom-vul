#!/usr/bin/env python3
"""Run the released-JAR holdout with frozen pilot fingerprints and matching rules."""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import csv
import functools
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pilot
import scaling
import vulnevidence


MANIFEST = pilot.ROOT / "heldout_cases.json"
LOCK = pilot.RESULTS / "heldout_lock.json"
RESULTS = pilot.RESULTS / "heldout.csv"
SUMMARY = pilot.RESULTS / "heldout_summary.json"
WORK = pilot.WORK / "heldout"
INPUTS = WORK / "inputs"
HASHES = WORK / "hashes"
UPSTREAM = "https://repo.maven.apache.org/maven2"
MAX_DOWNLOAD = 90 * 1024 * 1024
FROZEN = ("pilot.py", "scaling.py", "vulnevidence.py", "java/HashDump.java", "heldout.py")
VULNERABLE = "vulnerable"
CLEAR = "not vulnerable"
UNKNOWN = "unknown"
STRATEGIES = ("metadata", "metadata_class", "lineage_coordinate", "lineage_class", "lineage_method")
INVENTORIES = ("with_wrappers", "upstream_only", "without_exact_versions")
PROP_PATH = re.compile(r"META-INF/maven/([^/]+)/([^/]+)/pom\.properties\Z")
COORD = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.+\-]{0,199}\Z")


def digest(path: Path, algorithm: str = "sha256") -> str:
    with path.open("rb") as fp:
        return hashlib.file_digest(fp, algorithm).hexdigest()


def maven_jar(coordinate: str) -> str:
    group, artifact, version = coordinate.split(":")
    return f"{UPSTREAM}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.jar"


def references(plan: dict) -> list[dict]:
    upstream = [
        (family["coordinate"] + ":" + version, "upstream")
        for family in plan["families"].values() for version in family["reference_versions"]
    ]
    entries = upstream + [(coord, "background") for coord in plan["background"]]
    entries += [(coord, "wrapper") for coord in plan["wrapper_references"]]
    if len({coord for coord, _ in entries}) != len(entries):
        raise ValueError("Duplicate reference coordinate")
    out = []
    for coord, role in entries:
        g, a, v = coord.split(":")
        out.append({"id": coord, "g": g, "a": a, "v": v, "role": role, "jar": scaling.jar_name(g, a, v)})
    return out


def download(url: str, path: Path) -> None:
    if path.is_file():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(url, headers={"User-Agent": "recovery-sbom-heldout/1"})
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        with urllib.request.urlopen(request, timeout=60) as response:
            size = 0
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_DOWNLOAD:
                    raise ValueError(f"Download exceeds limit: {url}")
                tmp.write(chunk)
        tmp.flush()
        shutil.copyfile(tmp.name, path)


def download_reference(ref: dict) -> None:
    path = INPUTS / ref["jar"]
    cached = scaling.JARS / ref["jar"]
    if not path.exists() and cached.is_file():
        shutil.copyfile(cached, path)
    download(maven_jar(ref["id"]), path)


def download_query(case: dict) -> None:
    path = INPUTS / f"{case['id']}.jar"
    if "package" not in case:
        download(maven_jar(case["distribution"]), path)
        return
    package = case["package"]
    deb = WORK / f"{case['id']}.deb"
    download(package["url"], deb)
    if package.get("sha1") and digest(deb, "sha1") != package["sha1"]:
        raise ValueError(f"Debian snapshot digest mismatch: {case['id']}")
    fields = subprocess.check_output(["dpkg-deb", "--show", "--showformat=${Package}:${Version}", str(deb)], text=True)
    if fields != case["distribution"]:
        raise ValueError(f"Debian package fields mismatch: {case['id']} ({fields})")
    data = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(deb)])
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        member = archive.getmember(package["member"])
        if not member.isfile() or member.size > MAX_DOWNLOAD:
            raise ValueError(f"Invalid JAR entry in {case['id']}")
        with archive.extractfile(member) as jar:
            path.write_bytes(jar.read())


def cmd_fetch(plan: dict) -> None:
    INPUTS.mkdir(parents=True, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [(ref["id"], pool.submit(download_reference, ref)) for ref in references(plan)]
        jobs += [(case["id"], pool.submit(download_query, case)) for case in plan["queries"]]
        jobs += [
            (family["osv"], pool.submit(download, f"https://api.osv.dev/v1/vulns/{family['osv']}",
                                       WORK / f"{family['osv']}.json"))
            for family in plan["families"].values()
        ]
        errors = []
        for name, job in jobs:
            try:
                job.result()
            except Exception as error:
                errors.append(f"{name}: {error}")
        if errors:
            raise SystemExit("\n".join(errors))
    print(f"Acquired {len(references(plan))} references and {len(plan['queries'])} queries")


def contains_namespace(archive: zipfile.ZipFile, namespaces: list[str], depth: int = 0) -> bool:
    for entry in archive.infolist():
        name = "/" + entry.filename
        if name.endswith(".class") and any(f"/{namespace}/" in name for namespace in namespaces):
            return True
        if name.endswith(".jar"):
            if depth >= 2 or entry.file_size > MAX_DOWNLOAD:
                raise ValueError(f"Uninspected nested JAR: {name}")
            with zipfile.ZipFile(io.BytesIO(archive.read(entry))) as inner:
                if contains_namespace(inner, namespaces, depth + 1):
                    return True
    return False


def locked_data(plan: dict) -> dict:
    refs = references(plan)
    archive_digests = {p.name: digest(p) for p in sorted(
        [INPUTS / ref["jar"] for ref in refs] + [INPUTS / (case["id"] + ".jar") for case in plan["queries"]]
    )}
    queries = plan["queries"]
    if len({case["id"] for case in queries}) != len(queries):
        raise ValueError("Duplicate query ID")
    query_hashes = {archive_digests[case["id"] + ".jar"] for case in queries}
    overlap = {ref["id"] for ref in refs if archive_digests[ref["jar"]] in query_hashes}
    if overlap:
        raise ValueError(f"Query binaries also indexed as references: {sorted(overlap)}")
    for case in queries:
        family = plan["families"][case["family"]]
        with zipfile.ZipFile(INPUTS / (case["id"] + ".jar")) as archive:
            present = contains_namespace(archive, family["namespaces"])
        if present != (case["state"] != "absent"):
            raise ValueError(f"Namespace check disagrees with declared scope: {case['id']}")

    advisories = {}
    for key, family in plan["families"].items():
        path = WORK / f"{family['osv']}.json"
        record = json.loads(path.read_text())
        if record.get("withdrawn") or family["cve"] not in record.get("aliases", ()):
            raise ValueError(f"Unexpected OSV record for {key}")
        affected = {
            entry["package"]["name"] + ":" + version
            for entry in record.get("affected", ()) if entry.get("package", {}).get("ecosystem") == "Maven"
            for version in entry.get("versions", ())
        }
        if not affected:
            raise ValueError(f"Missing enumerated Maven releases for {key}")
        advisories[key] = {"id": record["id"], "sha256": digest(path), "affected": sorted(affected)}

    return {
        "manifest_sha256": digest(MANIFEST),
        "implementation_sha256": {name: digest(pilot.ROOT / name) for name in FROZEN},
        "archives_sha256": archive_digests,
        "advisories": advisories,
    }


def cmd_lock(plan: dict) -> None:
    if LOCK.exists():
        raise SystemExit(f"Lock already exists: {LOCK}")
    LOCK.write_text(json.dumps(locked_data(plan), indent=2, sort_keys=True) + "\n")
    print(f"Locked and scope-checked {len(plan['queries'])} queries in {LOCK}")


def verify_lock(plan: dict) -> dict:
    lock = json.loads(LOCK.read_text())
    if lock["manifest_sha256"] != digest(MANIFEST):
        raise ValueError("Case manifest changed after lock")
    for name, expected in lock["implementation_sha256"].items():
        if digest(pilot.ROOT / name) != expected:
            raise ValueError(f"Implementation changed after lock: {name}")
    expected = {ref["jar"] for ref in references(plan)} | {f"{case['id']}.jar" for case in plan["queries"]}
    if expected != lock["archives_sha256"].keys():
        raise ValueError("Archive list differs from lock")
    for name, expected in lock["archives_sha256"].items():
        if digest(INPUTS / name) != expected:
            raise ValueError(f"Archive changed after lock: {name}")
    return lock


def cmd_hash(plan: dict, java: str, cli: Path) -> None:
    lock = verify_lock(plan)
    metadata = WORK / "fingerprint_runtime.json"
    hashdump_dir = WORK / "hashdump"
    hashdump_dir.mkdir(exist_ok=True)
    javac = str(Path(java).with_name("javac"))
    subprocess.run([javac, "-cp", str(cli), "-d", str(hashdump_dir), str(pilot.ROOT / "java/HashDump.java")],
                   check=True)
    HASHES.mkdir(exist_ok=True)
    archives = [INPUTS / name for name in lock["archives_sha256"]]
    for start in range(0, len(archives), 40):
        subprocess.run([java, "-Xmx440m", "-XX:-UsePerfData", "-cp", f"{cli}:{hashdump_dir}", "HashDump",
                        str(HASHES), *map(str, archives[start:start + 40])], check=True)
    missing = [p.name for p in archives if not read_rows(p.name, "raw")]
    if missing:
        raise ValueError(f"Missing or empty class fingerprints: {missing}")
    info = {
        "cli_sha256": digest(cli),
        "java": subprocess.check_output([java, "-version"], stderr=subprocess.STDOUT, text=True).splitlines()[0],
        "fingerprints_sha256": {p.name: digest(HASHES / (p.name + ".tsv")) for p in archives},
    }
    metadata.write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
    print(f"Fingerprinted {len(archives)} JARs")


@functools.lru_cache(maxsize=None)
def read_rows(jar: str, rep: str) -> list[tuple[str, str, int, int]]:
    if rep != "raw":
        return []
    with (HASHES / (jar + ".tsv")).open() as fp:
        rows = []
        for line in fp:
            name, simple, qualified, unqualified = line.rstrip("\n").split("\t")
            rows.append((name, simple, int(qualified), int(unqualified)))
        return rows


def metadata_in_jar(jar: Path) -> tuple[str, set[str]]:
    """Get coordinate claims and identify a distribution when metadata is unambiguous."""
    with zipfile.ZipFile(jar) as archive:
        props = set()
        for item in archive.infolist():
            match = PROP_PATH.fullmatch(item.filename)
            if not match or item.file_size > 16384:
                continue
            group, artifact = match.groups()
            data = archive.read(item).decode("latin1")
            values = dict(line.split("=", 1) for line in data.splitlines() if "=" in line and not line.startswith("#"))
            version = values.get("version", "")
            if (values.get("groupId"), values.get("artifactId")) == (group, artifact) and all(
                COORD.fullmatch(part) for part in (group, artifact, version)
            ):
                props.add(f"{group}:{artifact}:{version}")

        if "META-INF/MANIFEST.MF" not in archive.namelist():
            return (next(iter(props)) if len(props) == 1 else ""), props
        manifest = archive.read("META-INF/MANIFEST.MF").decode("utf-8", "replace").replace("\r\n", "\n")
        main = manifest.split("\n\n", 1)[0].replace("\n ", "")
        headers = dict(line.split(": ", 1) for line in main.splitlines() if ": " in line)
        bundle = headers.get("Bundle-SymbolicName", "").split(";", 1)[0]
        titles = {headers.get("Implementation-Title", ""), bundle} - {""}
        version = headers.get("Implementation-Version", "")
        matching = set()
        for coord in props:
            g, a, v = coord.split(":")
            if {a, g + "." + a, g + ":" + a} & titles and (not version or version == v):
                matching.add(coord)
        choices = matching or props
        return (next(iter(choices)) if len(choices) == 1 else ""), props


def scoped_matches(index, hashes: set[int]) -> dict[str, set[str]]:
    """Run the pilot's partial-match threshold per Maven GA without consuming shared class matches."""
    candidates = collections.defaultdict(dict)
    for i, hit in index.counts(hashes).items():
        if len(hit) >= pilot.MIN_MATCH and len(hit) / len(index.U[i]) >= pilot.MIN_CONTAIN:
            g, a = index.ga[i]
            candidates[f"{g}:{a}"][index.refs[i]["v"]] = len(hit)
    return {ga: {v for v, count in options.items() if count == max(options.values())}
            for ga, options in candidates.items()}


def greedy_matches(index, hashes: set[int], qualified: set[int]) -> dict[str, set[str]]:
    result = {}
    for top in index.match(hashes, qualified, "origin5"):
        options = collections.defaultdict(set)
        for i in top:
            g, a = index.ga[i]
            options[f"{g}:{a}"].add(index.refs[i]["v"])
        for ga, versions in options.items():
            result.setdefault(ga, versions)
    return result


def coordinate_decision(family: dict, root: str, props: set[str], matches: dict, affected: set[str]):
    ga = family["coordinate"]
    advisory_groups = {coord.rsplit(":", 1)[0] for coord in affected} | {ga}
    declared = {p for p in props if p.rsplit(":", 1)[0] in advisory_groups}
    fingerprinted = {f"{g}:{v}" for g in advisory_groups for v in matches.get(g, ())}
    declared_groups = {p.rsplit(":", 1)[0] for p in declared}
    guesses = {p for p in fingerprinted if p.rsplit(":", 1)[0] not in declared_groups}
    states = {p in affected for p in declared | guesses}
    if len(states) != 1:
        return UNKNOWN, 0, "missing or conflicting versions"
    decision = VULNERABLE if states == {True} else CLEAR
    confidence = 3 if declared & fingerprinted else 2 if declared else 1
    detail = "advisory for distribution coordinates" if root and root in declared else "advisory for matching coordinates"
    return decision, confidence, detail


def explicit_evidence(decision: tuple[str, str], confidence: int):
    state, reason = decision
    if state == UNKNOWN or not reason.startswith(("strong ", "weak ")):
        return UNKNOWN, 0, reason
    return state, confidence if reason.startswith("strong ") else 1, reason


def forms_for(plan: dict, key: str, upstream_refs: list[dict], affected: set[str]):
    family = plan["families"][key]
    group, artifact = family["coordinate"].split(":")
    samples = [ref for ref in upstream_refs if (ref["g"], ref["a"]) == (group, artifact)]
    with patch.multiple(vulnevidence, LIBS={key: {"group": group, "artifact": artifact}},
                        releases=lambda _: samples, touched=lambda _: family["methods"],
                        fix_class_simple=lambda _: set(family["fix_classes"])), patch.multiple(
                            scaling, JARS=INPUTS, ref_rows=read_rows
                        ):
        return vulnevidence.Forms(key, {tuple(gav.split(":")) for gav in affected})


def classify(path: Path, index, families: dict, forms: dict, advisories: dict) -> dict:
    """Predict every catalog family from the contents of an anonymously named JAR."""
    raw = read_rows(path.name, "raw")
    hashes = {row[3] for row in raw}
    qualified = {row[2] for row in raw}
    root, props = metadata_in_jar(path)
    by_strategy = {
        "metadata": {},
        "metadata_class": greedy_matches(index, hashes, qualified),
        "lineage_coordinate": scoped_matches(index, hashes),
    }
    output = {}
    for key, family in families.items():
        ga = family["coordinate"]
        metadata = {p.rsplit(":", 1)[1] for p in props if p.rsplit(":", 1)[0] == ga}
        affected = set(advisories[key]["affected"])
        lineage = by_strategy["lineage_coordinate"].get(ga, set())
        identified = bool(metadata or lineage)
        class_result = method_result = (UNKNOWN, 0, "upstream not retrieved")
        if identified:
            class_result = explicit_evidence(forms[key].class_evidence(raw, "raw"), 2)
            method_result = explicit_evidence(forms[key].method_evidence(path), 3)

        for strategy in STRATEGIES:
            matches = by_strategy.get(strategy, by_strategy["lineage_coordinate"])
            versions = metadata | matches.get(ga, set())
            if strategy == "lineage_class":
                status, confidence, reason = class_result
            elif strategy == "lineage_method":
                status, confidence, reason = method_result if method_result[0] != UNKNOWN else class_result
                if method_result[0] == class_result[0] == UNKNOWN:
                    reason = method_result[2] + " / " + class_result[2]
            else:
                status, confidence, reason = coordinate_decision(family, root, props, matches, affected)
            output[key, strategy] = {
                "distribution_predicted": root,
                "embedded_predicted": bool(versions and (not root or root.rsplit(":", 1)[0] != ga)),
                "versions_predicted": ";".join(sorted(versions)), "decision": status,
                "confidence": confidence, "reason": reason,
            }
    return output


def summarize(rows: list[dict]) -> dict:
    score = collections.Counter()
    for row in rows:
        actual = row["state"] == "affected"
        decision = row["decision"]
        if decision == UNKNOWN:
            score["defer_affected" if actual else "defer_other"] += 1
        elif decision == VULNERABLE:
            score["true_warnings" if actual else "false_warnings"] += 1
        else:
            score["false_clear" if actual else "true_clear"] += 1
        if row["distribution_scored"]:
            score["embedded_true"] += row["embedded_truth"]
            score["embedded_predicted"] += row["embedded_predicted"]
            score["embedded_correct"] += row["embedded_truth"] and row["embedded_predicted"]
            score["embedded_spurious"] += not row["embedded_truth"] and row["embedded_predicted"]
            score["distribution_known"] += bool(row["distribution_predicted"])
            score["distribution_correct"] += row["distribution_predicted"] == row["distribution"]
            score["edge_correct"] += (row["embedded_truth"] and row["embedded_predicted"]
                                      and row["distribution_predicted"] == row["distribution"])
        if row["embedded_truth"]:
            versions = row["versions_predicted"].split(";")
            score["version_in_set"] += row["source_version"] in versions
            score["version_singleton_correct"] += versions == [row["source_version"]]
    return {"n": len(rows), **dict(score)}


def at_coverage(rows: list[dict], n: int) -> dict:
    """Expected errors with uniform tie-breaking at the cutoff."""
    remaining = n
    errors = collections.Counter()
    for level in (3, 2, 1):
        tied = [r for r in rows if r["confidence"] == level]
        if not remaining or not tied:
            continue
        take = min(remaining, len(tied))
        for row in tied:
            if row["state"] == "affected":
                name = "false_clear" if row["decision"] == CLEAR else "true_warnings"
                errors[name] += take / len(tied)
            elif row["decision"] == VULNERABLE:
                errors["false_warnings"] += take / len(tied)
        remaining -= take
    if remaining:
        raise ValueError("Coverage exceeds number of decisions")
    return {"decisions": n, "false_clear": round(errors["false_clear"], 6),
            "false_warnings": round(errors["false_warnings"], 6), "true_warnings": round(errors["true_warnings"], 6)}


def comparisons(rows: list[dict]) -> dict:
    base = [r for r in rows if r["strategy"] == "metadata_class"]
    method = [r for r in rows if r["strategy"] == "lineage_method"]
    n = min(sum(r["confidence"] > 0 for r in subset) for subset in (base, method))
    paired_ids = {r["id"] for r in base if r["confidence"]} & {r["id"] for r in method if r["confidence"]}
    return {
        "same_coverage": {"metadata_class": at_coverage(base, n), "lineage_method": at_coverage(method, n)},
        "same_queries_decided": {st: summarize([r for r in subset if r["id"] in paired_ids])
                                 for st, subset in (("metadata_class", base), ("lineage_method", method))},
    }


def cmd_evaluate(plan: dict) -> None:
    lock = verify_lock(plan)
    runtime = json.loads((WORK / "fingerprint_runtime.json").read_text())
    expected_hashes = lock["archives_sha256"].keys()
    if set(runtime["fingerprints_sha256"]) != expected_hashes:
        raise ValueError("Fingerprint provenance does not cover the locked input set")
    for name, expected in runtime["fingerprints_sha256"].items():
        if digest(HASHES / (name + ".tsv")) != expected:
            raise ValueError(f"Fingerprint changed: {name}")

    refs = references(plan)
    heldback = {
        family["coordinate"] + ":" + v for family in plan["families"].values()
        for v in family["heldback_versions"]
    }
    all_rows = []
    summary = {"runtime": {k: v for k, v in runtime.items() if k != "fingerprints_sha256"}, "inventories": {}}
    for scenario in INVENTORIES:
        included = [r for r in refs if (scenario != "upstream_only" or r["role"] != "wrapper")
                    and (scenario != "without_exact_versions" or r["id"] not in heldback)]
        with patch.object(scaling, "ref_rows", read_rows):
            index = scaling.Index(included, "raw")
        forms = {key: forms_for(plan, key, [r for r in included if r["role"] == "upstream"],
                                set(lock["advisories"][key]["affected"])) for key in plan["families"]}
        rows = []
        for case in plan["queries"]:
            jar = INPUTS / (case["id"] + ".jar")
            predictions = classify(jar, index, plan["families"], forms, lock["advisories"])
            for (key, strategy), prediction in predictions.items():
                labeled = key == case["family"]
                is_maven = "package" not in case
                rows.append({
                    "inventory": scenario, "id": case["id"], "cohort": case["cohort"],
                    "distribution": case["distribution"], "family": key, "cve": plan["families"][key]["cve"],
                    "strategy": strategy, "labeled": labeled, "state": case["state"] if labeled else "",
                    "distribution_scored": labeled and is_maven, "embedded_truth": labeled and is_maven and bool(case["source_version"]),
                    "source_version": case["source_version"] if labeled else "",
                    **prediction,
                })
        all_rows.extend(rows)
        labeled = [r for r in rows if r["labeled"]]
        groups = {"all": labeled}
        groups.update({key: [r for r in labeled if r["family"] == key] for key in plan["families"]})
        summary["inventories"][scenario] = {
            "reference_count": len(included),
            "scores": {key: {st: summarize([r for r in group if r["strategy"] == st]) for st in STRATEGIES}
                       for key, group in groups.items()},
            "comparisons": {key: comparisons(group) for key, group in groups.items()},
        }
    with RESULTS.open("w", newline="") as fp:
        writer = csv.DictWriter(fp, fieldnames=list(all_rows[0]))
        writer.writeheader()
        writer.writerows(all_rows)
    SUMMARY.write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n")
    print(f"Wrote {len(all_rows)} predictions to {RESULTS} and {SUMMARY}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=("fetch", "lock", "hash", "evaluate"))
    parser.add_argument("--java", default="java")
    parser.add_argument("--unshade-cli", type=Path, default=WORK / "unshade-cli.jar")
    args = parser.parse_args()
    plan = json.loads(MANIFEST.read_text())
    if args.step == "hash":
        cmd_hash(plan, args.java, args.unshade_cli)
    else:
        {"fetch": cmd_fetch, "lock": cmd_lock, "evaluate": cmd_evaluate}[args.step](plan)


if __name__ == "__main__":
    main()
