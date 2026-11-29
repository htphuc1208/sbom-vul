#!/usr/bin/env python3
"""Derive the CVE-relevant ("fix") classes of each pilot library automatically from its fix commit(s).

Sources, tried in order (first that yields commits wins; all are recorded):
  1. Vul4J dataset            (tuhh-softsec/vul4j, dataset/vul4j_dataset.csv: human_patch commit URL)
  2. SAP Project KB           (SAP/project-kb, branch vulnerability-data: statements/<CVE>/statement.yaml)
  3. OSV / GHSA references    (commit URLs; GitHub pull-request URLs -> commits of refs/pull/N/head)
  4. Issue-key search         (JIRA keys / Bitbucket+GitHub issue numbers / oss-fuzz ids found in OSV references,
                               grepped in commit messages between the vulnerable and the fixed release tag)

Changed production sources (src/main/java/**.java, tests excluded) are mapped to the class files of the
vulnerable JAR (top-level class + its inner classes). Output: pilot/results/fix_classes.json

Usage: python3 -I pilot/fixclasses.py
"""
from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WORK = ROOT / "work"
REPOS = WORK / "repos"          # cloned upstream repositories (data, never executed)
CACHE = WORK / "fixsrc"
CONFIG = json.loads((ROOT / "libraries.json").read_text())["libraries"]
UA = {"User-Agent": "sbom-pilot/0.1"}


def log(*a):
    print("[fix]", *a, flush=True)


def get(url: str) -> bytes | None:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
            return r.read()
    except Exception:
        return None


def git(repo: Path, *args: str, check: bool = True) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr.strip()[:300]}")
    return r.stdout


def clone(url: str) -> Path:
    name = re.sub(r"[^A-Za-z0-9]+", "_", url.removeprefix("https://").removesuffix(".git"))
    d = REPOS / name
    if not d.exists():
        REPOS.mkdir(parents=True, exist_ok=True)
        log("clone", url)
        subprocess.run(["git", "clone", "-q", "--filter=blob:none", "--no-checkout", url, str(d)], check=True)
    return d


# ----------------------------------------------------------------------------- commit sources

def from_vul4j(cve: str) -> list[tuple[str, str, str]]:
    f = CACHE / "vul4j.csv"
    if not f.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        f.write_bytes(get("https://raw.githubusercontent.com/tuhh-softsec/vul4j/main/dataset/vul4j_dataset.csv") or b"")
    out = []
    for r in csv.DictReader(io.StringIO(f.read_text(errors="replace"))):
        m = re.match(r"(https://github\.com/[^/]+/[^/]+)/commit/([0-9a-f]{7,40})", r.get("human_patch", ""))
        if r.get("cve_id") == cve and m:
            out.append((m.group(1), m.group(2), f"Vul4J {r['vul_id']}"))
    return out


def from_project_kb(cve: str) -> list[tuple[str, str, str]]:
    y = get(f"https://raw.githubusercontent.com/SAP/project-kb/vulnerability-data/statements/{cve}/statement.yaml")
    if not y:
        return []
    out, repo = [], None
    # minimal parsing of the statement (commit entries are "- id: <sha>" followed by "repository: <url>")
    lines = y.decode().splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"\s*- id: ([0-9a-f]{7,40})\s*$", line)
        if m:
            for nxt in lines[i + 1:i + 4]:
                r = re.match(r"\s*repository: (\S+)", nxt)
                if r:
                    out.append((r.group(1).removesuffix(".git"), m.group(1), f"Project KB {cve}"))
                    break
    return out


def osv(vid: str) -> dict:
    f = CACHE / f"osv_{vid}.json"
    if not f.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        f.write_bytes(get(f"https://api.osv.dev/v1/vulns/{vid}") or b"{}")
    return json.loads(f.read_text())


def osv_refs(cve: str) -> tuple[list[str], str | None]:
    """All reference URLs of the CVE record and its GHSA aliases, plus the PACKAGE (repository) URL."""
    urls, package = [], None
    rec = osv(cve)
    for vid in [cve] + [a for a in rec.get("aliases", []) if a.startswith("GHSA")]:
        for r in osv(vid).get("references", []):
            urls.append(r["url"])
            if r["type"] == "PACKAGE" and package is None:
                package = r["url"]
    return urls, package


def from_osv_links(urls: list[str]) -> list[tuple[str, str, str]]:
    out = []
    for u in urls:
        m = re.match(r"(https://(?:github\.com|gitlab\.com)/[^/]+/[^/]+)/-?/?commits?/([0-9a-f]{7,40})", u)
        if m:
            out.append((m.group(1), m.group(2), f"OSV commit link {u}"))
            continue
        m = re.match(r"(https://bitbucket\.org/[^/]+/[^/]+)/commits/([0-9a-f]{7,40})", u)
        if m:
            out.append((m.group(1), m.group(2), f"OSV commit link {u}"))
            continue
        m = re.match(r"(https://github\.com/[^/]+/[^/]+)/pull/(\d+)(?:/commits)?/?$", u)
        if m:
            repo = clone(m.group(1))
            ref = f"refs/remotes/pr/{m.group(2)}"
            git(repo, "fetch", "-q", "--filter=blob:none", "origin", f"pull/{m.group(2)}/head:{ref}", check=False)
            head = git(repo, "rev-parse", "--verify", "-q", ref, check=False).strip()
            if head:
                base = git(repo, "merge-base", head, "origin/HEAD").strip()
                for sha in git(repo, "rev-list", "--no-merges", f"{base}..{head}").split():
                    out.append((m.group(1), sha, f"OSV pull request {u}"))
    return list(dict.fromkeys(out))


def find_tag(repo: Path, version: str) -> str | None:
    pat = re.compile(rf"(?:^|[^0-9.]){re.escape(version)}$")
    tags = [t for t in git(repo, "tag").split() if pat.search(t.replace("_", "."))]
    tags.sort(key=lambda t: ("RC" in t.upper(), len(t)))  # prefer final release tags
    return tags[0] if tags else None


def from_issue_keys(urls: list[str], package: str | None, vuln: str, fixed: str) -> list[tuple[str, str, str]]:
    if not package:
        return []
    patterns = set()
    for u in urls:
        for k in re.findall(r"/browse/([A-Z][A-Z0-9]+-\d+)", u):          # JIRA
            patterns.add(re.escape(k))
        for n in re.findall(r"(?:bitbucket\.org|github\.com)/[^/]+/[^/]+/issues/(\d+)", u):
            patterns |= {rf"#{n}\b", rf"[Ii]ssue {n}\b", rf"issues/{n}\b"}
        for n in re.findall(r"oss-fuzz/issues/detail\?id=(\d+)", u):
            patterns.add(rf"\b{n}\b")
    if not patterns:
        return []
    repo = clone(package)
    tv, tf = find_tag(repo, vuln), find_tag(repo, fixed)
    if not (tv and tf):
        log("  tags not found", vuln, tv, fixed, tf)
        return []
    out = []
    for line in git(repo, "log", "--no-merges", "--format=%H%x00%B%x01", f"{tv}..{tf}").split("\x01"):
        if "\x00" not in line:
            continue
        sha, msg = line.strip().split("\x00", 1)
        hits = [p for p in patterns if re.search(p, msg)]
        if hits:
            out.append((package.removesuffix(".git"), sha, f"issue-key search {tv}..{tf} matched {hits}"))
    return out


# ----------------------------------------------------------------------------- commits -> classes

def changed_sources(repo_url: str, sha: str) -> list[str]:
    repo = clone(repo_url)
    if not git(repo, "cat-file", "-t", sha, check=False).strip():
        git(repo, "fetch", "-q", "--filter=blob:none", "origin", sha, check=False)
    out = git(repo, "show", "--no-renames", "--name-status", "--format=", sha)
    files = []
    for line in out.splitlines():
        status, _, path = line.partition("\t")
        parts = path.split("/")
        if path.endswith(".java") and not any(p in ("test", "tests", "it") for p in parts):
            files.append(path)  # any production source root (src/main/java, old Ant-style src/java, ...)
    return files


def jar_classes(lib: dict) -> set[str]:
    tsv = WORK / "hashes" / f"{lib['artifact']}-{lib['vuln']}.jar.tsv"
    return {line.split("\t")[0] for line in tsv.read_text().splitlines()}


def main() -> None:
    result = {}
    for lib in CONFIG:
        cve = lib["cve"]
        log("==", lib["key"], cve)
        urls, package = osv_refs(cve)
        commits, source = [], None
        for name, fn in (("Vul4J", lambda: from_vul4j(cve)), ("Project KB", lambda: from_project_kb(cve)),
                         ("OSV links", lambda: from_osv_links(urls)),
                         ("issue-key search", lambda: from_issue_keys(urls, package, lib["vuln"], lib["fixed"]))):
            commits = fn()
            log(f"  {name}: {len(commits)} commit(s)")
            if commits:
                source = name
                break
        commits = list({sha: (r, sha, w) for r, sha, w in commits}.values())  # same commit via several links
        in_jar = jar_classes(lib)
        top_level = {c for c in in_jar if "$" not in c}
        files, classes = [], set()
        for repo_url, sha, why in commits:
            for path in changed_sources(repo_url, sha):
                stem = path.removesuffix(".java")
                owner = [t for t in top_level if stem == t or stem.endswith("/" + t)]  # source root independent
                files.append({"commit": sha, "file": path, "maps_to": owner[0] if owner else None})
                for t in owner:
                    classes |= {c for c in in_jar if c == t or c.startswith(t + "$")}
        manual = {c.removesuffix(".class") for c in lib["backport"]} & in_jar
        result[lib["key"]] = {
            "cve": cve, "source": source,
            "commits": [{"repository": r, "sha": s, "evidence": w} for r, s, w in commits],
            "changed_sources": files,
            "fix_classes": sorted(classes),
            "manual_classes": sorted(manual),
            "overlap_with_manual": len(classes & manual),
        }
        log(f"  {len(files)} production source change(s) -> {len(classes)} class file(s) in {lib['vuln']} jar; "
            f"manual list {len(manual)}, overlap {len(classes & manual)}")
    out = ROOT / "results" / "fix_classes.json"
    out.write_text(json.dumps(result, indent=2) + "\n")
    log("wrote", out)


if __name__ == "__main__":
    sys.exit(main())
