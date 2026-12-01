"""On-demand OSV -> Fix Commit (.patch) -> Maven Central (vuln, fixed) -> MethodSignatureForm engine.

Breaks the "9 hardcoded CVEs" ceiling so `sbom-proof verify` works on arbitrary Maven CVEs reported
by Trivy, Grype, or OSV-Scanner:
  1. Looks up any `(group:artifact, CVE/GHSA)` in local OSV Maven `all.zip` (7,268+ advisories)
     or live OSV API (`https://api.osv.dev/v1/vulns/<id>`).
  2. Resolves GitHub/GitLab/Apache commit or PR `.patch` URLs (zero `git clone` required!) and
     extracts changed/added production Java methods using hunk analysis + full source-file parsing.
  3. Picks the tightest `(last_affected, first_fixed)` release pair on Maven Central, fetches and
     caches the 2 reference JARs locally, and builds a normalized + raw `MethodSignatureForm`.
  4. Persists both resolved forms and explicit negative reasons (`no_fix_commit`, `non_method_patch`,
     `jar_not_found`, `no_discriminative_signature`) in SQLite for fast offline re-runs.
"""

from __future__ import annotations

import collections
import hashlib
import json
import re
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .method_evidence import BytecodeMethodEvidenceProvider, MethodSignatureForm, VexEvidence, build_signature_form

MAVEN_CENTRAL = "https://repo1.maven.org/maven2/"
OSV_API = "https://api.osv.dev/v1/vulns/"
UA = {"User-Agent": "sbom-proof/0.3 (bytecode-vex-verifier)"}

MAX_REF_JAR_BYTES = 35 * 1024 * 1024

_GH_COMMIT_RE = re.compile(r"https?://github\.com/([^/]+)/([^/]+)/commit/([0-9a-fA-F]{7,40})")
_GH_PR_RE = re.compile(r"https?://github\.com/([^/]+)/([^/]+)/pull/(\d+)")
_GL_COMMIT_RE = re.compile(r"https?://(gitlab\.[^/]+)/(.+?)/-/commit/([0-9a-fA-F]{7,40})")

_TEST_PATH_RE = re.compile(r"(?:^|/)(?:test|tests|src/test|src/it|src/jmh|testing|benchmarks?)/", re.I)
_TEST_FILE_RE = re.compile(r"(?:Test|Tests|TestCase|IT|ITCase|Benchmark|Spec|Mock|Stub)\.java\Z")

_CLASS_RE = re.compile(r"\b(?:class|interface|enum|record)\s+([A-Za-z_]\w*)")
_METHOD_RE = re.compile(
    r"([A-Za-z_]\w*)\s*\([^()]*(?:\([^()]*\)[^()]*)*\)\s*(?:throws\s+[\w.,\s<>?$]+)?\s*\Z"
)
_NOT_METHODS = frozenset(
    {"if", "for", "while", "switch", "catch", "synchronized", "return", "new", "try", "do", "else", "assert", "case", "super", "this"}
)


@dataclass
class ResolutionResult:
    ga: str
    cve: str
    osv_id: str = ""
    status: str = "unresolved"  # resolved | cached | no_advisory | no_fix_commit | non_method_patch | no_version_pair | jar_download_failed | no_discriminative_signature | offline_miss
    commit_urls: list[str] = field(default_factory=list)
    vuln_versions: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    touched_methods_count: int = 0
    detail: str = ""
    form: MethodSignatureForm | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("form", None)
        d["has_form"] = self.form is not None
        return d


# --------------------------------------------------------------------------- Java source & diff parsing

def blank_java_literals_and_comments(src: str) -> str:
    """Replace comments, string/char literals, and text blocks with spaces while preserving line numbers."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
        elif c == '"' and src.startswith('"""', i):
            j = src.find('"""', i + 3)
            j = n if j < 0 else j + 3
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
        elif c == '"' or c == "'":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            j = min(n, j + 1)
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def parse_java_method_spans(src: str) -> list[tuple[str, str, int, int]]:
    """Return list of (owner_class_chain, method_name, start_line, end_line) for a Java source file.

    Handles annotations, generics, multi-line parameter lists, constructors, static initializers,
    and inner classes (`Outer$Inner`). Methods inside anonymous classes are mapped to their enclosing method.
    """
    s = blank_java_literals_and_comments(src)
    out: list[tuple[str, str, int, int]] = []
    stack: list[tuple[str, str, int]] = []
    last = 0
    line_starts = [0]
    for idx, ch in enumerate(s):
        if ch == "\n":
            line_starts.append(idx + 1)

    import bisect

    def line_at(off: int) -> int:
        return bisect.bisect_right(line_starts, off)

    for i, ch in enumerate(s):
        if ch in ";{}":
            header = s[last:i].strip()
            if ch == "{":
                parent_kind = stack[-1][0] if stack else "file"
                # Strip leading annotations like @Override or @SuppressWarnings(...)
                clean_header = re.sub(r"@\w+(?:\s*\([^)]*\))?", " ", header).strip()
                # Collapse newlines/whitespace for multi-line signatures
                flat_header = re.sub(r"\s+", " ", clean_header)
                m_cls = _CLASS_RE.search(flat_header)
                is_anon = re.search(r"\bnew\s+", flat_header) is not None
                # Exact start offset of the non-whitespace header (never spills across previous '}')
                hdr_off = last + (len(s[last:i]) - len(s[last:i].lstrip()))
                if m_cls and not is_anon and "=" not in flat_header.split(m_cls.group(0), 1)[0]:
                    stack.append(("class", m_cls.group(1), hdr_off))
                elif parent_kind == "class" and flat_header == "static":
                    stack.append(("method", "<clinit>", hdr_off))
                else:
                    mm = _METHOD_RE.search(flat_header)
                    if parent_kind == "class" and mm and mm.group(1) not in _NOT_METHODS and not is_anon:
                        # Distinguish constructors (same name as enclosing class) -> <init>
                        owner_simple = stack[-1][1]
                        mname = "<init>" if mm.group(1) == owner_simple else mm.group(1)
                        stack.append(("method", mname, hdr_off))
                    else:
                        stack.append(("block", "", hdr_off))
            elif ch == "}" and stack:
                kind, name, start = stack.pop()
                if kind == "method" and all(k == "class" for k, _, _ in stack):
                    owner = "$".join(n for k, n, _ in stack if k == "class")
                    if owner:
                        out.append((owner, name, line_at(start), line_at(i)))
            last = i + 1
    return out


def java_path_to_internal_class(filepath: str) -> str:
    for marker in ("src/main/java/", "src/java/", "java/"):
        if marker in filepath:
            return filepath.split(marker, 1)[1].removesuffix(".java")
    return filepath.removesuffix(".java")


def is_production_java_file(filepath: str) -> bool:
    if not filepath.endswith(".java"):
        return False
    base = filepath.rsplit("/", 1)[-1]
    if base in ("package-info.java", "module-info.java"):
        return False
    if _TEST_PATH_RE.search(filepath) or _TEST_FILE_RE.search(base):
        return False
    return True


def parse_unified_patch_java_hunks(patch_text: str) -> dict[str, dict[str, Any]]:
    """Parse a git unified diff / `.patch` into per-Java-file changed line numbers and hunk contexts."""
    files: dict[str, dict[str, Any]] = {}
    cur_file: str | None = None
    cur_old_line = 0
    cur_new_line = 0
    in_hunk = False

    for line in patch_text.splitlines():
        if line.startswith("diff --git "):
            in_hunk = False
            parts = line.split(" ")
            if len(parts) >= 4:
                b_path = parts[3].removeprefix("b/")
                if is_production_java_file(b_path):
                    cur_file = b_path
                    files.setdefault(cur_file, {"old_lines": set(), "new_lines": set(), "hunk_headers": [], "added_lines_text": []})
                else:
                    cur_file = None
            continue
        if cur_file is None:
            continue
        if line.startswith("+++ b/"):
            b_path = line[6:].strip()
            if not is_production_java_file(b_path):
                files.pop(cur_file, None)
                cur_file = None
            continue
        if line.startswith("@@ "):
            m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$", line)
            if m:
                in_hunk = True
                cur_old_line = int(m.group(1))
                cur_new_line = int(m.group(3))
                ctx = m.group(5).strip()
                if ctx:
                    files[cur_file]["hunk_headers"].append((cur_new_line, ctx))
            continue
        if not in_hunk:
            continue
        if line.startswith("+") and not line.startswith("+++"):
            files[cur_file]["new_lines"].add(cur_new_line)
            files[cur_file]["added_lines_text"].append((cur_new_line, line[1:]))
            cur_new_line += 1
        elif line.startswith("-") and not line.startswith("---"):
            files[cur_file]["old_lines"].add(cur_old_line)
            # Also mark the current new_line insertion point so pure deletions map to enclosing method in post-file
            files[cur_file]["new_lines"].add(cur_new_line)
            cur_old_line += 1
        elif line.startswith(" "):
            cur_old_line += 1
            cur_new_line += 1

    return files


def extract_methods_from_patch_and_sources(
    patch_text: str,
    post_sources: dict[str, str] | None = None,
    pre_sources: dict[str, str] | None = None,
) -> list[dict[str, str]]:
    """Map changed hunks in a patch to touched Java methods (`class`, `method`, `kind`).

    Uses full Java source files (pre & post) when available; falls back to hunk-header &
    added-signature extraction when source files cannot be fetched.
    """
    file_hunks = parse_unified_patch_java_hunks(patch_text)
    touched: dict[str, dict[str, str]] = {}

    for fpath, info in file_hunks.items():
        base_cls = java_path_to_internal_class(fpath)
        pkg_prefix = base_cls.rsplit("/", 1)[0] if "/" in base_cls else ""
        top_simple = base_cls.rsplit("/", 1)[-1]
        new_lines: set[int] = info["new_lines"]
        old_lines: set[int] = info["old_lines"]

        post_src = (post_sources or {}).get(fpath)
        pre_src = (pre_sources or {}).get(fpath)

        if post_src:
            new_spans = parse_java_method_spans(post_src)
            old_spans = parse_java_method_spans(pre_src) if pre_src else []
            old_keys = {(o, m) for o, m, _, _ in old_spans}
            new_keys = {(o, m) for o, m, _, _ in new_spans}

            for owner, mname, a, b in new_spans:
                if any(a <= ln <= b for ln in new_lines):
                    cls = f"{pkg_prefix}/{owner}" if pkg_prefix else owner
                    kind = "added" if (old_spans and (owner, mname) not in old_keys) else "changed"
                    touched[f"{cls}#{mname}"] = {"class": cls, "method": mname, "kind": kind}

            for owner, mname, a, b in old_spans:
                if any(a <= ln <= b for ln in old_lines):
                    cls = f"{pkg_prefix}/{owner}" if pkg_prefix else owner
                    if (owner, mname) not in new_keys:
                        touched[f"{cls}#{mname}"] = {"class": cls, "method": mname, "kind": "removed"}
                    elif f"{cls}#{mname}" not in touched:
                        touched[f"{cls}#{mname}"] = {"class": cls, "method": mname, "kind": "changed"}
        else:
            # Lightweight fallback from unified diff hunk headers + added method headers
            for _ln, ctx in info["hunk_headers"]:
                mm = _METHOD_RE.search(ctx.rstrip("{").strip())
                if mm and mm.group(1) not in _NOT_METHODS:
                    mname = "<init>" if mm.group(1) == top_simple else mm.group(1)
                    touched[f"{base_cls}#{mname}"] = {"class": base_cls, "method": mname, "kind": "changed"}
            for _ln, txt in info["added_lines_text"]:
                st = txt.strip()
                if st.endswith("{") and not st.startswith(("//", "*")):
                    mm = _METHOD_RE.search(st[:-1].strip())
                    if mm and mm.group(1) not in _NOT_METHODS:
                        mname = "<init>" if mm.group(1) == top_simple else mm.group(1)
                        touched.setdefault(f"{base_cls}#{mname}", {"class": base_cls, "method": mname, "kind": "added"})

    return sorted(touched.values(), key=lambda x: (x["class"], x["method"]))


# --------------------------------------------------------------------------- OSV Catalog & Maven Fetcher

class OSVCatalog:
    """Fast lookup over local OSV Maven `all.zip` (7,268+ advisories) with optional live API fallback."""

    def __init__(self, osv_zip: Path | None = None, *, online: bool = True):
        self.osv_zip = osv_zip
        self.online = online
        self._id_to_entry: dict[str, str] = {}
        self._ga_to_entries: dict[str, list[str]] = collections.defaultdict(list)
        self._indexed = False

    def _ensure_index(self) -> None:
        if self._indexed:
            return
        self._indexed = True
        if not self.osv_zip or not self.osv_zip.is_file():
            return
        cache_idx = self.osv_zip.with_suffix(".idx.json")
        if cache_idx.is_file() and cache_idx.stat().st_mtime >= self.osv_zip.stat().st_mtime:
            try:
                data = json.loads(cache_idx.read_text(encoding="utf-8"))
                self._id_to_entry = data["id_to_entry"]
                self._ga_to_entries = collections.defaultdict(list, data["ga_to_entries"])
                return
            except Exception:
                pass
        with zipfile.ZipFile(self.osv_zip) as zf:
            for name in zf.namelist():
                if not name.endswith(".json"):
                    continue
                try:
                    rec = json.loads(zf.read(name))
                except Exception:
                    continue
                vid = rec.get("id", "")
                if vid:
                    self._id_to_entry[vid] = name
                for al in rec.get("aliases") or []:
                    self._id_to_entry.setdefault(al, name)
                for aff in rec.get("affected") or []:
                    pkg = aff.get("package") or {}
                    if pkg.get("ecosystem") == "Maven" and pkg.get("name"):
                        self._ga_to_entries[pkg["name"]].append(name)
        try:
            cache_idx.write_text(
                json.dumps({"id_to_entry": self._id_to_entry, "ga_to_entries": dict(self._ga_to_entries)}),
                encoding="utf-8",
            )
        except OSError:
            pass

    def get_advisory(self, vuln_id: str) -> dict[str, Any] | None:
        self._ensure_index()
        if self.osv_zip and self.osv_zip.is_file() and vuln_id in self._id_to_entry:
            with zipfile.ZipFile(self.osv_zip) as zf:
                return json.loads(zf.read(self._id_to_entry[vuln_id]))
        if not self.online:
            return None
        try:
            req = urllib.request.Request(OSV_API + urllib.parse.quote(vuln_id), headers=UA)
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception:
            return None

    def list_advisories_with_commits(self, limit: int | None = None) -> list[dict[str, Any]]:
        """Enumerate Maven advisories from local `all.zip` that have BOTH a commit/PR URL AND a fixed version."""
        self._ensure_index()
        if not self.osv_zip or not self.osv_zip.is_file():
            return []
        out: list[dict[str, Any]] = []
        with zipfile.ZipFile(self.osv_zip) as zf:
            for name in sorted(zf.namelist()):
                if not name.endswith(".json"):
                    continue
                rec = json.loads(zf.read(name))
                commits = extract_commit_refs(rec)
                if not commits:
                    continue
                for aff in rec.get("affected") or []:
                    pkg = aff.get("package") or {}
                    if pkg.get("ecosystem") != "Maven" or ":" not in str(pkg.get("name", "")):
                        continue
                    ga = pkg["name"]
                    fixed_vs = _extract_fixed_versions(aff)
                    if fixed_vs:
                        aliases = rec.get("aliases") or []
                        cve = next((a for a in aliases if a.startswith("CVE-")), rec.get("id", ""))
                        out.append({
                            "osv_id": rec.get("id", ""),
                            "cve": cve,
                            "ga": ga,
                            "fixed_versions": fixed_vs,
                            "affected_versions": list(aff.get("versions") or []),
                            "commits": commits,
                        })
                        if limit and len(out) >= limit:
                            return out
                        break
        return out


def extract_commit_refs(advisory: dict[str, Any]) -> list[dict[str, str]]:
    """Extract normalized commit/PR references from an OSV advisory record."""
    refs: list[dict[str, str]] = []
    seen: set[str] = set()
    for r in advisory.get("references") or []:
        url = str(r.get("url", "")).strip()
        if not url or url in seen:
            continue
        m = _GH_COMMIT_RE.search(url)
        if m:
            owner, repo, sha = m.groups()
            key = f"gh_commit:{owner}/{repo}@{sha}"
            if key not in seen:
                seen.add(key)
                refs.append({
                    "kind": "github_commit",
                    "owner": owner,
                    "repo": repo,
                    "sha": sha,
                    "url": url,
                    "patch_url": f"https://github.com/{owner}/{repo}/commit/{sha}.patch",
                })
            continue
        m = _GH_PR_RE.search(url)
        if m:
            owner, repo, num = m.groups()
            key = f"gh_pr:{owner}/{repo}#{num}"
            if key not in seen:
                seen.add(key)
                refs.append({
                    "kind": "github_pr",
                    "owner": owner,
                    "repo": repo,
                    "pr": num,
                    "url": url,
                    "patch_url": f"https://github.com/{owner}/{repo}/pull/{num}.patch",
                })
            continue
        m = _GL_COMMIT_RE.search(url)
        if m:
            host, path, sha = m.groups()
            key = f"gl_commit:{host}/{path}@{sha}"
            if key not in seen:
                seen.add(key)
                refs.append({
                    "kind": "gitlab_commit",
                    "host": host,
                    "path": path,
                    "sha": sha,
                    "url": url,
                    "patch_url": f"https://{host}/{path}/-/commit/{sha}.patch",
                })
    # Prefer direct commits over PRs (commits have exact parent SHA for fetching pre/post source)
    refs.sort(key=lambda x: 0 if x["kind"] == "github_commit" else (1 if x["kind"] == "gitlab_commit" else 2))
    return refs


def _extract_fixed_versions(aff_entry: dict[str, Any]) -> list[str]:
    fixed: list[str] = []
    for rng in aff_entry.get("ranges") or []:
        for ev in rng.get("events") or []:
            if "fixed" in ev and ev["fixed"]:
                fixed.append(str(ev["fixed"]))
    return list(dict.fromkeys(fixed))


def _ver_sort_key(v: str) -> tuple:
    parts = re.split(r"([0-9]+)", v)
    return tuple((0, int(p)) if p.isdigit() else (1, p.lower()) for p in parts if p)


def _fetch_text(url: str, cache_file: Path, *, online: bool = True, timeout: int = 20) -> str | None:
    if cache_file.is_file():
        return cache_file.read_text(encoding="utf-8", errors="replace")
    if not online:
        return None
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(4 * 1024 * 1024).decode("utf-8", "replace")
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(data, encoding="utf-8")
        return data
    except Exception:
        return None


def _fetch_maven_versions(ga: str, cache_dir: Path, *, online: bool = True) -> list[str]:
    g, a = ga.split(":", 1)
    url = f"{MAVEN_CENTRAL}{g.replace('.', '/')}/{a}/maven-metadata.xml"
    cpath = cache_dir / "maven_meta" / f"{g}__{a}.xml"
    xml_text = _fetch_text(url, cpath, online=online, timeout=15)
    if not xml_text:
        return []
    try:
        root = ET.fromstring(xml_text)
        return [el.text.strip() for el in root.findall(".//versioning/versions/version") if el.text and el.text.strip()]
    except ET.ParseError:
        return []


def _download_maven_jar(ga: str, version: str, cache_dir: Path, *, online: bool = True, timeout: int = 30) -> Path | None:
    g, a = ga.split(":", 1)
    dest = cache_dir / "jars" / f"{g}__{a}__{version}.jar"
    if dest.is_file() and dest.stat().st_size > 0:
        return dest
    if not online:
        return None
    url = f"{MAVEN_CENTRAL}{g.replace('.', '/')}/{a}/{version}/{a}-{version}.jar"
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".jar.tmp")
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            cl = resp.headers.get("Content-Length")
            if cl and cl.isdigit() and int(cl) > MAX_REF_JAR_BYTES:
                return None
            total = 0
            with tmp.open("wb") as out:
                while chunk := resp.read(256 * 1024):
                    total += len(chunk)
                    if total > MAX_REF_JAR_BYTES:
                        tmp.unlink(missing_ok=True)
                        return None
                    out.write(chunk)
        if total == 0:
            tmp.unlink(missing_ok=True)
            return None
        tmp.replace(dest)
        return dest
    except Exception:
        tmp.unlink(missing_ok=True)
        return None


def select_boundary_version_pair(
    advisory: dict[str, Any],
    ga: str,
    cache_dir: Path,
    *,
    online: bool = True,
    installed_version: str = "",
) -> tuple[list[str], list[str]]:
    """Select up to 2 vulnerable and 2 fixed Maven Central versions bracketing the fix boundary."""
    aff_entry = None
    for aff in advisory.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") == "Maven" and pkg.get("name") == ga:
            aff_entry = aff
            break
    if not aff_entry:
        return [], []

    fixed_list = _extract_fixed_versions(aff_entry)
    aff_versions = [str(v) for v in (aff_entry.get("versions") or []) if v]
    if not fixed_list:
        return [], []

    # Pick the fixed version closest to installed_version (if given) or the latest branch fix
    all_meta = _fetch_maven_versions(ga, cache_dir, online=online)
    chosen_fixed: list[str] = []
    chosen_vuln: list[str] = []

    if installed_version and installed_version in aff_versions:
        chosen_vuln.append(installed_version)

    # Match each fixed version with the immediately preceding affected release
    for fv in fixed_list:
        if fv in all_meta:
            idx = all_meta.index(fv)
            chosen_fixed.append(fv)
            # Find nearest preceding version that is in aff_versions (or idx - 1 if versions list empty)
            for j in range(idx - 1, -1, -1):
                cand = all_meta[j]
                if not aff_versions or cand in aff_versions:
                    chosen_vuln.append(cand)
                    break
        else:
            chosen_fixed.append(fv)

    if not chosen_vuln and aff_versions:
        # Take highest affected version before first fixed version
        s_aff = sorted(aff_versions, key=_ver_sort_key)
        chosen_vuln.append(s_aff[-1])

    return list(dict.fromkeys(chosen_vuln))[:2], list(dict.fromkeys(chosen_fixed))[:2]


class OnDemandMethodVerifier:
    """SQLite-cached on-demand resolver & evaluator for arbitrary Maven (GA, CVE) pairs."""

    def __init__(
        self,
        cache_dir: Path,
        *,
        osv_zip: Path | None = None,
        seed_forms_path: Path | None = None,
        online: bool = True,
    ):
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.online = online
        self.catalog = OSVCatalog(osv_zip, online=online)
        self.db_path = cache_dir / "forms_cache.db"
        self._init_db()
        self._seed_forms: dict[tuple[str, str], MethodSignatureForm] = {}
        if seed_forms_path and seed_forms_path.is_file():
            try:
                raw = json.loads(seed_forms_path.read_text(encoding="utf-8"))
                for item in raw.get("forms", []):
                    f = MethodSignatureForm.from_dict(item)
                    self._seed_forms[(f.ga, f.cve)] = f
                    if f.osv_id:
                        self._seed_forms[(f.ga, f.osv_id)] = f
            except Exception:
                pass

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS resolved_forms (
                    ga TEXT NOT NULL,
                    cve TEXT NOT NULL,
                    osv_id TEXT,
                    status TEXT NOT NULL,
                    detail TEXT,
                    meta_json TEXT,
                    form_json TEXT,
                    PRIMARY KEY (ga, cve)
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    def _load_cached(self, ga: str, cve: str) -> ResolutionResult | None:
        conn = sqlite3.connect(self.db_path)
        try:
            row = conn.execute(
                "SELECT osv_id, status, detail, meta_json, form_json FROM resolved_forms WHERE ga=? AND (cve=? OR osv_id=?)",
                (ga, cve, cve),
            ).fetchone()
            if not row:
                return None
            osv_id, status, detail, meta_json, form_json = row
            meta = json.loads(meta_json) if meta_json else {}
            form = MethodSignatureForm.from_dict(json.loads(form_json)) if form_json else None
            return ResolutionResult(
                ga=ga,
                cve=cve,
                osv_id=osv_id or cve,
                status="cached" if form else status,
                commit_urls=meta.get("commit_urls", []),
                vuln_versions=meta.get("vuln_versions", []),
                fixed_versions=meta.get("fixed_versions", []),
                touched_methods_count=meta.get("touched_methods_count", 0),
                detail=detail or "",
                form=form,
            )
        finally:
            conn.close()

    def _save_cached(self, res: ResolutionResult) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            meta = {
                "commit_urls": res.commit_urls,
                "vuln_versions": res.vuln_versions,
                "fixed_versions": res.fixed_versions,
                "touched_methods_count": res.touched_methods_count,
            }
            conn.execute(
                "INSERT OR REPLACE INTO resolved_forms VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    res.ga,
                    res.cve,
                    res.osv_id,
                    res.status,
                    res.detail,
                    json.dumps(meta),
                    json.dumps(res.form.to_dict()) if res.form else None,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def resolve_form(
        self,
        ga: str,
        cve: str,
        *,
        installed_version: str = "",
        use_cache: bool = True,
    ) -> ResolutionResult:
        # 1. Check curated seed forms first (instant offline hit for known benchmarks)
        if (ga, cve) in self._seed_forms:
            f = self._seed_forms[(ga, cve)]
            return ResolutionResult(
                ga=ga, cve=f.cve, osv_id=f.osv_id, status="cached",
                touched_methods_count=len(f.touched_methods), detail="loaded from curated seed forms", form=f,
            )

        # 2. Check SQLite disk cache
        if use_cache:
            cached = self._load_cached(ga, cve)
            if cached is not None:
                return cached

        # 3. Look up OSV advisory
        adv = self.catalog.get_advisory(cve)
        if not adv:
            res = ResolutionResult(ga=ga, cve=cve, status="no_advisory", detail=f"advisory {cve} not found in OSV")
            if self.online:
                self._save_cached(res)
            return res

        osv_id = adv.get("id", cve)
        aliases = adv.get("aliases") or []
        canon_cve = cve if cve.startswith("CVE-") else next((a for a in aliases if a.startswith("CVE-")), osv_id)

        commits = extract_commit_refs(adv)
        if not commits:
            res = ResolutionResult(ga=ga, cve=canon_cve, osv_id=osv_id, status="no_fix_commit", detail="no commit/PR reference in OSV")
            self._save_cached(res)
            return res

        if not self.online:
            return ResolutionResult(
                ga=ga, cve=canon_cve, osv_id=osv_id, status="offline_miss",
                commit_urls=[c["url"] for c in commits], detail="offline mode; patch/JARs not cached",
            )

        # 4. Fetch `.patch` (and post-commit raw Java files for exact method span parsing!)
        all_touched: dict[str, dict[str, str]] = {}
        used_urls: list[str] = []
        for cref in commits[:3]:
            purl = cref["patch_url"]
            phash = hashlib.sha256(purl.encode()).hexdigest()[:16]
            patch_text = _fetch_text(purl, self.cache_dir / "patches" / f"{phash}.patch", online=True, timeout=20)
            if not patch_text:
                continue
            used_urls.append(cref["url"])
            file_hunks = parse_unified_patch_java_hunks(patch_text)
            post_sources: dict[str, str] = {}
            pre_sources: dict[str, str] = {}
            if cref["kind"] == "github_commit" and len(file_hunks) <= 12:
                owner, repo, sha = cref["owner"], cref["repo"], cref["sha"]
                for fpath in file_hunks:
                    raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{fpath}"
                    sh = hashlib.sha256(raw_url.encode()).hexdigest()[:16]
                    txt = _fetch_text(raw_url, self.cache_dir / "src" / f"{sh}.java", online=True, timeout=15)
                    if txt:
                        post_sources[fpath] = txt
                    # Fetch parent commit source too so added/removed methods are classified cleanly
                    par_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}~1/{fpath}"
                    psh = hashlib.sha256(par_url.encode()).hexdigest()[:16]
                    ptxt = _fetch_text(par_url, self.cache_dir / "src" / f"{psh}.java", online=True, timeout=15)
                    if ptxt:
                        pre_sources[fpath] = ptxt

            for m in extract_methods_from_patch_and_sources(patch_text, post_sources, pre_sources):
                all_touched[f"{m['class']}#{m['method']}"] = m
            if all_touched:
                break

        touched_list = sorted(all_touched.values(), key=lambda x: (x["class"], x["method"]))
        if not touched_list:
            res = ResolutionResult(
                ga=ga, cve=canon_cve, osv_id=osv_id, status="non_method_patch",
                commit_urls=used_urls or [c["url"] for c in commits],
                detail="fix patch touched no production Java method bodies (config/deps/non-Java/diff miss)",
            )
            self._save_cached(res)
            return res

        # 5. Select boundary Maven versions & download 2 reference JARs
        vuln_vs, fixed_vs = select_boundary_version_pair(
            adv, ga, self.cache_dir, online=True, installed_version=installed_version
        )
        if not vuln_vs or not fixed_vs:
            res = ResolutionResult(
                ga=ga, cve=canon_cve, osv_id=osv_id, status="no_version_pair",
                commit_urls=used_urls, vuln_versions=vuln_vs, fixed_versions=fixed_vs,
                touched_methods_count=len(touched_list),
                detail="could not determine (vuln, fixed) version boundary from OSV/Maven",
            )
            self._save_cached(res)
            return res

        vuln_jars = [p for v in vuln_vs if (p := _download_maven_jar(ga, v, self.cache_dir, online=True)) is not None]
        fixed_jars = [p for v in fixed_vs if (p := _download_maven_jar(ga, v, self.cache_dir, online=True)) is not None]
        if not vuln_jars or not fixed_jars:
            res = ResolutionResult(
                ga=ga, cve=canon_cve, osv_id=osv_id, status="jar_download_failed",
                commit_urls=used_urls, vuln_versions=vuln_vs, fixed_versions=fixed_vs,
                touched_methods_count=len(touched_list),
                detail=f"downloaded {len(vuln_jars)} vuln and {len(fixed_jars)} fixed JARs from Maven Central",
            )
            self._save_cached(res)
            return res

        # 6. Build normalized + raw MethodSignatureForm
        form = build_signature_form(
            cve=canon_cve,
            osv_id=osv_id,
            ga=ga,
            touched_methods=touched_list,
            vuln_jars=vuln_jars,
            fixed_jars=fixed_jars,
            source="ondemand",
        )
        if not form.forms and not form.norm_forms:
            res = ResolutionResult(
                ga=ga, cve=canon_cve, osv_id=osv_id, status="no_discriminative_signature",
                commit_urls=used_urls, vuln_versions=vuln_vs, fixed_versions=fixed_vs,
                touched_methods_count=len(touched_list),
                detail="touched methods had identical bytecode between selected vuln and fixed JARs (wrong artifact module or constant-only fix)",
            )
            self._save_cached(res)
            return res

        res = ResolutionResult(
            ga=ga,
            cve=canon_cve,
            osv_id=osv_id,
            status="resolved",
            commit_urls=used_urls,
            vuln_versions=vuln_vs,
            fixed_versions=fixed_vs,
            touched_methods_count=len(touched_list),
            detail=f"resolved {len(form.norm_forms)} discriminative method signature(s) from {vuln_vs} -> {fixed_vs}",
            form=form,
        )
        self._save_cached(res)
        return res

    def verify_finding(
        self,
        jar_path: Path,
        ga: str,
        cve: str,
        *,
        installed_version: str = "",
        declared_affected: bool = True,
        allow_class_absence_clear: bool = True,
        jar_obfuscated: bool | None = None,
    ) -> tuple[VexEvidence, ResolutionResult]:
        """Verify a single scanner finding (ga, cve) against `jar_path` using on-demand bytecode proof."""
        res = self.resolve_form(ga, cve, installed_version=installed_version)
        if res.form is None:
            return (
                VexEvidence(
                    cve=res.cve,
                    osv_id=res.osv_id or cve,
                    ga=ga,
                    state="in_triage",
                    confidence=0.25,
                    provider="ondemand-method-v3",
                    detail=f"could not synthesize method proof ({res.status}: {res.detail})",
                ),
                res,
            )
        prov = BytecodeMethodEvidenceProvider({ga: [res.form]})
        ev = prov.evaluate_form(
            jar_path,
            res.form,
            declared_affected=declared_affected,
            allow_class_absence_clear=allow_class_absence_clear,
            jar_obfuscated=jar_obfuscated,
            inspect_nested=True,
        )
        ev.provider = f"ondemand:{res.form.source}"
        return ev, res
