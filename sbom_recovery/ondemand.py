"""On-demand OSV -> Fix Commit (.patch) -> Tree-Sitter Java AST (PPT4J Semantic Filter) -> Multi-Branch Maven Central Engine (v5).

Upgrades over v3/v4:
  1. Genuine Java grammar parsing via `tree-sitter` + `tree-sitter-java` (replaces fragile
     regex/brace counting), capturing methods, constructors (`<init>`), static initializers
     (`<clinit>`), and field initializers (critical for `jackson-databind` static blocklist fixes).
  2. PPT4J Algorithm 1 Semantic Redundancy Filtering: compares pre/post AST semantic constructs
     for every hunk-touched method and discards comment-only, formatting-only, or variable-rename-only
     edits before synthesizing bytecode signatures.
  3. Multi-Branch OSV Boundary Resolution: parses ALL `ranges[].events` branches `(major.minor)`
     instead of truncating to 2 versions, eliminating cross-branch false positives on parallel
     maintenance branches (e.g. `activemq 5.16.x` vs `5.17.x`).
"""

from __future__ import annotations

import collections
import functools
import hashlib
import json
import os
import re
import sqlite3
import threading
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .method_evidence import BytecodeMethodEvidenceProvider, MethodSignatureForm, VexEvidence, build_signature_form

try:
    import tree_sitter as _ts
    import tree_sitter_java as _ts_java

    _HAS_TREE_SITTER = True
except Exception:
    _ts = None  # type: ignore[assignment]
    _ts_java = None  # type: ignore[assignment]
    _HAS_TREE_SITTER = False

MAVEN_CENTRAL = "https://repo1.maven.org/maven2/"
OSV_API = "https://api.osv.dev/v1/vulns/"
GHSA_API = "https://api.github.com/advisories/"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
UA = {"User-Agent": "sbom-proof/0.5.1 (bytecode-vex-verifier)"}

MAX_REF_JAR_BYTES = 35 * 1024 * 1024
MAX_BRANCH_PAIRS = 6

_GH_COMMIT_RE = re.compile(r"https?://github\.com/([^/\s]+)/([^/\s]+)/commit/([0-9a-fA-F]{7,40})")
_GH_PR_RE = re.compile(r"https?://github\.com/([^/\s]+)/([^/\s]+)/pull/(\d+)")
_GH_COMPARE_RE = re.compile(r"https?://github\.com/([^/\s]+)/([^/\s]+)/compare/([A-Za-z0-9_.\-]+)\.\.\.([A-Za-z0-9_.\-]+)")
_GL_COMMIT_RE = re.compile(r"https?://(gitlab\.[^/\s]+)/(.+?)/-/commit/([0-9a-fA-F]{7,40})")
_APACHE_GITBOX_RE = re.compile(
    r"https?://(?:gitbox|git-wip-us)\.apache\.org/repos/asf\?[^#\s]*?p=([A-Za-z0-9_.\-]+?)(?:\.git)?(?:;|&)[^#\s]*?h=([0-9a-fA-F]{7,40})"
)
_APACHE_GITBOX_PATH_RE = re.compile(
    r"https?://gitbox\.apache\.org/repos/asf/([A-Za-z0-9_.\-]+?)(?:\.git)?/commit/([0-9a-fA-F]{7,40})"
)
_BB_COMMIT_RE = re.compile(r"https?://bitbucket\.org/([^/\s]+)/([^/\s]+)/commits/([0-9a-fA-F]{7,40})")

_TEST_PATH_RE = re.compile(r"(?:^|/)(?:test|tests|src/test|src/it|src/jmh|testing|benchmarks?)/", re.I)
_TEST_FILE_RE = re.compile(r"(?:Test|Tests|TestCase|IT|ITCase|Benchmark|Spec|Mock|Stub)\.java\Z")

_METHOD_RE = re.compile(
    r"([A-Za-z_]\w*)\s*\([^()]*(?:\([^()]*\)[^()]*)*\)\s*(?:throws\s+[\w.,\s<>?$]+)?\s*\Z"
)
_NOT_METHODS = frozenset(
    {"if", "for", "while", "switch", "catch", "synchronized", "return", "new", "try", "do", "else", "assert", "case", "super", "this"}
)

_TS_TYPE_DECLS = frozenset({
    "class_declaration",
    "interface_declaration",
    "enum_declaration",
    "record_declaration",
    "annotation_type_declaration",
})

_TS_SEMANTIC_LITERAL_NODES = frozenset({
    "string_literal",
    "character_literal",
    "decimal_integer_literal",
    "hex_integer_literal",
    "octal_integer_literal",
    "binary_integer_literal",
    "decimal_floating_point_literal",
    "hex_floating_point_literal",
    "true",
    "false",
    "null_literal",
})

_TS_SEMANTIC_CONTROL_NODES = frozenset({
    "if_statement",
    "for_statement",
    "enhanced_for_statement",
    "while_statement",
    "do_statement",
    "switch_expression",
    "switch_block_statement_group",
    "try_statement",
    "try_with_resources_statement",
    "catch_clause",
    "throw_statement",
    "return_statement",
    "synchronized_statement",
    "break_statement",
    "continue_statement",
    "ternary_expression",
    "instanceof_expression",
    "cast_expression",
    "array_creation_expression",
    "lambda_expression",
    "method_reference",
})


@dataclass
class ResolutionResult:
    ga: str
    cve: str
    osv_id: str = ""
    status: str = "unresolved"
    commit_urls: list[str] = field(default_factory=list)
    commit_channel: str = ""
    source_branches: list[str] = field(default_factory=list)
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


# --------------------------------------------------------------------------- Tree-Sitter Java AST & PPT4J Semantic Filter

_TS_LOCAL = threading.local()
_TS_LANG_LOCK = threading.Lock()
_TS_LANG: Any = None


def _java_parser() -> Any:
    """Return a thread-local Tree-Sitter Java Parser (safe for concurrent ThreadPoolExecutor workers)."""
    if not _HAS_TREE_SITTER:
        return None
    parser = getattr(_TS_LOCAL, "parser", None)
    if parser is not None:
        return parser
    global _TS_LANG
    if _TS_LANG is None:
        with _TS_LANG_LOCK:
            if _TS_LANG is None:
                _TS_LANG = _ts.Language(_ts_java.language())
    parser = _ts.Parser(_TS_LANG)
    _TS_LOCAL.parser = parser
    return parser


def _node_text(node: Any, src_bytes: bytes) -> str:
    return src_bytes[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _extract_ast_semantic_multiset(node: Any, src_bytes: bytes) -> collections.Counter[str]:
    """PPT4J Algorithm 1 semantic feature bag over a Java AST method/initializer subtree.

    Captures literals, method invocations (name + arity), constructor calls, field accesses,
    control-flow/exception constructs, casts, and operators while ignoring comments, formatting,
    and local variable identifier names (so comment/rename-only hunks yield identical multisets).
    """
    counts: collections.Counter[str] = collections.Counter()
    stack = [node]
    while stack:
        cur = stack.pop()
        t = cur.type
        if t in ("line_comment", "block_comment"):
            continue
        if t in _TS_SEMANTIC_LITERAL_NODES:
            counts[f"LIT:{t}:{_node_text(cur, src_bytes)}"] += 1
            continue
        if t == "method_invocation":
            name_n = cur.child_by_field_name("name")
            args_n = cur.child_by_field_name("arguments")
            mname = _node_text(name_n, src_bytes) if name_n else "?"
            arity = sum(1 for c in (args_n.named_children if args_n else ()) if c.type not in ("line_comment", "block_comment"))
            counts[f"CALL:{mname}/{arity}"] += 1
        elif t == "object_creation_expression":
            type_n = cur.child_by_field_name("type")
            args_n = cur.child_by_field_name("arguments")
            tname = _node_text(type_n, src_bytes).split("<", 1)[0].rsplit(".", 1)[-1] if type_n else "?"
            arity = sum(1 for c in (args_n.named_children if args_n else ()) if c.type not in ("line_comment", "block_comment"))
            counts[f"NEW:{tname}/{arity}"] += 1
        elif t == "field_access":
            fld_n = cur.child_by_field_name("field")
            if fld_n:
                counts[f"FLD:{_node_text(fld_n, src_bytes)}"] += 1
        elif t in ("binary_expression", "assignment_expression", "unary_expression", "update_expression"):
            op_n = cur.child_by_field_name("operator")
            op_s = _node_text(op_n, src_bytes) if op_n else "?"
            counts[f"OP:{t}:{op_s}"] += 1
        elif t == "cast_expression":
            type_n = cur.child_by_field_name("type")
            tname = _node_text(type_n, src_bytes).split("<", 1)[0].rsplit(".", 1)[-1] if type_n else "?"
            counts[f"CAST:{tname}"] += 1
        elif t == "catch_clause":
            param_n = cur.child_by_field_name("parameter")
            pname = _node_text(param_n, src_bytes) if param_n else ""
            counts[f"CATCH:{pname.split()[0] if pname.split() else '?'}"] += 1
        elif t in _TS_SEMANTIC_CONTROL_NODES:
            counts[f"CTRL:{t}"] += 1
        for ch in cur.children:
            stack.append(ch)
    return counts


def _parse_java_ast_units(src: str) -> list[tuple[str, str, int, int, collections.Counter[str]]]:
    """Parse Java source via Tree-Sitter into `(owner_chain, method_name, start_line, end_line, sem_bag)`.

    Includes methods, constructors (`<init>`), static initializers (`<clinit>`), and initialized
    fields (attributed to `<clinit>` for static fields and `<init>` for instance fields).
    """
    parser = _java_parser()
    if parser is None:
        return []
    src_bytes = src.encode("utf-8", "replace")
    tree = parser.parse(src_bytes)
    units: list[tuple[str, str, int, int, collections.Counter[str]]] = []

    def _has_static_modifier(node: Any) -> bool:
        for ch in node.children:
            if ch.type == "modifiers" and "static" in _node_text(ch, src_bytes).split():
                return True
        return False

    def _walk(node: Any, owners: list[str], inside_method: bool) -> None:
        t = node.type
        if t in _TS_TYPE_DECLS:
            if inside_method:
                return
            name_n = node.child_by_field_name("name")
            cname = _node_text(name_n, src_bytes) if name_n else ""
            next_owners = [*owners, cname] if cname else owners
            for ch in node.children:
                _walk(ch, next_owners, False)
            return

        if t == "method_declaration" and owners and not inside_method:
            name_n = node.child_by_field_name("name")
            if name_n:
                mname = _node_text(name_n, src_bytes)
                s_ln = node.start_point[0] + 1
                e_ln = node.end_point[0] + 1
                units.append(("$".join(owners), mname, s_ln, e_ln, _extract_ast_semantic_multiset(node, src_bytes)))
            return

        if t in ("constructor_declaration", "compact_constructor_declaration") and owners and not inside_method:
            s_ln = node.start_point[0] + 1
            e_ln = node.end_point[0] + 1
            units.append(("$".join(owners), "<init>", s_ln, e_ln, _extract_ast_semantic_multiset(node, src_bytes)))
            return

        if t == "static_initializer" and owners and not inside_method:
            s_ln = node.start_point[0] + 1
            e_ln = node.end_point[0] + 1
            units.append(("$".join(owners), "<clinit>", s_ln, e_ln, _extract_ast_semantic_multiset(node, src_bytes)))
            return

        if t == "field_declaration" and owners and not inside_method:
            # Capture initialized fields (e.g. `private static final Set<String> BLOCKLIST = ...`) -> `<clinit>` / `<init>`
            has_init = any(ch.type == "variable_declarator" and ch.child_by_field_name("value") is not None for ch in node.children)
            if has_init:
                s_ln = node.start_point[0] + 1
                e_ln = node.end_point[0] + 1
                mname = "<clinit>" if _has_static_modifier(node) else "<init>"
                units.append(("$".join(owners), mname, s_ln, e_ln, _extract_ast_semantic_multiset(node, src_bytes)))
            return

        for ch in node.children:
            _walk(ch, owners, inside_method)

    _walk(tree.root_node, [], False)
    return units


def parse_java_method_spans(src: str) -> list[tuple[str, str, int, int]]:
    """Return list of `(owner_class_chain, method_name, start_line, end_line)` via Tree-Sitter Java AST."""
    units = _parse_java_ast_units(src)
    return [(o, m, a, b) for o, m, a, b, _ in units]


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
    *,
    filter_semantic_redundancy: bool = True,
) -> list[dict[str, str]]:
    """Map changed hunks in a patch to semantically changed Java methods via Tree-Sitter AST + PPT4J filter."""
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
            new_units = _parse_java_ast_units(post_src)
            old_units = _parse_java_ast_units(pre_src) if pre_src else []

            # Aggregate AST semantic multisets per (owner, mname) across overloads/field initializers
            old_sem_by_key: dict[tuple[str, str], collections.Counter[str]] = collections.defaultdict(collections.Counter)
            new_sem_by_key: dict[tuple[str, str], collections.Counter[str]] = collections.defaultdict(collections.Counter)
            for o, m, _, _, bag in old_units:
                old_sem_by_key[(o, m)] += bag
            for o, m, _, _, bag in new_units:
                new_sem_by_key[(o, m)] += bag

            old_keys = set(old_sem_by_key.keys())
            new_keys = set(new_sem_by_key.keys())

            for owner, mname, a, b, _bag in new_units:
                if not any(a <= ln <= b for ln in new_lines):
                    continue
                cls = f"{pkg_prefix}/{owner}" if pkg_prefix else owner
                key_pair = (owner, mname)
                if old_units and key_pair not in old_keys:
                    kind = "added"
                else:
                    # PPT4J Algorithm 1 semantic redundancy filter: skip comment/format/rename-only hunks
                    if (
                        filter_semantic_redundancy
                        and old_units
                        and key_pair in old_sem_by_key
                        and old_sem_by_key[key_pair] == new_sem_by_key[key_pair]
                    ):
                        continue
                    kind = "changed"
                touched[f"{cls}#{mname}"] = {"class": cls, "method": mname, "kind": kind}

            for owner, mname, a, b, _bag in old_units:
                if not any(a <= ln <= b for ln in old_lines):
                    continue
                cls = f"{pkg_prefix}/{owner}" if pkg_prefix else owner
                key_pair = (owner, mname)
                if key_pair not in new_keys:
                    touched[f"{cls}#{mname}"] = {"class": cls, "method": mname, "kind": "removed"}
                elif f"{cls}#{mname}" not in touched:
                    if filter_semantic_redundancy and old_sem_by_key[key_pair] == new_sem_by_key[key_pair]:
                        continue
                    touched[f"{cls}#{mname}"] = {"class": cls, "method": mname, "kind": "changed"}
        else:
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


# --------------------------------------------------------------------------- OSV Catalog & Multi-Branch Maven Fetcher

class OSVCatalog:
    """Fast lookup over local OSV Maven `all.zip` (7,268+ advisories) with optional live API fallback."""

    def __init__(self, osv_zip: Path | None = None, *, online: bool = True):
        self.osv_zip = osv_zip
        self.online = online
        self._id_to_entry: dict[str, str] = {}
        self._ga_to_entries: dict[str, list[str]] = collections.defaultdict(list)
        self._indexed = False
        self._lock = threading.Lock()

    def _ensure_index(self) -> None:
        if self._indexed:
            return
        with self._lock:
            if self._indexed:
                return
            self._build_index()
            self._indexed = True

    def _build_index(self) -> None:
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

    def get_advisories_for_ga(self, ga: str) -> list[dict[str, Any]]:
        """Return all local OSV Maven advisories matching `ga` (group:artifact)."""
        self._ensure_index()
        entries = self._ga_to_entries.get(ga) or []
        if not entries or not self.osv_zip or not self.osv_zip.is_file():
            return []
        out: list[dict[str, Any]] = []
        with zipfile.ZipFile(self.osv_zip) as zf:
            for name in dict.fromkeys(entries):
                try:
                    out.append(json.loads(zf.read(name)))
                except Exception:
                    continue
        return out

    def list_advisories_with_commits(self, limit: int | None = None) -> list[dict[str, Any]]:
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


    def list_all_maven_fixed_advisories(self, limit: int = 0) -> list[dict[str, Any]]:
        """List Maven advisories that declare at least one fixed version (regardless of direct commit URLs)."""
        out: list[dict[str, Any]] = []
        if not self.osv_zip or not self.osv_zip.is_file():
            return out
        with zipfile.ZipFile(self.osv_zip) as zf:
            for name in sorted(zf.namelist()):
                if not name.endswith(".json"):
                    continue
                rec = json.loads(zf.read(name))
                commits = extract_commit_refs(rec)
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
                            "published": str(rec.get("published", "")),
                            "fixed_versions": fixed_vs,
                            "affected_versions": list(aff.get("versions") or []),
                            "commits": commits,
                        })
                        if limit and len(out) >= limit:
                            return out
                        break
        return out


def extract_commit_refs_from_urls(urls: list[str], *, channel: str = "osv_direct") -> list[dict[str, str]]:
    """Extract normalized commit/PR/compare/GitBox/Bitbucket patch references from arbitrary reference URLs."""
    refs: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw_url in urls:
        url = str(raw_url or "").strip().rstrip(".,;)>]\"'")
        if not url or url in seen:
            continue
        m = _GH_COMMIT_RE.search(url)
        if m:
            owner, repo, sha = m.groups()
            repo = repo.removesuffix(".git")
            key = f"gh_commit:{owner}/{repo}@{sha}"
            if key not in seen:
                seen.add(key)
                refs.append({
                    "kind": "github_commit",
                    "channel": channel,
                    "owner": owner,
                    "repo": repo,
                    "sha": sha,
                    "url": url,
                    "patch_url": f"https://github.com/{owner}/{repo}/commit/{sha}.patch",
                })
            continue
        m = _APACHE_GITBOX_RE.search(url) or _APACHE_GITBOX_PATH_RE.search(url)
        if m:
            repo, sha = m.groups()
            key = f"apache_gitbox:{repo}@{sha}"
            if key not in seen:
                seen.add(key)
                refs.append({
                    "kind": "apache_gitbox",
                    "channel": "osv_gitbox" if channel == "osv_direct" else channel,
                    "owner": "apache",
                    "repo": repo,
                    "sha": sha,
                    "url": url,
                    "patch_url": f"https://gitbox.apache.org/repos/asf?p={repo}.git;a=patch;h={sha}",
                    "fallback_patch_url": f"https://github.com/apache/{repo}/commit/{sha}.patch",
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
                    "channel": channel,
                    "host": host,
                    "path": path,
                    "sha": sha,
                    "url": url,
                    "patch_url": f"https://{host}/{path}/-/commit/{sha}.patch",
                })
            continue
        m = _BB_COMMIT_RE.search(url)
        if m:
            owner, repo, sha = m.groups()
            key = f"bb_commit:{owner}/{repo}@{sha}"
            if key not in seen:
                seen.add(key)
                refs.append({
                    "kind": "bitbucket_commit",
                    "channel": channel,
                    "owner": owner,
                    "repo": repo,
                    "sha": sha,
                    "url": url,
                    "patch_url": f"https://bitbucket.org/{owner}/{repo}/commits/{sha}/raw",
                })
            continue
        m = _GH_PR_RE.search(url)
        if m:
            owner, repo, num = m.groups()
            repo = repo.removesuffix(".git")
            key = f"gh_pr:{owner}/{repo}#{num}"
            if key not in seen:
                seen.add(key)
                refs.append({
                    "kind": "github_pr",
                    "channel": channel,
                    "owner": owner,
                    "repo": repo,
                    "pr": num,
                    "url": url,
                    "patch_url": f"https://github.com/{owner}/{repo}/pull/{num}.patch",
                })
            continue
        m = _GH_COMPARE_RE.search(url)
        if m:
            owner, repo, base_ref, head_ref = m.groups()
            repo = repo.removesuffix(".git")
            key = f"gh_compare:{owner}/{repo}@{base_ref}...{head_ref}"
            if key not in seen:
                seen.add(key)
                refs.append({
                    "kind": "github_compare",
                    "channel": channel,
                    "owner": owner,
                    "repo": repo,
                    "base": base_ref,
                    "head": head_ref,
                    "url": url,
                    "patch_url": f"https://github.com/{owner}/{repo}/compare/{base_ref}...{head_ref}.patch",
                })
    priority = {
        "github_commit": 0,
        "apache_gitbox": 1,
        "gitlab_commit": 2,
        "bitbucket_commit": 3,
        "github_pr": 4,
        "github_compare": 5,
    }
    refs.sort(key=lambda x: priority.get(x["kind"], 9))
    return refs


def extract_commit_refs(advisory: dict[str, Any]) -> list[dict[str, str]]:
    urls = [str(r.get("url", "")).strip() for r in (advisory.get("references") or []) if r.get("url")]
    return extract_commit_refs_from_urls(urls, channel="osv_direct")


def _discover_extra_commit_refs(
    osv_id: str,
    cve: str,
    aliases: list[str],
    cache_dir: Path,
    *,
    online: bool = True,
) -> list[dict[str, str]]:
    """Multi-channel secondary commit discovery via GHSA REST API and NVD CVE API v2.0 (cached)."""
    ext_dir = cache_dir / "ext_advisories"
    ghsa_id = osv_id if osv_id.startswith("GHSA-") else next((a for a in aliases if a.startswith("GHSA-")), "")
    if ghsa_id:
        txt = _fetch_text(f"{GHSA_API}{ghsa_id}", ext_dir / f"ghsa_{ghsa_id}.json", online=online, timeout=15)
        if txt:
            try:
                data = json.loads(txt)
                urls: list[str] = []
                for r in data.get("references") or []:
                    if isinstance(r, str):
                        urls.append(r)
                    elif isinstance(r, dict) and r.get("url"):
                        urls.append(str(r["url"]))
                desc = str(data.get("description") or "")
                urls.extend(re.findall(r"https?://[^\s<>\"'\)\]]+", desc))
                found = extract_commit_refs_from_urls(urls, channel="ghsa_api")
                if found:
                    return found
            except Exception:
                pass

    canon_cve = cve if cve.startswith("CVE-") else next((a for a in aliases if a.startswith("CVE-")), "")
    if canon_cve:
        txt = _fetch_text(f"{NVD_API}{canon_cve}", ext_dir / f"nvd_{canon_cve}.json", online=online, timeout=15)
        if txt:
            try:
                data = json.loads(txt)
                urls = []
                for v in data.get("vulnerabilities") or []:
                    cve_obj = v.get("cve") or {}
                    for r in cve_obj.get("references") or []:
                        if r.get("url"):
                            urls.append(str(r["url"]))
                found = extract_commit_refs_from_urls(urls, channel="nvd_api")
                if found:
                    return found
            except Exception:
                pass
    return []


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


def _version_branch(v: str) -> str:
    """Return canonical `(major.minor)` release branch key for multi-branch Maven resolution."""
    nums = re.findall(r"[0-9]+", v)
    if len(nums) >= 2:
        return f"{nums[0]}.{nums[1]}"
    if len(nums) == 1:
        return nums[0]
    return v


def advisory_affects_version(advisory: dict[str, Any], ga: str, version: str) -> bool:
    """Return True if `version` of `ga` is affected according to OSV `versions` or `ranges`."""
    if not version:
        return False
    vk = _ver_sort_key(version)
    for aff in advisory.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != "Maven" or pkg.get("name") != ga:
            continue
        explicit = aff.get("versions") or []
        if version in explicit:
            return True
        for rng in aff.get("ranges") or []:
            events = rng.get("events") or []
            intro: str | None = None
            for ev in events:
                if "introduced" in ev:
                    intro = str(ev["introduced"])
                elif "fixed" in ev and intro is not None:
                    fver = str(ev["fixed"])
                    if (intro == "0" or vk >= _ver_sort_key(intro)) and vk < _ver_sort_key(fver):
                        return True
                    intro = None
                elif "last_affected" in ev and intro is not None:
                    lver = str(ev["last_affected"])
                    if (intro == "0" or vk >= _ver_sort_key(intro)) and vk <= _ver_sort_key(lver):
                        return True
                    intro = None
            if intro is not None and (intro == "0" or vk >= _ver_sort_key(intro)):
                return True
    return False


def _fetch_text(url: str, cache_file: Path, *, online: bool = True, timeout: int = 20) -> str | None:
    if cache_file.is_file():
        return cache_file.read_text(encoding="utf-8", errors="replace")
    if not online:
        return None
    try:
        headers = dict(UA)
        gh_tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if gh_tok and url.startswith("https://api.github.com/"):
            headers["Authorization"] = f"Bearer {gh_tok}"
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(4 * 1024 * 1024).decode("utf-8", "replace")
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache_file.with_suffix(f"{cache_file.suffix}.tmp.{threading.get_ident()}")
        tmp.write_text(data, encoding="utf-8")
        tmp.replace(cache_file)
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
    tmp = dest.with_suffix(f".jar.tmp.{threading.get_ident()}")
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


def select_branch_boundary_pairs(
    advisory: dict[str, Any],
    ga: str,
    cache_dir: Path,
    *,
    online: bool = True,
    installed_version: str = "",
    max_branches: int = MAX_BRANCH_PAIRS,
) -> list[tuple[str, str, str]]:
    """Select branch-consistent `(branch, last_affected, first_fixed)` boundary pairs across ALL OSV branches.

    Prevents parallel-branch contamination (e.g. `5.16.7 -> 5.16.8` vs `5.17.5 -> 5.17.6`) by pairing
    each fixed release with the tightest preceding affected release on the same `(major.minor)` branch
    whenever available in Maven Central metadata.
    """
    aff_entry = None
    for aff in advisory.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") == "Maven" and pkg.get("name") == ga:
            aff_entry = aff
            break
    if not aff_entry:
        return []

    fixed_list = _extract_fixed_versions(aff_entry)
    aff_versions = [str(v) for v in (aff_entry.get("versions") or []) if v]
    aff_set = set(aff_versions)
    if not fixed_list:
        return []

    all_meta = _fetch_maven_versions(ga, cache_dir, online=online)
    meta_sorted = sorted(all_meta, key=_ver_sort_key) if all_meta else sorted(aff_versions, key=_ver_sort_key)
    by_branch: dict[str, list[str]] = collections.defaultdict(list)
    for v in meta_sorted:
        by_branch[_version_branch(v)].append(v)

    pairs: list[tuple[str, str, str]] = []
    seen_branches: set[str] = set()
    for fv in fixed_list:
        br = _version_branch(fv)
        if br in seen_branches:
            continue
        seen_branches.add(br)
        # 1. Prefer immediately preceding affected version on the SAME release branch
        br_vs = by_branch.get(br, [])
        chosen_v = ""
        if fv in br_vs:
            idx = br_vs.index(fv)
            for j in range(idx - 1, -1, -1):
                cand = br_vs[j]
                if not aff_set or cand in aff_set:
                    chosen_v = cand
                    break
        # 2. Fallback: immediately preceding affected version in global Maven release order
        if not chosen_v and fv in all_meta:
            idx = all_meta.index(fv)
            for j in range(idx - 1, -1, -1):
                cand = all_meta[j]
                if not aff_set or cand in aff_set:
                    chosen_v = cand
                    break
        # 3. Fallback: highest affected version < fv
        if not chosen_v and aff_versions:
            fv_key = _ver_sort_key(fv)
            older = [v for v in aff_versions if _ver_sort_key(v) < fv_key]
            if older:
                chosen_v = max(older, key=_ver_sort_key)
            else:
                chosen_v = max(aff_versions, key=_ver_sort_key)
        if chosen_v:
            pairs.append((br, chosen_v, fv))

    if installed_version:
        inst_br = _version_branch(installed_version)
        pairs.sort(key=lambda t: (t[0] != inst_br, _ver_sort_key(t[2])))
    else:
        pairs.sort(key=lambda t: _ver_sort_key(t[2]))
    return pairs[:max_branches]


def select_boundary_version_pair(
    advisory: dict[str, Any],
    ga: str,
    cache_dir: Path,
    *,
    online: bool = True,
    installed_version: str = "",
) -> tuple[list[str], list[str]]:
    """Return `(vuln_versions, fixed_versions)` across ALL resolved release branches (v5 multi-branch)."""
    pairs = select_branch_boundary_pairs(
        advisory, ga, cache_dir, online=online, installed_version=installed_version
    )
    vuln_vs = list(dict.fromkeys(v for _, v, _ in pairs))
    fixed_vs = list(dict.fromkeys(f for _, _, f in pairs))
    if installed_version:
        # Include installed_version only if OSV explicitly lists it as affected and same branch
        for aff in advisory.get("affected") or []:
            pkg = aff.get("package") or {}
            if pkg.get("ecosystem") == "Maven" and pkg.get("name") == ga:
                if installed_version in set(aff.get("versions") or []) and installed_version not in vuln_vs:
                    vuln_vs.insert(0, installed_version)
                break
    return vuln_vs, fixed_vs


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
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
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
        conn = sqlite3.connect(self.db_path, timeout=30.0)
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
                commit_channel=meta.get("commit_channel", ""),
                source_branches=meta.get("source_branches", []),
                vuln_versions=meta.get("vuln_versions", []),
                fixed_versions=meta.get("fixed_versions", []),
                touched_methods_count=meta.get("touched_methods_count", 0),
                detail=detail or "",
                form=form,
            )
        finally:
            conn.close()

    def _save_cached(self, res: ResolutionResult) -> None:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        try:
            meta = {
                "commit_urls": res.commit_urls,
                "commit_channel": res.commit_channel,
                "source_branches": res.source_branches,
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
        if (ga, cve) in self._seed_forms:
            f = self._seed_forms[(ga, cve)]
            return ResolutionResult(
                ga=ga, cve=f.cve, osv_id=f.osv_id, status="cached",
                touched_methods_count=len(f.touched_methods), detail="loaded from curated seed forms", form=f,
            )

        if use_cache:
            cached = self._load_cached(ga, cve)
            if cached is not None:
                return cached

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
        if not commits and self.online:
            commits = _discover_extra_commit_refs(osv_id, canon_cve, aliases, self.cache_dir, online=True)
        commit_channel = commits[0].get("channel", "osv_direct") if commits else ""
        if not commits:
            res = ResolutionResult(
                ga=ga, cve=canon_cve, osv_id=osv_id, status="no_fix_commit",
                detail="no commit/PR reference in OSV, GHSA, or NVD",
            )
            self._save_cached(res)
            return res

        if not self.online:
            return ResolutionResult(
                ga=ga, cve=canon_cve, osv_id=osv_id, status="offline_miss",
                commit_urls=[c["url"] for c in commits], commit_channel=commit_channel,
                detail="offline mode; patch/JARs not cached",
            )

        all_touched: dict[str, dict[str, str]] = {}
        used_urls: list[str] = []
        used_channel = commit_channel
        for cref in commits[:3]:
            purl = cref["patch_url"]
            phash = hashlib.sha256(purl.encode()).hexdigest()[:16]
            patch_text = _fetch_text(purl, self.cache_dir / "patches" / f"{phash}.patch", online=True, timeout=20)
            if (not patch_text or "diff --git " not in patch_text) and cref.get("fallback_patch_url"):
                fpurl = cref["fallback_patch_url"]
                fphash = hashlib.sha256(fpurl.encode()).hexdigest()[:16]
                patch_text = _fetch_text(fpurl, self.cache_dir / "patches" / f"{fphash}.patch", online=True, timeout=20)
            if not patch_text:
                continue
            used_urls.append(cref["url"])
            used_channel = cref.get("channel", commit_channel)
            file_hunks = parse_unified_patch_java_hunks(patch_text)
            post_sources: dict[str, str] = {}
            pre_sources: dict[str, str] = {}
            if cref["kind"] in ("github_commit", "apache_gitbox") and len(file_hunks) <= 12:
                owner, repo, sha = cref["owner"], cref["repo"], cref["sha"]
                for fpath in file_hunks:
                    raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{fpath}"
                    sh = hashlib.sha256(raw_url.encode()).hexdigest()[:16]
                    txt = _fetch_text(raw_url, self.cache_dir / "src" / f"{sh}.java", online=True, timeout=15)
                    if txt:
                        post_sources[fpath] = txt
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
                commit_channel=used_channel,
                detail="fix patch touched no semantically modified Java method/initializer bodies",
            )
            self._save_cached(res)
            return res

        pairs = select_branch_boundary_pairs(
            adv, ga, self.cache_dir, online=True, installed_version=installed_version
        )
        vuln_vs = list(dict.fromkeys(v for _, v, _ in pairs))
        fixed_vs = list(dict.fromkeys(f for _, _, f in pairs))
        branch_tags = list(dict.fromkeys(br for br, _, _ in pairs))
        if not vuln_vs or not fixed_vs:
            res = ResolutionResult(
                ga=ga, cve=canon_cve, osv_id=osv_id, status="no_version_pair",
                commit_urls=used_urls, commit_channel=used_channel, source_branches=branch_tags,
                vuln_versions=vuln_vs, fixed_versions=fixed_vs,
                touched_methods_count=len(touched_list),
                detail="could not determine branch-consistent (vuln, fixed) version boundaries from OSV/Maven",
            )
            self._save_cached(res)
            return res

        vuln_jars = [p for v in vuln_vs if (p := _download_maven_jar(ga, v, self.cache_dir, online=True)) is not None]
        fixed_jars = [p for v in fixed_vs if (p := _download_maven_jar(ga, v, self.cache_dir, online=True)) is not None]
        if not vuln_jars or not fixed_jars:
            res = ResolutionResult(
                ga=ga, cve=canon_cve, osv_id=osv_id, status="jar_download_failed",
                commit_urls=used_urls, commit_channel=used_channel, source_branches=branch_tags,
                vuln_versions=vuln_vs, fixed_versions=fixed_vs,
                touched_methods_count=len(touched_list),
                detail="could not download reference Maven Central JAR pair (missing/non-JAR/oversized)",
            )
            self._save_cached(res)
            return res

        form = build_signature_form(
            cve=canon_cve,
            osv_id=osv_id,
            ga=ga,
            touched_methods=touched_list,
            vuln_jars=vuln_jars,
            fixed_jars=fixed_jars,
            branch_tags=branch_tags,
            source="ondemand",
        )
        if not form.forms and not form.norm_forms:
            res = ResolutionResult(
                ga=ga, cve=canon_cve, osv_id=osv_id, status="no_discriminative_signature",
                commit_urls=used_urls, commit_channel=used_channel, source_branches=branch_tags,
                vuln_versions=vuln_vs, fixed_versions=fixed_vs,
                touched_methods_count=len(touched_list),
                detail="touched methods had identical bytecode across downloaded boundary JARs",
            )
            self._save_cached(res)
            return res

        res = ResolutionResult(
            ga=ga, cve=canon_cve, osv_id=osv_id, status="resolved",
            commit_urls=used_urls, commit_channel=used_channel, source_branches=branch_tags,
            vuln_versions=vuln_vs, fixed_versions=fixed_vs,
            touched_methods_count=len(touched_list),
            detail=f"synthesized {len(form.norm_forms)} method signatures across {len(branch_tags)} branch(es)",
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
        inspect_nested: bool = True,
    ) -> tuple[VexEvidence, ResolutionResult]:
        """Verify a single scanner finding (ga, cve) against `jar_path` using on-demand bytecode proof."""
        res = self.resolve_form(ga, cve, installed_version=installed_version)
        if res.form is None:
            return (
                VexEvidence(
                    cve=res.cve or cve,
                    osv_id=res.osv_id or cve,
                    ga=ga,
                    state="in_triage",
                    confidence=0.0,
                    evidence_tier="ABSTAIN",
                    provider="ondemand-v5",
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
            inspect_nested=inspect_nested,
        )
        ev.provider = f"ondemand:{res.form.source}"
        return ev, res

    def verify_jar(
        self,
        jar_path: Path,
        ga: str,
        cve: str,
        *,
        installed_version: str = "",
        declared_affected: bool = True,
        allow_class_absence_clear: bool = False,
        jar_obfuscated: bool | None = None,
        inspect_nested: bool = True,
    ) -> tuple[ResolutionResult, VexEvidence]:
        ev, res = self.verify_finding(
            jar_path,
            ga,
            cve,
            installed_version=installed_version,
            declared_affected=declared_affected,
            allow_class_absence_clear=allow_class_absence_clear,
            jar_obfuscated=jar_obfuscated,
            inspect_nested=inspect_nested,
        )
        return res, ev
