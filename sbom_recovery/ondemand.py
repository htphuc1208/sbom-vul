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
import html
import itertools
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
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .method_evidence import (
    CLEARED_STATES,
    BytecodeMethodEvidenceProvider,
    MethodSignatureForm,
    VexEvidence,
    build_signature_form,
    extract_classes_by_simple_name,
    verdict_rule,
    version_branch as _version_branch,
    version_key as _ver_sort_key,
)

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
# SAP Project KB: hand-curated fix commits (github.com/SAP/project-kb, Apache-2.0; Ponta et al., MSR 2019).
PROJECT_KB = "https://raw.githubusercontent.com/SAP/project-kb/vulnerability-data/statements/"
DEBIAN_TRACKER = "https://security-tracker.debian.org/tracker/"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
UA = {"User-Agent": "sbom-proof/0.5.1 (bytecode-vex-verifier)"}

MAX_REF_JAR_BYTES = 35 * 1024 * 1024
MAX_TEXT_BYTES = 4 * 1024 * 1024
MAX_BRANCH_PAIRS = 6
MAX_FIX_COMMITS = 15  # 0.4% of the advisories name more; the rest then counts as unread
MAX_PATCH_FILES = 40  # above this, methods are read from the section headers of the patch, which is less exact
# Bump when signature synthesis changes, so signatures cached by older code are rebuilt.
# 2: reads every `affected` entry of a library and records which vulnerable releases contain the fix classes.
# 3: pairs references within one build variant and rejects incomplete downloads.
# 4: uses the version names Maven publishes and reads fix commits from Project KB.
# 5: records the classes that are the same in vulnerable and fixed releases.
# 6: finds more fixes: version ranges of a sibling package, further commits and sources, whole pull requests,
#    code in anonymous classes, changed primitive types.
# 7: reads every fix commit a source names, not only the first, and records the touched methods of each fixed release
#    and of each commit.
RESOLVER_VERSION = 7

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
_KB_COMMIT_RE = re.compile(r"^\s*- id: ['\"]?([0-9a-fA-F]{7,40})['\"]?\s*\n\s*repository: ['\"]?(https?://[^\s'\"]+)", re.M)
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
    Names are only numbered by first use, so that using another variable (`pos < len` -> `i < len`) counts.
    """
    counts: collections.Counter[str] = collections.Counter()
    numbers: dict[str, int] = {}
    uses: list[int] = []
    stack = [node]
    while stack:
        cur = stack.pop()
        t = cur.type
        if t in ("line_comment", "block_comment"):
            continue
        if t in _TS_SEMANTIC_LITERAL_NODES:
            counts[f"LIT:{t}:{_node_text(cur, src_bytes)}"] += 1
            continue
        if t == "identifier":
            uses.append(numbers.setdefault(_node_text(cur, src_bytes), len(numbers)))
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
        elif t in ("integral_type", "floating_point_type", "boolean_type"):
            counts[f"PRIM:{_node_text(cur, src_bytes)}"] += 1
        elif t in _TS_SEMANTIC_CONTROL_NODES:
            counts[f"CTRL:{t}"] += 1
        for ch in cur.children:
            stack.append(ch)
    counts[f"NAMES:{hashlib.sha256(repr(uses).encode()).hexdigest()[:16]}"] += 1
    return counts


def _parse_java_ast_units(src: str) -> list[tuple[str, str, int, int, collections.Counter[str]]]:
    """Parse Java source via Tree-Sitter into `(owner_chain, method_name, start_line, end_line, sem_bag)`.

    Includes methods, constructors (`<init>`), static initializers (`<clinit>`), and initialized
    fields (attributed to `<clinit>` for static fields and `<init>` for instance fields). The body of an
    anonymous class is compiled into its own class `Outer$1`, so its methods are listed under that name too.
    """
    parser = _java_parser()
    if parser is None:
        return []
    src_bytes = src.encode("utf-8", "replace")
    tree = parser.parse(src_bytes)
    units: list[tuple[str, str, int, int, collections.Counter[str]]] = []
    anonymous: collections.Counter[str] = collections.Counter()  # classes numbered so far, per enclosing class

    def _walk_anonymous(node: Any, owners: list[str]) -> None:
        """Number anonymous classes as javac does: per enclosing class, in source order, arguments first."""
        if node.type in _TS_TYPE_DECLS:
            return
        for ch in node.children:
            if ch.type == "class_body" and node.type in ("object_creation_expression", "enum_constant"):
                outer = "$".join(owners)
                anonymous[outer] += 1
                for member in ch.children:
                    _walk(member, [*owners, str(anonymous[outer])], False)
            else:
                _walk_anonymous(ch, owners)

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
            _walk_anonymous(node, owners)
            return

        if t in ("constructor_declaration", "compact_constructor_declaration") and owners and not inside_method:
            s_ln = node.start_point[0] + 1
            e_ln = node.end_point[0] + 1
            units.append(("$".join(owners), "<init>", s_ln, e_ln, _extract_ast_semantic_multiset(node, src_bytes)))
            _walk_anonymous(node, owners)
            return

        if t == "static_initializer" and owners and not inside_method:
            s_ln = node.start_point[0] + 1
            e_ln = node.end_point[0] + 1
            units.append(("$".join(owners), "<clinit>", s_ln, e_ln, _extract_ast_semantic_multiset(node, src_bytes)))
            _walk_anonymous(node, owners)
            return

        if t == "field_declaration" and owners and not inside_method:
            # Capture initialized fields (e.g. `private static final Set<String> BLOCKLIST = ...`) -> `<clinit>` / `<init>`
            has_init = any(ch.type == "variable_declarator" and ch.child_by_field_name("value") is not None for ch in node.children)
            if has_init:
                s_ln = node.start_point[0] + 1
                e_ln = node.end_point[0] + 1
                mname = "<clinit>" if _has_static_modifier(node) else "<init>"
                units.append(("$".join(owners), mname, s_ln, e_ln, _extract_ast_semantic_multiset(node, src_bytes)))
            _walk_anonymous(node, owners)
            return

        if t == "enum_constant" and owners:
            _walk_anonymous(node, owners)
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
                    if _extract_fixed_versions(aff):
                        merged = _merged_affected_entry(rec, ga) or aff
                        aliases = rec.get("aliases") or []
                        cve = next((a for a in aliases if a.startswith("CVE-")), rec.get("id", ""))
                        out.append({
                            "osv_id": rec.get("id", ""),
                            "cve": cve,
                            "ga": ga,
                            "fixed_versions": _extract_fixed_versions(merged),
                            "affected_versions": list(merged.get("versions") or []),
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
                    if _extract_fixed_versions(aff):
                        merged = _merged_affected_entry(rec, ga) or aff
                        aliases = rec.get("aliases") or []
                        cve = next((a for a in aliases if a.startswith("CVE-")), rec.get("id", ""))
                        out.append({
                            "osv_id": rec.get("id", ""),
                            "cve": cve,
                            "ga": ga,
                            "published": str(rec.get("published", "")),
                            "fixed_versions": _extract_fixed_versions(merged),
                            "affected_versions": list(merged.get("versions") or []),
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


def _is_release_diff(cref: dict[str, str]) -> bool:
    """A comparison of two release tags holds everything that changed in a release, not only the fix."""
    return cref["kind"] == "github_compare" and all(re.search(r"\d[._]\d", cref[side]) for side in ("base", "head"))


def extract_commit_refs(advisory: dict[str, Any]) -> list[dict[str, str]]:
    urls = [str(r.get("url", "")).strip() for r in (advisory.get("references") or []) if r.get("url")]
    return extract_commit_refs_from_urls(urls, channel="osv_direct")


def _extra_commit_refs(
    osv_id: str,
    cve: str,
    aliases: list[str],
    cache_dir: Path,
    *,
    online: bool = True,
) -> Iterator[list[dict[str, str]]]:
    """Yield the fix commits of the GHSA REST API, NVD, SAP Project KB and the Debian security tracker, in this order.

    Each source is only read (and cached) when the ones before it did not lead to a signature.
    """
    ext_dir = cache_dir / "ext_advisories"
    ghsa_id = osv_id if osv_id.startswith("GHSA-") else next((a for a in aliases if a.startswith("GHSA-")), "")
    if ghsa_id:
        txt = _fetch_text(f"{GHSA_API}{ghsa_id}", ext_dir / f"ghsa_{ghsa_id}.json", online=online, timeout=15)
        if txt:
            try:
                data = json.loads(txt)
                urls = [r if isinstance(r, str) else str(r.get("url") or "") for r in data.get("references") or []]
                urls.extend(re.findall(r"https?://[^\s<>\"'\)\]]+", str(data.get("description") or "")))
                yield extract_commit_refs_from_urls(urls, channel="ghsa_api")
            except (ValueError, AttributeError):
                pass

    canon_cve = cve if cve.startswith("CVE-") else next((a for a in aliases if a.startswith("CVE-")), "")
    if not canon_cve:
        return
    txt = _fetch_text(f"{NVD_API}{canon_cve}", ext_dir / f"nvd_{canon_cve}.json", online=online, timeout=15)
    if txt:
        try:
            urls = [
                str(r.get("url") or "")
                for v in json.loads(txt).get("vulnerabilities") or [] for r in (v.get("cve") or {}).get("references") or []
            ]
            yield extract_commit_refs_from_urls(urls, channel="nvd_api")
        except (ValueError, AttributeError):
            pass
    txt = _fetch_text(f"{PROJECT_KB}{canon_cve}/statement.yaml", ext_dir / f"kb_{canon_cve}.yaml", online=online, timeout=15)
    if txt:
        # all-digit ids are Subversion revisions, which have no patch URL
        urls = [
            f"{repo.rstrip('/').removesuffix('.git')}/commit/{sha}"
            for sha, repo in _KB_COMMIT_RE.findall(txt) if len(sha) == 40 or not sha.isdigit()
        ]
        yield extract_commit_refs_from_urls(urls, channel="project_kb")
    txt = _fetch_text(f"{DEBIAN_TRACKER}{canon_cve}", ext_dir / f"debian_{canon_cve}.html", online=online, timeout=15)
    if txt:
        yield extract_commit_refs_from_urls(_debian_fix_urls(txt), channel="debian_tracker")


def _debian_fix_urls(page: str) -> list[str]:
    """Links in the notes of a Debian security tracker page, without those to the commit that added the flaw or a test."""
    notes = re.search(r"<h2>Notes</h2>(.*?)(?:<h2|<hr|</body|\Z)", page, re.S)
    urls: list[str] = []
    for line in re.split(r"<br\s*/?>|</?p>|</?pre>|\n", notes[1] if notes else ""):
        if not re.search(r"introduc|test ?case|revert|prerequisite", re.sub(r"<[^>]+>", " ", line), re.I):
            urls.extend(html.unescape(u) for u in re.findall(r"https?://[^\s<>\"')\]]+", line))
    return list(dict.fromkeys(urls))


def _merged_affected_entry(advisory: dict[str, Any], ga: str) -> dict[str, Any] | None:
    """Merge every Maven `affected` entry for `ga`; OSV commonly emits one entry per release branch."""
    entries = [
        aff for aff in advisory.get("affected") or []
        if (aff.get("package") or {}).get("ecosystem") == "Maven" and (aff.get("package") or {}).get("name") == ga
    ]
    if not entries:
        return None
    return {
        **entries[0],
        "ranges": [rng for aff in entries for rng in aff.get("ranges") or []],
        "versions": list(dict.fromkeys(str(v) for aff in entries for v in aff.get("versions") or [] if v)),
    }


def advisory_for_library(advisory: dict[str, Any], ga: str, released: list[str]) -> dict[str, Any]:
    """Return the advisory with an entry for `ga`, taken from a sibling package if it names only that one.

    Advisories often name the parent POM or another module of the same build: CVE-2019-12415 lists `poi`, but
    the flaw is in `poi-ooxml`. Modules of one build share their version numbers, so the range is used when
    the group is the same (or nested) and `ga` itself was released in a fixed version. Whether `ga` holds the
    patched code at all is decided later: without the patched methods in its JARs no signature is built.
    """
    group = ga.split(":", 1)[0]
    entries = [a for a in advisory.get("affected") or [] if (a.get("package") or {}).get("ecosystem") == "Maven"]
    if any(a["package"].get("name") == ga for a in entries):
        return advisory
    borrowed = []
    for aff in entries:
        other = str(aff["package"].get("name") or "").split(":", 1)[0]
        short, long = sorted((group, other), key=len)
        nested = short.count(".") >= 2 and long.startswith(f"{short}.")
        if (group == other or nested) and any(_published_name(f, released) in released for f in _extract_fixed_versions(aff)):
            borrowed.append({**aff, "package": {**aff["package"], "name": ga}, "borrowed_from": aff["package"]["name"]})
    return {**advisory, "affected": [*(advisory.get("affected") or []), *borrowed]} if borrowed else advisory


def _extract_fixed_versions(aff_entry: dict[str, Any]) -> list[str]:
    fixed: list[str] = []
    for rng in aff_entry.get("ranges") or []:
        for ev in rng.get("events") or []:
            if "fixed" in ev and ev["fixed"]:
                fixed.append(str(ev["fixed"]))
    return list(dict.fromkeys(fixed))


_VARIANT_RE = re.compile(r"[.\-_+](jre\d*|jdk\d+|java\d+|android|jakarta|hadoop\d+)(?=$|[.\-_])", re.I)
_RELEASE_SUFFIX_RE = re.compile(r"[.\-](?:Final|RELEASE|GA)$", re.I)
_PATCH_SHA_RE = re.compile(r"^From ([0-9a-f]{40}) ", re.M)
_VENDOR_SUFFIX_RE = re.compile(r"[.\-](?:redhat|jbossorg|fuse|sonatype|cloudera|ccs)(?:$|[.\-].*)", re.I)


def _published_name(version: str, released: list[str]) -> str:
    """Return the name Maven uses for `version`: advisories write `4.1.44` for the release `4.1.44.Final`."""
    if version in released:
        return version
    release = _RELEASE_SUFFIX_RE.sub("", version)
    return next((v for v in released if _RELEASE_SUFFIX_RE.sub("", v) == release), version)


def _split_build_variant(v: str) -> tuple[str, str]:
    """Split a version into its release and build variant: `12.8.2.jre11` -> (`12.8.2`, `jre11`)."""
    m = _VARIANT_RE.search(v)
    return (v[: m.start()] + v[m.end():], m[1].lower()) if m else (v, "")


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


def _affects_between(entry: dict[str, Any], after: str, before: str) -> bool:
    """Whether an affected range of `entry` reaches between two releases. "" leaves that side open."""
    lo, hi = _ver_sort_key(after), _ver_sort_key(before)
    for rng in entry.get("ranges") or []:
        start: str | None = None
        for ev in [*(rng.get("events") or []), {"end": ""}]:
            if "introduced" in ev:
                start = str(ev["introduced"])
                continue
            end = str(ev.get("fixed") or ev.get("last_affected") or "")
            if (
                start is not None
                and (not before or start == "0" or _ver_sort_key(start) < hi)
                and (not after or not end or _ver_sort_key(end) > lo)
            ):
                return True
            start = None
    return False


def reopened_after_fix(advisory: dict[str, Any], ga: str, versions: list[str] | None) -> str:
    """Return the first of `versions` that is affected although its branch was fixed earlier, else "".

    XStream fixed CVE-2013-7285 in 1.4.7, was vulnerable again in 1.4.10 and fixed that in 1.4.11, so finding
    the first fix in 1.4.10 proves nothing. Without a known version, any such release of `ga` counts.
    """
    entry = _merged_affected_entry(advisory, ga)
    if not entry:
        return ""
    fixes = _extract_fixed_versions(entry)
    known = [_VENDOR_SUFFIX_RE.sub("", v) for v in versions or [] if v]
    for rng in entry["ranges"]:
        start = ""
        for ev in rng.get("events") or []:
            if ev.get("introduced"):
                start = str(ev["introduced"])
                continue
            if not start or not any(
                f == start or (_version_branch(f) == _version_branch(start) and _release_numbers(f) < _release_numbers(start))
                for f in fixes
            ):
                continue
            again = {"affected": [{"package": {"ecosystem": "Maven", "name": ga}, "ranges": [{"events": [{"introduced": start}, ev]}]}]}
            for v in known or [start]:
                if advisory_affects_version(again, ga, v):
                    return v
    return ""


def _release_numbers(v: str) -> tuple[int, ...]:
    """Leading numbers of a version, so that `2.15.0-rc1` never counts as newer than `2.15.0`."""
    return tuple(int(n) for n in re.match(r"[\d.]*", v)[0].split(".") if n)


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
            raw = resp.read(MAX_TEXT_BYTES)
            length = resp.headers.get("Content-Length") or ""
        if length.isdigit() and len(raw) < min(int(length), MAX_TEXT_BYTES):
            return None  # connection closed early: never cache part of a patch or source file
        data = raw.decode("utf-8", "replace")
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


def _is_complete_jar(path: Path) -> bool:
    """A cut-off JAR has lost its central directory, which is stored at the end of the file."""
    try:
        with zipfile.ZipFile(path) as zf:
            return bool(zf.namelist())
    except (OSError, zipfile.BadZipFile):
        return False


def _download_maven_jar(ga: str, version: str, cache_dir: Path, *, online: bool = True, timeout: int = 30) -> Path | None:
    g, a = ga.split(":", 1)
    dest = cache_dir / "jars" / f"{g}__{a}__{version}.jar"
    if dest.is_file() and _is_complete_jar(dest):
        return dest
    if not online:
        return None
    url = f"{MAVEN_CENTRAL}{g.replace('.', '/')}/{a}/{version}/{a}-{version}.jar"
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(f".jar.tmp.{threading.get_ident()}")
    for _ in range(3):  # a dropped connection is retried; a missing or oversized JAR is not
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                cl = resp.headers.get("Content-Length") or ""
                if cl.isdigit() and int(cl) > MAX_REF_JAR_BYTES:
                    return None
                total = 0
                with tmp.open("wb") as out:
                    while chunk := resp.read(256 * 1024):
                        total += len(chunk)
                        if total > MAX_REF_JAR_BYTES:
                            return None
                        out.write(chunk)
            if (not cl.isdigit() or total == int(cl)) and _is_complete_jar(tmp):
                tmp.replace(dest)
                return dest
        except urllib.error.HTTPError as err:
            if err.code < 500 and err.code != 429:
                return None
        except Exception:
            pass
        finally:
            tmp.unlink(missing_ok=True)
    return None


def installed_reference_classes(
    form: MethodSignatureForm, versions: list[str] | None, cache_dir: Path, *, online: bool = True
) -> dict[str, list[str]]:
    """Read which fix classes the official releases of the installed `versions` contain.

    For many candidate versions, the oldest and newest of each branch are enough: `absence_is_evidence`
    accepts a version between two releases that both contain the classes. A vendor rebuild is looked up
    under its upstream version. Releases that cannot be downloaded are left out, so they prove nothing.
    """
    names = set(form.fix_classes) or {m["class"].rsplit("/", 1)[-1] for m in form.touched_methods}
    by_branch: dict[str, list[str]] = collections.defaultdict(list)
    for v in sorted({v for v in versions or [] if v}, key=_ver_sort_key):
        by_branch[_version_branch(v)].append(v)
    found: dict[str, list[str]] = {}
    for vs in by_branch.values():
        for v in dict.fromkeys((vs[0], vs[-1])):
            if v in form.vuln_ref_classes:
                continue
            for name in dict.fromkeys((v, _VENDOR_SUFFIX_RE.sub("", v))):
                jar = _download_maven_jar(form.ga, name, cache_dir, online=online)
                if jar is not None:
                    got = extract_classes_by_simple_name(jar, names, inspect_nested=False, keep_graph=False)
                    found[v] = sorted(sn for sn, cis in got.items() if cis)
                    break
    return found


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
    whenever available in Maven Central metadata. A later fix on the same branch is not paired: the
    signature is built from the first fix's commit. `reopened_after_fix` covers the releases in between.
    """
    aff_entry = _merged_affected_entry(advisory, ga)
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

    # The same release in another build variant is not a vulnerable reference, even when the advisory's
    # range covers it: `12.8.2.jre8` sorts before the fix `12.8.2.jre11` but contains the same patch.
    fixed_list = list(dict.fromkeys(_published_name(f, all_meta) for f in fixed_list))
    fixed_releases = {_split_build_variant(f)[0] for f in fixed_list}

    def last_affected(ordered: list[str], variant: str, *, strict: bool = False) -> str:
        """Newest affected release in `ordered`, in the same build variant when a comparable one exists."""
        usable = [
            v for v in reversed(ordered)
            if _split_build_variant(v)[0] not in fixed_releases and (not aff_set or v in aff_set)
        ]
        same = next((v for v in usable if _split_build_variant(v)[1] == variant), "")
        if strict or not usable:
            return same
        # a plain release from a much older branch is no better than a nearby variant build
        near = same and (variant or _version_branch(same) == _version_branch(usable[0]))
        return same if near else usable[0]

    def before(fv: str, ordered: list[str]) -> list[str]:
        return ordered[: ordered.index(fv)] if fv in ordered else []

    pairs: list[tuple[str, str, str]] = []
    seen_branches: set[str] = set()
    for fv in fixed_list:
        br = _version_branch(fv)
        if br in seen_branches:
            continue
        seen_branches.add(br)
        release, variant = _split_build_variant(fv)
        # 1. Prefer immediately preceding affected version on the SAME release branch
        chosen_v = last_affected(before(fv, by_branch.get(br, [])), variant)
        # 2. Fallback: immediately preceding affected version in global Maven release order
        if not chosen_v:
            chosen_v = last_affected(before(fv, all_meta), variant)
        # 3. Fallback: highest affected version < fv
        if not chosen_v and aff_versions:
            ordered = sorted(aff_versions, key=_ver_sort_key)
            older = [v for v in ordered if _ver_sort_key(v) < _ver_sort_key(fv)]
            chosen_v = last_affected(older or ordered, variant)
        if chosen_v:
            pairs.append((br, chosen_v, fv))
        # The fixed release may exist in further variants (`32.0.0-android`, `32.0.0-jre`); each adds its own pair.
        for sibling in by_branch.get(br, []):
            if sibling == fv or _split_build_variant(sibling)[0] != release or advisory_affects_version(advisory, ga, sibling):
                continue
            own = _split_build_variant(sibling)[1]
            if chosen := (
                last_affected(before(sibling, by_branch[br]), own, strict=True)
                or last_affected(before(sibling, all_meta), own, strict=True)
            ):
                pairs.append((br, chosen, sibling))

    inst_br = _version_branch(installed_version) if installed_version else ""
    pairs.sort(key=lambda t: (bool(inst_br) and t[0] != inst_br, _ver_sort_key(t[2])))
    kept = list(dict.fromkeys(br for br, _, _ in pairs))[:max_branches]
    return [t for t in pairs if t[0] in kept]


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
        # Include installed_version only if OSV explicitly lists it as affected
        aff_entry = _merged_affected_entry(advisory, ga) or {}
        if installed_version in (aff_entry.get("versions") or []) and installed_version not in vuln_vs:
            vuln_vs.insert(0, installed_version)
    return vuln_vs, fixed_vs


def evaluate_with_installed_proof(
    provider: BytecodeMethodEvidenceProvider,
    jar_path: Path,
    form: MethodSignatureForm,
    *,
    cache_dir: Path,
    online: bool,
    installed_versions: list[str] | None,
    **kwargs: Any,
) -> VexEvidence:
    """Evaluate `form`; if only the proof for missing classes is lacking, read the installed release and retry."""
    ev = provider.evaluate_form(jar_path, form, installed_versions=installed_versions, **kwargs)
    if ev.rule == "R4_ABSENT_UNPROVEN_ABSTAIN" and installed_versions:
        proof = installed_reference_classes(form, installed_versions, cache_dir, online=online)
        if proof:
            ev = provider.evaluate_form(
                jar_path, form, installed_versions=installed_versions, installed_ref_classes=proof, **kwargs
            )
    return ev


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
            try:
                conn.execute("PRAGMA journal_mode=WAL")
            except sqlite3.OperationalError:
                pass  # another process is switching the new file to WAL right now; the timeout does not cover this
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

    def _load_cached(self, ga: str, cve: str, *, installed_version: str = "") -> ResolutionResult | None:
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
            if self.online:  # offline there is nothing to rebuild from, so older rows stay usable
                if meta.get("resolver_version") != RESOLVER_VERSION:
                    return None
                branches = meta.get("source_branches") or []
                if (
                    installed_version
                    and len(branches) >= MAX_BRANCH_PAIRS
                    and _version_branch(installed_version) not in branches
                    and installed_version not in (meta.get("resolved_for") or [])
                ):
                    return None  # the branch cap may have dropped this JAR's own branch
            form = MethodSignatureForm.from_dict(json.loads(form_json)) if form_json else None
            if form and form.unread_fix_commits and self.online:
                return None  # try again to read them
            if form and meta.get("resolver_version", 0) < 7:  # built from the first commit alone
                adv = self.catalog.get_advisory(cve) or {}
                form.unread_fix_commits = [c["url"] for c in extract_commit_refs(adv)
                                           if not _is_release_diff(c) and c["url"] not in meta.get("commit_urls", [])]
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

    def _save_cached(self, res: ResolutionResult, *, installed_version: str = "") -> None:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        try:
            meta = {
                "resolver_version": RESOLVER_VERSION,
                "resolved_for": [installed_version] if installed_version else [],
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

    def _advisory(self, cve: str, ga: str) -> dict[str, Any] | None:
        adv = self.catalog.get_advisory(cve)
        if not adv or _merged_affected_entry(adv, ga):
            return adv
        return advisory_for_library(adv, ga, _fetch_maven_versions(ga, self.cache_dir, online=self.online))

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
            cached = self._load_cached(ga, cve, installed_version=installed_version)
            if cached is not None:
                return cached

        adv = self._advisory(cve, ga)
        if not adv:
            res = ResolutionResult(ga=ga, cve=cve, status="no_advisory", detail=f"advisory {cve} not found in OSV")
            if self.online:
                self._save_cached(res, installed_version=installed_version)
            return res

        osv_id = adv.get("id", cve)
        aliases = adv.get("aliases") or []
        canon_cve = cve if cve.startswith("CVE-") else next((a for a in aliases if a.startswith("CVE-")), osv_id)

        commits = extract_commit_refs(adv)
        if commits and not self.online:
            return ResolutionResult(
                ga=ga, cve=canon_cve, osv_id=osv_id, status="offline_miss",
                commit_urls=[c["url"] for c in commits], commit_channel=commits[0].get("channel", "osv_direct"),
                detail="offline mode; patch/JARs not cached",
            )

        # A fix is often split over several commits, so all commits that one source names are read together. The
        # advisory's own commits come first; the next source is read only if they give no signature, e.g. because
        # they change only tests. Comparing whole releases brings in unrelated methods, so that comes last.
        failed = ResolutionResult(
            ga=ga, cve=canon_cve, osv_id=osv_id, status="no_fix_commit",
            detail="no commit/PR reference in OSV, GHSA, NVD, Project KB or Debian",
        )
        refs: tuple[list[str], list[tuple[str, Path]], list[str], list[Path], list[str]] | None = None
        tried: set[str] = set()
        used_urls: list[str] = []
        unread: list[str] = []
        sources = itertools.chain([commits], _extra_commit_refs(osv_id, canon_cve, aliases, self.cache_dir, online=True))

        def candidates() -> Iterator[list[dict[str, str]]]:
            release_diffs: list[dict[str, str]] = []
            for found in sources if self.online else [commits]:
                release_diffs += filter(_is_release_diff, found)
                yield list(itertools.filterfalse(_is_release_diff, found))
            if failed.status in ("no_fix_commit", "non_method_patch"):
                yield from ([cref] for cref in release_diffs[:3])

        for group in candidates():
            group = [c for c in group if c["patch_url"] not in tried]
            if not group:
                continue
            tried.update(c["patch_url"] for c in group)
            with ThreadPoolExecutor(4) as pool:
                per_commit = list(pool.map(self._touched_methods, group[:MAX_FIX_COMMITS]))
            read = [(c, touched) for c, touched in zip(group, per_commit) if touched is not None]
            unread += [c["url"] for c, touched in zip(group, per_commit) if touched is None]
            unread += [c["url"] for c in group[MAX_FIX_COMMITS:]]
            used_urls.extend(c["url"] for c, _ in read)
            merged: dict[tuple[str, str], dict[str, str]] = {}
            for m in itertools.chain.from_iterable(touched for _, touched in read):
                merged.setdefault((m["class"], m["method"]), m)
            touched_list = list(merged.values())
            if not touched_list:
                if failed.status in ("no_fix_commit", "non_method_patch"):
                    failed = ResolutionResult(
                        ga=ga, cve=canon_cve, osv_id=osv_id, status="non_method_patch",
                        commit_urls=used_urls or [group[0]["url"]],
                        commit_channel=group[0]["channel"],
                        detail="fix patch touched no semantically modified Java method/initializer bodies",
                    )
                continue

            if refs is None:
                pairs = select_branch_boundary_pairs(adv, ga, self.cache_dir, online=True, installed_version=installed_version)
                vuln_vs = list(dict.fromkeys(v for _, v, _ in pairs))
                fixed_vs = list(dict.fromkeys(f for _, _, f in pairs))
                refs = (
                    list(dict.fromkeys(br for br, _, _ in pairs)),
                    [(v, p) for v in vuln_vs if (p := _download_maven_jar(ga, v, self.cache_dir, online=True)) is not None],
                    vuln_vs,
                    [p for v in fixed_vs if (p := _download_maven_jar(ga, v, self.cache_dir, online=True)) is not None],
                    fixed_vs,
                )
            branch_tags, vuln_refs, vuln_vs, fixed_jars, fixed_vs = refs
            res = ResolutionResult(
                ga=ga, cve=canon_cve, osv_id=osv_id,
                commit_urls=list(used_urls), commit_channel=group[0]["channel"], source_branches=branch_tags,
                vuln_versions=vuln_vs, fixed_versions=fixed_vs,
                touched_methods_count=len(touched_list),
            )
            if not vuln_vs or not fixed_vs:
                res.status = "no_version_pair"
                res.detail = "could not determine branch-consistent (vuln, fixed) version boundaries from OSV/Maven"
                failed = res
                break  # other commits would not change this
            if not vuln_refs or not fixed_jars:
                res.status = "jar_download_failed"
                res.detail = "could not download reference Maven Central JAR pair (missing/non-JAR/oversized)"
                failed = res
                break

            form = build_signature_form(
                cve=canon_cve,
                osv_id=osv_id,
                ga=ga,
                touched_methods=touched_list,
                vuln_jars=[p for _, p in vuln_refs],
                fixed_jars=fixed_jars,
                vuln_versions=[v for v, _ in vuln_refs],
                branch_tags=branch_tags,
                source="ondemand",
            )
            if form.forms or form.norm_forms:
                form.unread_fix_commits = unread
                if len(read) > 1:
                    form.fix_commit_methods = [
                        [f"{m['class'].rsplit('/', 1)[-1]}#{m['method']}" for m in touched] for _, touched in read if touched
                    ]
                res.status, res.form = "resolved", form
                res.detail = (f"synthesized {len(form.norm_forms)} method signatures from {len(read)} commit(s) "
                              f"across {len(branch_tags)} branch(es)")
                if unread:
                    res.detail += f"; {len(unread)} more commit(s) could not be read, so no JAR is cleared"
                if borrowed := sorted({a["borrowed_from"] for a in adv["affected"] if a.get("borrowed_from")}):
                    res.detail += f"; the advisory names only {', '.join(borrowed)}, whose version range is used"
                self._save_cached(res, installed_version=installed_version)
                return res
            if failed.status != "no_discriminative_signature":
                res.status = "no_discriminative_signature"
                res.detail = "touched methods had identical bytecode across downloaded boundary JARs"
                failed = res
        self._save_cached(failed, installed_version=installed_version)
        return failed

    def _touched_methods(self, cref: dict[str, str]) -> list[dict[str, str]] | None:
        """Java methods that a fix commit or pull request changes; None if its patch cannot be read."""
        def cached(url: str, folder: str, suffix: str, timeout: int) -> str | None:
            name = hashlib.sha256(url.encode()).hexdigest()[:16] + suffix
            return _fetch_text(url, self.cache_dir / folder / name, online=True, timeout=timeout)

        patch_text = cached(cref["patch_url"], "patches", ".patch", 20)
        if (not patch_text or "diff --git " not in patch_text) and cref.get("fallback_patch_url"):
            patch_text = cached(cref["fallback_patch_url"], "patches", ".patch", 20)
        if not patch_text:
            return None
        before, after = "", ""
        if cref["kind"] in ("github_commit", "apache_gitbox"):
            before, after = f"{cref['sha']}~1", cref["sha"]
        elif cref["kind"] in ("github_pr", "github_compare") and (shas := _PATCH_SHA_RE.findall(patch_text)):
            # A `.patch` lists the commits one by one, so its line numbers do not fit the final files; the `.diff` does.
            combined = cached(cref["patch_url"].removesuffix(".patch") + ".diff", "patches", ".patch", 20)
            if combined and "diff --git " in combined:
                before, after, patch_text = f"{shas[0]}~1", shas[-1], combined
        file_hunks = parse_unified_patch_java_hunks(patch_text)
        post_sources: dict[str, str] = {}
        pre_sources: dict[str, str] = {}
        if after and len(file_hunks) <= MAX_PATCH_FILES:
            wanted = [(sha, fpath, sources) for fpath in file_hunks for sha, sources in ((after, post_sources), (before, pre_sources))]
            base = f"https://raw.githubusercontent.com/{cref['owner']}/{cref['repo']}"
            with ThreadPoolExecutor(4) as pool:
                texts = pool.map(lambda w: cached(f"{base}/{w[0]}/{w[1]}", "src", ".java", 15), wanted)
                for (_, fpath, sources), txt in zip(wanted, texts):
                    if txt:
                        sources[fpath] = txt
        return extract_methods_from_patch_and_sources(patch_text, post_sources, pre_sources)

    def advisories_to_check(
        self, ga: str, matched: list[str], bounds: tuple[str, str] | None = None
    ) -> tuple[list[tuple[str, dict[str, Any], str]], list[str]]:
        """Find the vulnerabilities that `ga` may have, most likely first, when its version may only be a guess.

        `matched` are the versions it looks like. With `bounds` they are a guess, since the real version need not be a
        reference; it is then probably a release strictly between those two ("" leaves that side open).
        Returns `(CVE, advisory, found_by)` once per CVE, and the known releases the library probably is. `found_by`:
          version    - the advisory covers a version in `matched`;
          neighbours - it covers only another release between `bounds`;
          library    - neither. Still possible: the most similar reference is not always the closest release.
        """
        order = ("version", "neighbours", "library")
        advisories = [a for a in self.catalog.get_advisories_for_ga(ga) if not a.get("withdrawn")]
        entries = [_merged_affected_entry(a, ga) or {} for a in advisories]
        likely, published = set(matched), []
        if bounds is not None:
            after, before = bounds
            published = _fetch_maven_versions(ga, self.cache_dir, online=self.online)
            for v in {*published, *(v for entry in entries for v in entry.get("versions") or [])}:
                key = _ver_sort_key(v)
                if (not after or key > _ver_sort_key(after)) and (not before or key < _ver_sort_key(before)):
                    likely.add(v)
        found: dict[str, tuple[str, dict[str, Any], str]] = {}
        for adv, entry in zip(advisories, entries):
            cve = next((a for a in adv.get("aliases") or [] if a.startswith("CVE-")), adv.get("id", ""))
            if any(advisory_affects_version(adv, ga, v) for v in matched):
                found_by = "version"
            elif bounds is None:
                continue
            elif any(advisory_affects_version(adv, ga, v) for v in likely) or (
                not published and not entry.get("versions") and _affects_between(entry, *bounds)  # no releases to test
            ):
                found_by = "neighbours"
            else:
                found_by = "library"
            if cve and (cve not in found or order.index(found_by) < order.index(found[cve][2])):
                found[cve] = (cve, adv, found_by)
        return sorted(found.values(), key=lambda row: order.index(row[2])), sorted(likely, key=_ver_sort_key)

    def verify_finding(
        self,
        jar_path: Path,
        ga: str,
        cve: str,
        *,
        installed_version: str = "",
        declared_affected: bool = True,
        allow_class_absence_clear: bool = False,
        version_confirmed: bool = False,
        jar_obfuscated: bool | None = None,
        inspect_nested: bool = True,
        candidate_versions: list[str] | None = None,
        likely_versions: list[str] | None = None,
        found_by: str = "version",
    ) -> tuple[VexEvidence, ResolutionResult]:
        """Verify a single scanner finding (ga, cve) against `jar_path` using on-demand bytecode proof.

        `candidate_versions` lists every version the component may be when its identity is a tie. `likely_versions` and
        `found_by` come from `advisories_to_check` when the version is a guess. Code that only resembles the fix then
        clears nothing unless a matched version is affected, and far from the guess only identical code is a finding.
        A missing class clears the JAR only with `allow_class_absence_clear` and `version_confirmed`.
        """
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
        ev = evaluate_with_installed_proof(
            BytecodeMethodEvidenceProvider({ga: [res.form]}),
            jar_path,
            res.form,
            cache_dir=self.cache_dir,
            online=self.online,
            declared_affected=declared_affected,
            allow_class_absence_clear=allow_class_absence_clear,
            version_confirmed=version_confirmed,
            jar_obfuscated=jar_obfuscated,
            inspect_nested=inspect_nested,
            installed_versions=candidate_versions or ([installed_version] if installed_version else []),
        )
        ev.provider = f"ondemand:{res.form.source}"
        weak = ev.evidence_tier != "EXACT_HASH"
        if weak and (
            (found_by != "version" and ev.state in CLEARED_STATES) or (found_by == "library" and ev.state == "affected")
        ):
            ev.state, ev.justification, ev.confidence, ev.evidence_tier = "in_triage", "", 0.0, "ABSTAIN"
            ev.detail = f"only similar code, and the likely version does not support it ({ev.detail})"
            ev.rule = verdict_rule(ev.detail)
        if ev.state in ("not_affected", "resolved_with_pedigree"):
            versions = likely_versions or candidate_versions or ([installed_version] if installed_version else [])
            if found_by == "library":
                versions = []  # none of these can be the real one, so any reopened release counts
            again = reopened_after_fix(self._advisory(cve, ga) or {}, ga, versions)
            if again:
                ev.state, ev.justification, ev.confidence, ev.evidence_tier = "in_triage", "", 0.0, "ABSTAIN"
                ev.detail = f"earlier fix found, but the advisory lists {again} as affected again after it ({ev.detail})"
                ev.rule = verdict_rule(ev.detail)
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
