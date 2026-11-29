#!/usr/bin/env python3
"""Experiment 3: decide CVE status from matched vulnerable code instead of artifact coordinates.

Three strategies are compared on the same queries:
  coordinates   (current practice) the CVE is reported if a recovered (groupId, artifactId, version) is listed as
                affected by OSV; with origin5 matching on the S3 database
  class         fix-commit classes present in their vulnerable form (fingerprint seen only in affected releases)
                vs in their fixed form (seen only in unaffected releases); raw Unshade hashes and jNorm hashes
  method        the same per method touched by the fix commit (bytecode body fingerprint, relocation-robust);
                a method ADDED by the fix that is missing from a present class counts as (weak) vulnerable evidence

Evidence strategies answer with three states: vulnerable / not vulnerable (fixed form, or vulnerable code absent) /
unknown (the code is there by name but matches neither form, e.g. recompiled or modified).

Usage
  python3 -I pilot/vulnevidence.py methods    # fix-touched methods from the fix commits -> results/fix_methods.json
  python3 -I pilot/vulnevidence.py analyze    # results/vulnevidence.md, results/vulnevidence.csv
"""
from __future__ import annotations

import collections
import csv
import hashlib
import json
import re
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pilot  # noqa: E402

WORK = pilot.WORK
FIX = json.loads((pilot.RESULTS / "fix_classes.json").read_text())


def log(*a):
    print("[exp3]", *a, flush=True)


# ----------------------------------------------------------------------------- fix commit -> touched methods

def blank_java(src: str) -> str:
    """Comments, string and char literals replaced by spaces (newlines kept), so braces can be counted."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i)); i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j])); i = j
        elif src.startswith('"""', i):
            j = src.find('"""', i + 3)
            j = n if j < 0 else j + 3
            out.append(re.sub(r"[^\n]", " ", src[i:j])); i = j
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            j = min(n, j + 1)
            out.append(" " * (j - i)); i = j
        else:
            out.append(c); i += 1
    return "".join(out)


CLASS_RE = re.compile(r"\b(?:class|interface|enum|record)\s+([A-Za-z_]\w*)")
METHOD_RE = re.compile(r"([A-Za-z_]\w*)\s*\([^()]*(?:\([^()]*\)[^()]*)*\)\s*(?:throws\s[\w.,\s<>]+)?\s*$")
NOT_METHODS = {"if", "for", "while", "switch", "catch", "synchronized", "return", "new", "try", "do", "else"}


def java_methods(src: str) -> list[tuple[str, str, int, int]]:
    """(owner class chain like Outer$Inner, method name, first line, last line) for methods/constructors of named
    classes. Methods of anonymous classes and lambdas belong to the enclosing named method."""
    s = blank_java(src)
    out, stack, last = [], [], 0          # stack entries: (kind, name, start_offset)
    line_at = lambda off: s.count("\n", 0, off) + 1
    for i, ch in enumerate(s):
        if ch in ";{}":
            header = s[last:i].strip()
            if ch == "{":
                parent_kind = stack[-1][0] if stack else "file"
                m = CLASS_RE.search(header)
                anonymous = re.search(r"\bnew\s", header) is not None      # anonymous class body / array init
                if m and not anonymous:
                    stack.append(("class", m.group(1), i))
                else:
                    mm = METHOD_RE.search(header)
                    if parent_kind == "class" and mm and mm.group(1) not in NOT_METHODS and not anonymous:
                        stack.append(("method", mm.group(1), i))
                    else:
                        stack.append(("block", "", i))
            elif ch == "}" and stack:
                kind, name, start = stack.pop()
                if kind == "method":
                    owner = "$".join(n for k, n, _ in stack if k == "class")
                    if all(k == "class" for k, _, _ in stack):  # only methods of named classes
                        out.append((owner, name, line_at(start), line_at(i)))
            last = i + 1
    return out


def changed_lines(repo: Path, sha: str, path: str) -> tuple[set[int], set[int]]:
    """Lines removed from the parent version / added in the fixed version of a file."""
    diff = subprocess.run(["git", "-C", str(repo), "diff", "-U0", f"{sha}^", sha, "--", path],
                          capture_output=True, text=True, check=True).stdout
    old, new = set(), set()
    for m in re.finditer(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", diff, re.M):
        a, la, b, lb = int(m.group(1)), int(m.group(2) or 1), int(m.group(3)), int(m.group(4) or 1)
        old |= set(range(a, a + la))
        new |= set(range(b, b + lb))
        if la == 0:
            old.add(a)          # pure insertion after line a: the enclosing method of line a is touched
    return old, new


def class_name(path: str) -> str:
    for root in ("src/main/java/", "src/java/"):
        if root in path:
            return path.split(root, 1)[1].removesuffix(".java")
    return path.removesuffix(".java")


def cmd_methods() -> None:
    result = {}
    for key, info in FIX.items():
        touched = {}
        for c in info["commits"]:
            repo = WORK / "repos" / re.sub(r"[^A-Za-z0-9]+", "_", c["repository"].removeprefix("https://").removesuffix(".git"))
            sha = c["sha"]
            for f in sorted({x["file"] for x in info["changed_sources"] if x["commit"] == sha}):
                show = lambda rev: subprocess.run(["git", "-C", str(repo), "show", f"{rev}:{f}"], capture_output=True, text=True).stdout
                old_src, new_src = show(f"{sha}^"), show(sha)
                old_l, new_l = changed_lines(repo, sha, f)
                base = class_name(f)
                old_m = {(o, n): (a, b) for o, n, a, b in java_methods(old_src)}
                new_m = {(o, n): (a, b) for o, n, a, b in java_methods(new_src)}
                for side, methods, lines in (("old", old_m, old_l), ("new", new_m, new_l)):
                    for (owner, name), (a, b) in methods.items():
                        if any(a <= x <= b for x in lines):
                            cls = base.rsplit("/", 1)[0] + "/" + owner if "/" in base else owner
                            k = f"{cls}#{name}"
                            kind = ("added" if (owner, name) not in old_m else "removed" if (owner, name) not in new_m
                                    else "changed")
                            touched.setdefault(k, {"class": cls, "method": name, "kind": kind, "commits": []})
                            if sha[:10] not in touched[k]["commits"]:
                                touched[k]["commits"].append(sha[:10])
        result[key] = {"cve": info["cve"], "methods": sorted(touched.values(), key=lambda m: (m["class"], m["method"]))}
        log(key, info["cve"], len(touched), "touched methods:",
            ", ".join(f"{m['class'].rsplit('/', 1)[-1]}.{m['method']} ({m['kind']})" for m in result[key]["methods"])[:400])
    (pilot.RESULTS / "fix_methods.json").write_text(json.dumps(result, indent=1) + "\n")


# ----------------------------------------------------------------------------- bytecode method fingerprints

OPLEN = [0] * 256
for _op in (0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3a, 0xa9, 0xbc):
    OPLEN[_op] = 1
for _op in [0x11, 0x13, 0x14, 0x84, 0xbb, 0xbd, 0xc0, 0xc1, 0xc6, 0xc7] + list(range(0x99, 0xa9)) + list(range(0xb2, 0xb9)):
    OPLEN[_op] = 2
OPLEN[0xb9] = OPLEN[0xba] = OPLEN[0xc8] = OPLEN[0xc9] = 4
OPLEN[0xc5] = 3
CP_U2 = {0x13, 0x14, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbd, 0xc0, 0xc1, 0xc5}
UNQ = re.compile(r"L(?:[\w$]+/)+([\w$]+);")


def unq_desc(d: str) -> str:
    return UNQ.sub(r"L\1;", d)


def unq_name(n: str) -> str:
    return unq_desc(n) if n.startswith("[") else n.rsplit("/", 1)[-1]


def parse_methods(data: bytes) -> dict[tuple[str, str], str]:
    """(method name, unqualified descriptor) -> fingerprint of the method body. Constant-pool operands are replaced by
    their symbolic value with packages removed (survives relocation, not recompilation); debug attributes ignored."""
    u1 = lambda p: data[p]
    u2 = lambda p: struct.unpack_from(">H", data, p)[0]
    u4 = lambda p: struct.unpack_from(">I", data, p)[0]
    n = u2(8)
    cp, p, i = [None] * n, 10, 1
    while i < n:
        t = u1(p)
        if t == 1:
            ln = u2(p + 1); cp[i] = ("utf", data[p + 3:p + 3 + ln].decode("utf-8", "replace")); p += 3 + ln
        elif t in (3, 4):
            cp[i] = ("num", data[p + 1:p + 5].hex()); p += 5
        elif t in (5, 6):
            cp[i] = ("num", data[p + 1:p + 9].hex()); p += 9; i += 1
        elif t in (7, 8, 16, 19, 20):
            cp[i] = (t, u2(p + 1)); p += 3
        elif t in (9, 10, 11, 12, 17, 18):
            cp[i] = (t, u2(p + 1), u2(p + 3)); p += 5
        elif t == 15:
            cp[i] = (t, u1(p + 1), u2(p + 2)); p += 4
        else:
            raise ValueError(f"constant pool tag {t}")
        i += 1

    def sym(k: int) -> str:
        e = cp[k]
        if e is None:
            return "?"
        if e[0] == "utf":
            return e[1]
        if e[0] == "num":
            return e[1]
        t = e[0]
        if t == 7:
            return "C:" + unq_name(sym(e[1]))
        if t == 8:
            return "S:" + sym(e[1])
        if t in (16,):
            return "MT:" + unq_desc(sym(e[1]))
        if t in (19, 20):
            return sym(e[1])
        if t == 12:
            return sym(e[1]) + ":" + unq_desc(sym(e[2]))
        if t in (9, 10, 11):
            return sym(e[1])[2:] + "." + sym(e[2])
        if t in (17, 18):
            return "INDY:" + sym(e[2])
        if t == 15:
            return f"MH{e[1]}:" + sym(e[2])
        return "?"

    p += 6                                     # access, this, super
    p += 2 + 2 * u2(p)                         # interfaces

    def skip_attrs(p):
        for _ in range(u2(p - 2)):
            p += 6 + u4(p + 2)
        return p
    nf = u2(p); p += 2
    for _ in range(nf):
        p += 8
        p = skip_attrs(p)
    nm = u2(p); p += 2
    out = {}
    for _ in range(nm):
        name, desc = sym(u2(p + 2)), unq_desc(sym(u2(p + 4)))
        na = u2(p + 6); p += 8
        for _ in range(na):
            an, al = sym(u2(p)), u4(p + 2)
            if an == "Code":
                cl = u4(p + 10)
                code = data[p + 14:p + 14 + cl]
                h = hashlib.sha256(desc.encode())
                pc = 0
                while pc < len(code):
                    op = code[pc]
                    if op == 0xaa or op == 0xab:   # tableswitch / lookupswitch
                        q = pc + 1 + (-(pc + 1) % 4)
                        if op == 0xaa:
                            lo, hi = struct.unpack_from(">ii", code, q + 4)
                            end = q + 12 + 4 * (hi - lo + 1)
                        else:
                            np_ = struct.unpack_from(">i", code, q + 4)[0]
                            end = q + 8 + 8 * np_
                        h.update(bytes([op]) + code[q:end]); pc = end
                    elif op == 0xc4:               # wide
                        ln = 6 if code[pc + 1] == 0x84 else 4
                        h.update(code[pc:pc + ln]); pc += ln
                    elif op == 0x12:               # ldc
                        h.update(bytes([op]) + sym(code[pc + 1]).encode() + b"\0"); pc += 2
                    elif op in CP_U2:
                        h.update(bytes([op]) + sym(struct.unpack_from(">H", code, pc + 1)[0]).encode() + b"\0")
                        extra = OPLEN[op] - 2
                        if op == 0xc5:
                            h.update(code[pc + 3:pc + 4])
                        pc += 3 + extra
                    else:
                        h.update(code[pc:pc + 1 + OPLEN[op]]); pc += 1 + OPLEN[op]
                q = p + 14 + cl
                for k in range(u2(q)):
                    s_, e_, hd, ct = struct.unpack_from(">HHHH", data, q + 2 + 8 * k)
                    h.update(f"X{s_},{e_},{hd},{sym(ct) if ct else 'any'}".encode())
                out[(name, desc)] = h.hexdigest()[:16]
            p += 6 + al
    return out


def jar_methods(jar: Path, simple_names: set[str]) -> dict[str, dict[tuple[str, str], str]]:
    """Fingerprints of the methods of the classes whose simple name (with $inner) is in simple_names."""
    out = {}
    with zipfile.ZipFile(jar) as z:
        for e in z.namelist():
            if e.endswith(".class"):
                sn = e[:-6].rsplit("/", 1)[-1]
                if sn in simple_names:
                    try:
                        out[sn] = parse_methods(z.read(e))
                    except Exception as ex:
                        log("parse failure", jar.name, e, ex)
    return out


SER_HOOKS = {"readObject", "writeObject", "readResolve", "writeReplace", "readObjectNoData"}


def class_interfaces(data: bytes) -> list[str]:
    u2 = lambda p: struct.unpack_from(">H", data, p)[0]
    n, cp, p, i = u2(8), {}, 10, 1
    while i < n:
        t = data[p]
        if t == 1:
            ln = u2(p + 1); cp[i] = data[p + 3:p + 3 + ln].decode("utf-8", "replace"); p += 3 + ln
        elif t in (3, 4):
            p += 5
        elif t in (5, 6):
            p += 9; i += 1
        elif t in (7, 8, 16, 19, 20):
            cp[i] = u2(p + 1); p += 3
        elif t in (9, 10, 11, 12, 17, 18):
            p += 5
        elif t == 15:
            p += 4
        else:
            raise ValueError(f"constant pool tag {t}")
        i += 1
    p += 6
    return [cp[cp[u2(p + 2 + 2 * j)]] for j in range(u2(p))]


def jar_serializable(jar: Path, simple_names: set[str]) -> set[str]:
    """Classes (by simple name) that directly implement java.io.Serializable."""
    out = set()
    with zipfile.ZipFile(jar) as z:
        for e in z.namelist():
            if e.endswith(".class") and e[:-6].rsplit("/", 1)[-1] in simple_names:
                try:
                    if "java/io/Serializable" in class_interfaces(z.read(e)):
                        out.add(e[:-6].rsplit("/", 1)[-1])
                except Exception:
                    pass
    return out


def jar_class_names(jar: Path) -> set[str]:
    with zipfile.ZipFile(jar) as z:
        return {e[:-6].rsplit("/", 1)[-1] for e in z.namelist() if e.endswith(".class")}


# ----------------------------------------------------------------------------- vulnerable / fixed forms

import scaling  # noqa: E402

LIBS = {l["key"]: l for l in pilot.CONFIG}


def touched(key: str) -> list[dict]:
    return json.loads((pilot.RESULTS / "fix_methods.json").read_text())[key]["methods"]


def fix_class_simple(key: str) -> set[str]:
    """Simple names (with $inner) of the fix-commit classes in the vulnerable release (fix_classes.json)."""
    return {c.rsplit("/", 1)[-1] for c in FIX[key]["fix_classes"]}


def releases(key: str) -> list[dict]:
    lib = LIBS[key]
    return [r for r in scaling.manifest() if (r["g"], r["a"]) == (lib["group"], lib["artifact"]) and r["tier"] in ("S1", "S2")]


DATE_VERSION = re.compile(r"^\d{8}")


class Forms:
    """Method and class fingerprints of the fix-relevant code, split into forms seen only in affected releases (V)
    and only in unaffected ones (F). `exclude` drops releases (unknown-version experiment)."""

    def __init__(self, key: str, affected: set, exclude: set[str] = frozenset()):
        lib = LIBS[key]
        self.key, self.tm = key, touched(key)
        self.owners = {m["class"].rsplit("/", 1)[-1] for m in self.tm}
        self.classes = fix_class_simple(key) | self.owners
        mv, mf = collections.defaultdict(set), collections.defaultdict(set)
        cv = {rep: collections.defaultdict(set) for rep in ("raw", "jnorm")}
        cf = {rep: collections.defaultdict(set) for rep in ("raw", "jnorm")}
        self.class_releases = collections.defaultdict(list)   # owner class -> [(method names, method fps)] per release
        seen_v, seen_f = collections.defaultdict(bool), collections.defaultdict(bool)
        for r in releases(key):
            # date-named releases (commons-collections 20031027.000000 ...) sort after the fixed release in Maven
            # order, so OSV labels them unaffected although they carry the vulnerable classes: unreliable labels
            if r["v"] in exclude or DATE_VERSION.match(r["v"]):
                continue
            aff = (lib["group"], lib["artifact"], r["v"]) in affected
            ms = jar_methods(scaling.JARS / r["jar"], self.owners)
            for cls, mm in ms.items():
                self.class_releases[cls].append(({n for n, _ in mm}, set(mm.values())))
            for t in self.tm:
                cls = t["class"].rsplit("/", 1)[-1]
                if cls not in ms:
                    continue
                k = (cls, t["method"])
                fps = {fp for (n, _), fp in ms[cls].items() if n == t["method"]}
                (mv if aff else mf)[k] |= fps
                if aff:
                    seen_v[k] = True
                else:
                    seen_f[k] = True
                if not fps:
                    (mv if aff else mf)[k].add("ABSENT")
            for rep in ("raw", "jnorm"):
                for c, u, q, h in scaling.ref_rows(r["jar"], rep) or []:
                    if u in self.classes:
                        (cv[rep] if aff else cf[rep])[u].add(h)
        self.mv, self.mf = {}, {}
        for k in set(mv) | set(mf):
            both = mv.get(k, set()) & mf.get(k, set())
            self.mv[k], self.mf[k] = mv.get(k, set()) - both, mf.get(k, set()) - both
        self.cv = {rep: {c: cv[rep][c] - cf[rep][c] for c in cv[rep]} for rep in cv}
        self.cf = {rep: {c: cf[rep][c] - cv[rep][c] for c in cf[rep]} for rep in cf}

    def method_evidence(self, jar: Path) -> tuple[str, str]:
        names = jar_class_names(jar)
        ms = jar_methods(jar, self.owners)
        ser = jar_serializable(jar, self.owners)
        sv = sf = wv = wf = 0
        present_owner = False
        for (cls, m) in set(self.mv) | set(self.mf):
            if cls not in names:
                continue
            present_owner = True
            fps = {fp for (n, _), fp in ms.get(cls, {}).items() if n == m} or {"ABSENT"}
            hit_v, hit_f = bool(fps & self.mv.get((cls, m), set())), bool(fps & self.mf.get((cls, m), set()))
            if "ABSENT" in fps:       # a method the fix added (missing = patch missing) or removed
                # a missing serialization hook matters exactly when the class can still be deserialized;
                # any other missing method only when the class is this library's and complete
                ok = (cls in ser) if m in SER_HOOKS else self.intact(cls, ms.get(cls, {}))
                if ok:
                    wv += hit_v; wf += hit_f
            else:
                sv += hit_v; sf += hit_f
        return decide(sv, sf, wv, wf, present_owner or bool(names & self.classes))

    def intact(self, cls: str, mm: dict) -> bool:
        """Absence of a method only counts as evidence if the class is this library's class (>= 50% of its method
        bodies are known from some release) and is complete (>= 90% of the methods of the best-matching release
        are present): ProGuard shrinking drops serialization hooks, and commons-collections4 has same-named classes."""
        names, fps = {n for n, _ in mm}, set(mm.values())
        if not fps:
            return False
        best = max(self.class_releases.get(cls, []), key=lambda x: len(x[1] & fps), default=None)
        if best is None:
            return False
        return len(best[1] & fps) >= 0.5 * len(fps) and len(names & best[0]) >= 0.9 * len(best[0])

    def class_evidence(self, rows, rep: str) -> tuple[str, str]:
        sv = sf = 0
        present = False
        for c, u, q, h in rows:
            if u in self.classes:
                present = True
                sv += h in self.cv[rep].get(u, ())
                sf += h in self.cf[rep].get(u, ())
        return decide(sv, sf, 0, 0, present)


def decide(sv, sf, wv, wf, present) -> tuple[str, str]:
    if sv or sf:
        return ("vulnerable" if sv > sf else "not vulnerable" if sf > sv else "unknown"), f"strong {sv}/{sf}"
    if wv or wf:
        return ("vulnerable" if wv > wf else "not vulnerable" if wf > wv else "unknown"), f"weak {wv}/{wf}"
    if present:
        return "unknown", "fix-relevant code present by name, neither form"
    return "not vulnerable", "fix-relevant code absent"


def combined(m: tuple[str, str], c: tuple[str, str]) -> tuple[str, str]:
    """Method evidence first; class-level jNorm evidence when the method level is undecided."""
    if m[0] != "unknown":
        return m
    return c if c[0] != "unknown" else m


# ----------------------------------------------------------------------------- evaluation

STRATEGIES = ("coord_raw", "coord_jnorm", "class_raw", "class_jnorm", "method", "combined")


def read_mapping(path: Path) -> tuple[dict, dict]:
    """ProGuard mapping: obfuscated class simple name -> original simple name, and the original method names kept."""
    cls, methods, cur = {}, collections.defaultdict(set), None
    for line in path.read_text().splitlines():
        m = re.match(r"^(\S+) -> (\S+):$", line)
        if m:
            cur = m.group(1).rsplit(".", 1)[-1]
            cls[m.group(2).rsplit(".", 1)[-1]] = cur
            continue
        m = re.match(r"^\s+(?:\d+:\d+:)?\S+ (\S+)\(.*\)(?::\d+:\d+)? -> \S+$", line)
        if m and cur:
            methods[cur].add(m.group(1))
    return cls, methods


def reverted_fix(key: str, jar: Path) -> bool:
    """A fixed build in which a serialization hook added by the fix is missing from a class that is still
    Serializable: the binary is vulnerable again (ProGuard drops hooks that are only called reflectively)."""
    added = [t for t in touched(key) if t["kind"] == "added" and t["method"] in SER_HOOKS]
    owners = {t["class"].rsplit("/", 1)[-1] for t in added}
    ms, ser = jar_methods(jar, owners), jar_serializable(jar, owners)
    return any(t["class"].rsplit("/", 1)[-1] in ser and
               t["method"] not in {n for n, _ in ms.get(t["class"].rsplit("/", 1)[-1], {})} for t in added)


def method_truth(key: str, jar: Path) -> bool:
    """Fix-relevant code present (by original names): a method the fix changed/removed is present in its class, or a
    class to which the fix added a method is present."""
    stem = jar.stem
    mp = WORK / "proguard" / stem / "mapping.txt"
    if mp.exists():
        cls_map, kept = read_mapping(mp)
        names = set(cls_map.values())
        methods_of = lambda c: kept.get(c, set())
    else:
        names = jar_class_names(jar)
        ms = jar_methods(jar, {m["class"].rsplit("/", 1)[-1] for m in touched(key)})
        methods_of = lambda c: {n for n, _ in ms.get(c, {})}
    for t in touched(key):
        c = t["class"].rsplit("/", 1)[-1]
        if c in names and (t["kind"] == "added" or t["method"] in methods_of(c)):
            return True
    return False


def coord_decision(idx, T, TQ, aff, ex=frozenset()) -> str:
    comps = idx.match(T, TQ, "origin5", exclude=ex)
    reported = {(idx.refs[i]["g"], idx.refs[i]["a"], idx.refs[i]["v"]) for rd in comps for i in rd}
    return "vulnerable" if reported & aff else "not vulnerable"


def evaluate_query(forms, idx, jar: Path, raw, jn, aff, ex=frozenset()) -> dict:
    out = {}
    for rep, rows in (("raw", raw), ("jnorm", jn)):
        if rows:
            T, TQ = {h for *_, h in rows}, {q for _, _, q, _ in rows}
            out[f"coord_{rep}"] = coord_decision(idx[rep], T, TQ, aff, ex.get(rep, frozenset()) if isinstance(ex, dict) else ex)
            out[f"class_{rep}"] = forms.class_evidence(rows, rep)[0]
    m = forms.method_evidence(jar)
    out["method"], out["method_why"] = m
    cj = forms.class_evidence(jn, "jnorm") if jn else ("unknown", "")
    out["combined"] = combined(m, cj)[0]
    return out


def cmd_analyze() -> None:
    import negatives
    refs = scaling.manifest()
    affected = scaling.affected_by_cve()
    forms = {k: Forms(k, affected[l["cve"]]) for k, l in LIBS.items()}
    idx = {rep: scaling.Index(refs, rep) for rep in ("raw", "jnorm")}
    disputed = {k for k, l in LIBS.items() if l.get("disputed")}
    vc = {(r["library"], r["variant"]): r["vulnerable_code_present"] == "True"
          for r in csv.DictReader(open(pilot.RESULTS / "variants.csv"))}
    rows = []

    def add(qset, key, query, truth, res, **kw):
        rows.append({"set": qset, "library": key, "cve": LIBS[key]["cve"], "disputed": key in disputed,
                     "query": query, "truth": truth, **{s_: res.get(s_) for s_ in STRATEGIES},
                     "method_why": res.get("method_why"), **kw})

    # P: the 135 pilot variants (truth: method level; class-level proxy kept for comparison)
    for jar in pilot.all_variants():
        key, variant = jar.stem.split("__", 1)
        lib = LIBS[key]
        clean = variant == "fixed" or variant.startswith("fixed_")
        truth = not clean and variant != "backport" and method_truth(key, jar)
        res = evaluate_query(forms[key], idx, jar, pilot.load_hashes(jar), pilot.load_jnorm(jar)[0], affected[lib["cve"]])
        add("pilot variants (truth = source)", key, variant, truth, res, truth_class_proxy=vc[(key, variant)])
        # obfuscated builds keep every method (obfuscation only), so only shrink/optimize can strip a fix
        binary = truth or (clean and "obf" not in variant and reverted_fix(key, jar))
        add("pilot variants (truth = binary: fix stripped by the build counts as vulnerable)", key, variant, binary, res)
    log("P done")
    # N: negatives of Experiment 2 (all five CVEs are checked on every query)
    neg = []
    for r in refs:
        ga = (r["g"], r["a"])
        if ga in negatives.SHARED or ga in negatives.FORKS:
            neg.append(("shared code" if ga in negatives.SHARED else "fork", r, scaling.JARS / r["jar"],
                        frozenset(i for i, g in enumerate(idx["raw"].ga) if g == ga),
                        frozenset(i for i, g in enumerate(idx["jnorm"].ga) if g == ga)))
    for it in json.loads(negatives.MANIFEST.read_text()):
        if it["kind"] == "random":
            neg.append(("random", it, negatives.JARS / it["jar"], frozenset(), frozenset()))
    for cat, it, jar, ex_raw, ex_jn in neg:
        raw = scaling.ref_rows(jar.name, "raw")
        if not raw:
            continue
        jn = scaling.ref_rows(jar.name, "jnorm")
        for key, lib in LIBS.items():
            # OSV lists some of these components themselves (collections4 4.0, collections-generic): not a false alarm
            own_osv = (it["g"], it["a"], it["v"]) in affected[lib["cve"]]
            res = evaluate_query(forms[key], idx, jar, raw, jn, affected[lib["cve"]], {"raw": ex_raw, "jnorm": ex_jn})
            add(f"negatives: {cat}", key, f'{it["g"]}:{it["a"]}:{it["v"]}', own_osv, res, osv_lists_query=own_osv)
    log("N done")
    # C: clones / bundles of a target in S3; truth from the target release they carry
    rel_sets = {k: [(r, {h for *_, h in scaling.ref_rows(r["jar"], "raw") or []}) for r in releases(k)] for k in LIBS}
    for r in refs:
        if r["role"] not in ("bundle", "related") or (r["g"], r["a"]) in {(l["group"], l["artifact"]) for l in LIBS.values()}:
            continue
        raw = scaling.ref_rows(r["jar"], "raw") or []
        U = {h for *_, h in raw}
        for key, lib in LIBS.items():
            best = max(rel_sets[key], key=lambda x: len(x[1] & U) / max(1, len(x[1])))
            share = len(best[1] & U) / max(1, len(best[1]))
            if share < 0.9:
                continue
            truth = (lib["group"], lib["artifact"], best[0]["v"]) in affected[lib["cve"]]
            own = frozenset(i for i, g in enumerate(idx["raw"].ga) if g == (r["g"], r["a"]))
            ownj = frozenset(i for i, g in enumerate(idx["jnorm"].ga) if g == (r["g"], r["a"]))
            res = evaluate_query(forms[key], idx, scaling.JARS / r["jar"], raw, scaling.ref_rows(r["jar"], "jnorm"),
                                 affected[lib["cve"]], {"raw": own, "jnorm": ownj})
            add("clones and bundles", key, f'{r["g"]}:{r["a"]}:{r["v"]} (= {best[0]["v"]})', truth, res)
    log("C done")
    # D: unknown version: each release left out of the database AND out of the forms
    s2 = [r for r in refs if r["tier"] in ("S1", "S2")]
    idx2 = {rep: scaling.Index(s2, rep) for rep in ("raw", "jnorm")}
    for key, lib in LIBS.items():
        for r in releases(key):
            if DATE_VERSION.match(r["v"]) or not scaling.ref_rows(r["jar"], "raw"):
                continue
            f = Forms(key, affected[lib["cve"]], exclude={r["v"]})
            ex = {rep: frozenset(i for i, x in enumerate(idx2[rep].refs) if x["jar"] == r["jar"]) for rep in idx2}
            truth = (lib["group"], lib["artifact"], r["v"]) in affected[lib["cve"]]
            has_code = bool(jar_class_names(scaling.JARS / r["jar"]) & f.owners)
            res = evaluate_query(f, idx2, scaling.JARS / r["jar"], scaling.ref_rows(r["jar"], "raw"),
                                 scaling.ref_rows(r["jar"], "jnorm"), affected[lib["cve"]], ex)
            add("unknown version (truth = OSV label)", key, r["v"], truth, res)
            add("unknown version (truth = OSV label and fix classes present)", key, r["v"], truth and has_code, res)
    log("D done")
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with open(pilot.RESULTS / "vulnevidence.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    summarize(rows)


def summarize(rows) -> None:
    out = ["# Experiment 3: CVE status from vulnerable-code evidence vs artifact coordinates", "",
           "Decisions: V = vulnerable, N = not vulnerable, ? = unknown. Disputed CVE (snakeyaml) excluded. "
           "precision/recall count '?' as not flagged; the '?' column says how many queries were left undecided.", ""]
    sets = list(dict.fromkeys(r["set"] for r in rows))
    for qs in sets:
        rs = [r for r in rows if r["set"] == qs and not r["disputed"]]
        out += [f"## {qs} ({len(rs)} query/CVE pairs, {sum(r['truth'] for r in rs)} vulnerable)", "",
                "| Strategy | TP | FN | FP | TN | ? (vulnerable / not) | precision | recall |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
        for st in STRATEGIES:
            d = [r for r in rs if r[st] is not None]
            if not d:
                continue
            tp = sum(r["truth"] and r[st] == "vulnerable" for r in d)
            fn = sum(r["truth"] and r[st] == "not vulnerable" for r in d)
            fp = sum(not r["truth"] and r[st] == "vulnerable" for r in d)
            tn = sum(not r["truth"] and r[st] == "not vulnerable" for r in d)
            uv = sum(r["truth"] and r[st] == "unknown" for r in d)
            un = sum(not r["truth"] and r[st] == "unknown" for r in d)
            out.append(f"| {st} | {tp} | {fn} | {fp} | {tn} | {uv} / {un} | {tp / max(1, tp + fp):.2f} | "
                       f"{tp / max(1, tp + fn + uv):.2f} |")
        out.append("")
    (pilot.RESULTS / "vulnevidence.md").write_text("\n".join(out) + "\n")
    print("\n".join(out))


if __name__ == "__main__":
    {"methods": cmd_methods, "analyze": cmd_analyze}[sys.argv[1]]()
