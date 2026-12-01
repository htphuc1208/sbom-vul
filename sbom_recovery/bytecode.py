"""Pure-Python, zero-Docker JVM bytecode analyzer, normalizer, obfuscation detector, and call-graph extractor.

Single-pass extraction over Java JARs, WARs, Spring Boot nested JARs (`BOOT-INF/lib/*.jar`),
and multi-release JARs (`META-INF/versions/*/*.class`):
  1. Relocation-safe + compiler/target-tolerant normalized method & class fingerprints
     (handles major_version changes like Java 1.2/6/7/8 <-> Java 11/17, Debian rebuilds,
     ldc/ldc_w, goto/goto_w, and Java 8 StringBuilder vs Java 9+ StringConcatFactory).
  2. Class metadata: access flags, super class, interfaces (`Serializable` / `Externalizable`),
     and calibrated 3-signal obfuscation detection (class names, member names, custom template).
  3. Static call-graph edges (`INVOKEVIRTUAL`, `INVOKESPECIAL`, `INVOKESTATIC`, `INVOKEINTERFACE`)
     for pure-Python reachability analysis.
"""

from __future__ import annotations

import collections
import functools
import hashlib
import io
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterator

# JVM bytecode fixed operand lengths (bytes after opcode)
OPLEN = [0] * 256
for _op in (0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3A, 0xA9, 0xBC):
    OPLEN[_op] = 1
for _op in (
    [0x11, 0x13, 0x14, 0x84, 0xBB, 0xBD, 0xC0, 0xC1, 0xC6, 0xC7]
    + list(range(0x99, 0xA9))
    + list(range(0xB2, 0xB9))
):
    OPLEN[_op] = 2
OPLEN[0xB9] = OPLEN[0xBA] = OPLEN[0xC8] = OPLEN[0xC9] = 4
OPLEN[0xC5] = 3

CP_U2 = frozenset({0x13, 0x14, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBD, 0xC0, 0xC1, 0xC5})
INVOKE_OPS = frozenset({0xB6, 0xB7, 0xB8, 0xB9})

# Opcodes normalized for target/compiler tolerance
_OP_LDC = 0x12
_OP_LDC_W = 0x13
_OP_GOTO = 0xA7
_OP_GOTO_W = 0xC8
_OP_JSR = 0xA8
_OP_JSR_W = 0xC9

_UNQ_RE = re.compile(r"L(?:[\w$]+/)+([\w$]+);")
_SHORT_IDENT_RE = re.compile(r"^[a-z]{1,2}$")
_SHAPE_NUM_RE = re.compile(r"[0-9]")
_SHAPE_LO_RE = re.compile(r"[a-z]")
_SHAPE_HI_RE = re.compile(r"[A-Z]")

SERIALIZABLE_IFACES = frozenset({"java/io/Serializable", "java/io/Externalizable", "Serializable", "Externalizable"})
SER_HOOKS = frozenset({"readObject", "writeObject", "readResolve", "writeReplace", "readObjectNoData"})

ACC_PUBLIC = 0x0001
ACC_STATIC = 0x0008
ACC_BRIDGE = 0x0040
ACC_SYNTHETIC = 0x1000
ACC_INTERFACE = 0x0200
ACC_ABSTRACT = 0x0400

MAX_EXPANDED_BYTES = 800 * 1024 * 1024
MAX_NESTED_JARS = 128


@functools.lru_cache(maxsize=65536)
def unq_desc(d: str) -> str:
    return _UNQ_RE.sub(r"L\1;", d)


@functools.lru_cache(maxsize=65536)
def unq_name(n: str) -> str:
    return unq_desc(n) if n.startswith("[") else n.rsplit("/", 1)[-1]


def _signed64(digest_bytes: bytes) -> int:
    return struct.unpack_from(">q", digest_bytes, 0)[0]


@dataclass
class MethodInfo:
    name: str
    desc: str  # unqualified descriptor
    access_flags: int
    raw_hash: str  # exact relocation-safe bytecode hash (16 hex)
    norm_hash: str  # compiler/target-tolerant normalized hash (16 hex)
    calls: list[tuple[str, str, str]] = field(default_factory=list)  # (callee_simple_cls, callee_method, callee_unq_desc)
    has_code: bool = True

    @property
    def is_synthetic(self) -> bool:
        return bool(self.access_flags & (ACC_SYNTHETIC | ACC_BRIDGE)) or self.name.startswith(("class$", "access$"))


@dataclass
class ClassInfo:
    internal_name: str  # e.g. org/apache/commons/io/FilenameUtils
    simple_name: str  # e.g. FilenameUtils
    package: str  # e.g. org/apache/commons/io
    major_version: int
    access_flags: int
    super_name: str
    interfaces: list[str]
    fields: list[tuple[str, str]]  # (name, unq_desc)
    methods: dict[tuple[str, str], MethodInfo]  # (name, unq_desc) -> MethodInfo
    norm_class_hash: int  # signed 64-bit hash
    origin: str = ""  # root jar or nested jar path (e.g. BOOT-INF/lib/foo.jar)

    @property
    def is_serializable(self) -> bool:
        return any(
            iface in SERIALIZABLE_IFACES or iface.rsplit("/", 1)[-1] in SERIALIZABLE_IFACES
            for iface in self.interfaces
        )

    @property
    def is_interface(self) -> bool:
        return bool(self.access_flags & ACC_INTERFACE)

    def raw_method_map(self) -> dict[tuple[str, str], str]:
        return {k: m.raw_hash for k, m in self.methods.items() if m.has_code}

    def norm_method_map(self) -> dict[tuple[str, str], str]:
        return {k: m.norm_hash for k, m in self.methods.items() if m.has_code}


def parse_classfile(
    data: bytes,
    *,
    collect_calls: bool = False,
    origin: str = "",
) -> ClassInfo:
    """Parse a JVM .class binary buffer into ClassInfo with raw & normalized method/class fingerprints."""
    if len(data) < 24 or data[:4] != b"\xCA\xFE\xBA\xBE":
        raise ValueError("Not a valid JVM classfile")

    unpack_u2 = struct.Struct(">H").unpack_from
    unpack_u4 = struct.Struct(">I").unpack_from
    unpack_i4 = struct.Struct(">i").unpack_from
    unpack_2i4 = struct.Struct(">ii").unpack_from
    unpack_4u2 = struct.Struct(">HHHH").unpack_from

    major = unpack_u2(data, 6)[0]
    n = unpack_u2(data, 8)[0]
    cp: list[Any] = [None] * n
    p = 10
    i = 1
    while i < n:
        t = data[p]
        if t == 1:
            ln = unpack_u2(data, p + 1)[0]
            cp[i] = (1, data[p + 3 : p + 3 + ln].decode("utf-8", "replace"))
            p += 3 + ln
        elif t == 3 or t == 4:
            cp[i] = (3, data[p + 1 : p + 5].hex())
            p += 5
        elif t == 5 or t == 6:
            cp[i] = (5, data[p + 1 : p + 9].hex())
            p += 9
            i += 1
        elif t in (7, 8, 16, 19, 20):
            cp[i] = (t, unpack_u2(data, p + 1)[0])
            p += 3
        elif t in (9, 10, 11, 12, 17, 18):
            cp[i] = (t, unpack_u2(data, p + 1)[0], unpack_u2(data, p + 3)[0])
            p += 5
        elif t == 15:
            cp[i] = (15, data[p + 1], unpack_u2(data, p + 2)[0])
            p += 4
        else:
            raise ValueError(f"Unsupported constant pool tag {t}")
        i += 1

    sym_cache: dict[int, str] = {}

    def raw_utf(k: int) -> str:
        if 0 < k < n and cp[k] is not None and cp[k][0] == 1:
            return cp[k][1]
        return ""

    def raw_class_name(k: int) -> str:
        if 0 < k < n and cp[k] is not None and cp[k][0] == 7:
            return raw_utf(cp[k][1])
        return ""

    def sym(k: int) -> str:
        cached = sym_cache.get(k)
        if cached is not None:
            return cached
        if k <= 0 or k >= n:
            return "?"
        e = cp[k]
        if e is None:
            return "?"
        t = e[0]
        if t == 1 or t == 3 or t == 5:
            res = e[1]
        elif t == 7:
            res = "C:" + unq_name(sym(e[1]))
        elif t == 8:
            res = "S:" + sym(e[1])
        elif t == 16:
            res = "MT:" + unq_desc(sym(e[1]))
        elif t == 19 or t == 20:
            res = sym(e[1])
        elif t == 12:
            res = sym(e[1]) + ":" + unq_desc(sym(e[2]))
        elif t == 9 or t == 10 or t == 11:
            res = sym(e[1])[2:] + "." + sym(e[2])
        elif t == 17 or t == 18:
            res = "INDY:" + sym(e[2])
        elif t == 15:
            res = f"MH{e[1]}:" + sym(e[2])
        else:
            res = "?"
        sym_cache[k] = res
        return res

    def invoke_target(k: int) -> tuple[str, str, str] | None:
        if k <= 0 or k >= n:
            return None
        e = cp[k]
        if e is None or e[0] not in (10, 11):
            return None
        cls_e = cp[e[1]] if 0 < e[1] < n else None
        nt_e = cp[e[2]] if 0 < e[2] < n else None
        if not cls_e or cls_e[0] != 7 or not nt_e or nt_e[0] != 12:
            return None
        cname = unq_name(raw_utf(cls_e[1]))
        mname = raw_utf(nt_e[1])
        mdesc = unq_desc(raw_utf(nt_e[2]))
        return (cname, mname, mdesc)

    access_flags, this_idx, super_idx = unpack_u2(data, p)[0], unpack_u2(data, p + 2)[0], unpack_u2(data, p + 4)[0]
    p += 6
    internal_name = raw_class_name(this_idx)
    super_name = raw_class_name(super_idx) if super_idx else ""
    simple_name = internal_name.rsplit("/", 1)[-1] if internal_name else ""
    package = internal_name.rsplit("/", 1)[0] if "/" in internal_name else ""

    n_ifaces = unpack_u2(data, p)[0]
    p += 2
    interfaces: list[str] = []
    for _ in range(n_ifaces):
        iname = raw_class_name(unpack_u2(data, p)[0])
        if iname:
            interfaces.append(iname)
        p += 2

    def skip_attrs(pos: int, count: int) -> int:
        for _ in range(count):
            pos += 6 + unpack_u4(data, pos + 2)[0]
        return pos

    # Fields
    nf = unpack_u2(data, p)[0]
    p += 2
    fields: list[tuple[str, str]] = []
    for _ in range(nf):
        fname = raw_utf(unpack_u2(data, p + 2)[0])
        fdesc = unq_desc(raw_utf(unpack_u2(data, p + 4)[0]))
        na = unpack_u2(data, p + 6)[0]
        p += 8
        p = skip_attrs(p, na)
        if not fname.startswith(("class$", "$assertionsDisabled", "this$")):
            fields.append((fname, fdesc))

    # Methods
    nm = unpack_u2(data, p)[0]
    p += 2
    methods: dict[tuple[str, str], MethodInfo] = {}
    oplen = OPLEN
    cp_u2 = CP_U2

    for _ in range(nm):
        m_acc = unpack_u2(data, p)[0]
        mname = raw_utf(unpack_u2(data, p + 2)[0])
        mdesc = unq_desc(raw_utf(unpack_u2(data, p + 4)[0]))
        na = unpack_u2(data, p + 6)[0]
        p += 8
        has_code = False
        raw_hex = ""
        norm_hex = ""
        calls_set: set[tuple[str, str, str]] = set()

        for _ in range(na):
            an = raw_utf(unpack_u2(data, p)[0])
            al = unpack_u4(data, p + 2)[0]
            if an == "Code":
                has_code = True
                cl = unpack_u4(data, p + 10)[0]
                code = data[p + 14 : p + 14 + cl]
                h_raw = hashlib.sha256(mdesc.encode())
                # Normalized tokens list for cross-JDK tolerance
                norm_tokens: list[bytes] = [mdesc.encode()]
                pc = 0
                code_len = len(code)
                while pc < code_len:
                    op = code[pc]
                    if op == 0xAA or op == 0xAB:
                        q = pc + 1 + (-(pc + 1) % 4)
                        if op == 0xAA:
                            lo, hi = unpack_2i4(code, q + 4)
                            end = q + 12 + 4 * (hi - lo + 1)
                        else:
                            np_ = unpack_i4(code, q + 4)[0]
                            end = q + 8 + 8 * np_
                        chunk = bytes([op]) + code[q:end]
                        h_raw.update(chunk)
                        # Normalize switch jump offsets away, keep opcode + case keys
                        if op == 0xAA:
                            norm_tokens.append(b"TS:" + struct.pack(">ii", lo, hi))
                        else:
                            keys = [unpack_i4(code, q + 8 + 8 * k)[0] for k in range(np_)]
                            norm_tokens.append(b"LS:" + ",".join(str(x) for x in keys).encode())
                        pc = end
                    elif op == 0xC4:
                        ln = 6 if code[pc + 1] == 0x84 else 4
                        chunk = code[pc : pc + ln]
                        h_raw.update(chunk)
                        norm_tokens.append(chunk)
                        pc += ln
                    elif op == _OP_LDC:
                        s_val = sym(code[pc + 1]).encode()
                        h_raw.update(b"\x12" + s_val + b"\0")
                        # Normalize ldc and ldc_w to identical token
                        norm_tokens.append(b"LDC:" + s_val)
                        pc += 2
                    elif op in cp_u2:
                        cp_idx = unpack_u2(code, pc + 1)[0]
                        s_val_str = sym(cp_idx)
                        s_val = s_val_str.encode()
                        h_raw.update(bytes([op]) + s_val + b"\0")
                        extra = oplen[op] - 2
                        if op == 0xC5:
                            h_raw.update(code[pc + 3 : pc + 4])
                        if collect_calls and op in INVOKE_OPS:
                            tgt = invoke_target(cp_idx)
                            if tgt:
                                calls_set.add(tgt)
                        # Compiler-tolerant normalization:
                        # 1) ldc_w -> LDC
                        # 2) Java 8 StringBuilder.<init>/append/toString & Java 9+ StringConcatFactory -> STR_CONCAT
                        if op == _OP_LDC_W:
                            norm_tokens.append(b"LDC:" + s_val)
                        elif op == 0xBA and "makeConcat" in s_val_str:
                            norm_tokens.append(b"STR_CONCAT")
                        elif (op == 0xBB and s_val_str == "C:StringBuilder") or (
                            op in (0xB6, 0xB7)
                            and s_val_str.startswith(("StringBuilder.<init>:", "StringBuilder.append:", "StringBuilder.toString:"))
                        ):
                            if not norm_tokens or norm_tokens[-1] != b"STR_CONCAT":
                                norm_tokens.append(b"STR_CONCAT")
                        else:
                            # Strip branch/slot-width noise on constant-pool instructions
                            norm_tokens.append(bytes([op]) + s_val)
                            if op == 0xC5:
                                norm_tokens.append(code[pc + 3 : pc + 4])
                        pc += 3 + extra
                    else:
                        step = 1 + oplen[op]
                        chunk = code[pc : pc + step]
                        h_raw.update(chunk)
                        # Normalize jump widths (goto/goto_w, jsr/jsr_w) and ignore exact branch byte offsets
                        # (which shift when StringConcatFactory replaces StringBuilder!)
                        if op in (_OP_GOTO, _OP_GOTO_W):
                            norm_tokens.append(b"GOTO")
                        elif op in (_OP_JSR, _OP_JSR_W):
                            norm_tokens.append(b"JSR")
                        elif 0x99 <= op <= 0xA6 or op in (0xC6, 0xC7):
                            # Conditional branch: keep branch opcode, drop relative PC offset
                            norm_tokens.append(bytes([op]))
                        elif op == 0xBA:
                            # invokedynamic (already handled in cp_u2? 0xBA is NOT in cp_u2!)
                            cp_idx = unpack_u2(code, pc + 1)[0]
                            s_val_str = sym(cp_idx)
                            if "makeConcat" in s_val_str:
                                if not norm_tokens or norm_tokens[-1] != b"STR_CONCAT":
                                    norm_tokens.append(b"STR_CONCAT")
                            else:
                                norm_tokens.append(b"INDY:" + s_val_str.encode())
                        else:
                            norm_tokens.append(chunk)
                        pc += step

                q = p + 14 + cl
                n_exc = unpack_u2(data, q)[0]
                exc_types: list[str] = []
                for k in range(n_exc):
                    s_, e_, hd, ct = unpack_4u2(data, q + 2 + 8 * k)
                    ct_sym = sym(ct) if ct else "any"
                    h_raw.update(f"X{s_},{e_},{hd},{ct_sym}".encode())
                    exc_types.append(ct_sym)
                if exc_types:
                    norm_tokens.append(b"EXC:" + ",".join(sorted(exc_types)).encode())

                raw_hex = h_raw.hexdigest()[:16]
                norm_hex = hashlib.sha256(b"|".join(norm_tokens)).hexdigest()[:16]
            p += 6 + al

        methods[(mname, mdesc)] = MethodInfo(
            name=mname,
            desc=mdesc,
            access_flags=m_acc,
            raw_hash=raw_hex,
            norm_hash=norm_hex,
            calls=sorted(calls_set) if collect_calls else [],
            has_code=has_code,
        )

    # Compute normalized class fingerprint (compiler/target/relocation tolerant)
    sig_parts: list[str] = []
    for (mn, md), minfo in sorted(methods.items()):
        if minfo.is_synthetic:
            continue
        if minfo.has_code:
            sig_parts.append(f"M:{mn}{md}={minfo.norm_hash}")
        else:
            sig_parts.append(f"A:{mn}{md}")
    if not sig_parts:
        # Interface or marker class with no code methods: use fields + super + interfaces
        for fn, fd in sorted(fields):
            sig_parts.append(f"F:{fn}:{fd}")
        sig_parts.append(f"S:{unq_name(super_name)}")
        for iface in sorted(unq_name(x) for x in interfaces):
            sig_parts.append(f"I:{iface}")

    norm_class_hash = _signed64(hashlib.sha256("\n".join(sig_parts).encode()).digest())

    return ClassInfo(
        internal_name=internal_name,
        simple_name=simple_name,
        package=package,
        major_version=major,
        access_flags=access_flags,
        super_name=super_name,
        interfaces=interfaces,
        fields=fields,
        methods=methods,
        norm_class_hash=norm_class_hash,
        origin=origin,
    )


def _name_shape(simple: str) -> str:
    return _SHAPE_NUM_RE.sub("9", _SHAPE_LO_RE.sub("a", _SHAPE_HI_RE.sub("A", simple)))


def detect_obfuscation(
    class_entries: list[str],
    parsed_classes: list[ClassInfo],
) -> tuple[bool, str, dict[str, Any]]:
    """Calibrated 3-signal obfuscation detector (ported from pilot/obfscan.py).

    Detects:
      1. Short 1-2 lowercase top-level class names (>= 25%, >= 5, top_level >= 10)
      2. Short 1-2 lowercase member names in >= 10% of parsed classes (>= 4, parsed >= 20)
      3. Custom dictionary name template (>= 50% of distinct top-level names <= 12 chars, >= 20)
    """
    top_names = []
    for entry in class_entries:
        sn = entry.rsplit("/", 1)[-1].removesuffix(".class")
        if "$" not in sn and sn not in ("package-info", "module-info"):
            top_names.append(sn)
    top_level = len(top_names)
    short_top = sum(1 for s in top_names if _SHORT_IDENT_RE.fullmatch(s))

    distinct_top = list(set(top_names))
    tpl_groups = collections.Counter((_name_shape(s), s[:2], s[-3:]) for s in distinct_top if len(s) <= 12)
    tpl_share = (tpl_groups.most_common(1)[0][1] / len(distinct_top)) if (distinct_top and tpl_groups) else 0.0

    parsed_n = 0
    short_mem_classes = 0
    for ci in parsed_classes[:120]:
        non_ctor = [m.name for m in ci.methods.values() if m.name not in ("<init>", "<clinit>") and not m.is_synthetic]
        non_syn_fields = [fn for fn, _ in ci.fields]
        members = non_ctor + non_syn_fields
        if len(members) < 2:
            continue
        parsed_n += 1
        short_m = sum(1 for m in members if _SHORT_IDENT_RE.fullmatch(m))
        if short_m / len(members) >= 0.50:
            short_mem_classes += 1

    sig_cls = top_level >= 10 and short_top >= 5 and (short_top / top_level) >= 0.25
    sig_mem = parsed_n >= 20 and short_mem_classes >= 4 and (short_mem_classes / parsed_n) >= 0.10
    sig_tpl = len(distinct_top) >= 20 and tpl_share >= 0.50

    reasons = [lbl for lbl, on in (("class-names", sig_cls), ("member-names", sig_mem), ("name-template", sig_tpl)) if on]
    stats = {
        "top_level": top_level,
        "short_top_level": short_top,
        "parsed_for_members": parsed_n,
        "short_member_classes": short_mem_classes,
        "distinct_top_names": len(distinct_top),
        "template_share": round(tpl_share, 4),
    }
    return bool(reasons), "+".join(reasons), stats


def _safe_zip_infolist(zf: zipfile.ZipFile, budget: list[int]) -> list[zipfile.ZipInfo]:
    infos = zf.infolist()
    if len(infos) > 100_000:
        raise ValueError("Archive exceeds entry count safety limit (>100,000).")
    total = sum(e.file_size for e in infos)
    budget[0] -= total
    if budget[0] < 0:
        raise ValueError("Archive exceeds expanded size safety limit.")
    out: list[zipfile.ZipInfo] = []
    for e in infos:
        p = PurePosixPath(e.filename)
        if p.is_absolute() or ".." in p.parts or "\\" in e.filename:
            continue
        out.append(e)
    return out


def iter_jar_classes(
    jar_path: Path,
    *,
    inspect_nested: bool = True,
    max_nested: int = MAX_NESTED_JARS,
    only_simple_names: set[str] | None = None,
) -> Iterator[tuple[str, bytes, str]]:
    """Yield (internal_class_path, raw_bytes, origin_label) across a JAR/WAR/Spring Boot fat JAR.

    Handles:
      - Standard classes at root
      - Spring Boot `BOOT-INF/classes/**/*.class` and `BOOT-INF/lib/*.jar`
      - WAR `WEB-INF/classes/**/*.class` and `WEB-INF/lib/*.jar`
      - Multi-release JAR `META-INF/versions/<ver>/**/*.class`
    """
    budget = [MAX_EXPANDED_BYTES]

    def _canonical_class_entry(name: str) -> str:
        if name.startswith("BOOT-INF/classes/"):
            return name[len("BOOT-INF/classes/") :]
        if name.startswith("WEB-INF/classes/"):
            return name[len("WEB-INF/classes/") :]
        if name.startswith("META-INF/versions/"):
            parts = name.split("/", 3)
            if len(parts) == 4:
                return parts[3]
        return name

    with zipfile.ZipFile(jar_path) as zf:
        infos = _safe_zip_infolist(zf, budget)
        nested_count = 0
        for e in infos:
            fn = e.filename
            if fn.endswith(".class"):
                canon = _canonical_class_entry(fn)
                if only_simple_names is not None:
                    sn = canon[:-6].rsplit("/", 1)[-1]
                    if sn not in only_simple_names:
                        continue
                try:
                    yield (canon, zf.read(e), jar_path.name)
                except Exception:
                    continue
            elif inspect_nested and fn.lower().endswith(".jar") and nested_count < max_nested:
                if e.file_size > 64 * 1024 * 1024:
                    continue
                nested_count += 1
                try:
                    payload = zf.read(e)
                    with zipfile.ZipFile(io.BytesIO(payload)) as inner:
                        inner_infos = _safe_zip_infolist(inner, budget)
                        for ie in inner_infos:
                            if not ie.filename.endswith(".class"):
                                continue
                            canon = _canonical_class_entry(ie.filename)
                            if only_simple_names is not None:
                                sn = canon[:-6].rsplit("/", 1)[-1]
                                if sn not in only_simple_names:
                                    continue
                            try:
                                yield (canon, inner.read(ie), fn)
                            except Exception:
                                continue
                except Exception:
                    continue


@dataclass
class JarBytecodeProfile:
    norm_hashes: set[int]
    hash_to_pkg: dict[int, str]
    hash_to_names: dict[int, set[str]]
    obfuscated: bool
    obfuscation_reason: str
    obfuscation_stats: dict[str, Any]
    total_classes: int
    parse_errors: int
    classes: list[ClassInfo] = field(default_factory=list)
    classes_by_simple: dict[str, list[ClassInfo]] = field(default_factory=dict)


def analyze_jar(
    jar_path: Path,
    *,
    inspect_nested: bool = True,
    collect_calls: bool = False,
    keep_classes: bool = False,
) -> JarBytecodeProfile:
    """Analyze an entire JAR/WAR/Spring Boot archive in pure Python (single pass)."""
    norm_hashes: set[int] = set()
    hash_to_pkg: dict[int, str] = {}
    hash_to_names: dict[int, set[str]] = collections.defaultdict(set)
    class_entries: list[str] = []
    parsed_sample: list[ClassInfo] = []
    all_classes: list[ClassInfo] = []
    by_simple: dict[str, list[ClassInfo]] = collections.defaultdict(list)
    parse_errors = 0

    for canon, raw, origin in iter_jar_classes(jar_path, inspect_nested=inspect_nested):
        class_entries.append(canon)
        try:
            ci = parse_classfile(raw, collect_calls=collect_calls, origin=origin)
        except Exception:
            parse_errors += 1
            continue
        h = ci.norm_class_hash
        norm_hashes.add(h)
        cname = ci.internal_name or canon[:-6]
        hash_to_names[h].add(cname)
        if ci.package and h not in hash_to_pkg:
            hash_to_pkg[h] = ci.package
        if len(parsed_sample) < 120:
            parsed_sample.append(ci)
        if keep_classes or collect_calls:
            all_classes.append(ci)
            by_simple[ci.simple_name].append(ci)

    obf, obf_reason, obf_stats = detect_obfuscation(class_entries, parsed_sample)
    return JarBytecodeProfile(
        norm_hashes=norm_hashes,
        hash_to_pkg=hash_to_pkg,
        hash_to_names=dict(hash_to_names),
        obfuscated=obf,
        obfuscation_reason=obf_reason,
        obfuscation_stats=obf_stats,
        total_classes=len(class_entries),
        parse_errors=parse_errors,
        classes=all_classes,
        classes_by_simple=dict(by_simple),
    )


def extract_classes_by_simple_name(
    jar_path: Path,
    simple_names: set[str],
    *,
    inspect_nested: bool = True,
    collect_calls: bool = False,
) -> dict[str, list[ClassInfo]]:
    """Fast targeted extraction of ClassInfo objects matching any name in `simple_names`."""
    out: dict[str, list[ClassInfo]] = collections.defaultdict(list)
    for _canon, raw, origin in iter_jar_classes(
        jar_path,
        inspect_nested=inspect_nested,
        only_simple_names=simple_names,
    ):
        try:
            ci = parse_classfile(raw, collect_calls=collect_calls, origin=origin)
        except Exception:
            continue
        if ci.simple_name in simple_names:
            out[ci.simple_name].append(ci)
    return dict(out)
