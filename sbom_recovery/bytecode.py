"""Pure-Python, zero-Docker JVM bytecode analyzer, normalizer (PyNorm v5), semantic graph triplet
extractor (VGraph/Jaralyzer-inspired), statistical obfuscation detector, and call-graph extractor.

Single-pass extraction over Java JARs, WARs, Spring Boot nested JARs (`BOOT-INF/lib/*.jar`),
and multi-release JARs (`META-INF/versions/*/*.class`):
  1. Relocation-safe + compiler/target-tolerant normalized method & class fingerprints (`PyNorm v5`):
     - Constant-pool index elimination & unqualified package stripping (relocation-safe, cf. Unshade)
     - Class-level `BootstrapMethods` parsing (JVM Spec §4.7.23)
     - Targeted Pareto compiler normalizations inspired by jNorm (ECOOP 2024, RQ5 & Step 4) while
       PRESERVING `checkcast` instructions (avoiding N16 security-patch erasure risk):
         * N0:  pre-JDK-1.5 `class$` synthetic class-literal folding -> `LDC:C:<SimpleName>`
         * N1:  synthetic/bridge method & synthetic field filtering
         * N3:  `CharSequence.toString()` -> `Object.toString()`
         * N5:  constant string concatenation folding
         * N6/N11: `Objects.requireNonNull + pop` <-> `Object.getClass + pop`
         * N7:  `java.nio.Buffer` subclass covariant return types -> `Buffer`
         * N9:  duplicate adjacent `checkcast` collapsing (retains all real type checks)
         * N12: Java 8 `StringBuilder` chain <-> Java 9+ `StringConcatFactory` with full
                literal recipe preservation from `BootstrapMethods` (zero string-patch collision)
         * N14: intra-class/nestmate private `invokespecial` -> `invokevirtual`
         * Step 4 (alpha-equivalence): deterministic first-use local-variable slot canonicalization
                preserving parameter slots `P0..P{k-1}` and renaming locals `L0, L1, ...`
         * Instruction-width & offset tolerance (`ldc`/`ldc_w`, `goto`/`goto_w`, CFG landing targets `TGT`,
           typed `try-catch` boundaries `TRY_S`/`TRY_E`/`TRY_H`)
  2. Pure-Python intra-procedural Bytecode Semantic Graph Triplets (`extract_method_triplets`):
     - Lightweight CFG (`CFG_SEQ`, `CFG_BR_T`, `CFG_BR_F`, `CFG_BACK`, `CFG_EXC`) +
       abstract operand-stack & reaching-definition DFG (`DFG_OP`) modeled on VGraph (EuroS&P 2020)
       and Jaralyzer (ICSE 2026), completely invariant to local-slot indices and stack shuffling.
  3. Full-JAR package-scoped statistical obfuscation detection (`detect_obfuscation`):
     - Exact one-sided Binomial hypothesis tests calibrated against clean Maven Central null rates
       (523 libraries, `p0_cls=0.02, p0_mem=0.03, p0_tpl=0.10`, Bonferroni-adjusted `alpha=1e-4`)
       plus normalized Shannon entropy / Gini-Simpson concentration — zero 120-class truncation.
  4. Typed-descriptor call-graph edges (`INVOKE*` + `LambdaMetafactory` targets) and class annotations
     for sound transitive CHA reachability analysis.
"""

from __future__ import annotations

import collections
import functools
import hashlib
import io
import math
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
_OP_POP = 0x57
_OP_DUP = 0x59
_OP_GOTO = 0xA7
_OP_GOTO_W = 0xC8
_OP_JSR = 0xA8
_OP_JSR_W = 0xC9
_OP_INVOKEVIRTUAL = 0xB6
_OP_INVOKESPECIAL = 0xB7
_OP_INVOKESTATIC = 0xB8
_OP_INVOKEINTERFACE = 0xB9
_OP_INVOKEDYNAMIC = 0xBA
_OP_NEW = 0xBB
_OP_CHECKCAST = 0xC0

_BUFFER_SUBCLASSES = frozenset({
    "ByteBuffer", "CharBuffer", "ShortBuffer", "IntBuffer",
    "LongBuffer", "FloatBuffer", "DoubleBuffer", "MappedByteBuffer",
})
_BUFFER_COVARIANT_METHODS = frozenset({"position", "limit", "mark", "reset", "clear", "flip", "rewind"})

_UNQ_RE = re.compile(r"L(?:[\w$]+/)+([\w$]+);")
_SHORT_IDENT_RE = re.compile(r"^[a-z]{1,2}$")
_SHAPE_NUM_RE = re.compile(r"[0-9]")
_SHAPE_LO_RE = re.compile(r"[a-z]")
_SHAPE_HI_RE = re.compile(r"[A-Z]")

SERIALIZABLE_IFACES = frozenset({"java/io/Serializable", "java/io/Externalizable", "Serializable", "Externalizable"})
SER_HOOKS = frozenset({"readObject", "writeObject", "readResolve", "writeReplace", "readObjectNoData"})

ACC_PUBLIC = 0x0001
ACC_PRIVATE = 0x0002
ACC_STATIC = 0x0008
ACC_BRIDGE = 0x0040
ACC_SYNTHETIC = 0x1000
ACC_ANNOTATION = 0x2000
ACC_MODULE = 0x8000
ACC_INTERFACE = 0x0200
ACC_ABSTRACT = 0x0400

MAX_EXPANDED_BYTES = 1536 * 1024 * 1024  # 1.5 GiB expanded archive safety budget
MAX_NESTED_JARS = 1024  # Explicit overflow tracking (never silent)

# Statistical obfuscation test parameters (calibrated on 523 clean Maven Central JARs:
# empirical means p0_cls=4.4e-5, p0_mem=9.0e-4; conservative upper-envelope null rates)
OBF_NULL_P0_CLASS = 0.02
OBF_NULL_P0_MEMBER = 0.03
OBF_NULL_P0_TEMPLATE = 0.10
OBF_ALPHA = 1e-4

_CONTROL_BARRIER_PREFIXES = (b"GOTO", b"JSR", b"TS:", b"LS:", b"TGT", b"TRY_", b"ST:A:")
_CONTROL_BARRIER_SINGLE = frozenset(list(range(0x99, 0xA7)) + [0xC6, 0xC7, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1, 0xBF])

_LOCAL_LOAD_TYPES = {0x15: b"I", 0x16: b"L", 0x17: b"F", 0x18: b"D", 0x19: b"A"}
_LOCAL_STORE_TYPES = {0x36: b"I", 0x37: b"L", 0x38: b"F", 0x39: b"D", 0x3A: b"A"}


@functools.lru_cache(maxsize=65536)
def unq_desc(d: str) -> str:
    return _UNQ_RE.sub(r"L\1;", d)


@functools.lru_cache(maxsize=65536)
def unq_name(n: str) -> str:
    return unq_desc(n) if n.startswith("[") else n.rsplit("/", 1)[-1]


def _signed64(digest_bytes: bytes) -> int:
    return struct.unpack_from(">q", digest_bytes, 0)[0]


def _count_desc_args(desc: str) -> int:
    """Count parameter values (arguments) in a JVM method descriptor `(args)ret`."""
    if not desc.startswith("("):
        return 0
    end = desc.find(")")
    if end <= 1:
        return 0
    count = 0
    i = 1
    while i < end:
        c = desc[i]
        if c == "[":
            i += 1
            continue
        if c == "L":
            semi = desc.find(";", i)
            if semi < 0 or semi > end:
                break
            i = semi + 1
            count += 1
        else:
            i += 1
            count += 1
    return count


def _count_param_slots(desc: str, is_static: bool) -> int:
    """Count JVM local-variable slots occupied by `this` (if non-static) and parameters (JVM Spec §2.6.1)."""
    slots = 0 if is_static else 1
    if not desc.startswith("("):
        return slots
    end = desc.find(")")
    if end <= 1:
        return slots
    i = 1
    while i < end:
        c = desc[i]
        if c == "[":
            # Array reference always takes 1 slot regardless of element type (`[J`, `[D`)
            while i < end and desc[i] == "[":
                i += 1
            if i < end and desc[i] == "L":
                semi = desc.find(";", i)
                i = (semi + 1) if (0 <= semi <= end) else end
            else:
                i += 1
            slots += 1
        elif c == "L":
            semi = desc.find(";", i)
            i = (semi + 1) if (0 <= semi <= end) else end
            slots += 1
        elif c in ("J", "D"):
            slots += 2
            i += 1
        else:
            slots += 1
            i += 1
    return slots


def _extract_char_const(tok: bytes) -> str | None:
    """Decode a JVM integer-push token representing a compile-time `char` constant."""
    if len(tok) == 1 and 0x03 <= tok[0] <= 0x08:
        return chr(tok[0] - 0x03)
    if len(tok) == 2 and tok[0] == 0x10:  # bipush (signed byte)
        v = struct.unpack_from(">b", tok, 1)[0]
        return chr(v) if 0 <= v <= 0x7F else None
    if len(tok) == 3 and tok[0] == 0x11:  # sipush (signed short)
        v = struct.unpack_from(">h", tok, 1)[0]
        return chr(v) if 0 <= v <= 0xFFFF else None
    if tok.startswith(b"LDC:") and len(tok) == 12:
        try:
            v = struct.unpack(">i", bytes.fromhex(tok[4:].decode("ascii")))[0]
            return chr(v) if 0 <= v <= 0xFFFF else None
        except Exception:
            return None
    return None


def _is_barrier_token(tok: bytes) -> bool:
    if not tok:
        return False
    if tok.startswith(_CONTROL_BARRIER_PREFIXES):
        return True
    if len(tok) == 1 and tok[0] in _CONTROL_BARRIER_SINGLE:
        return True
    if (
        len(tok) == 2
        and tok[0] in (0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xC6, 0xC7)
        and tok[1] in (0x46, 0x42)
    ):
        return True
    if (len(tok) == 2 and tok[0] == 0x3A) or (len(tok) == 1 and 0x4B <= tok[0] <= 0x4E):
        return True
    return False


def _is_class_dollar_getstatic(tok: bytes) -> bool:
    return tok.startswith(b"\xb2") and b".class$" in tok and tok.endswith(b":LClass;")


def _is_class_dollar_putstatic(tok: bytes) -> bool:
    return tok.startswith(b"\xb3") and b".class$" in tok and tok.endswith(b":LClass;")


def _is_class_dollar_invoke(tok: bytes) -> bool:
    return tok.startswith(b"\xb8") and tok.endswith(b".class$:(LString;)LClass;")


def _class_literal_from_fqn_token(ldc_tok: bytes) -> bytes | None:
    if not ldc_tok.startswith(b"LDC:S:"):
        return None
    fqn = ldc_tok[6:].decode("utf-8", "replace").strip()
    if not fqn:
        return None
    if fqn.startswith("["):
        simple = unq_desc(fqn.replace(".", "/"))
    else:
        simple = fqn.rsplit(".", 1)[-1].rsplit("/", 1)[-1]
    return b"LDC:C:" + simple.encode("utf-8")


def _fold_class_dollar_literals(tokens: list[bytes]) -> list[bytes]:
    """N0: Normalize pre-JDK-1.5 synthetic `class$` class-literal idioms to `LDC:C:<SimpleName>`.

    Handles both canonical pre-1.5 javac/ECJ patterns:
      A) `getstatic class$...; ifnonnull F; LDC:S:<fqn>; invokestatic class$; dup; putstatic class$...; GOTO:F; TGT; getstatic class$...; TGT`
      B) `getstatic class$...; dup; ifnonnull F; pop; LDC:S:<fqn>; invokestatic class$; dup; putstatic class$...; TGT`
      C) Direct `LDC:S:<fqn>; invokestatic class$`
    """
    out: list[bytes] = []
    i = 0
    n = len(tokens)
    while i < n:
        # Pattern A (10 tokens, Sun javac target 1.2–1.4)
        if (
            i + 9 < n
            and _is_class_dollar_getstatic(tokens[i])
            and tokens[i + 1] == b"\xc7F"
            and tokens[i + 2].startswith(b"LDC:S:")
            and _is_class_dollar_invoke(tokens[i + 3])
            and tokens[i + 4] == b"\x59"
            and _is_class_dollar_putstatic(tokens[i + 5])
            and tokens[i + 6] == b"GOTO:F"
            and tokens[i + 7] == b"TGT"
            and tokens[i + 8] == tokens[i]
            and tokens[i + 9] == b"TGT"
        ):
            cls_tok = _class_literal_from_fqn_token(tokens[i + 2])
            if cls_tok is not None:
                out.append(cls_tok)
                i += 10
                continue
        # Pattern B (9 tokens, ECJ / dup-cached variant)
        if (
            i + 8 < n
            and _is_class_dollar_getstatic(tokens[i])
            and tokens[i + 1] == b"\x59"
            and tokens[i + 2] == b"\xc7F"
            and tokens[i + 3] == b"\x57"
            and tokens[i + 4].startswith(b"LDC:S:")
            and _is_class_dollar_invoke(tokens[i + 5])
            and tokens[i + 6] == b"\x59"
            and _is_class_dollar_putstatic(tokens[i + 7])
            and tokens[i + 8] == b"TGT"
        ):
            cls_tok = _class_literal_from_fqn_token(tokens[i + 4])
            if cls_tok is not None:
                out.append(cls_tok)
                i += 9
                continue
        # Pattern C (2 tokens, direct uncached class$ call)
        if i + 1 < n and tokens[i].startswith(b"LDC:S:") and _is_class_dollar_invoke(tokens[i + 1]):
            cls_tok = _class_literal_from_fqn_token(tokens[i])
            if cls_tok is not None:
                out.append(cls_tok)
                i += 2
                continue
        out.append(tokens[i])
        i += 1
    return out


def _peephole_normalize(tokens: list[bytes]) -> list[bytes]:
    """Single-pass peephole canonicalizer for N0 (`class$`), N5/N12 (`StringBuilder` -> `STR_CONCAT`),
    N6/N11 (`requireNonNull`/`getClass` + `pop`), and N9 (duplicate adjacent `checkcast`).
    """
    if any(_is_class_dollar_invoke(t) for t in tokens):
        tokens = _fold_class_dollar_literals(tokens)

    if b"\xbbC:StringBuilder" in tokens:
        out: list[bytes] = []
        frames: list[list[Any]] = []
    else:
        out = tokens
        frames = []

    def _emit_to_target(tok: bytes) -> None:
        if frames:
            frames[-1][0].append(tok)
            frames[-1][1].append(tok)
        else:
            out.append(tok)

    def _abort_all_frames() -> None:
        if not frames:
            return
        all_raw: list[bytes] = []
        for fr in frames:
            all_raw.extend(fr[0])
        frames.clear()
        out.extend(all_raw)

    i = 0
    n = len(tokens) if out is not tokens else 0
    while i < n:
        tok = tokens[i]

        if tok == b"\xbbC:StringBuilder" and i + 1 < n and tokens[i + 1] == b"\x59":
            frames.append([[tok, tokens[i + 1]], [], [], False])
            i += 2
            continue

        if frames:
            fr = frames[-1]
            raw_toks, dyn_toks, recipe_parts, initialized = fr

            if _is_barrier_token(tok):
                _abort_all_frames()
                out.append(tok)
                i += 1
                continue

            if not initialized and tok == b"\xb7StringBuilder.<init>:()V":
                raw_toks.append(tok)
                fr[3] = True
                i += 1
                continue

            if not initialized and tok == b"\xb7StringBuilder.<init>:(LString;)V":
                raw_toks.append(tok)
                fr[3] = True
                if dyn_toks and dyn_toks[-1].startswith(b"LDC:S:"):
                    lit = dyn_toks.pop()[6:].decode("utf-8", "replace")
                    recipe_parts.append(lit)
                elif dyn_toks and dyn_toks[-1].startswith(b"\xb8String.valueOf:"):
                    dyn_toks.pop()
                    recipe_parts.append("\x01")
                else:
                    recipe_parts.append("\x01")
                i += 1
                continue

            if not initialized and tok == b"\xb7StringBuilder.<init>:(I)V":
                _abort_all_frames()
                out.append(tok)
                i += 1
                continue

            if initialized and tok.startswith(b"\xb6StringBuilder.append:(") and tok.endswith(b")LStringBuilder;"):
                raw_toks.append(tok)
                if tok == b"\xb6StringBuilder.append:(LString;)LStringBuilder;" and dyn_toks and dyn_toks[-1].startswith(b"LDC:S:"):
                    lit = dyn_toks.pop()[6:].decode("utf-8", "replace")
                    recipe_parts.append(lit)
                elif tok == b"\xb6StringBuilder.append:(C)LStringBuilder;" and dyn_toks:
                    ch = _extract_char_const(dyn_toks[-1])
                    if ch is not None:
                        dyn_toks.pop()
                        recipe_parts.append(ch)
                    else:
                        recipe_parts.append("\x01")
                else:
                    recipe_parts.append("\x01")
                i += 1
                continue

            if initialized and tok == b"\xb6StringBuilder.toString:()LString;":
                frames.pop()
                recipe = "".join(recipe_parts)
                target_out = frames[-1][1] if frames else out
                if frames:
                    frames[-1][0].extend(raw_toks)
                    frames[-1][0].append(tok)
                target_out.extend(dyn_toks)
                if "\x01" not in recipe:
                    target_out.append(b"LDC:S:" + recipe.encode("utf-8"))
                else:
                    target_out.append(b"STR_CONCAT:" + recipe.encode("utf-8"))
                i += 1
                continue

            _emit_to_target(tok)
            i += 1
            continue

        out.append(tok)
        i += 1

    if frames:
        _abort_all_frames()

    # Step B: N6/N11 (`Objects.requireNonNull + pop` <-> `Object.getClass + pop`) and N9 (duplicate checkcast)
    final: list[bytes] = []
    j = 0
    m = len(out)
    while j < m:
        t = out[j]
        if (
            j + 1 < m
            and out[j + 1] == b"\x57"
            and t in (b"\xb6Object.getClass:()LClass;", b"\xb8Objects.requireNonNull:(LObject;)LObject;")
        ):
            final.append(b"NULL_CHECK_POP")
            j += 2
            continue
        if t.startswith(b"\xc0") and final and final[-1] == t:
            j += 1
            continue
        final.append(t)
        j += 1

    # Step C: Strip compiler-inserted `String.valueOf:(LObject;)LString;` on direct
    # operand-stack arguments of `STR_CONCAT:` (JDK 11+ JEP 280 / JDK-8222852).
    if any(tok.startswith(b"STR_CONCAT:") for tok in final):
        drop_indices: set[int] = set()
        for k, tok in enumerate(final):
            if not tok.startswith(b"STR_CONCAT:"):
                continue
            n_args = tok[11:].count(b"\x01")
            if n_args <= 0:
                continue
            h = n_args
            min_h = n_args
            idx = k - 1
            while idx >= 0 and min_h > 0:
                if idx in drop_indices:
                    idx -= 1
                    continue
                cur = final[idx]
                if cur == b"\xb8String.valueOf:(LObject;)LString;" and h == min_h:
                    drop_indices.add(idx)
                    idx -= 1
                    continue
                eff = _token_stack_effect(cur)
                if eff is None:
                    break
                pops, pushes = eff
                h_mid = h - pushes
                if h_mid < 0:
                    break
                if h_mid < min_h:
                    min_h = h_mid
                h = h_mid + pops
                idx -= 1
        if drop_indices:
            final = [tok for idx, tok in enumerate(final) if idx not in drop_indices]

    return final


def _token_stack_effect(tok: bytes) -> tuple[int, int] | None:
    """Return logical (pops, pushes) for expression tokens; None on barriers/control-flow."""
    if not tok:
        return None
    if tok.startswith(b"LDC:") or tok.startswith(b"LD:"):
        return (0, 1)
    if tok.startswith(b"IINC:"):
        return (0, 0)
    if tok.startswith(b"STR_CONCAT:"):
        return (tok[11:].count(b"\x01"), 1)
    if tok == b"NULL_CHECK_POP":
        return (1, 0)
    if tok.startswith((b"ST:", b"GOTO", b"JSR", b"TS:", b"LS:", b"EXC:", b"TGT", b"TRY_")):
        return None

    op = tok[0]
    tlen = len(tok)
    if op == 0xC4:  # wide
        if tlen >= 2 and 0x15 <= tok[1] <= 0x19:
            return (0, 1)
        if tlen >= 2 and tok[1] == 0x84:
            return (0, 0)
        return None
    if op in (0xB6, 0xB7, 0xB8, 0xB9, 0xBA):
        colon = tok.find(b":(")
        if colon < 0:
            return None
        desc = tok[colon + 1 :].decode("latin1")
        n_args = _count_desc_args(desc)
        pops = n_args if op in (0xB8, 0xBA) else (n_args + 1)
        pushes = 0 if desc.endswith(")V") else 1
        return (pops, pushes)
    if op in (0xB2, 0xBB, 0x14):  # getstatic, new, ldc2_w
        return (0, 1)
    if op in (0xB4, 0xBD, 0xC0, 0xC1):  # getfield, anewarray, checkcast, instanceof
        return (1, 1)
    if tlen <= 3:
        if op == 0x00 or op == 0x84:  # nop, iinc
            return (0, 0)
        if 0x01 <= op <= 0x11 or 0x15 <= op <= 0x2D:  # consts, bipush/sipush, local loads
            return (0, 1)
        if 0x2E <= op <= 0x35:  # array loads
            return (2, 1)
        if op == 0x59:  # dup
            return (1, 2)
        if 0x60 <= op <= 0x73 or 0x78 <= op <= 0x83 or 0x94 <= op <= 0x98:
            return (2, 1)
        if 0x74 <= op <= 0x77 or 0x85 <= op <= 0x93 or op in (0xBC, 0xBE):
            return (1, 1)
    return None


# --------------------------------------------------------------------------- Pure-Python Bytecode Semantic Graph Triplets (VGraph / Jaralyzer)

def _hash_label(tag: str) -> str:
    return hashlib.sha1(tag.encode("utf-8", "replace")).hexdigest()[:12]


def _semantic_node_label(tok: bytes) -> tuple[str | None, int, int]:
    """Map a normalized bytecode token to `(canonical_node_label, pops, pushes)`.

    Returns `(None, ...)` for transparent plumbing instructions (`LD:*`, `ST:*`, `dup`, `pop`, `nop`, `TGT`).
    """
    if not tok:
        return (None, 0, 0)
    if tok.startswith(b"LDC:"):
        return ("N:" + _hash_label(tok.decode("utf-8", "replace")), 0, 1)
    if tok.startswith(b"STR_CONCAT:"):
        return ("N:" + _hash_label(tok.decode("utf-8", "replace")), tok[11:].count(b"\x01"), 1)
    if tok == b"NULL_CHECK_POP":
        return ("N:NULL_CHECK", 1, 0)
    if tok.startswith(b"IINC:"):
        # Retain delta constant only (slot-invariant!)
        parts = tok.rsplit(b":", 1)
        delta = parts[1].decode("ascii", "replace") if len(parts) == 2 else "1"
        return (f"N:IINC:{delta}", 0, 0)
    if tok.startswith((b"TS:", b"LS:")):
        return ("N:" + _hash_label(tok.decode("latin1")), 1, 0)
    if tok.startswith(b"GOTO:"):
        return (tok.decode("ascii"), 0, 0)

    op = tok[0]
    tlen = len(tok)
    if op in (0xB6, 0xB7, 0xB8, 0xB9, 0xBA):
        colon = tok.find(b":(")
        if colon >= 0:
            desc = tok[colon + 1 :].split(b"|", 1)[0].decode("latin1")
            n_args = _count_desc_args(desc)
            pops = n_args if op in (0xB8, 0xBA) else (n_args + 1)
            pushes = 0 if desc.endswith(")V") else 1
        else:
            pops, pushes = 1, 1
        return ("N:" + _hash_label(tok.decode("utf-8", "replace")), pops, pushes)
    if op == 0xB2:  # getstatic
        return ("N:" + _hash_label(tok.decode("utf-8", "replace")), 0, 1)
    if op == 0xB3:  # putstatic
        return ("N:" + _hash_label(tok.decode("utf-8", "replace")), 1, 0)
    if op == 0xB4:  # getfield
        return ("N:" + _hash_label(tok.decode("utf-8", "replace")), 1, 1)
    if op == 0xB5:  # putfield
        return ("N:" + _hash_label(tok.decode("utf-8", "replace")), 2, 0)
    if op in (0xBB, 0x14):  # new, ldc2_w
        return ("N:" + _hash_label(tok.decode("utf-8", "replace")), 0, 1)
    if op in (0xBD, 0xC0, 0xC1):  # anewarray, checkcast, instanceof
        return ("N:" + _hash_label(tok.decode("utf-8", "replace")), 1, 1)
    if op == 0xC5:  # multianewarray
        dims = tok[1] if tlen >= 2 else 1
        return ("N:" + _hash_label(tok.decode("utf-8", "replace")), dims, 1)
    if tlen == 2 and op in (0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0xC6, 0xC7):  # unary if*
        return (f"N:IF{op:02x}_{chr(tok[1])}", 1, 0)
    if tlen == 2 and op in (0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6):  # binary if_cmp*
        return (f"N:IF{op:02x}_{chr(tok[1])}", 2, 0)
    if tlen <= 3:
        if 0x01 <= op <= 0x11:  # literal consts, bipush, sipush
            return ("N:" + _hash_label(tok.hex()), 0, 1)
        if 0x2E <= op <= 0x35:  # array loads
            return (f"N:OP{op:02x}", 2, 1)
        if 0x4F <= op <= 0x56:  # array stores
            return (f"N:OP{op:02x}", 3, 0)
        if 0x60 <= op <= 0x73 or 0x78 <= op <= 0x83 or 0x94 <= op <= 0x98:  # binary arith/cmp
            return (f"N:OP{op:02x}", 2, 1)
        if 0x74 <= op <= 0x77 or 0x85 <= op <= 0x93 or op in (0xBC, 0xBE):  # unary arith/conv/newarray/arraylength
            return (f"N:OP{op:02x}", 1, 1)
        if 0xAC <= op <= 0xB0:  # typed return
            return ("N:RET", 1, 0)
        if op == 0xB1:  # void return
            return ("N:VRET", 0, 0)
        if op == 0xBF:  # athrow
            return ("N:ATHROW", 1, 0)
        if op in (0xC2, 0xC3):  # monitorenter / monitorexit
            return (f"N:MON{op:02x}", 1, 0)
    return (None, 0, 0)


def extract_method_triplets(norm_tokens: tuple[bytes, ...] | list[bytes]) -> dict[str, int]:
    """Extract pure-Python intra-procedural Bytecode Semantic Graph Triplets `(src, edge, dst)`.

    Inspired by VGraph (EuroS&P 2020) and Jaralyzer (ICSE 2026):
      - `CFG_SEQ`: sequential control flow between adjacent semantic operations in a basic block
      - `CFG_BR`: conditional branch / switch / back-edge control transitions
      - `CFG_EXC`: semantic operation protected by a typed `try-catch` handler `TRY_H:<ExcType>`
      - `DFG_OP`: data dependency from operand-stack producer (or reaching-definition local producer)
                  directly to consumer, making triplets invariant to local-slot indices & stack ops
      - `NODE`: semantic node presence anchor (handles minimal 1-statement methods such as `readObject`)
    """
    counts: collections.Counter[str] = collections.Counter()
    stack: list[str] = []
    local_defs: dict[bytes, str] = {}
    active_try: list[str] = []
    prev_sem: str | None = None
    pending_branch: str | None = None

    def _emit_triplet(src: str, edge: str, dst: str) -> None:
        key = hashlib.sha1(f"{src}|{edge}|{dst}".encode("ascii")).hexdigest()[:14]
        counts[f"T:{edge}:{key}"] += 1

    for tok in norm_tokens:
        if not tok or tok.startswith(b"EXC:"):
            continue

        # Typed try-catch structural boundaries
        if tok.startswith(b"TRY_S:"):
            active_try.append(tok[6:].decode("utf-8", "replace"))
            continue
        if tok.startswith(b"TRY_E:"):
            etype = tok[6:].decode("utf-8", "replace")
            if etype in active_try:
                active_try.remove(etype)
            continue
        if tok.startswith(b"TRY_H:"):
            etype = tok[6:].decode("utf-8", "replace")
            hnode = "H:" + _hash_label(etype)
            counts[f"N:{hnode}"] += 1
            stack.clear()
            stack.append(hnode)
            prev_sem = hnode
            pending_branch = None
            continue
        if tok == b"TGT":
            # Basic-block join boundary: keep local_defs (conservative reaching-defs), clear stack only on fallthrough break
            if pending_branch is not None:
                prev_sem = pending_branch
                pending_branch = None
            continue

        # Transparent local-variable load/store wiring (slot-invariant via reaching definitions!)
        if tok.startswith(b"LD:"):
            slot = tok[3:]  # e.g. b"A:P0" or b"I:L1"
            if slot in local_defs:
                stack.append(local_defs[slot])
            elif b":P" in slot:
                stack.append("PARAM:" + slot.decode("ascii", "replace"))
            else:
                stack.append("LOCAL")
            continue
        if tok.startswith(b"ST:"):
            slot = tok[3:]
            val = stack.pop() if stack else "LOCAL"
            local_defs[slot] = val
            continue

        # Legacy un-renamed local opcodes (if called on synthetic raw token streams)
        if len(tok) == 1:
            op = tok[0]
            if 0x1A <= op <= 0x2D:
                stack.append("LOCAL")
                continue
            if 0x3B <= op <= 0x4E:
                if stack:
                    stack.pop()
                continue
            if op == 0x57:  # pop
                if stack:
                    stack.pop()
                continue
            if op == 0x58:  # pop2
                for _ in range(min(2, len(stack))):
                    stack.pop()
                continue
            if op == 0x59:  # dup
                if stack:
                    stack.append(stack[-1])
                continue
            if op == 0x5F:  # swap
                if len(stack) >= 2:
                    stack[-1], stack[-2] = stack[-2], stack[-1]
                continue
            if op in (0x5A, 0x5B, 0x5C, 0x5D, 0x5E):  # dup_x*
                if stack:
                    stack.append(stack[-1])
                continue

        node, pops, pushes = _semantic_node_label(tok)
        if node is None:
            continue

        # Node anchor
        counts[node] += 1

        # Data-flow edges (`DFG_OP`) from popped stack operands to current semantic consumer
        if pops > 0:
            consumed: list[str] = []
            for _ in range(pops):
                if stack:
                    consumed.append(stack.pop())
            for prod in consumed:
                if prod and prod != "LOCAL":
                    _emit_triplet(prod, "DFG", node)

        # Control-flow edges (`CFG_SEQ` / `CFG_BR`)
        if pending_branch is not None:
            _emit_triplet(pending_branch, "CFG_BR", node)
            pending_branch = None
        elif prev_sem is not None:
            _emit_triplet(prev_sem, "CFG_SEQ", node)

        # Exception-handler protection edges (`CFG_EXC`)
        if active_try:
            for etype in sorted(set(active_try)):
                _emit_triplet(node, "CFG_EXC", "H:" + _hash_label(etype))

        # Push produced value onto abstract operand stack
        if pushes > 0:
            stack.append(node)

        # Update control-flow predecessor state
        if node in ("N:RET", "N:VRET", "N:ATHROW") or node.startswith("GOTO:"):
            prev_sem = None
            pending_branch = node if node == "GOTO:B" else None
            stack.clear()
        elif node.startswith("N:IF") or tok.startswith((b"TS:", b"LS:")):
            prev_sem = node
            pending_branch = node
        else:
            prev_sem = node

    return dict(counts)


# --------------------------------------------------------------------------- Data structures

@dataclass
class MethodInfo:
    name: str
    desc: str  # unqualified descriptor
    access_flags: int
    raw_hash: str  # exact relocation-safe bytecode hash (16 hex)
    norm_hash: str  # compiler/target-tolerant normalized hash (16 hex)
    calls: list[tuple[str, str, str]] = field(default_factory=list)  # (callee_simple_cls, callee_method, callee_unq_desc)
    full_calls: list[tuple[int, str, str, str]] = field(default_factory=list)  # (opcode, raw_internal_cls, callee_method, raw_desc)
    lambda_targets: list[tuple[str, str, str]] = field(default_factory=list)  # (raw_internal_cls, target_method, raw_desc)
    raw_desc: str = ""
    has_code: bool = True
    norm_tokens: tuple[bytes, ...] = ()  # Populated only when `keep_tokens=True`
    triplets: dict[str, int] = field(default_factory=dict)  # Populated only when `keep_graph=True`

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
    annotations: list[str] = field(default_factory=list)

    @property
    def is_serializable(self) -> bool:
        return any(
            iface in SERIALIZABLE_IFACES or iface.rsplit("/", 1)[-1] in SERIALIZABLE_IFACES
            for iface in self.interfaces
        )

    @property
    def is_interface(self) -> bool:
        return bool(self.access_flags & ACC_INTERFACE)

    @property
    def is_informative(self) -> bool:
        """True if class carries non-trivial executable bytecode."""
        if self.simple_name in ("module-info", "package-info"):
            return False
        if self.access_flags & (ACC_MODULE | ACC_ANNOTATION | ACC_SYNTHETIC):
            return False
        return any(m.has_code and not m.is_synthetic for m in self.methods.values())

    def raw_method_map(self) -> dict[tuple[str, str], str]:
        return {k: m.raw_hash for k, m in self.methods.items() if m.has_code}

    def norm_method_map(self) -> dict[tuple[str, str], str]:
        return {k: m.norm_hash for k, m in self.methods.items() if m.has_code}


def _parse_annotation_types(data: bytes, start: int, end: int, raw_utf: Any) -> list[str]:
    """Extract top-level annotation internal class names from Runtime[In]VisibleAnnotations."""
    out: list[str] = []
    if start + 2 > end:
        return out
    try:
        n_ann = struct.unpack_from(">H", data, start)[0]
        p = start + 2

        def _skip_elem_val(pos: int) -> int:
            if pos >= end:
                return end
            tag = chr(data[pos])
            pos += 1
            if tag in "BCDFIJSZs":
                return pos + 2
            if tag == "e":
                return pos + 4
            if tag == "c":
                return pos + 2
            if tag == "@":
                return _skip_ann(pos)
            if tag == "[":
                if pos + 2 > end:
                    return end
                cnt = struct.unpack_from(">H", data, pos)[0]
                pos += 2
                for _ in range(cnt):
                    pos = _skip_elem_val(pos)
                return pos
            return end

        def _skip_ann(pos: int) -> int:
            if pos + 4 > end:
                return end
            n_pairs = struct.unpack_from(">H", data, pos + 2)[0]
            pos += 4
            for _ in range(n_pairs):
                pos = _skip_elem_val(pos + 2)
            return pos

        for _ in range(n_ann):
            if p + 4 > end:
                break
            t_idx = struct.unpack_from(">H", data, p)[0]
            tdesc = raw_utf(t_idx)
            if tdesc.startswith("L") and tdesc.endswith(";"):
                out.append(tdesc[1:-1])
            p = _skip_ann(p)
    except Exception:
        pass
    return out


def parse_classfile(
    data: bytes,
    *,
    collect_calls: bool = False,
    keep_tokens: bool = False,
    keep_graph: bool = False,
    origin: str = "",
) -> ClassInfo:
    """Parse a JVM .class binary buffer into ClassInfo with raw, PyNorm v5 & optional graph fingerprints."""
    if len(data) < 24 or data[:4] != b"\xCA\xFE\xBA\xBE":
        raise ValueError("Not a valid JVM classfile")

    unpack_u2 = struct.Struct(">H").unpack_from
    unpack_i2 = struct.Struct(">h").unpack_from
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
        elif t == 3:
            cp[i] = (3, data[p + 1 : p + 5].hex())
            p += 5
        elif t == 4:
            cp[i] = (4, "F:" + data[p + 1 : p + 5].hex())
            p += 5
        elif t == 5:
            cp[i] = (5, data[p + 1 : p + 9].hex())
            p += 9
            i += 1
        elif t == 6:
            cp[i] = (6, "D:" + data[p + 1 : p + 9].hex())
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
        if t in (1, 3, 4, 5, 6):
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

    def invoke_target_full(k: int) -> tuple[str, str, str, str, str] | None:
        """Return (raw_internal_cls, simple_cls, method_name, unq_desc, raw_desc) for Methodref/InterfaceMethodref."""
        if k <= 0 or k >= n:
            return None
        e = cp[k]
        if e is None or e[0] not in (10, 11):
            return None
        cls_e = cp[e[1]] if 0 < e[1] < n else None
        nt_e = cp[e[2]] if 0 < e[2] < n else None
        if not cls_e or cls_e[0] != 7 or not nt_e or nt_e[0] != 12:
            return None
        raw_cls = raw_utf(cls_e[1])
        cname = unq_name(raw_cls)
        mname = raw_utf(nt_e[1])
        raw_d = raw_utf(nt_e[2])
        mdesc = unq_desc(raw_d)
        return (raw_cls, cname, mname, mdesc, raw_d)

    access_flags, this_idx, super_idx = unpack_u2(data, p)[0], unpack_u2(data, p + 2)[0], unpack_u2(data, p + 4)[0]
    p += 6
    internal_name = raw_class_name(this_idx)
    super_name = raw_class_name(super_idx) if super_idx else ""
    simple_name = internal_name.rsplit("/", 1)[-1] if internal_name else ""
    package = internal_name.rsplit("/", 1)[0] if "/" in internal_name else ""
    nest_host = internal_name.split("$", 1)[0] if internal_name else ""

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

    # Pass through Methods header to collect raw Code/Exception slices & private-method table
    nm = unpack_u2(data, p)[0]
    p += 2
    raw_methods: list[tuple[int, str, str, str, bytes | None, int, int]] = []
    private_methods: set[tuple[str, str]] = set()
    for _ in range(nm):
        m_acc = unpack_u2(data, p)[0]
        mname = raw_utf(unpack_u2(data, p + 2)[0])
        raw_mdesc = raw_utf(unpack_u2(data, p + 4)[0])
        mdesc = unq_desc(raw_mdesc)
        na = unpack_u2(data, p + 6)[0]
        p += 8
        if (m_acc & ACC_PRIVATE) and mname != "<init>":
            private_methods.add((mname, mdesc))
        code_bytes: bytes | None = None
        exc_pos = 0
        exc_cnt = 0
        for _ in range(na):
            an = raw_utf(unpack_u2(data, p)[0])
            al = unpack_u4(data, p + 2)[0]
            if an == "Code":
                cl = unpack_u4(data, p + 10)[0]
                code_bytes = data[p + 14 : p + 14 + cl]
                exc_pos = p + 14 + cl
                exc_cnt = unpack_u2(data, exc_pos)[0]
            p += 6 + al
        raw_methods.append((m_acc, mname, mdesc, raw_mdesc, code_bytes, exc_pos, exc_cnt))

    # Parse Class Attributes for `BootstrapMethods` (JVM Spec §4.7.23) & class annotations
    bootstrap_methods: list[tuple[int, list[int]]] = []
    annotations: list[str] = []
    if p + 2 <= len(data):
        n_cls_attrs = unpack_u2(data, p)[0]
        p += 2
        for _ in range(n_cls_attrs):
            if p + 6 > len(data):
                break
            an = raw_utf(unpack_u2(data, p)[0])
            al = unpack_u4(data, p + 2)[0]
            attr_start = p + 6
            attr_end = min(len(data), attr_start + al)
            if an == "BootstrapMethods" and attr_start + 2 <= attr_end:
                num_bsm = unpack_u2(data, attr_start)[0]
                bp = attr_start + 2
                for _ in range(num_bsm):
                    if bp + 4 > attr_end:
                        break
                    bsm_ref = unpack_u2(data, bp)[0]
                    num_args = unpack_u2(data, bp + 2)[0]
                    bp += 4
                    args = [unpack_u2(data, bp + 2 * k)[0] for k in range(num_args)]
                    bp += 2 * num_args
                    bootstrap_methods.append((bsm_ref, args))
            elif collect_calls and an in ("RuntimeVisibleAnnotations", "RuntimeInvisibleAnnotations"):
                annotations.extend(_parse_annotation_types(data, attr_start, attr_end, raw_utf))
            p = attr_start + al

    def _resolve_indy_concat_recipe(cp_idx: int) -> str | None:
        e = cp[cp_idx] if 0 < cp_idx < n else None
        if e is None or e[0] != 18:
            return None
        bsm_idx, nt_idx = e[1], e[2]
        nt_e = cp[nt_idx] if 0 < nt_idx < n else None
        if not nt_e or nt_e[0] != 12:
            return None
        iname = raw_utf(nt_e[1])
        idesc = unq_desc(raw_utf(nt_e[2]))
        if iname == "makeConcat":
            return "\x01" * _count_desc_args(idesc)
        if iname != "makeConcatWithConstants":
            return None
        if 0 <= bsm_idx < len(bootstrap_methods):
            _, bsm_args = bootstrap_methods[bsm_idx]
            if bsm_args:
                raw_rec = sym(bsm_args[0])
                rec = raw_rec[2:] if raw_rec.startswith("S:") else raw_rec
                if "\x02" in rec and len(bsm_args) > 1:
                    out_chars: list[str] = []
                    arg_i = 1
                    for ch in rec:
                        if ch == "\x02" and arg_i < len(bsm_args):
                            cs = sym(bsm_args[arg_i])
                            out_chars.append(cs[2:] if cs.startswith("S:") else cs)
                            arg_i += 1
                        else:
                            out_chars.append(ch)
                    rec = "".join(out_chars)
                return rec
        return "\x01" * _count_desc_args(idesc)

    def _resolve_lambda_target(cp_idx: int) -> tuple[str, str, str] | None:
        """Resolve concrete MethodHandle target from `LambdaMetafactory` invokedynamic."""
        e = cp[cp_idx] if 0 < cp_idx < n else None
        if e is None or e[0] != 18:
            return None
        bsm_idx = e[1]
        if not (0 <= bsm_idx < len(bootstrap_methods)):
            return None
        bsm_mh, bsm_args = bootstrap_methods[bsm_idx]
        if "LambdaMetafactory" not in sym(bsm_mh) or len(bsm_args) < 2:
            return None
        mh = cp[bsm_args[1]] if 0 < bsm_args[1] < n else None
        if mh is None or mh[0] != 15:
            return None
        tgt = invoke_target_full(mh[2])
        if tgt is None:
            return None
        return (tgt[0], tgt[2], tgt[4])

    # Tokenize & hash each method with full access to `BootstrapMethods`, `private_methods`, and alpha-renaming
    methods: dict[tuple[str, str], MethodInfo] = {}
    oplen = OPLEN
    cp_u2 = CP_U2

    for m_acc, mname, mdesc, raw_mdesc, code, exc_pos, n_exc in raw_methods:
        has_code = code is not None
        raw_hex = ""
        norm_hex = ""
        calls_set: set[tuple[str, str, str]] = set()
        full_calls_set: set[tuple[int, str, str, str]] = set()
        lambda_targets_set: set[tuple[str, str, str]] = set()
        saved_tokens: tuple[bytes, ...] = ()
        triplets: dict[str, int] = {}

        if code is not None:
            h_raw = hashlib.sha256(mdesc.encode())
            norm_tokens: list[bytes] = []
            token_pcs: list[int] = []
            branch_targets: set[int] = set()
            needs_peephole = False

            # jNorm Step 4 (ECOOP 2024 §3.4): deterministic first-use per-type local canonicalization (`<type><index>`)
            param_slots = _count_param_slots(raw_mdesc, bool(m_acc & ACC_STATIC))
            local_map: dict[tuple[bytes, int], int] = {}
            type_counts: dict[bytes, int] = {}

            def _canon_slot(tcode: bytes, raw_slot: int) -> bytes:
                if raw_slot < param_slots:
                    return f"P{raw_slot}".encode("ascii")
                key = (tcode, raw_slot)
                mapped = local_map.get(key)
                if mapped is None:
                    mapped = type_counts.get(tcode, 0)
                    type_counts[tcode] = mapped + 1
                    local_map[key] = mapped
                return f"L{mapped}".encode("ascii")

            pc = 0
            code_len = len(code)
            while pc < code_len:
                op = code[pc]
                cur_pc = pc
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
                    if op == 0xAA:
                        norm_tokens.append(b"TS:" + struct.pack(">ii", lo, hi))
                    else:
                        keys = [unpack_i4(code, q + 8 + 8 * k)[0] for k in range(np_)]
                        norm_tokens.append(b"LS:" + ",".join(str(x) for x in keys).encode())
                    token_pcs.append(cur_pc)
                    pc = end
                elif op == 0xC4:  # wide
                    sub_op = code[pc + 1]
                    ln = 6 if sub_op == 0x84 else 4
                    chunk = code[pc : pc + ln]
                    h_raw.update(chunk)
                    idx_u2 = unpack_u2(code, pc + 2)[0]
                    if sub_op in _LOCAL_LOAD_TYPES:
                        tc = _LOCAL_LOAD_TYPES[sub_op]
                        norm_tokens.append(b"LD:" + tc + b":" + _canon_slot(tc, idx_u2))
                    elif sub_op in _LOCAL_STORE_TYPES:
                        tc = _LOCAL_STORE_TYPES[sub_op]
                        norm_tokens.append(b"ST:" + tc + b":" + _canon_slot(tc, idx_u2))
                    elif sub_op == 0x84:
                        delta = unpack_i2(code, pc + 4)[0]
                        norm_tokens.append(b"IINC:" + _canon_slot(b"I", idx_u2) + b":" + str(delta).encode("ascii"))
                    else:
                        norm_tokens.append(chunk)
                    token_pcs.append(cur_pc)
                    pc += ln
                elif op == _OP_LDC:
                    s_val = sym(code[pc + 1]).encode()
                    h_raw.update(b"\x12" + s_val + b"\0")
                    norm_tokens.append(b"LDC:" + s_val)
                    token_pcs.append(cur_pc)
                    pc += 2
                elif op in cp_u2:
                    cp_idx = unpack_u2(code, pc + 1)[0]
                    s_val_str = sym(cp_idx)
                    s_val = s_val_str.encode()
                    h_raw.update(bytes([op]) + s_val + b"\0")
                    extra = oplen[op] - 2
                    if op == 0xC5:
                        h_raw.update(code[pc + 3 : pc + 4])

                    tgt_full = invoke_target_full(cp_idx) if op in INVOKE_OPS else None
                    if collect_calls and tgt_full:
                        calls_set.add((tgt_full[1], tgt_full[2], tgt_full[3]))
                        full_calls_set.add((op, tgt_full[0], tgt_full[2], tgt_full[4]))

                    if op == _OP_LDC_W:
                        norm_tokens.append(b"LDC:" + s_val)
                    elif op == _OP_INVOKEDYNAMIC:
                        recipe = _resolve_indy_concat_recipe(cp_idx)
                        if recipe is not None:
                            h_raw.update(b"BSM:" + recipe.encode("utf-8") + b"\0")
                            if "\x01" not in recipe:
                                norm_tokens.append(b"LDC:S:" + recipe.encode("utf-8"))
                            else:
                                norm_tokens.append(b"STR_CONCAT:" + recipe.encode("utf-8"))
                                needs_peephole = True
                        else:
                            if collect_calls:
                                lam = _resolve_lambda_target(cp_idx)
                                if lam is not None:
                                    lambda_targets_set.add(lam)
                            ie = cp[cp_idx] if 0 < cp_idx < n else None
                            if ie and ie[0] == 18 and 0 <= ie[1] < len(bootstrap_methods):
                                bsm_mh, bsm_args = bootstrap_methods[ie[1]]
                                bsm_sig = f"BSM:{sym(bsm_mh)}:{','.join(sym(a) for a in bsm_args)}"
                                h_raw.update((bsm_sig + "\0").encode("utf-8"))
                                norm_tokens.append(bytes([op]) + s_val + b"|" + bsm_sig.encode("utf-8"))
                            else:
                                norm_tokens.append(bytes([op]) + s_val)
                    elif op == _OP_INVOKESPECIAL and tgt_full is not None:
                        raw_cls, _sc, cmname, cmdesc, _rd = tgt_full
                        is_private_self = (
                            cmname != "<init>"
                            and raw_cls != super_name
                            and (
                                (raw_cls == internal_name and (cmname, cmdesc) in private_methods)
                                or (nest_host and raw_cls != internal_name and raw_cls.split("$", 1)[0] == nest_host)
                            )
                        )
                        norm_op = _OP_INVOKEVIRTUAL if is_private_self else op
                        norm_tokens.append(bytes([norm_op]) + s_val)
                    elif op == _OP_INVOKEINTERFACE and s_val_str == "CharSequence.toString:()LString;":
                        norm_tokens.append(b"\xb6Object.toString:()LString;")
                    elif (
                        op == _OP_INVOKEVIRTUAL
                        and tgt_full is not None
                        and tgt_full[1] in _BUFFER_SUBCLASSES
                        and tgt_full[2] in _BUFFER_COVARIANT_METHODS
                    ):
                        _rc, sc, cmname, cmdesc, _rd = tgt_full
                        cov_suffix = f")L{sc};"
                        if cmdesc.endswith(cov_suffix):
                            cmdesc = cmdesc[: -len(cov_suffix)] + ")LBuffer;"
                        norm_tokens.append(bytes([op]) + f"{sc}.{cmname}:{cmdesc}".encode())
                    else:
                        if (
                            (op == 0xBB and s_val_str == "C:StringBuilder")
                            or op == 0xC0
                            or (op == _OP_INVOKESTATIC and s_val_str.endswith(".class$:(LString;)LClass;"))
                        ):
                            needs_peephole = True
                        if op == 0xC5:
                            norm_tokens.append(bytes([op, code[pc + 3]]) + s_val)
                        else:
                            norm_tokens.append(bytes([op]) + s_val)
                    token_pcs.append(cur_pc)
                    pc += 3 + extra
                else:
                    step = 1 + oplen[op]
                    chunk = code[pc : pc + step]
                    h_raw.update(chunk)
                    if op == 0x57:
                        needs_peephole = True
                    # Local-variable alpha-renaming (jNorm Step 4, per-type `<type><index>`)
                    if op in _LOCAL_LOAD_TYPES:
                        tc = _LOCAL_LOAD_TYPES[op]
                        norm_tokens.append(b"LD:" + tc + b":" + _canon_slot(tc, code[pc + 1]))
                    elif 0x1A <= op <= 0x2D:
                        grp = (op - 0x1A) // 4
                        slot = (op - 0x1A) % 4
                        tcode = (b"I", b"L", b"F", b"D", b"A")[grp]
                        norm_tokens.append(b"LD:" + tcode + b":" + _canon_slot(tcode, slot))
                    elif op in _LOCAL_STORE_TYPES:
                        tc = _LOCAL_STORE_TYPES[op]
                        norm_tokens.append(b"ST:" + tc + b":" + _canon_slot(tc, code[pc + 1]))
                    elif 0x3B <= op <= 0x4E:
                        grp = (op - 0x3B) // 4
                        slot = (op - 0x3B) % 4
                        tcode = (b"I", b"L", b"F", b"D", b"A")[grp]
                        norm_tokens.append(b"ST:" + tcode + b":" + _canon_slot(tcode, slot))
                    elif op == 0x84:  # iinc
                        slot = code[pc + 1]
                        delta = struct.unpack_from(">b", code, pc + 2)[0]
                        norm_tokens.append(b"IINC:" + _canon_slot(b"I", slot) + b":" + str(delta).encode("ascii"))
                    elif op == _OP_GOTO:
                        off = unpack_i2(code, pc + 1)[0]
                        branch_targets.add(cur_pc + off)
                        norm_tokens.append(b"GOTO:B" if off < 0 else b"GOTO:F")
                    elif op == _OP_GOTO_W:
                        off = unpack_i4(code, pc + 1)[0]
                        branch_targets.add(cur_pc + off)
                        norm_tokens.append(b"GOTO:B" if off < 0 else b"GOTO:F")
                    elif op in (_OP_JSR, _OP_JSR_W):
                        norm_tokens.append(b"JSR")
                    elif 0x99 <= op <= 0xA6 or op in (0xC6, 0xC7):
                        off = unpack_i2(code, pc + 1)[0]
                        branch_targets.add(cur_pc + off)
                        norm_tokens.append(bytes([op]) + (b"B" if off < 0 else b"F"))
                    else:
                        norm_tokens.append(chunk)
                    token_pcs.append(cur_pc)
                    pc += step

            # Parse exception table and collect typed try-catch boundary events
            exc_types: list[str] = []
            exc_events: dict[int, list[bytes]] = collections.defaultdict(list)
            for k in range(n_exc):
                s_, e_, hd, ct = unpack_4u2(data, exc_pos + 2 + 8 * k)
                ct_sym = sym(ct) if ct else "any"
                h_raw.update(f"X{s_},{e_},{hd},{ct_sym}".encode())
                exc_types.append(ct_sym)
                if ct != 0:
                    ct_b = ct_sym.encode()
                    exc_events[s_].append(b"TRY_S:" + ct_b)
                    exc_events[e_].append(b"TRY_E:" + ct_b)
                    exc_events[hd].append(b"TRY_H:" + ct_b)

            if branch_targets or exc_events:
                marked: list[bytes] = []
                prev_pc = -1
                for t_pc, tok in zip(token_pcs, norm_tokens):
                    if t_pc != prev_pc:
                        if exc_events and t_pc in exc_events:
                            marked.extend(sorted(set(exc_events[t_pc])))
                        if t_pc in branch_targets:
                            marked.append(b"TGT")
                        prev_pc = t_pc
                    marked.append(tok)
                if exc_events and code_len in exc_events:
                    marked.extend(sorted(set(exc_events[code_len])))
                norm_tokens = marked

            if needs_peephole:
                norm_tokens = _peephole_normalize(norm_tokens)

            if exc_types:
                norm_tokens.append(b"EXC:" + ",".join(sorted(exc_types)).encode())

            raw_hex = h_raw.hexdigest()[:16]
            norm_hex = hashlib.sha256(b"|".join([mdesc.encode(), *norm_tokens])).hexdigest()[:16]
            if keep_tokens:
                saved_tokens = tuple(norm_tokens)
            if keep_graph:
                triplets = extract_method_triplets(norm_tokens)

        methods[(mname, mdesc)] = MethodInfo(
            name=mname,
            desc=mdesc,
            access_flags=m_acc,
            raw_hash=raw_hex,
            norm_hash=norm_hex,
            calls=sorted(calls_set) if collect_calls else [],
            full_calls=sorted(full_calls_set) if collect_calls else [],
            lambda_targets=sorted(lambda_targets_set) if collect_calls else [],
            raw_desc=raw_mdesc,
            has_code=has_code,
            norm_tokens=saved_tokens,
            triplets=triplets,
        )

    # Compute normalized class fingerprint (compiler/target/relocation tolerant)
    sig_parts: list[str] = []
    for (mn, md), minfo in sorted(methods.items()):
        if minfo.is_synthetic and not mn.startswith("lambda$"):
            continue
        if minfo.has_code:
            sig_parts.append(f"M:{mn}{md}={minfo.norm_hash}")
        else:
            sig_parts.append(f"A:{mn}{md}")
    if not sig_parts:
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
        annotations=sorted(set(annotations)) if annotations else [],
    )


# --------------------------------------------------------------------------- Statistical Obfuscation Detection

def _name_shape(simple: str) -> str:
    return _SHAPE_NUM_RE.sub("9", _SHAPE_LO_RE.sub("a", _SHAPE_HI_RE.sub("A", simple)))


def binom_sf(k: int, n: int, p: float) -> float:
    """Exact one-sided Binomial upper tail P(X >= k | n, p) computed stably in log-space."""
    if k <= 0:
        return 1.0
    if k > n or p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0
    lp = math.log(p)
    lq = math.log(1.0 - p)
    ln_n = math.lgamma(n + 1)
    if k <= n * p:
        cdf = 0.0
        for j in range(0, k):
            cdf += math.exp(ln_n - math.lgamma(j + 1) - math.lgamma(n - j + 1) + j * lp + (n - j) * lq)
        return max(0.0, 1.0 - cdf)
    total = 0.0
    for j in range(k, n + 1):
        term = math.exp(ln_n - math.lgamma(j + 1) - math.lgamma(n - j + 1) + j * lp + (n - j) * lq)
        total += term
        if term < total * 1e-15:
            break
    return min(1.0, total)


def _shannon_and_gini(counts: collections.Counter[Any], total: int) -> tuple[float, float]:
    """Return `(normalized_shannon_entropy, gini_simpson_concentration)` over a frequency table."""
    if total <= 1 or not counts:
        return (1.0, 0.0)
    ent = 0.0
    gini_sq = 0.0
    for c in counts.values():
        if c <= 0:
            continue
        p = c / total
        ent -= p * math.log2(p)
        gini_sq += p * p
    h_norm = ent / math.log2(total)
    return (round(h_norm, 4), round(gini_sq, 4))


def _eval_obf_scope(
    top_names: list[str],
    member_flags: list[bool],
    alpha: float,
) -> tuple[list[str], dict[str, Any]]:
    top_level = len(top_names)
    short_top = sum(1 for s in top_names if _SHORT_IDENT_RE.fullmatch(s))

    distinct_top = list(set(top_names))
    n_dist = len(distinct_top)
    tpl_groups = collections.Counter((_name_shape(s), s[:2], s[-3:]) for s in distinct_top if len(s) <= 12)
    max_tpl_cnt = tpl_groups.most_common(1)[0][1] if tpl_groups else 0
    tpl_share = (max_tpl_cnt / n_dist) if n_dist else 0.0
    h_norm, gini_conc = _shannon_and_gini(tpl_groups, n_dist)

    parsed_n = len(member_flags)
    short_mem_classes = sum(1 for f in member_flags if f)

    p_cls = binom_sf(short_top, top_level, OBF_NULL_P0_CLASS) if (top_level > 0 and short_top > 0) else 1.0
    p_mem = binom_sf(short_mem_classes, parsed_n, OBF_NULL_P0_MEMBER) if (parsed_n > 0 and short_mem_classes > 0) else 1.0
    p_tpl = binom_sf(max_tpl_cnt, n_dist, OBF_NULL_P0_TEMPLATE) if (n_dist >= 5 and max_tpl_cnt >= 2) else 1.0

    reasons: list[str] = []
    if p_cls < alpha:
        reasons.append("class-names")
    if p_mem < alpha:
        reasons.append("member-names")
    if p_tpl < alpha:
        reasons.append("name-template")

    stats = {
        "top_level": top_level,
        "short_top_level": short_top,
        "parsed_for_members": parsed_n,
        "short_member_classes": short_mem_classes,
        "distinct_top_names": n_dist,
        "template_share": round(tpl_share, 4),
        "template_entropy_norm": h_norm,
        "template_gini_concentration": gini_conc,
        "p_class": float(f"{p_cls:.3e}"),
        "p_member": float(f"{p_mem:.3e}"),
        "p_template": float(f"{p_tpl:.3e}"),
        "min_p_value": float(f"{min(p_cls, p_mem, p_tpl):.3e}"),
        "alpha": alpha,
    }
    return reasons, stats


def detect_obfuscation(
    class_entries: list[str],
    parsed_classes: list[ClassInfo],
    *,
    alpha: float = OBF_ALPHA,
) -> tuple[bool, str, dict[str, Any]]:
    """Full-JAR + package-scoped statistical obfuscation detector (zero 120-class truncation).

    Applies exact one-sided Binomial hypothesis tests against empirical Maven Central null rates
    (`OBF_NULL_P0_CLASS`, `OBF_NULL_P0_MEMBER`, `OBF_NULL_P0_TEMPLATE`) at both whole-JAR level
    and per 2-segment package root (with Bonferroni correction across tested package scopes) so
    an obfuscated shaded library hidden inside a large clean fat JAR cannot be diluted.
    """
    all_top: list[str] = []
    pkg_top: dict[str, list[str]] = collections.defaultdict(list)
    for entry in class_entries:
        sn = entry.rsplit("/", 1)[-1].removesuffix(".class")
        if "$" in sn or sn in ("package-info", "module-info"):
            continue
        all_top.append(sn)
        pkg = entry.rsplit("/", 1)[0] if "/" in entry else ""
        root = "/".join(pkg.split("/")[:2]) if pkg else "<default>"
        pkg_top[root].append(sn)

    all_mem_flags: list[bool] = []
    pkg_mem_flags: dict[str, list[bool]] = collections.defaultdict(list)
    for ci in parsed_classes:
        non_ctor = [m.name for m in ci.methods.values() if m.name not in ("<init>", "<clinit>") and not m.is_synthetic]
        non_syn_fields = [fn for fn, _ in ci.fields]
        members = non_ctor + non_syn_fields
        if len(members) < 2:
            continue
        short_m = sum(1 for m in members if _SHORT_IDENT_RE.fullmatch(m))
        is_short_cls = (short_m / len(members)) >= 0.50
        all_mem_flags.append(is_short_cls)
        root = "/".join(ci.package.split("/")[:2]) if ci.package else "<default>"
        pkg_mem_flags[root].append(is_short_cls)

    reasons, stats = _eval_obf_scope(all_top, all_mem_flags, alpha)

    # Package-scoped testing with Bonferroni correction across non-trivial package roots
    scopes = sorted(r for r in (pkg_top.keys() | pkg_mem_flags.keys()) if len(pkg_top.get(r, ())) >= 5 or len(pkg_mem_flags.get(r, ())) >= 5)
    obf_pkgs: list[str] = []
    if len(scopes) > 1:
        pkg_alpha = alpha / len(scopes)
        pkg_reasons_set: set[str] = set()
        for sc in scopes:
            sc_reasons, _ = _eval_obf_scope(pkg_top.get(sc, []), pkg_mem_flags.get(sc, []), pkg_alpha)
            if sc_reasons:
                obf_pkgs.append(sc)
                pkg_reasons_set.update(sc_reasons)
        for r in ("class-names", "member-names", "name-template"):
            if r in pkg_reasons_set and r not in reasons:
                reasons.append(r)

    stats["obfuscated_packages"] = obf_pkgs
    stats["package_scopes_tested"] = len(scopes)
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


_ARCHIVE_EXTS = (".jar", ".war", ".ear", ".zip", ".aar", ".hpi", ".jpi", ".rar", ".sar", ".par", ".kar")


def _hides_classes(zf: zipfile.ZipFile, entry: zipfile.ZipInfo) -> bool:
    """Whether `entry` is an archive, under any file name, that holds classes or further archives."""
    if entry.is_dir() or entry.file_size < 4:
        return False
    try:
        with zf.open(entry) as f:
            if f.read(4) != b"PK\x03\x04":
                return False
        if entry.file_size > 128 * 1024 * 1024:
            return True
        with zipfile.ZipFile(io.BytesIO(zf.read(entry))) as inner:
            return any(n.lower().endswith((".class", *_ARCHIVE_EXTS)) for n in inner.namelist())
    except Exception:
        return True  # unreadable, so nobody can say what is inside


def iter_jar_classes(
    jar_path: Path,
    *,
    inspect_nested: bool = True,
    max_nested: int = MAX_NESTED_JARS,
    only_simple_names: set[str] | None = None,
    stats_out: dict[str, int] | None = None,
    unread_out: list[str] | None = None,
) -> Iterator[tuple[str, bytes, str]]:
    """Yield (internal_class_path, raw_bytes, origin_label) across a JAR/WAR/Spring Boot fat JAR.

    `unread_out` collects the entries that may hold wanted classes but were not read. Looking for them opens
    every other entry, so only callers that must know whether the reading was complete should pass it.
    """
    budget = [MAX_EXPANDED_BYTES]
    if stats_out is not None:
        stats_out.setdefault("nested_jars_scanned", 0)
        stats_out.setdefault("nested_jars_truncated", 0)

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
                    raw = zf.read(e)
                except Exception:
                    if unread_out is not None:
                        unread_out.append(fn)
                    continue
                yield (canon, raw, jar_path.name)
            elif inspect_nested and fn.lower().endswith(".jar"):
                if nested_count >= max_nested or e.file_size > 128 * 1024 * 1024:
                    if stats_out is not None:
                        stats_out["nested_jars_truncated"] += 1
                    if unread_out is not None:
                        unread_out.append(fn)
                    continue
                nested_count += 1
                if stats_out is not None:
                    stats_out["nested_jars_scanned"] += 1
                try:
                    payload = zf.read(e)
                    with zipfile.ZipFile(io.BytesIO(payload)) as inner:
                        inner_infos = _safe_zip_infolist(inner, budget)
                        for ie in inner_infos:
                            if not ie.filename.endswith(".class"):
                                if unread_out is not None and _hides_classes(inner, ie):
                                    unread_out.append(f"{fn}!/{ie.filename}")
                                continue
                            canon = _canonical_class_entry(ie.filename)
                            if only_simple_names is not None:
                                sn = canon[:-6].rsplit("/", 1)[-1]
                                if sn not in only_simple_names:
                                    continue
                            try:
                                raw = inner.read(ie)
                            except Exception:
                                if unread_out is not None:
                                    unread_out.append(f"{fn}!/{ie.filename}")
                                continue
                            yield (canon, raw, fn)
                except Exception:
                    if unread_out is not None:
                        unread_out.append(fn)
                    continue
            elif inspect_nested and unread_out is not None and _hides_classes(zf, e):
                unread_out.append(fn)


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
    nested_jars_scanned: int = 0
    nested_jars_truncated: int = 0
    informative_hashes: set[int] = field(default_factory=set)
    trivial_hashes: set[int] = field(default_factory=set)
    obfuscated_packages: list[str] = field(default_factory=list)


def analyze_jar(
    jar_path: Path,
    *,
    inspect_nested: bool = True,
    collect_calls: bool = False,
    keep_classes: bool = False,
) -> JarBytecodeProfile:
    """Analyze an entire JAR/WAR/Spring Boot archive in pure Python (single pass)."""
    norm_hashes: set[int] = set()
    informative_hashes: set[int] = set()
    hash_to_pkg: dict[int, str] = {}
    hash_to_names: dict[int, set[str]] = collections.defaultdict(set)
    class_entries: list[str] = []
    parsed_for_obf: list[ClassInfo] = []
    all_classes: list[ClassInfo] = []
    by_simple: dict[str, list[ClassInfo]] = collections.defaultdict(list)
    parse_errors = 0
    nested_stats: dict[str, int] = {}

    for canon, raw, origin in iter_jar_classes(jar_path, inspect_nested=inspect_nested, stats_out=nested_stats):
        class_entries.append(canon)
        try:
            ci = parse_classfile(raw, collect_calls=collect_calls, origin=origin)
        except Exception:
            parse_errors += 1
            continue
        h = ci.norm_class_hash
        norm_hashes.add(h)
        if ci.is_informative:
            informative_hashes.add(h)
        cname = ci.internal_name or canon[:-6]
        hash_to_names[h].add(cname)
        if ci.package and h not in hash_to_pkg:
            hash_to_pkg[h] = ci.package
        # Collect ALL classes (zero 120-class truncation!) for statistically valid full-JAR obfuscation detection
        parsed_for_obf.append(ci)
        if keep_classes or collect_calls:
            all_classes.append(ci)
            by_simple[ci.simple_name].append(ci)

    obf, obf_reason, obf_stats = detect_obfuscation(class_entries, parsed_for_obf)
    trivial_hashes = norm_hashes - informative_hashes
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
        nested_jars_scanned=nested_stats.get("nested_jars_scanned", 0),
        nested_jars_truncated=nested_stats.get("nested_jars_truncated", 0),
        informative_hashes=informative_hashes,
        trivial_hashes=trivial_hashes,
        obfuscated_packages=list(obf_stats.get("obfuscated_packages", [])),
    )


def extract_classes_by_simple_name(
    jar_path: Path,
    simple_names: set[str],
    *,
    inspect_nested: bool = True,
    collect_calls: bool = False,
    keep_tokens: bool = False,
    keep_graph: bool = False,
    unread_out: list[str] | None = None,
) -> dict[str, list[ClassInfo]]:
    """Fast targeted extraction of ClassInfo objects matching any name in `simple_names`.

    `unread_out` collects what could not be read or parsed (see `iter_jar_classes`).
    """
    out: dict[str, list[ClassInfo]] = collections.defaultdict(list)
    for canon, raw, origin in iter_jar_classes(
        jar_path,
        inspect_nested=inspect_nested,
        only_simple_names=simple_names,
        unread_out=unread_out,
    ):
        try:
            ci = parse_classfile(
                raw,
                collect_calls=collect_calls,
                keep_tokens=keep_tokens,
                keep_graph=keep_graph,
                origin=origin,
            )
        except Exception:
            if unread_out is not None:
                unread_out.append(canon if origin == jar_path.name else f"{origin}!/{canon}")
            continue
        if ci.simple_name in simple_names:
            out[ci.simple_name].append(ci)
    return dict(out)
