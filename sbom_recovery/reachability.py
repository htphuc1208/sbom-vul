"""Pure-Python static call-graph reachability analyzer for Java JARs / Spring Boot fat JARs.

Uses the single-pass `INVOKE*` edges and class hierarchy extracted by `sbom_recovery.bytecode`
(zero Docker / zero JDK) to classify whether a vulnerable method is statically reachable from
application entry points inside the analyzed JAR:
  - `REACHABLE`            : Concrete static call chain found from an app entry point to a target method.
  - `REACHABLE_REFLECTION` : Vulnerable method is a serialization/reflection hook (e.g. `readObject`)
                             on a `Serializable` class, conservatively treated as reachable.
  - `LIBRARY_API_EXPOSED`  : Artifact is a standalone library JAR (no distinct app caller classes);
                             reachability depends on downstream callers outside this JAR.
  - `UNREACHABLE_STATIC`   : Application classes exist outside the library package, yet no static
                             call path reaches any vulnerable method (caveat: dynamic reflection/DI
                             is not resolved statically).
"""

from __future__ import annotations

import collections
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .bytecode import ACC_PUBLIC, SER_HOOKS, ClassInfo, JarBytecodeProfile, analyze_jar, unq_name
from .outer_identity import OuterIdentity


@dataclass
class ReachabilityResult:
    status: str  # REACHABLE | REACHABLE_REFLECTION | LIBRARY_API_EXPOSED | UNREACHABLE_STATIC | UNKNOWN
    call_chain: list[str] = field(default_factory=list)
    entry_points_checked: int = 0
    app_classes_count: int = 0
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# High-fanout java.lang.Object methods skipped during CHA expansion to prevent graph explosion
_NOISY_CHA_METHODS = frozenset({"<init>", "<clinit>", "toString", "equals", "hashCode", "clone", "finalize", "getClass"})
_MAX_CHA_SUBTYPES = 24
_MAX_BFS_NODES = 15_000


def _package_root(internal_name: str, depth: int = 3) -> str:
    if "/" not in internal_name:
        return ""
    pkg = internal_name.rsplit("/", 1)[0]
    parts = pkg.split("/")
    return "/".join(parts[: min(depth, len(parts))])


def analyze_reachability(
    jar_path: Path,
    touched_methods: list[dict[str, str]],
    *,
    outer: OuterIdentity | None = None,
    profile: JarBytecodeProfile | None = None,
) -> ReachabilityResult:
    """Compute static call-graph reachability from app entry points to `touched_methods`."""
    if not touched_methods:
        return ReachabilityResult(status="UNKNOWN", detail="no target methods supplied")

    prof = profile
    if prof is None or not prof.classes:
        prof = analyze_jar(jar_path, inspect_nested=True, collect_calls=True, keep_classes=True)

    if not prof.classes:
        return ReachabilityResult(status="UNKNOWN", detail="no classes parsed from JAR")

    target_pairs: set[tuple[str, str]] = {
        (m["class"].rsplit("/", 1)[-1], m["method"]) for m in touched_methods
    }
    target_simple_classes: set[str] = {cls for cls, _ in target_pairs}

    # Locate actual ClassInfo copies of target classes inside the JAR
    present_targets: list[ClassInfo] = []
    for sn in target_simple_classes:
        present_targets.extend(prof.classes_by_simple.get(sn, []))

    if not present_targets:
        return ReachabilityResult(
            status="UNREACHABLE_STATIC",
            detail="target class(es) not present in JAR",
        )

    # 1. Conservative guard: serialization hooks on Serializable classes are invoked via reflection
    for ci in present_targets:
        if ci.is_serializable:
            for c_sn, mname in target_pairs:
                if c_sn == ci.simple_name and mname in SER_HOOKS:
                    return ReachabilityResult(
                        status="REACHABLE_REFLECTION",
                        call_chain=[f"java.io.ObjectInputStream -> {ci.internal_name}.{mname}"],
                        detail=f"Serializable class {ci.internal_name} exposes reflection hook {mname}",
                    )

    # 2. Identify library packages (and nested JAR origins) vs application classes
    lib_origins: set[str] = {ci.origin for ci in present_targets if ci.origin != jar_path.name}
    lib_pkg_roots: set[str] = {_package_root(ci.internal_name, depth=3) for ci in present_targets if _package_root(ci.internal_name, depth=3)}

    explicit_entry_classes: set[str] = set()
    if outer and outer.manifest_claims:
        for key in ("Start-Class", "Main-Class"):
            val = outer.manifest_claims.get(key, "")
            if val:
                explicit_entry_classes.add(val.replace(".", "/"))

    # Build lightweight call graph + CHA subtype index
    # Node key: (simple_class, method_name) -> list of callee (simple_class, method_name)
    adj: dict[tuple[str, str], set[tuple[str, str]]] = collections.defaultdict(set)
    pretty_name: dict[tuple[str, str], str] = {}
    super_to_subs: dict[str, set[str]] = collections.defaultdict(set)

    app_classes: list[ClassInfo] = []
    entry_nodes: list[tuple[str, str]] = []

    for ci in prof.classes:
        if ci.super_name:
            super_to_subs[unq_name(ci.super_name)].add(ci.simple_name)
        for iface in ci.interfaces:
            super_to_subs[unq_name(iface)].add(ci.simple_name)

        is_in_lib = (ci.origin in lib_origins) or any(
            ci.internal_name.startswith(root + "/") or ci.package == root for root in lib_pkg_roots
        )
        if not is_in_lib:
            app_classes.append(ci)

        for (mname, mdesc), minfo in ci.methods.items():
            node = (ci.simple_name, mname)
            pretty_name.setdefault(node, f"{ci.internal_name}.{mname}")
            if minfo.calls:
                for c_cls, c_m, _c_d in minfo.calls:
                    adj[node].add((c_cls, c_m))

            # Collect entry points: main(), Manifest Main-Class/Start-Class, or public methods of app classes
            is_main = mname == "main" and mdesc == "([LString;)V"
            is_explicit = ci.internal_name in explicit_entry_classes
            if is_main or is_explicit:
                entry_nodes.append(node)
            elif not is_in_lib and (minfo.access_flags & ACC_PUBLIC) and mname not in ("<clinit>",):
                entry_nodes.append(node)

    # If this is a standalone library JAR (no distinct application caller classes & no main entry),
    # all public APIs are exposed to downstream consumers — never call it "unreachable"!
    if not app_classes and not entry_nodes:
        return ReachabilityResult(
            status="LIBRARY_API_EXPOSED",
            app_classes_count=0,
            detail="standalone library JAR (no app entry points inside archive; reachability depends on callers)",
        )

    # Deduplicate entry nodes while prioritizing main/explicit entries first
    seen_entries: set[tuple[str, str]] = set()
    ordered_entries: list[tuple[str, str]] = []
    for n in entry_nodes:
        if n not in seen_entries:
            seen_entries.add(n)
            ordered_entries.append(n)

    # 3. Forward BFS from entry points to any (simple_class, method_name) in target_pairs
    parent: dict[tuple[str, str], tuple[str, str] | None] = {}
    queue: collections.deque[tuple[str, str]] = collections.deque()
    for ep in ordered_entries:
        parent[ep] = None
        queue.append(ep)

    visited_count = 0
    while queue and visited_count < _MAX_BFS_NODES:
        cur = queue.popleft()
        visited_count += 1
        if cur in target_pairs:
            # Reconstruct shortest call chain
            chain: list[str] = []
            node: tuple[str, str] | None = cur
            while node is not None:
                chain.append(pretty_name.get(node, f"{node[0]}.{node[1]}"))
                node = parent.get(node)
            chain.reverse()
            return ReachabilityResult(
                status="REACHABLE",
                call_chain=chain,
                entry_points_checked=len(ordered_entries),
                app_classes_count=len(app_classes),
                detail=f"static call chain of length {len(chain)} from app entry point",
            )

        callees = adj.get(cur)
        if not callees:
            continue
        for nxt in callees:
            if nxt not in parent:
                parent[nxt] = cur
                queue.append(nxt)
            # Lightweight CHA expansion for interface / virtual dispatch
            c_cls, c_m = nxt
            if c_m not in _NOISY_CHA_METHODS:
                subs = super_to_subs.get(c_cls)
                if subs and len(subs) <= _MAX_CHA_SUBTYPES:
                    for sub in subs:
                        sub_node = (sub, c_m)
                        if sub_node not in parent and (sub_node in adj or sub_node in target_pairs):
                            parent[sub_node] = cur
                            queue.append(sub_node)

    return ReachabilityResult(
        status="UNREACHABLE_STATIC",
        entry_points_checked=len(ordered_entries),
        app_classes_count=len(app_classes),
        detail=(
            f"no static call path found across {len(app_classes)} app classes / {len(ordered_entries)} entry points "
            "(caveat: dynamic reflection / DI not resolved)"
        ),
    )
