#!/usr/bin/env python3
"""Pilot: where does Unshade's exact class-hash containment break?

For each library in libraries.json we embed its vulnerable version into a tiny "application" JAR under
one transformation at a time (rebundle, relocate, shade-minimize, random class subsets, recompilation
with different compilers, relocate+recompile, vendor security backport, fixed version), then run the
real Unshade CLI (import-gav + scan-jar) and also dump Unshade's own per-class fingerprints to measure
how much hash evidence survives each transformation.

All Java work runs inside the Unshade Docker image (maven + Temurin 17); this host has no JDK.

Usage:  python3 -I pilot/pilot.py all          (or: fetch | diff | build | hash | scan | analyze)
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WORK = ROOT / "work"
RESULTS = ROOT / "results"
UNSHADE = ROOT.parent / "third_party" / "unshade"
IMAGE = "unshade-unshade"
CLI_JAR = "/unshade/unshade-cli/target/unshade-cli-1.0-SNAPSHOT.jar"
CENTRAL = "https://repo1.maven.org/maven2"
ECJ = ("org.eclipse.jdt", "ecj", "3.33.0")
SUBSET_FRACTIONS = (0.75, 0.50, 0.25)
SUBSET_SEEDS = (0, 1, 2)
CONFIG = json.loads((ROOT / "libraries.json").read_text())["libraries"]
UID_GID = f"{os.getuid()}:{os.getgid()}"


# ----------------------------------------------------------------------------- helpers

def log(*a):
    print("[pilot]", *a, flush=True)


def central_path(g: str, a: str, v: str, classifier: str | None = None) -> Path:
    suffix = f"-{classifier}" if classifier else ""
    return WORK / "central" / f"{a}-{v}{suffix}.jar"


def fetch_one(g: str, a: str, v: str, classifier: str | None = None) -> Path:
    dst = central_path(g, a, v, classifier)
    if dst.exists():
        return dst
    dst.parent.mkdir(parents=True, exist_ok=True)
    suffix = f"-{classifier}" if classifier else ""
    url = f"{CENTRAL}/{g.replace('.', '/')}/{a}/{v}/{a}-{v}{suffix}.jar"
    log("GET", url)
    req = urllib.request.Request(url, headers={"User-Agent": "sbom-pilot/0.1"})
    with urllib.request.urlopen(req, timeout=60) as r, open(dst, "wb") as f:
        shutil.copyfileobj(r, f)
    return dst


def docker_java(script: str) -> None:
    """Run a shell script inside the Unshade image with /work mounted; hand files back to the host user."""
    cmd = [
        "docker", "run", "--rm", "-e", "MAVEN_OPTS=-Xmx512m",
        "-v", f"{WORK}:/work", "-v", f"{ROOT / 'java'}:/pilotjava:ro", "-v", "unshade_m2:/root/.m2",
        "--entrypoint", "sh", IMAGE, "-c", f"{script}\nrc=$?; chown -R {UID_GID} /work; exit $rc",
    ]
    subprocess.run(cmd, check=True)


def compose(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    cmd = ["docker", "compose", "--project-directory", str(UNSHADE), "-f", str(UNSHADE / "docker-compose.yml"),
           "-f", str(ROOT / "unshade-compose.override.yml"), *args]
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def lib_prefix(lib: dict) -> str:
    return lib["relocate"].replace(".", "/") + "/"


def shaded_prefix(lib: dict) -> str:
    return "com/acme/shaded/" + lib["relocate"].split(".")[-1] + "/"


def is_class(name: str) -> bool:
    return (name.endswith(".class") and "META-INF" not in name and not name.endswith("package-info.class")
            and not name.endswith("module-info.class"))


def read_classes(jar: Path, prefix: str | None = None) -> dict[str, bytes]:
    with zipfile.ZipFile(jar) as z:
        return {n: z.read(n) for n in z.namelist() if is_class(n) and (prefix is None or n.startswith(prefix))}


def class_digest(entries: dict[str, bytes]) -> str:
    h = hashlib.sha256()
    for n in sorted(entries):
        h.update(n.encode() + b"\0" + entries[n])
    return h.hexdigest()


PRODUCED: set[str] = set()


def write_jar(out: Path, entries: dict[str, bytes]) -> None:
    """Write a variant jar unless an existing one has identical classes (keeps mtime -> scan cache valid)."""
    PRODUCED.add(out.name)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists() and class_digest(read_classes(out)) == class_digest(entries):
        return
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: com.acme.App\n")
        for n in sorted(entries):
            z.writestr(n, entries[n])


def variant_jar(lib: dict, variant: str) -> Path:
    return WORK / "variants" / f"{lib['key']}__{variant}.jar"


# ----------------------------------------------------------------------------- fetch

def cmd_fetch() -> None:
    for lib in CONFIG:
        for v in lib["reference"]:
            fetch_one(lib["group"], lib["artifact"], v)
        fetch_one(lib["group"], lib["artifact"], lib["vuln"], "sources")
        fetch_one(lib["group"], lib["artifact"], lib["fixed"], "sources")
        for g, a, v in lib["deps"] + lib.get("fixed_deps", []):
            fetch_one(g, a, v)
    fetch_one(*ECJ)


# ----------------------------------------------------------------------------- class-level diff vuln vs fixed

def hash_dump(jars: list[Path]) -> None:
    rel = " ".join(f"/work/{p.relative_to(WORK)}" for p in jars)
    docker_java(
        f"mkdir -p /work/hashdump && javac -nowarn -cp {CLI_JAR} -d /work/hashdump /pilotjava/HashDump.java && "
        f"java -cp {CLI_JAR}:/work/hashdump HashDump /work/hashes {rel} 2>/dev/null | grep HASHDUMP_FAIL; exit 0")


def load_hashes(jar: Path) -> list[tuple[str, str, int, int]]:
    rows = []
    for line in (WORK / "hashes" / f"{jar.name}.tsv").read_text().splitlines():
        c, u, q, h = line.split("\t")
        rows.append((c, u, int(q), int(h)))
    return rows


def cmd_diff() -> None:
    ref_jars = [central_path(l["group"], l["artifact"], v) for l in CONFIG for v in l["reference"]]
    hash_dump(ref_jars)
    lines = ["# Class-level diff between vulnerable and fixed version (Unshade qualified hashes)\n"]
    for lib in CONFIG:
        vuln = {c: q for c, _, q, _ in load_hashes(central_path(lib["group"], lib["artifact"], lib["vuln"]))}
        fixed = {c: q for c, _, q, _ in load_hashes(central_path(lib["group"], lib["artifact"], lib["fixed"]))}
        changed = sorted(c for c in vuln.keys() & fixed.keys() if vuln[c] != fixed[c])
        removed = sorted(vuln.keys() - fixed.keys())
        added = sorted(fixed.keys() - vuln.keys())
        same = len(vuln.keys() & fixed.keys()) - len(changed)
        lines.append(f"## {lib['key']} {lib['vuln']} -> {lib['fixed']} ({lib['cve']})\n")
        lines.append(f"classes: vuln={len(vuln)} fixed={len(fixed)} identical={same} changed={len(changed)} "
                     f"removed={len(removed)} added={len(added)}\n")
        lines.append("changed: " + ", ".join(c.split("/")[-1] for c in changed[:80])
                     + (" ..." if len(changed) > 80 else "") + "\n")
    (RESULTS / "class_diff.md").write_text("\n".join(lines))
    log("wrote", RESULTS / "class_diff.md")


# ----------------------------------------------------------------------------- build variants

POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme</groupId><artifactId>app</artifactId><version>1.0</version>
  <properties>
    <maven.compiler.release>8</maven.compiler.release>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
  </properties>
  <dependencies>
    <dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version></dependency>
  </dependencies>
  <build><plugins>
    <plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-compiler-plugin</artifactId><version>3.13.0</version></plugin>
    <plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-shade-plugin</artifactId><version>3.6.0</version>
      <executions><execution><phase>package</phase><goals><goal>shade</goal></goals>
        <configuration>
          <createDependencyReducedPom>false</createDependencyReducedPom>
          {minimize}
          {relocations}
        </configuration>
      </execution></executions>
    </plugin>
  </plugins></build>
</project>
"""

APP = """package com.acme;
public class App {{
    public static void main(String[] args) throws Exception {{
        Object result = {expr};
        System.out.println(result);
    }}
}}
"""

SHADE_MODES = {
    # variant name -> (version key, relocate?, minimize?)
    "rebundle": ("vuln", False, False),
    "relocate": ("vuln", True, False),
    "minimize": ("vuln", True, True),
    "fixed": ("fixed", False, False),
}


def write_shade_project(lib: dict, variant: str) -> Path:
    vkey, relocate, minimize = SHADE_MODES[variant]
    d = WORK / "mvn" / f"{lib['key']}__{variant}"
    if d.exists():
        shutil.rmtree(d)
    (d / "src/main/java/com/acme").mkdir(parents=True)
    reloc = ""
    if relocate:
        reloc = (f"<relocations><relocation><pattern>{lib['relocate']}</pattern>"
                 f"<shadedPattern>{shaded_prefix(lib)[:-1].replace('/', '.')}</shadedPattern>"
                 f"</relocation></relocations>")
    (d / "pom.xml").write_text(POM.format(g=lib["group"], a=lib["artifact"], v=lib[vkey],
                                          minimize="<minimizeJar>true</minimizeJar>" if minimize else "",
                                          relocations=reloc))
    expr = lib["app"]
    (d / "src/main/java/com/acme/App.java").write_text(APP.format(expr=expr))
    return d


def top_level(name: str) -> str:
    return name.split("$", 1)[0].removesuffix(".class")


def cmd_build() -> None:
    # 1) maven-shade projects (realistic rebundling / relocation / minimization)
    projects = [write_shade_project(lib, v) for lib in CONFIG for v in SHADE_MODES]
    loop = " ".join(f"/work/{p.relative_to(WORK)}" for p in projects)
    docker_java(f"for d in {loop}; do (cd $d && mvn -q -B package -DskipTests) || echo BUILD_FAIL $d; done")
    for lib in CONFIG:
        for variant in SHADE_MODES:
            src = WORK / "mvn" / f"{lib['key']}__{variant}" / "target" / "app-1.0.jar"
            write_jar(variant_jar(lib, variant), read_classes(src))

    # 2) recompilation from the published sources jar: javac --release 8, javac --release 17, ECJ -8,
    #    and a "clone" style relocate (find/replace package name in sources) + javac --release 8
    ecj = f"/work/{central_path(*ECJ).relative_to(WORK)}"
    script = ["set -u"]
    for lib in CONFIG:
        k = lib["key"]
        src = f"/work/{central_path(lib['group'], lib['artifact'], lib['vuln'], 'sources').relative_to(WORK)}"
        cp = ":".join(f"/work/{central_path(g, a, v).relative_to(WORK)}" for g, a, v in lib["deps"]) or "."
        old, new = lib["relocate"], shaded_prefix(lib)[:-1].replace("/", ".")
        old_p, new_p = lib_prefix(lib)[:-1], shaded_prefix(lib)[:-1]
        R = f"/work/recompile/{k}"
        low = lib.get("compile_release", "8")  # old code may not compile against newer Java APIs

        def compile_cmd(name: str, srcdir: str, compiler: str) -> str:
            # a variant counts only if the compiler exits 0 (javac can leave partial output behind)
            return f"""cd {srcdir}
for enc in UTF-8 ISO-8859-1; do
  rm -rf {R}/{name}
  {compiler} -nowarn -encoding $enc -proc:none -cp {cp} -d {R}/{name} @{R}/files.txt >{R}/{name}.err 2>&1 \\
    && touch {R}/{name}.ok && break
done"""

        script.append(f"""
rm -rf {R}; mkdir -p {R}/src {R}/src_reloc; cd {R}/src && unzip -q {src} -x 'META-INF/*'
find . -name '*.java' ! -name module-info.java > {R}/files.txt
cp -r . {R}/src_reloc/ && cd {R}/src_reloc && xargs sed -i -e 's/{old}/{new}/g' -e 's#{old_p}#{new_p}#g' < {R}/files.txt
{compile_cmd("javac8", f"{R}/src", f"javac --release {low} -XDsuppressNotes")}
{compile_cmd("javac17", f"{R}/src", "javac --release 17 -XDsuppressNotes")}
{compile_cmd("ecj8", f"{R}/src", f"java -jar {ecj} --release {low}")}
{compile_cmd("reloc_javac8", f"{R}/src_reloc", f"javac --release {low} -XDsuppressNotes")}
""")
        # fixed release recompiled (javac control + ECJ): tests whether patch evidence survives on the *clean* side
        fsrc = f"/work/{central_path(lib['group'], lib['artifact'], lib['fixed'], 'sources').relative_to(WORK)}"
        fcp = ":".join(f"/work/{central_path(g, a, v).relative_to(WORK)}" for g, a, v in lib.get("fixed_deps", [])) or "."
        script.append(f"""
rm -rf {R}/fsrc; mkdir -p {R}/fsrc; cd {R}/fsrc && unzip -q {fsrc} -x 'META-INF/*'
find . -name '*.java' ! -name module-info.java > {R}/ffiles.txt""")
        script.append(compile_cmd("fixed_javac8", f"{R}/fsrc", f"javac --release {low} -XDsuppressNotes")
                      .replace(f"-cp {cp}", f"-cp {fcp}").replace(f"@{R}/files.txt", f"@{R}/ffiles.txt"))
        script.append(compile_cmd("fixed_ecj8", f"{R}/fsrc", f"java -jar {ecj} --release {low}")
                      .replace(f"-cp {cp}", f"-cp {fcp}").replace(f"@{R}/files.txt", f"@{R}/ffiles.txt"))
        same = lib.get("orig_release")
        if same in ("7", "8"):  # JDK 17 cannot target < 7, so only these can match the original target
            script.append(compile_cmd("javac_same", f"{R}/src", f"javac --release {same} -XDsuppressNotes"))
            script.append(compile_cmd("ecj_same", f"{R}/src", f"java -jar {ecj} --release {same}"))
    (WORK / "recompile.sh").write_text("\n".join(script))
    docker_java("sh /work/recompile.sh")

    for lib in CONFIG:
        app_cls = read_classes(variant_jar(lib, "rebundle"), "com/acme/App")
        rebundled = read_classes(variant_jar(lib, "rebundle"), lib_prefix(lib))

        # 3) random subsets of top-level classes (with their inner classes), not relocated
        tops = sorted({top_level(n) for n in rebundled})
        for frac in SUBSET_FRACTIONS:
            for seed in SUBSET_SEEDS:
                keep = set(random.Random(seed).sample(tops, max(1, round(frac * len(tops)))))
                chosen = {n: b for n, b in rebundled.items() if top_level(n) in keep}
                write_jar(variant_jar(lib, f"subset{int(frac * 100)}_s{seed}"), {**app_cls, **chosen})

        # 4) vendor backport: vulnerable version with the CVE-relevant classes taken from the fixed release
        fixed = read_classes(central_path(lib["group"], lib["artifact"], lib["fixed"]), lib_prefix(lib))
        patched = dict(rebundled)
        for c in lib.get("backport", []):
            patched[c] = fixed[c]
        write_jar(variant_jar(lib, "backport"), {**app_cls, **patched})

        # 5) recompiled variants
        comps = ["javac8", "javac17", "ecj8", "reloc_javac8", "fixed_javac8", "fixed_ecj8"]
        if lib.get("orig_release") in ("7", "8"):
            comps += ["javac_same", "ecj_same"]
        for comp in comps:
            out_dir = WORK / "recompile" / lib["key"] / comp
            if not (out_dir.parent / f"{comp}.ok").exists():
                log("RECOMPILE FAILED", lib["key"], comp, "see", out_dir.parent / f"{comp}.err")
                continue
            classes = {str(p.relative_to(out_dir)): p.read_bytes() for p in out_dir.rglob("*.class")
                       if is_class(str(p.relative_to(out_dir)))}
            name = {"reloc_javac8": "relocate_recompile", "fixed_javac8": "fixed_recompile_javac8",
                    "fixed_ecj8": "fixed_recompile_ecj8"}.get(comp, f"recompile_{comp}")
            write_jar(variant_jar(lib, name), {**app_cls, **classes})
    build_proguard()
    for stale in (WORK / "variants").glob("*.jar"):
        if stale.name not in PRODUCED:
            stale.unlink()
    log("variants:", len(list((WORK / "variants").glob("*.jar"))))


PROGUARD_VERSION = "7.10.0"
PROGUARD_MODES = {
    # name -> ProGuard options (ProGuard shrinks, optimizes and obfuscates by default)
    "proguard_shrink": "-dontoptimize\n-dontobfuscate",                      # drop unused classes / methods / fields
    "proguard_obf": "-dontshrink\n-dontoptimize",                            # rename every class / member, keep all code
    "proguard_opt": "-dontshrink\n-dontobfuscate\n-optimizationpasses 3",    # bytecode optimization only
}
JMODS = ["java.base", "java.desktop", "java.sql", "java.logging", "java.xml", "java.scripting", "java.naming",
         "java.management", "java.rmi"]


def build_proguard() -> None:
    """ProGuard each app JAR (vulnerable: rebundle, fixed: fixed) in three modes; keep only com.acme.App main."""
    tools = WORK / "tools" / "proguard"
    if not (tools / "lib").exists():
        tools.mkdir(parents=True, exist_ok=True)
        (tools / "pom.xml").write_text(f"""<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
<groupId>x</groupId><artifactId>pg</artifactId><version>1</version>
<dependencies><dependency><groupId>com.guardsquare</groupId><artifactId>proguard-base</artifactId>
<version>{PROGUARD_VERSION}</version></dependency></dependencies></project>""")
        docker_java("cd /work/tools/proguard && mvn -q -B dependency:copy-dependencies -DoutputDirectory=lib")
    libjars = "\n".join(f"-libraryjars <java.home>/jmods/{m}.jmod(!**.jar;!module-info.class)" for m in JMODS)
    jobs = []
    for lib in CONFIG:
        for side, src in (("", "rebundle"), ("fixed_", "fixed")):
            for mode, opts in PROGUARD_MODES.items():
                name = f"{lib['key']}__{side}{mode}"
                d = WORK / "proguard" / name
                d.mkdir(parents=True, exist_ok=True)
                (d / "config.pro").write_text(f"""-injars /work/variants/{lib['key']}__{src}.jar
-outjars /work/proguard/{name}/out.jar
{libjars}
-keep public class com.acme.App {{ public static void main(java.lang.String[]); }}
-keepattributes Signature,InnerClasses,EnclosingMethod,*Annotation*
-dontwarn
-ignorewarnings
-dontnote
-printmapping /work/proguard/{name}/mapping.txt
{opts}
""")
                jobs.append(name)
    loop = " ".join(jobs)
    docker_java(f"for n in {loop}; do rm -f /work/proguard/$n/out.jar; java -Xmx700m -cp '/work/tools/proguard/lib/*' "
                f"proguard.ProGuard @/work/proguard/$n/config.pro > /work/proguard/$n/log.txt 2>&1 || echo PROGUARD_FAIL $n; done")
    for name in jobs:
        out = WORK / "proguard" / name / "out.jar"
        key, variant = name.split("__", 1)
        lib = next(l for l in CONFIG if l["key"] == key)
        if not out.exists():
            log("PROGUARD FAILED", name, "see", out.parent / "log.txt")
            continue
        classes = read_classes(out)
        write_jar(variant_jar(lib, variant), classes)
        # ground-truth sidecar: original names of the classes that survived (undo obfuscation via the mapping)
        mapping = {}
        mfile = out.parent / "mapping.txt"
        if mfile.exists():
            for line in mfile.read_text().splitlines():
                m = re.match(r"^(\S+) -> (\S+):$", line)
                if m:
                    mapping[m.group(2).replace(".", "/")] = m.group(1).replace(".", "/")
        orig = sorted(mapping.get(n.removesuffix(".class"), n.removesuffix(".class")) for n in classes)
        variant_jar(lib, variant).with_suffix(".origclasses").write_text("\n".join(orig) + "\n")


# ----------------------------------------------------------------------------- hashes of variants

def all_variants() -> list[Path]:
    return sorted((WORK / "variants").glob("*.jar"))


def cmd_hash() -> None:
    ref_jars = [central_path(l["group"], l["artifact"], v) for l in CONFIG for v in l["reference"]]
    hash_dump(ref_jars + all_variants())


# ----------------------------------------------------------------------------- jNorm-normalized fingerprints

JNORM = ROOT.parent / "third_party" / "jnorm-tool"
JNORM_CP = "/jnorm/jnorm-core/target/jnorm-core-2.0.0.jar:/jnorm/jnorm-unqualifier/target/jnorm-unqualifier-2.0.0.jar"
JNORM_OUT = "jnorm_hashes3"  # v3: canonicalization (see JNormDump) + one fresh JVM per JAR


def cmd_jnorm() -> None:
    """Normalize every reference and variant JAR with jNorm (-o -n -a) and dump per-class hashes.

    One fresh JVM per JAR: in a shared JVM jNorm's output for a class depended on which JARs had been
    processed before (observed for gson ISO8601Utils), so fingerprints were not comparable across JARs.
    """
    jars = [central_path(l["group"], l["artifact"], v) for l in CONFIG for v in l["reference"]] + all_variants()
    rel = " ".join(f"/work/{p.relative_to(WORK)}" for p in jars)
    java = (f"java -Xmx900m -XX:+ExitOnOutOfMemoryError -Djdk.attach.allowAttachSelf=true "
            f"-XX:+EnableDynamicAgentLoading -Dlogback.configurationFile=/dev/null "
            f"-cp {JNORM_CP}:/work/jnormdump JNormDump /work/{JNORM_OUT}")
    cmd = ["docker", "run", "--rm", "-v", f"{JNORM}:/jnorm:ro", "-v", f"{WORK}:/work",
           "-v", f"{ROOT / 'java'}:/pilotjava:ro", "--entrypoint", "sh", IMAGE, "-c",
           f"mkdir -p /work/jnormdump && javac -nowarn -cp {JNORM_CP} -d /work/jnormdump /pilotjava/JNormDump.java && "
           f"for j in {rel}; do {java} $j 2>&1 | grep -E '^(DONE|JAR_FAIL|FAILNEXT)|OutOfMemory'; done; "
           f"chown -R {UID_GID} /work/jnormdump /work/{JNORM_OUT}; exit 0"]
    subprocess.run(cmd, check=True)


def load_jnorm(jar: Path) -> tuple[list[tuple[str, str, int, int]], int]:
    """Rows like load_hashes() for classes jNorm normalized successfully, plus the number that failed."""
    f = WORK / JNORM_OUT / f"{jar.name}.tsv"
    if not f.exists():
        return [], -1
    rows, failed = [], 0
    for line in f.read_text().splitlines():
        c, u, q, h = line.split("\t")
        if "FAIL" in (q, h):
            failed += 1
            continue
        rows.append((c, u, int(q), int(h)))
    return rows, failed


def exact_prediction(tq: set[int], tu: set[int], ref_q: dict[str, set[int]], ref_u: dict[str, set[int]]) -> set[str]:
    """Unshade's rule: every class hash of a version is contained (qualified = rebundled, unqualified = repackaged)."""
    return {v for v in ref_q if (ref_q[v] and ref_q[v] <= tq) or (ref_u[v] and ref_u[v] <= tu)}


# ----------------------------------------------------------------------------- real Unshade runs

def cmd_scan() -> None:
    compose("up", "-d", "db")
    for lib in CONFIG:
        for v in lib["reference"]:
            r = compose("run", "--rm", "-T", "unshade", "import-gav", "-g", lib["group"], "-a", lib["artifact"],
                        "-v", v, check=False)
            log("import", lib["artifact"], v, "rc", r.returncode)
    for jar in all_variants():
        rep = WORK / "reports" / jar.stem
        done = rep / "stdout.txt"
        if done.exists() and done.stat().st_mtime > jar.stat().st_mtime and not os.environ.get("FORCE"):
            continue
        if rep.exists():
            shutil.rmtree(rep)
        rep.mkdir(parents=True)
        os.chmod(rep, 0o777)
        r = compose("run", "--rm", "-T", "-v", f"{WORK}:/work", "unshade", "scan-jar",
                    "-p", f"/work/variants/{jar.name}", "-r", f"/work/reports/{jar.stem}", check=False)
        (rep / "stdout.txt").write_text(r.stdout + "\n--- stderr ---\n" + r.stderr)
        log("scan", jar.stem, "rc", r.returncode, "report" if (rep / "bundling-report.json").exists() else "no-match")


# ----------------------------------------------------------------------------- analysis

def unshade_prediction(jar: Path) -> dict[tuple[str, str], set[str]]:
    """(groupId, artifactId) -> versions that Unshade reported (rebundled or repackaged) for this variant."""
    p = WORK / "reports" / jar.stem / "bundling-report.json"
    out: dict[tuple[str, str], set[str]] = defaultdict(set)
    if p.exists():
        for entry in json.loads(p.read_text()):
            for key in ("rebundledArtifacts", "repackagedArtifacts"):
                for a in entry.get(key, []):
                    out[(a["groupId"], a["artifactId"])].add(a["version"])
    return out


# Partial-containment baseline (untuned, no deep learning): a library is reported if some reference version
# has >= MIN_MATCH of its classes present (unqualified hash) and >= MIN_CONTAIN of its classes present;
# the version(s) reported are those with the most matched classes (ties are all reported).
MIN_MATCH, MIN_CONTAIN = 3, 0.10


def partial_prediction(tu: set[int], ref_u: dict[str, set[int]]) -> set[str]:
    matched = {v: len(h & tu) for v, h in ref_u.items()}
    ok = {v: m for v, m in matched.items() if m >= MIN_MATCH and m / len(ref_u[v]) >= MIN_CONTAIN}
    if not ok:
        return set()
    best = max(ok.values())
    return {v for v, m in ok.items() if m == best}


def auto_fix_tops(lib: dict) -> set[str]:
    """Simple names of top-level classes changed by the fix commit(s) (pilot/fixclasses.py)."""
    f = RESULTS / "fix_classes.json"
    if not f.exists():
        return set()
    classes = json.loads(f.read_text()).get(lib["key"], {}).get("fix_classes", [])
    return {c.split("/")[-1].split("$")[0] for c in classes}


def patch_vote(jt, fix_vuln: set[int], fix_fixed: set[int], in_fix) -> tuple[int, int]:
    """Fix-relevant classes of the target whose normalized hash matches only the vulnerable / only the fixed release."""
    t_fix = {u for _, sn, _, u in jt if in_fix(sn)}
    return len(t_fix & (fix_vuln - fix_fixed)), len(t_fix & (fix_fixed - fix_vuln))


def vkey(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def affected_versions(lib: dict) -> set[str]:
    """Reference versions inside the OSV affected range: every pilot CVE is 'introduced <= vuln, fixed = fixed'."""
    return {v for v in lib["reference"] if vkey(v) < vkey(lib["fixed"])}


def cmd_analyze() -> None:
    rows, contain_rows = [], []
    all_ref_u, all_jref_u = {}, {}
    for lib in CONFIG:
        refs = {v: load_hashes(central_path(lib["group"], lib["artifact"], v)) for v in lib["reference"]}
        all_ref_u[lib["key"]] = {v: {u for _, _, _, u in rs} for v, rs in refs.items()}
        jrefs = {v: load_jnorm(central_path(lib["group"], lib["artifact"], v))[0] for v in lib["reference"]}
        all_jref_u[lib["key"]] = {v: {u for _, _, _, u in rs} for v, rs in jrefs.items()}
    for lib in CONFIG:
        refs = {v: load_hashes(central_path(lib["group"], lib["artifact"], v)) for v in lib["reference"]}
        ref_q = {v: {q for _, _, q, _ in rs} for v, rs in refs.items()}
        ref_u = all_ref_u[lib["key"]]
        jrefs = {v: load_jnorm(central_path(lib["group"], lib["artifact"], v)) for v in lib["reference"]}
        jref_q = {v: {q for _, _, q, _ in rs} for v, (rs, _) in jrefs.items()}
        jref_u = all_jref_u[lib["key"]]
        jref_failed = {v: f for v, (_, f) in jrefs.items()}
        # patch-class evidence: normalized unqualified hashes of the fix-relevant classes in vuln / fixed release
        fix_names = {c.split("/")[-1].removesuffix(".class") for c in lib.get("backport", [])}
        fix_vuln = {u for _, sn, _, u in jrefs[lib["vuln"]][0] if sn in fix_names}
        fix_fixed = {u for _, sn, _, u in jrefs[lib["fixed"]][0] if sn in fix_names}
        # same, with the class list derived automatically from the fix commit(s); matched by top-level owner
        auto_tops = auto_fix_tops(lib)
        in_auto = lambda sn: sn.split("$")[0] in auto_tops
        afix_vuln = {u for _, sn, _, u in jrefs[lib["vuln"]][0] if in_auto(sn)}
        afix_fixed = {u for _, sn, _, u in jrefs[lib["fixed"]][0] if in_auto(sn)}
        # classes whose (unqualified) hash identifies the vulnerable version uniquely among references
        others_u = set().union(*(ref_u[v] for v in lib["reference"] if v != lib["vuln"]))
        vuln_unique_u = ref_u[lib["vuln"]] - others_u
        # CVE-relevant classes (by simple name, so the check survives relocation and recompilation)
        vuln_simple = {u for _, u, _, _ in refs[lib["vuln"]]}
        backport_simple = {c.split("/")[-1].removesuffix(".class") for c in lib.get("backport", [])} & vuln_simple

        for jar in all_variants():
            key, variant = jar.stem.split("__", 1)
            if key != lib["key"]:
                continue
            t = load_hashes(jar)
            tq, tu = {q for _, _, q, _ in t}, {u for _, _, _, u in t}
            t_simple = {u for _, u, _, _ in t}
            orig_file = jar.with_suffix(".origclasses")  # ProGuard variants: names before obfuscation
            truth_simple = ({n.split("/")[-1] for n in orig_file.read_text().split()} if orig_file.exists()
                            else t_simple)
            clean = variant == "fixed" or variant.startswith("fixed_")
            truth_version = lib["fixed"] if clean else lib["vuln"]
            # vulnerable code present = vulnerable version, not backported, and a CVE-relevant class survived
            vuln_code = not clean and variant != "backport" and bool(backport_simple & truth_simple)
            pred = unshade_prediction(jar)
            u_versions = pred.get((lib["group"], lib["artifact"]), set())
            u_other = sorted(f"{a}:{v}" for (g, a), vs in pred.items() if a != lib["artifact"] for v in vs)
            p_versions = partial_prediction(tu, ref_u)
            p_other = sorted(f"{k}:{v}" for k, r in all_ref_u.items() if k != lib["key"]
                             for v in partial_prediction(tu, r))
            jt, jt_failed = load_jnorm(jar)
            jtq, jtu = {q for _, _, q, _ in jt}, {u for _, _, _, u in jt}
            je_versions = exact_prediction(jtq, jtu, jref_q, jref_u)
            jp_versions = partial_prediction(jtu, jref_u)
            # patch vote: fix-relevant classes matching only the vulnerable / only the fixed release;
            # no or tied patch evidence -> fall back to jNorm + partial
            vote_vuln, vote_fixed = patch_vote(jt, fix_vuln, fix_fixed, lambda sn: sn in fix_names)
            affected = affected_versions(lib)
            patch_flags = vote_vuln > vote_fixed if vote_vuln != vote_fixed else bool(jp_versions & affected)
            avote_vuln, avote_fixed = patch_vote(jt, afix_vuln, afix_fixed, in_auto)
            apatch_flags = avote_vuln > avote_fixed if avote_vuln != avote_fixed else bool(jp_versions & affected)
            # alternative ground truth: vulnerable code = a class changed by the fix commit survived
            vuln_code_auto = not clean and variant != "backport" and any(in_auto(sn) for sn in truth_simple)
            jp_other = sorted(f"{k}:{v}" for k, r in all_jref_u.items() if k != lib["key"]
                              for v in partial_prediction(jtu, r))
            je_other = sorted(f"{k}:{v}" for k, r in all_jref_u.items() if k != lib["key"]
                              for v in r if r[v] and r[v] <= jtu)
            for v in lib["reference"]:
                contain_rows.append({
                    "library": key, "variant": variant, "ref_version": v, "is_truth": v == truth_version,
                    "ref_classes": len(ref_q[v]),
                    "qualified_containment": round(len(ref_q[v] & tq) / len(ref_q[v]), 4),
                    "unqualified_containment": round(len(ref_u[v] & tu) / len(ref_u[v]), 4),
                    "matched_unqualified": len(ref_u[v] & tu),
                    "jnorm_unqualified_containment": round(len(jref_u[v] & jtu) / len(jref_u[v]), 4) if jref_u[v] else None,
                    "jnorm_matched_unqualified": len(jref_u[v] & jtu),
                })
            rows.append({
                "library": key, "variant": variant, "truth_version": truth_version,
                "vulnerable_code_present": vuln_code,
                "truth_qualified_containment": round(len(ref_q[truth_version] & tq) / len(ref_q[truth_version]), 4),
                "truth_unqualified_containment": round(len(ref_u[truth_version] & tu) / len(ref_u[truth_version]), 4),
                "vuln_unique_classes_present": len(vuln_unique_u & tu),
                "vuln_unique_classes_total": len(vuln_unique_u),
                "unshade_versions": ";".join(sorted(u_versions)),
                "unshade_component_found": bool(u_versions),
                "unshade_exact_version": u_versions == {truth_version},
                "unshade_flags_cve": bool(u_versions & affected),
                "unshade_other_libs": ";".join(u_other),
                "partial_versions": ";".join(sorted(p_versions)),
                "partial_component_found": bool(p_versions),
                "partial_exact_version": p_versions == {truth_version},
                "partial_flags_cve": bool(p_versions & affected),
                "partial_other_libs": ";".join(p_other),
                "jnorm_truth_unqualified_containment":
                    round(len(jref_u[truth_version] & jtu) / len(jref_u[truth_version]), 4) if jref_u[truth_version] else None,
                "jnorm_failed_classes_variant": jt_failed,
                "jnorm_failed_classes_truth_ref": jref_failed[truth_version],
                "jnorm_exact_versions": ";".join(sorted(je_versions)),
                "jnorm_exact_component_found": bool(je_versions),
                "jnorm_exact_exact_version": je_versions == {truth_version},
                "jnorm_exact_flags_cve": bool(je_versions & affected),
                "jnorm_exact_other_libs": ";".join(je_other),
                "jnorm_partial_versions": ";".join(sorted(jp_versions)),
                "jnorm_partial_component_found": bool(jp_versions),
                "jnorm_partial_exact_version": jp_versions == {truth_version},
                "jnorm_partial_flags_cve": bool(jp_versions & affected),
                "jnorm_partial_other_libs": ";".join(jp_other),
                "patch_vote_vuln": vote_vuln, "patch_vote_fixed": vote_fixed,
                "jnorm_patch_flags_cve": patch_flags,
                "jnorm_patch_other_libs": ";".join(jp_other),
                "auto_patch_vote_vuln": avote_vuln, "auto_patch_vote_fixed": avote_fixed,
                "jnorm_patch_auto_flags_cve": apatch_flags,
                "jnorm_patch_auto_other_libs": ";".join(jp_other),
                "vulnerable_code_present_auto": vuln_code_auto,
            })
    RESULTS.mkdir(exist_ok=True)
    for name, data in (("variants.csv", rows), ("containment.csv", contain_rows)):
        with open(RESULTS / name, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(data[0]))
            w.writeheader()
            w.writerows(data)
    summarize(rows)


def variant_family(v: str) -> str:
    return v.split("_s")[0] if v.startswith("subset") else v


ORDER = ["rebundle", "relocate", "minimize", "subset75", "subset50", "subset25", "recompile_javac_same",
         "recompile_ecj_same", "recompile_javac8", "recompile_javac17", "recompile_ecj8", "relocate_recompile",
         "proguard_shrink", "proguard_obf", "proguard_opt",
         "backport", "fixed", "fixed_recompile_javac8", "fixed_recompile_ecj8",
         "fixed_proguard_shrink", "fixed_proguard_obf", "fixed_proguard_opt"]


TOOLS = [("unshade", "Unshade"), ("partial", "Raw partial"), ("jnorm_exact", "jNorm+exact"),
         ("jnorm_partial", "jNorm+partial")]


def summarize(rows: list[dict]) -> None:
    fam = defaultdict(list)
    for r in rows:
        fam[variant_family(r["variant"])].append(r)
    truthy = lambda x: x in (True, "True")
    head = "| Variant | n | containment raw (unqual) | containment jNorm (unqual) | " + " | ".join(
        f"{label}: component / exact version" for _, label in TOOLS) + " |"
    out = ["### Component and version identification", "", head, "|---|---:|---:|---:|" + "---:|" * len(TOOLS)]
    for f in ORDER:
        rs = fam.get(f, [])
        if not rs:
            continue
        n = len(rs)
        c = lambda k: sum(truthy(r[k]) for r in rs)
        mu = sum(float(r["truth_unqualified_containment"]) for r in rs) / n
        ju = [float(r["jnorm_truth_unqualified_containment"]) for r in rs if r["jnorm_truth_unqualified_containment"] is not None]
        jmu = f"{sum(ju) / len(ju):.2f}" if ju else "-"
        cells = " | ".join(f"{c(t + '_component_found')}/{n} / {c(t + '_exact_version')}/{n}" for t, _ in TOOLS)
        out.append(f"| {f} | {n} | {mu:.2f} | {jmu} | {cells} |")
    disputed = {l["key"] for l in CONFIG if l.get("disputed")}
    chains = TOOLS + [("jnorm_patch", "jNorm+partial+patch vote (manual list)"),
                      ("jnorm_patch_auto", "jNorm+partial+patch vote (fix-commit list)")]
    groups = [("CVE level, undisputed CVEs", [r for r in rows if r["library"] not in disputed]),
              (f"CVE level, disputed CVEs only ({', '.join(sorted(disputed))})", [r for r in rows if r["library"] in disputed]),
              ("CVE level, all variants (as reported before)", rows)]
    for title, rs in groups:
        if not rs:
            continue
        out += ["", f"### {title} ({len(rs)} variants)", "",
                "| Approach | TP | FN | FP | TN | Precision | Recall | wrong other library |",
                "|---|---:|---:|---:|---:|---:|---:|---:|"]
        for t, label in chains:
            vc = lambda r: truthy(r["vulnerable_code_present"])
            fl = lambda r: truthy(r[f"{t}_flags_cve"])
            tp = sum(vc(r) and fl(r) for r in rs)
            fn = sum(vc(r) and not fl(r) for r in rs)
            fp = sum(not vc(r) and fl(r) for r in rs)
            tn = sum(not vc(r) and not fl(r) for r in rs)
            other = sum(bool(r[f"{t}_other_libs"]) for r in rs)
            prec = f"{tp / (tp + fp):.2f}" if tp + fp else "-"
            rec = f"{tp / (tp + fn):.2f}" if tp + fn else "-"
            out.append(f"| {label} | {tp} | {fn} | {fp} | {tn} | {prec} | {rec} | {other}/{len(rs)} |")
    # provenance vs security status: a consumer that only reads the recovered SBOM (one version per component)
    # flags the CVE iff that version is in the affected range; the patch vote may disagree with it
    out += ["", "### Recovered SBOM version vs patch-vote CVE decision (fix-commit list, all variants)", "",
            "| SBOM version says | patch vote says | variants | vulnerable code present (truth) | example |",
            "|---|---|---:|---:|---|"]
    cells = defaultdict(list)
    for r in rows:
        cells[(truthy(r["jnorm_partial_flags_cve"]), truthy(r["jnorm_patch_auto_flags_cve"]))].append(r)
    for (sbom, vote), rs in sorted(cells.items(), key=lambda kv: (not kv[0][0], not kv[0][1])):
        ex = ", ".join(sorted({f"{r['library']} {r['variant']} ({r['jnorm_partial_versions'] or '-'})" for r in rs})[:3])
        out.append(f"| {'affected' if sbom else 'not affected / not found'} | {'vulnerable' if vote else 'not vulnerable'} | "
                   f"{len(rs)} | {sum(truthy(r['vulnerable_code_present']) for r in rs)} | {ex} |")
    (RESULTS / "summary.md").write_text("\n".join(out) + "\n")
    print("\n".join(out))


# ----------------------------------------------------------------------------- main

COMMANDS = {"fetch": cmd_fetch, "diff": cmd_diff, "build": cmd_build, "hash": cmd_hash, "jnorm": cmd_jnorm,
            "scan": cmd_scan, "analyze": cmd_analyze}

if __name__ == "__main__":
    steps = sys.argv[1:] or ["all"]
    if steps == ["all"]:
        steps = ["fetch", "diff", "build", "hash", "jnorm", "scan", "analyze"]
    for s in steps:
        log("==", s)
        COMMANDS[s]()
