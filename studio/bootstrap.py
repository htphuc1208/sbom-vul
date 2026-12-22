"""Install local scanner runtimes (OSV-Scanner, Trivy, Grype) and import pilot/S3/heldout references."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from .recovery import MAVEN, digest, fingerprint_rows
from .server import ROOT, RUNTIME

OSV_RELEASE = "https://github.com/google/osv-scanner/releases/download/v2.7.1/"
OSV_MAVEN = "https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip"

TRIVY_VERSION = "0.76.2"
TRIVY_RELEASE = f"https://github.com/aquasecurity/trivy/releases/download/v{TRIVY_VERSION}/"

GRYPE_VERSION = "0.122.1"
GRYPE_RELEASE = f"https://github.com/anchore/grype/releases/download/v{GRYPE_VERSION}/"

PILOT_BUILD = {
    "unshade": "b39cc3af3198b19dfc04e2ef5579954c36687058",
    "jnorm-tool": "5a615a3572d34069022345a4a0c0834ba25f7c90",
    "sootup": "4a53a8b182ae1f3375ae7c9a42e1e93d61f5c9ec",
}


def fetch(url: str, path: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "SBOM-Studio/0.2"})
    with urllib.request.urlopen(request, timeout=120) as response, path.open("wb") as file:
        shutil.copyfileobj(response, file)


def _arch() -> str:
    machine = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if platform.system() != "Linux" or not machine:
        raise SystemExit("Bộ cài tự động hỗ trợ Linux amd64/arm64.")
    return machine


def _parse_checksums(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            out[parts[1].lstrip("*")] = parts[0]
    return out


def install_osv() -> None:
    machine = _arch()
    binary_name = "osv-scanner_linux_" + machine
    snapshot = RUNTIME / "osv/osv-scalibr/Maven/all.zip"
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=RUNTIME) as temporary:
        staging = Path(temporary)
        fetch(OSV_RELEASE + "osv-scanner_SHA256SUMS", staging / "checksums")
        checksums = _parse_checksums((staging / "checksums").read_text())
        binary = staging / "osv-scanner"
        fetch(OSV_RELEASE + binary_name, binary)
        if digest(binary) != checksums[binary_name]:
            raise RuntimeError("Checksum OSV-Scanner không đúng.")
        binary.chmod(0o755)
        archive = staging / "all.zip"
        fetch(OSV_MAVEN, archive)
        with zipfile.ZipFile(archive) as contents:
            if not contents.namelist() or contents.testzip():
                raise RuntimeError("Bản tải snapshot OSV không hợp lệ.")
        binary.replace(RUNTIME / "osv-scanner")
        archive.replace(snapshot)
    print("OSV Maven snapshot", digest(snapshot))


def install_trivy() -> None:
    machine = _arch()
    trivy_arch = "64bit" if machine == "amd64" else "ARM64"
    tar_name = f"trivy_{TRIVY_VERSION}_Linux-{trivy_arch}.tar.gz"
    cache_dir = RUNTIME / "trivy-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=RUNTIME) as temporary:
        staging = Path(temporary)
        fetch(TRIVY_RELEASE + f"trivy_{TRIVY_VERSION}_checksums.txt", staging / "checksums")
        checksums = _parse_checksums((staging / "checksums").read_text())
        tar_path = staging / tar_name
        fetch(TRIVY_RELEASE + tar_name, tar_path)
        if digest(tar_path) != checksums[tar_name]:
            raise RuntimeError("Checksum Trivy không đúng.")
        with tarfile.open(tar_path, "r:gz") as tf:
            member = next(m for m in tf.getmembers() if Path(m.name).name == "trivy")
            src = tf.extractfile(member)
            assert src is not None
            dest = staging / "trivy"
            dest.write_bytes(src.read())
            dest.chmod(0o755)
        dest.replace(RUNTIME / "trivy")
    subprocess.run(
        [str(RUNTIME / "trivy"), "image", "--cache-dir", str(cache_dir), "--download-db-only"],
        check=True,
        timeout=300,
    )
    print("Trivy installed:", TRIVY_VERSION, "DB:", digest(cache_dir / "db" / "trivy.db")[:16])


def install_grype() -> None:
    machine = _arch()
    tar_name = f"grype_{GRYPE_VERSION}_linux_{machine}.tar.gz"
    cache_dir = RUNTIME / "grype-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=RUNTIME) as temporary:
        staging = Path(temporary)
        fetch(GRYPE_RELEASE + f"grype_{GRYPE_VERSION}_checksums.txt", staging / "checksums")
        checksums = _parse_checksums((staging / "checksums").read_text())
        tar_path = staging / tar_name
        fetch(GRYPE_RELEASE + tar_name, tar_path)
        if digest(tar_path) != checksums[tar_name]:
            raise RuntimeError("Checksum Grype không đúng.")
        with tarfile.open(tar_path, "r:gz") as tf:
            member = next(m for m in tf.getmembers() if Path(m.name).name == "grype")
            src = tf.extractfile(member)
            assert src is not None
            dest = staging / "grype"
            dest.write_bytes(src.read())
            dest.chmod(0o755)
        dest.replace(RUNTIME / "grype")
    env = {
        **os.environ,
        "GRYPE_DB_CACHE_DIR": str(cache_dir),
        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
    }
    subprocess.run([str(RUNTIME / "grype"), "db", "update"], check=True, timeout=300, env=env)
    db_file = next(cache_dir.rglob("vulnerability.db"))
    print("Grype installed:", GRYPE_VERSION, "DB:", digest(db_file)[:16])


def check_sources() -> None:
    for repo, revision in PILOT_BUILD.items():
        if subprocess.check_output(["git", "-C", str(ROOT / "third_party" / repo), "rev-parse", "HEAD"], text=True).strip() != revision:
            raise RuntimeError(f"{repo} cần ở commit đã ghim {revision}.")


def _tsv_hashes_and_pkgs(tsv_path: Path) -> tuple[list[int], dict[str, str], int]:
    """Read a HashDump/JNormDump TSV and return (sorted unqualified ints, hash->pkg map, failure count)."""
    unq: set[int] = set()
    hash_pkg: dict[str, str] = {}
    failures = 0
    for line in tsv_path.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) != 4 or not parts[3].lstrip("-").isdigit():
            failures += 1
            continue
        cls_path = parts[0]
        h = int(parts[3])
        unq.add(h)
        pkg = cls_path.rsplit("/", 1)[0] if "/" in cls_path else ""
        if pkg and str(h) not in hash_pkg:
            hash_pkg[str(h)] = pkg
    return sorted(unq), hash_pkg, failures


def _jar_version(path: Path) -> str:
    stem = path.name.removesuffix(".jar")
    return stem.split("__")[-1] if "__" in stem else stem.rsplit("-", 1)[-1]


def _form_provenance(*, kind: str, advisory: str, fix_commit: str, vuln_jars: list[Path], fixed_jars: list[Path],
                     split_rule: str, method_source: str, advisory_record_sha256: str = "",
                     maintainer_advisory: str = "") -> dict:
    """Where a curated signature form came from (read by `sbom_recovery.trace`; ignored by the verifier)."""
    def refs(paths: list[Path]) -> list[dict]:
        return [{"version": _jar_version(p), "jar": p.name, "sha256": digest(p)} for p in paths]

    return {
        "kind": kind,
        "advisory": advisory,
        "advisory_record_sha256": advisory_record_sha256,
        "maintainer_advisory": maintainer_advisory,
        "fix_commit": fix_commit,
        "vulnerable_references": refs(vuln_jars),
        "fixed_references": refs(fixed_jars),
        "split_rule": split_rule,
        "method_source": method_source,
        "built_by": "studio/bootstrap.py:_build_method_forms",
    }


def _build_method_forms() -> dict:
    """Precompute method-level signature forms from both pilot (Exp 3) and held-out families."""
    from sbom_recovery.method_evidence import build_signature_form

    forms = []
    work = ROOT / "pilot" / "work"

    # 1) Pilot 4 non-disputed libraries (using S2 jars in pilot/work/scaling/jars + central)
    libs_path = ROOT / "pilot" / "libraries.json"
    fix_methods_path = ROOT / "pilot" / "results" / "fix_methods.json"
    scaling_refs_path = work / "scaling" / "refs.json"
    if libs_path.is_file() and fix_methods_path.is_file():
        libs = json.loads(libs_path.read_text())["libraries"]
        fix_methods = json.loads(fix_methods_path.read_text())
        s_refs = json.loads(scaling_refs_path.read_text()) if scaling_refs_path.is_file() else []
        s_by_ga: dict[tuple[str, str], list[dict]] = {}
        for r in s_refs:
            s_by_ga.setdefault((r["g"], r["a"]), []).append(r)

        for lib in libs:
            if lib.get("disputed"):
                continue
            key = lib["key"]
            if key not in fix_methods:
                continue
            g, a = lib["group"], lib["artifact"]
            ga = f"{g}:{a}"
            touched = fix_methods[key]["methods"]
            vuln_ver = lib.get("vuln") or lib.get("vulnerable")
            fixed_ver = lib["fixed"]
            # Collect vuln & fixed JARs from central + scaling/jars
            vuln_jars: list[Path] = []
            fixed_jars: list[Path] = []
            vuln_versions: list[str] = []
            # Check central first (guaranteed vuln & fixed)
            for ver, bucket in ((vuln_ver, vuln_jars), (fixed_ver, fixed_jars)):
                jp = work / "central" / f"{a}-{ver}.jar"
                if jp.is_file():
                    bucket.append(jp)
                    if bucket is vuln_jars:
                        vuln_versions.append(ver)
            # Also add reference versions from lib["reference"]
            for idx, ver in enumerate(lib["reference"]):
                jp = work / "central" / f"{a}-{ver}.jar"
                if not jp.is_file():
                    continue
                if ver in (vuln_ver, fixed_ver):
                    continue
                # Versions before fixed_ver in the ordered list are vulnerable; after are fixed
                if idx < lib["reference"].index(fixed_ver):
                    vuln_jars.append(jp)
                    vuln_versions.append(ver)
                else:
                    fixed_jars.append(jp)
            if vuln_jars and fixed_jars:
                form = build_signature_form(
                    cve=lib["cve"],
                    osv_id=lib.get("osv", lib["cve"]),
                    ga=ga,
                    touched_methods=touched,
                    vuln_jars=vuln_jars,
                    fixed_jars=fixed_jars,
                    vuln_versions=vuln_versions,
                )
                fd = form.to_dict()
                fd["provenance"] = _form_provenance(
                    kind="curated-pilot",
                    advisory=lib.get("osv", lib["cve"]),
                    fix_commit=", ".join(sorted({c for m in fix_methods[key]["methods"] for c in m.get("commits", [])})),
                    vuln_jars=vuln_jars,
                    fixed_jars=fixed_jars,
                    split_rule="pilot/libraries.json: các version đứng trước bản `fixed` trong danh sách reference là phía chưa vá",
                    method_source="pilot/results/fix_methods.json",
                )
                forms.append(fd)

    # 2) Held-out 5 families (netty, compress, jackson, protobuf, databind)
    heldout_cases_path = ROOT / "pilot" / "heldout_cases.json"
    heldout_lock_path = ROOT / "pilot" / "results" / "heldout_lock.json"
    heldout_inputs = work / "heldout" / "inputs"
    if heldout_cases_path.is_file() and heldout_lock_path.is_file() and heldout_inputs.is_dir():
        plan = json.loads(heldout_cases_path.read_text())
        lock = json.loads(heldout_lock_path.read_text())
        advisories = lock.get("advisories", {})
        for fam_key, fam in plan["families"].items():
            ga = fam["coordinate"]
            g, a = ga.split(":")
            affected_set = set(advisories.get(fam_key, {}).get("affected", []))
            fix_simple = set(fam.get("fix_classes") or []) | {m["class"].rsplit("/", 1)[-1] for m in fam["methods"]}
            vuln_jars = []
            fixed_jars = []
            vuln_versions = []
            v_ch: set[int] = set()
            f_ch: set[int] = set()
            for ver in fam["reference_versions"]:
                gav = f"{g}:{a}:{ver}"
                fname = f"{g}__{a}__{ver}.jar"
                jp = heldout_inputs / fname
                if not jp.is_file():
                    continue
                tsv = work / "heldout" / "hashes" / (fname + ".tsv")
                ch: set[int] = set()
                if tsv.is_file():
                    for line in tsv.read_text(encoding="utf-8").splitlines():
                        parts = line.split("\t")
                        if len(parts) == 4 and parts[1] in fix_simple and parts[3].lstrip("-").isdigit():
                            ch.add(int(parts[3]))
                if gav in affected_set:
                    vuln_jars.append(jp)
                    vuln_versions.append(ver)
                    v_ch |= ch
                else:
                    fixed_jars.append(jp)
                    f_ch |= ch
            if vuln_jars and fixed_jars:
                form = build_signature_form(
                    cve=fam["cve"],
                    osv_id=fam.get("osv", fam["cve"]),
                    ga=ga,
                    touched_methods=fam["methods"],
                    vuln_jars=vuln_jars,
                    fixed_jars=fixed_jars,
                    vuln_versions=vuln_versions,
                    vuln_class_hashes=v_ch,
                    fixed_class_hashes=f_ch,
                )
                fd = form.to_dict()
                fd["provenance"] = _form_provenance(
                    kind="curated-heldout",
                    advisory=fam.get("osv", fam["cve"]),
                    advisory_record_sha256=advisories.get(fam_key, {}).get("sha256", ""),
                    maintainer_advisory=fam.get("maintainer_advisory", ""),
                    fix_commit=fam.get("fix_commit", ""),
                    vuln_jars=vuln_jars,
                    fixed_jars=fixed_jars,
                    split_rule="version thuộc tập affected của bản ghi OSV đã khóa trong pilot/results/heldout_lock.json là phía chưa vá",
                    method_source="pilot/heldout_cases.json",
                )
                forms.append(fd)

    return {"id": "method-forms-v2", "count": len(forms), "forms": forms}


def import_pilot(tier: str = "all") -> None:
    check_sources()
    work = ROOT / "pilot" / "work"
    jnorm = ROOT / "third_party" / "jnorm-tool"
    tools = RUNTIME / "java"
    references = RUNTIME / "references"
    sources = {
        "HashDump.class": work / "hashdump/HashDump.class",
        "JNormDump.class": work / "jnormdump/JNormDump.class",
        "jnorm-core.jar": jnorm / "jnorm-core/target/jnorm-core-2.0.0.jar",
        "jnorm-unqualifier.jar": jnorm / "jnorm-unqualifier/target/jnorm-unqualifier-2.0.0.jar",
    }
    image = subprocess.check_output(["docker", "image", "inspect", "unshade-unshade", "--format", "{{.Id}}"], text=True).strip()
    libraries = json.loads((ROOT / "pilot" / "libraries.json").read_text())["libraries"]

    manifests = {}
    for profile, directory in [("raw", "hashes"), ("jnorm", "jnorm_hashes3")]:
        entries = []
        seen_gavs: set[str] = set()

        # 1) S1 pilot references (20 JARs)
        for library in libraries:
            group, name = library["group"], library["artifact"]
            for version in library["reference"]:
                gav = f"{group}:{name}:{version}"
                jar = f"{name}-{version}.jar"
                tsv = work / directory / (jar + ".tsv")
                if not tsv.is_file():
                    continue
                hashes, hash_pkg, failures = _tsv_hashes_and_pkgs(tsv)
                if not hashes:
                    continue
                seen_gavs.add(gav)
                entries.append(
                    {
                        "group": group,
                        "name": name,
                        "version": version,
                        "tier": "s1",
                        "url": f"{MAVEN}{group.replace('.', '/')}/{name}/{version}/{jar}",
                        "jar_sha256": digest(work / "central" / jar) if (work / "central" / jar).is_file() else "",
                        "fingerprint_sha256": digest(tsv),
                        "hashes": hashes,
                        "hash_pkg": hash_pkg,
                        "failures": failures,
                    }
                )

        # 2) S3 scaling references (up to 855 raw / 839 jNorm)
        if tier in ("s3", "all") and (work / "scaling" / "refs.json").is_file():
            s_refs = json.loads((work / "scaling" / "refs.json").read_text())
            for r in s_refs:
                group, name, version = r["g"], r["a"], r["v"]
                gav = f"{group}:{name}:{version}"
                if gav in seen_gavs:
                    continue
                jar_name = r.get("jar") or f"{group}_{name}_{version}.jar"
                tsv = work / directory / (jar_name + ".tsv")
                if not tsv.is_file():
                    continue
                hashes, hash_pkg, failures = _tsv_hashes_and_pkgs(tsv)
                if not hashes:
                    continue
                seen_gavs.add(gav)
                jar_file = work / "scaling" / "jars" / jar_name
                entries.append(
                    {
                        "group": group,
                        "name": name,
                        "version": version,
                        "tier": r.get("tier", "s3"),
                        "url": f"{MAVEN}{group.replace('.', '/')}/{name}/{version}/{name}-{version}.jar",
                        "jar_sha256": digest(jar_file) if jar_file.is_file() else "",
                        "fingerprint_sha256": digest(tsv),
                        "hashes": hashes,
                        "hash_pkg": hash_pkg,
                        "failures": failures,
                    }
                )

        # 3) Held-out upstream references (raw profile has all 153 heldout refs already hashed!)
        heldout_lock_path = ROOT / "pilot" / "results" / "heldout_lock.json"
        heldout_hashes = work / "heldout" / "hashes"
        if tier == "all" and profile == "raw" and heldout_lock_path.is_file() and heldout_hashes.is_dir():
            lock = json.loads(heldout_lock_path.read_text())
            for fname, sha in sorted((lock.get("archives_sha256") or {}).items()):
                if not fname.endswith(".jar") or fname.startswith("q"):
                    continue
                parts = fname[:-4].split("__")
                if len(parts) != 3:
                    continue
                group, name, version = parts
                gav = f"{group}:{name}:{version}"
                if gav in seen_gavs:
                    continue
                tsv = heldout_hashes / (fname + ".tsv")
                if not tsv.is_file():
                    continue
                hashes, hash_pkg, failures = _tsv_hashes_and_pkgs(tsv)
                if not hashes:
                    continue
                seen_gavs.add(gav)
                entries.append(
                    {
                        "group": group,
                        "name": name,
                        "version": version,
                        "tier": "heldout",
                        "url": f"{MAVEN}{group.replace('.', '/')}/{name}/{version}/{name}-{version}.jar",
                        "jar_sha256": sha,
                        "fingerprint_sha256": digest(tsv),
                        "hashes": hashes,
                        "hash_pkg": hash_pkg,
                        "failures": failures,
                    }
                )

        manifests[profile] = {"id": f"pilot-{tier}-{profile}", "references": entries}

    tools.mkdir(parents=True, exist_ok=True)
    references.mkdir(parents=True, exist_ok=True)
    for filename, source in sources.items():
        shutil.copyfile(source, tools / filename)
    (tools / "runtime.json").write_text(
        json.dumps(
            {
                "image": image,
                "sources": PILOT_BUILD,
                "tools_sha256": {name: digest(tools / name) for name in sources},
            }
        )
    )
    for profile, manifest in manifests.items():
        path = references / (profile + ".json")
        path.write_text(json.dumps(manifest, separators=(",", ":")))
        print(profile, len(manifest["references"]), "JAR references", digest(path)[:16])

    method_forms = _build_method_forms()
    mf_path = references / "method_forms.json"
    mf_path.write_text(json.dumps(method_forms, indent=2), encoding="utf-8")
    print("method_forms:", method_forms["count"], "CVE signatures", digest(mf_path)[:16])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--osv", action="store_true", help="Tải OSV-Scanner và snapshot Maven.")
    parser.add_argument("--scanners", action="store_true", help="Tải Trivy & Grype kèm offline DB.")
    parser.add_argument("--java-from-pilot", action="store_true", help="Nhập runtime, kho tham chiếu và method forms từ pilot.")
    parser.add_argument("--tier", choices=("s1", "s3", "all"), default="all", help="Quy mô kho tham chiếu nhập vào Studio.")
    args = parser.parse_args()
    if not (args.osv or args.scanners or args.java_from_pilot):
        parser.error("chọn ít nhất một cờ: --osv, --scanners, --java-from-pilot")
    RUNTIME.mkdir(parents=True, exist_ok=True)
    if args.osv:
        install_osv()
    if args.scanners:
        install_trivy()
        install_grype()
    if args.java_from_pilot:
        import_pilot(tier=args.tier)


if __name__ == "__main__":
    main()
