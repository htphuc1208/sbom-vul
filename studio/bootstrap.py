"""Install the local OSV runtime and import the completed S1 pilot references."""

from __future__ import annotations

import argparse
import json
import platform
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from .recovery import MAVEN, digest, fingerprint_rows
from .server import ROOT, RUNTIME

OSV_RELEASE = "https://github.com/google/osv-scanner/releases/download/v2.7.1/"
OSV_MAVEN = "https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip"
PILOT_BUILD = {
    "unshade": "b39cc3af3198b19dfc04e2ef5579954c36687058",
    "jnorm-tool": "5a615a3572d34069022345a4a0c0834ba25f7c90",
    "sootup": "4a53a8b182ae1f3375ae7c9a42e1e93d61f5c9ec",
}


def fetch(url: str, path: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "SBOM-Studio/0.1"})
    with urllib.request.urlopen(request, timeout=60) as response, path.open("wb") as file:
        shutil.copyfileobj(response, file)


def install_osv() -> None:
    machine = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if platform.system() != "Linux" or not machine:
        raise SystemExit("Bộ cài tự động OSV hỗ trợ Linux amd64/arm64.")
    binary_name = "osv-scanner_linux_" + machine
    snapshot = RUNTIME / "osv/osv-scalibr/Maven/all.zip"
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=RUNTIME) as temporary:
        staging = Path(temporary)
        fetch(OSV_RELEASE + "osv-scanner_SHA256SUMS", staging / "checksums")
        checksums = dict((name.lstrip("*"), checksum) for checksum, name in
                         (line.split() for line in (staging / "checksums").read_text().splitlines() if line.strip()))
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


def check_sources() -> None:
    for repo, revision in PILOT_BUILD.items():
        if subprocess.check_output(["git", "-C", str(ROOT / "third_party" / repo), "rev-parse", "HEAD"], text=True).strip() != revision:
            raise RuntimeError(f"{repo} cần ở commit đã ghim {revision}.")


def import_pilot() -> None:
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
    image = subprocess.check_output(["docker", "image", "inspect", "unshade-unshade",
                                     "--format", "{{.Id}}"], text=True).strip()
    libraries = json.loads((ROOT / "pilot" / "libraries.json").read_text())["libraries"]
    manifests = {}
    for profile, directory in [("raw", "hashes"), ("jnorm", "jnorm_hashes3")]:
        entries = []
        for library in libraries:
            group, name = library["group"], library["artifact"]
            for version in library["reference"]:
                jar = f"{name}-{version}.jar"
                tsv = work / directory / (jar + ".tsv")
                hashes, failures = fingerprint_rows(tsv)
                if not hashes:
                    raise RuntimeError(f"Thiếu fingerprint: {tsv}")
                entries.append({
                    "group": group, "name": name, "version": version,
                    "url": f"{MAVEN}{group.replace('.', '/')}/{name}/{version}/{jar}",
                    "jar_sha256": digest(work / "central" / jar),
                    "fingerprint_sha256": digest(tsv), "hashes": sorted(hashes), "failures": failures,
                })
        manifests[profile] = {"id": "pilot-s1-" + profile, "references": entries}
    tools.mkdir(parents=True, exist_ok=True)
    references.mkdir(parents=True, exist_ok=True)
    for filename, source in sources.items():
        shutil.copyfile(source, tools / filename)
    (tools / "runtime.json").write_text(json.dumps({"image": image, "sources": PILOT_BUILD,
                                                    "tools_sha256": {name: digest(tools / name) for name in sources}}))
    for profile, manifest in manifests.items():
        path = references / (profile + ".json")
        path.write_text(json.dumps(manifest, separators=(",", ":")))
        print(profile, len(manifest["references"]), "JAR references", digest(path))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--osv", action="store_true", help="Tải OSV-Scanner và snapshot Maven.")
    parser.add_argument("--java-from-pilot", action="store_true", help="Nhập runtime và S1 tiên dựng từ pilot ở chế độ đọc.")
    args = parser.parse_args()
    if not (args.osv or args.java_from_pilot):
        parser.error("chọn --osv hoặc --java-from-pilot")
    RUNTIME.mkdir(parents=True, exist_ok=True)
    if args.osv:
        install_osv()
    if args.java_from_pilot:
        import_pilot()


if __name__ == "__main__":
    main()
