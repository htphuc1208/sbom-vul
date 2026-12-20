"""Pure-Python OCI / Docker Image Layer & Rootfs Java Archive Extractor (v5.1).

Extracts Java archives (`.jar`, `.war`, `.ear`, `.hpi`, `.jpi`, `.nar`) from:
  1. Docker / OCI image tarballs (`docker save` or OCI layout `index.json` + `blobs/`)
  2. Unpacked container rootfs directories
  3. Live Docker image references (invoking `docker save` on demand when passed a registry/local ref)

Respects OCI Image Layer Filesystem Changeset specification (whiteout `.wh.<name>` and opaque
directory marker `.wh..wh..opq`) so Java archives deleted or replaced in upper layers are never
falsely reported as present in the final container filesystem. Deduplicates extracted binaries by
SHA-256 while preserving full `(layer_index, container_path)` provenance.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import posixpath
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

JAVA_ARCHIVE_EXTS = frozenset({".jar", ".war", ".ear", ".hpi", ".jpi", ".nar"})
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024  # 512 MiB per single Java archive


@dataclass
class ExtractedContainerArchive:
    sha256: str
    local_path: Path
    size_bytes: int
    container_paths: list[str] = field(default_factory=list)
    layer_indices: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "local_path": str(self.local_path),
            "size_bytes": self.size_bytes,
            "container_paths": list(self.container_paths),
            "layer_indices": list(self.layer_indices),
        }


@dataclass
class ContainerExtractionSummary:
    source: str
    kind: str  # oci_tar | docker_image | directory
    layer_count: int
    total_archive_entries: int
    unique_archives: list[ExtractedContainerArchive] = field(default_factory=list)
    whiteout_removed: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "kind": self.kind,
            "layer_count": self.layer_count,
            "total_archive_entries": self.total_archive_entries,
            "unique_archive_count": len(self.unique_archives),
            "whiteout_removed": self.whiteout_removed,
            "errors": list(self.errors),
            "archives": [a.to_dict() for a in self.unique_archives],
        }


def _norm_cpath(name: str) -> str:
    cleaned = name.replace("\\", "/").lstrip("/")
    normed = posixpath.normpath(cleaned)
    if normed in (".", "..") or normed.startswith("../"):
        return ""
    return normed


def _is_java_archive_name(cpath: str) -> bool:
    low = cpath.lower()
    return any(low.endswith(ext) for ext in JAVA_ARCHIVE_EXTS)


def _is_valid_zip_bytes(data: bytes) -> bool:
    return len(data) >= 4 and data[:4] == b"PK\x03\x04"


def _apply_layer_tar(
    layer_tf: tarfile.TarFile,
    layer_idx: int,
    active_files: dict[str, tuple[str, int, int]],  # cpath -> (sha256, size, layer_idx)
    blob_dir: Path,
    sha_to_path: dict[str, Path],
) -> int:
    """Apply a single OCI layer tar to `active_files` following OCI whiteout semantics."""
    removed = 0
    members = layer_tf.getmembers()

    # Pass 1: Apply OCI whiteouts (.wh..wh..opq opaque dirs and .wh.<name> file/dir deletions)
    for m in members:
        cpath = _norm_cpath(m.name)
        if not cpath:
            continue
        base = posixpath.basename(cpath)
        parent = posixpath.dirname(cpath)
        if base == ".wh..wh..opq":
            prefix = (parent + "/") if parent else ""
            to_del = [p for p in active_files if (p.startswith(prefix) if prefix else True)]
            for p in to_del:
                active_files.pop(p, None)
                removed += 1
        elif base.startswith(".wh."):
            target_name = base[4:]
            target_path = posixpath.join(parent, target_name) if parent else target_name
            prefix = target_path + "/"
            to_del = [p for p in active_files if p == target_path or p.startswith(prefix)]
            for p in to_del:
                active_files.pop(p, None)
                removed += 1

    # Pass 2: Extract regular Java archive files added/overwritten in this layer
    for m in members:
        if not m.isfile() or m.size <= 0 or m.size > MAX_ARCHIVE_BYTES:
            continue
        cpath = _norm_cpath(m.name)
        if not cpath or not _is_java_archive_name(cpath):
            continue
        base = posixpath.basename(cpath)
        if base.startswith(".wh."):
            continue
        fobj = layer_tf.extractfile(m)
        if fobj is None:
            continue
        raw = fobj.read()
        if not _is_valid_zip_bytes(raw):
            continue
        sha = hashlib.sha256(raw).hexdigest()
        dest = sha_to_path.get(sha)
        if dest is None:
            ext = Path(base).suffix.lower() or ".jar"
            dest = blob_dir / f"{sha[:24]}_{base}"
            if not dest.suffix.lower() in JAVA_ARCHIVE_EXTS:
                dest = blob_dir / f"{sha[:24]}{ext}"
            dest.write_bytes(raw)
            sha_to_path[sha] = dest
        active_files[cpath] = (sha, len(raw), layer_idx)
    return removed


def _resolve_layer_entries_from_oci_tar(outer_tf: tarfile.TarFile) -> list[str]:
    """Resolve ordered layer tar member names from Docker `manifest.json` or OCI `index.json`."""
    names = set(outer_tf.getnames())

    def _find_member(rel: str) -> str | None:
        rel_n = rel.lstrip("./")
        for cand in (rel, rel_n, "./" + rel_n):
            if cand in names:
                return cand
        return None

    # 1. Standard Docker `docker save` manifest.json
    m_name = _find_member("manifest.json")
    if m_name:
        f = outer_tf.extractfile(m_name)
        if f is not None:
            data = json.loads(f.read().decode("utf-8", "replace"))
            if isinstance(data, list) and data and isinstance(data[0], dict):
                layers = data[0].get("Layers") or []
                resolved = [r for l in layers if (r := _find_member(l)) is not None]
                if resolved:
                    return resolved

    # 2. Pure OCI Image Layout (`index.json` -> manifest blob -> `layers[].digest`)
    idx_name = _find_member("index.json")
    if idx_name:
        f = outer_tf.extractfile(idx_name)
        if f is not None:
            idx = json.loads(f.read().decode("utf-8", "replace"))
            manifests = idx.get("manifests") or []
            for mdesc in manifests:
                dig = str(mdesc.get("digest", ""))
                if ":" not in dig:
                    continue
                alg, hx = dig.split(":", 1)
                blob_m = _find_member(f"blobs/{alg}/{hx}")
                if not blob_m:
                    continue
                bf = outer_tf.extractfile(blob_m)
                if bf is None:
                    continue
                mobj = json.loads(bf.read().decode("utf-8", "replace"))
                # Handle manifest list / image index indirection
                if "manifests" in mobj and not mobj.get("layers"):
                    continue
                resolved: list[str] = []
                for ldesc in mobj.get("layers") or []:
                    ldig = str(ldesc.get("digest", ""))
                    if ":" in ldig:
                        la, lh = ldig.split(":", 1)
                        lm = _find_member(f"blobs/{la}/{lh}")
                        if lm:
                            resolved.append(lm)
                if resolved:
                    return resolved

    # 3. Fallback: any nested `*/layer.tar` entries in deterministic sorted order
    return sorted(n for n in names if n.endswith("layer.tar") or n.endswith(".tar.gz"))


def extract_java_archives_from_oci_tar(
    tar_path: Path,
    work_dir: Path,
    *,
    source_label: str = "",
    kind: str = "oci_tar",
) -> ContainerExtractionSummary:
    """Extract all live Java archives from a Docker/OCI image tarball honoring layer whiteouts."""
    blob_dir = work_dir / "blobs"
    blob_dir.mkdir(parents=True, exist_ok=True)
    active_files: dict[str, tuple[str, int, int]] = {}
    sha_to_path: dict[str, Path] = {}
    errors: list[str] = []
    removed_total = 0
    layer_count = 0

    with tarfile.open(tar_path, "r:*") as outer_tf:
        layer_names = _resolve_layer_entries_from_oci_tar(outer_tf)
        layer_count = len(layer_names)
        for idx, lname in enumerate(layer_names):
            tmp_layer: Path | None = None
            try:
                lf = outer_tf.extractfile(lname)
                if lf is None:
                    continue
                if lf.seekable():
                    with tarfile.open(fileobj=lf, mode="r:*") as layer_tf:
                        removed_total += _apply_layer_tar(layer_tf, idx, active_files, blob_dir, sha_to_path)
                else:
                    tmp_layer = work_dir / f"_layer_{idx}.tar"
                    with tmp_layer.open("wb") as out_f:
                        shutil.copyfileobj(lf, out_f, length=1024 * 1024)
                    with tarfile.open(tmp_layer, mode="r:*") as layer_tf:
                        removed_total += _apply_layer_tar(layer_tf, idx, active_files, blob_dir, sha_to_path)
            except Exception as err:
                errors.append(f"layer[{idx}] {lname}: {err}")
            finally:
                if tmp_layer is not None:
                    tmp_layer.unlink(missing_ok=True)

    by_sha: dict[str, ExtractedContainerArchive] = {}
    for cpath, (sha, sz, lidx) in sorted(active_files.items()):
        rec = by_sha.get(sha)
        if rec is None:
            rec = ExtractedContainerArchive(
                sha256=sha,
                local_path=sha_to_path[sha],
                size_bytes=sz,
                container_paths=[cpath],
                layer_indices=[lidx],
            )
            by_sha[sha] = rec
        else:
            rec.container_paths.append(cpath)
            if lidx not in rec.layer_indices:
                rec.layer_indices.append(lidx)

    return ContainerExtractionSummary(
        source=source_label or str(tar_path),
        kind=kind,
        layer_count=layer_count,
        total_archive_entries=len(active_files),
        unique_archives=sorted(by_sha.values(), key=lambda a: a.container_paths[0]),
        whiteout_removed=removed_total,
        errors=errors,
    )


def extract_java_archives_from_dir(root_dir: Path) -> ContainerExtractionSummary:
    """Collect and deduplicate Java archives from an unpacked rootfs or application directory."""
    by_sha: dict[str, ExtractedContainerArchive] = {}
    total_entries = 0
    errors: list[str] = []
    for p in sorted(root_dir.rglob("*")):
        if not p.is_file() or p.is_symlink() or not _is_java_archive_name(p.name):
            continue
        try:
            sz = p.stat().st_size
            if sz <= 4 or sz > MAX_ARCHIVE_BYTES:
                continue
            with p.open("rb") as fp:
                head = fp.read(4)
                if head != b"PK\x03\x04":
                    continue
                fp.seek(0)
                sha = hashlib.file_digest(fp, "sha256").hexdigest()
            rel = str(p.relative_to(root_dir)).replace("\\", "/")
            total_entries += 1
            rec = by_sha.get(sha)
            if rec is None:
                by_sha[sha] = ExtractedContainerArchive(
                    sha256=sha, local_path=p, size_bytes=sz, container_paths=[rel], layer_indices=[0]
                )
            else:
                rec.container_paths.append(rel)
        except OSError as err:
            errors.append(f"{p}: {err}")

    return ContainerExtractionSummary(
        source=str(root_dir),
        kind="directory",
        layer_count=1,
        total_archive_entries=total_entries,
        unique_archives=sorted(by_sha.values(), key=lambda a: a.container_paths[0]),
        errors=errors,
    )


def save_docker_image_tar(image_ref: str, dest_tar: Path, *, timeout: int = 300) -> Path:
    """Export a local Docker image via `docker save -o <dest_tar> <image_ref>`."""
    dest_tar.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["docker", "save", "-o", str(dest_tar), image_ref],
        capture_output=True, text=True, timeout=timeout, check=False,
    )
    if proc.returncode != 0 or not dest_tar.is_file():
        raise RuntimeError(f"docker save failed for {image_ref}: {proc.stderr.strip()[:400]}")
    return dest_tar


def extract_java_archives(
    target: str | Path,
    work_dir: Path,
    *,
    save_timeout: int = 300,
) -> ContainerExtractionSummary:
    """Unified entrypoint accepting a rootfs dir, an OCI/Docker `.tar`, or a Docker image reference."""
    p = Path(target)
    if p.is_dir():
        return extract_java_archives_from_dir(p)
    if p.is_file():
        return extract_java_archives_from_oci_tar(p, work_dir, source_label=str(p), kind="oci_tar")
    # Treat as a Docker image reference (e.g. `jenkins/jenkins:lts`)
    tar_path = work_dir / "image.tar"
    save_docker_image_tar(str(target), tar_path, timeout=save_timeout)
    try:
        return extract_java_archives_from_oci_tar(
            tar_path, work_dir, source_label=str(target), kind="docker_image"
        )
    finally:
        tar_path.unlink(missing_ok=True)
