"""Reader for a triage collection (directory or .tar.gz) and its manifest.

A collection holds ``manifest.json`` and the collected files under ``files/`` (the file system
root). The manifest lists path, size, mode, uid, gid, mtime, md5 and sha256 for each file. Hashes
are recomputed on load; any disagreement is a collection-integrity error, so a tampered or
truncated collection is reported before its contents are trusted.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import stat
import tarfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .models import IntegrityError

MANIFEST = "manifest.json"
FILES_DIR = "files"
CHUNK = 1 << 16
TAR_CACHE_LIMIT = 4 << 20
TAR_CACHE_TOTAL = 64 << 20


class CollectionError(Exception):
    """The collection cannot be read at all (no manifest, unreadable archive)."""


@dataclass(frozen=True)
class FileEntry:
    path: str
    size: int
    mode: int
    uid: int
    gid: int
    mtime: int
    md5: str
    sha256: str

    @property
    def executable(self) -> bool:
        return bool(self.mode & 0o111)


def _hash_chunks(chunks: Iterable[bytes]) -> tuple[int, str, str]:
    md5 = hashlib.md5(usedforsecurity=False)
    sha = hashlib.sha256()
    size = 0
    for chunk in chunks:
        size += len(chunk)
        md5.update(chunk)
        sha.update(chunk)
    return size, md5.hexdigest(), sha.hexdigest()


class _DirReader:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.files_root = root / FILES_DIR

    def manifest_bytes(self) -> bytes:
        return (self.root / MANIFEST).read_bytes()

    def scan(self) -> Iterator[tuple[str, int, int, int, int, int, str, str]]:
        for dirpath, dirnames, filenames in os.walk(self.files_root):
            dirnames.sort()
            for name in sorted(filenames):
                full = Path(dirpath) / name
                st = full.lstat()
                if not stat.S_ISREG(st.st_mode):
                    continue
                with full.open("rb") as handle:
                    size, md5, sha = _hash_chunks(iter(lambda h=handle: h.read(CHUNK), b""))
                rel = "/" + full.relative_to(self.files_root).as_posix()
                yield (
                    rel,
                    size,
                    st.st_mode & 0o7777,
                    st.st_uid,
                    st.st_gid,
                    int(st.st_mtime),
                    md5,
                    sha,
                )

    def read(self, path: str) -> bytes:
        return (self.files_root / path.lstrip("/")).read_bytes()

    def close(self) -> None:
        return None


class _TarReader:
    def __init__(self, archive: Path) -> None:
        try:
            self.tar = tarfile.open(archive, "r:*")
        except (tarfile.TarError, OSError) as exc:
            raise CollectionError(f"cannot open archive {archive}: {exc}") from exc
        self.members: dict[str, tarfile.TarInfo] = {}
        self.cache: dict[str, bytes] = {}
        self.cached = 0
        self.prefix = ""
        self.manifest_member: tarfile.TarInfo | None = None
        for member in self.tar:
            name = member.name.removeprefix("./")
            if (
                member.isreg()
                and PurePosixPath(name).name == MANIFEST
                and name.count("/") <= 1
                and not name.startswith(f"{FILES_DIR}/")
            ):
                if self.manifest_member is None:
                    self.manifest_member = member
                    self.prefix = name[: -len(MANIFEST)]
                continue
            self.members[name] = member
        if self.manifest_member is None:
            raise CollectionError(f"{archive} has no {MANIFEST}")
        self.manifest_data = self._extract(self.manifest_member)

    def _extract(self, member: tarfile.TarInfo) -> bytes:
        handle = self.tar.extractfile(member)
        if handle is None:
            raise CollectionError(f"cannot read archive member {member.name}")
        return handle.read()

    def manifest_bytes(self) -> bytes:
        return self.manifest_data

    def scan(self) -> Iterator[tuple[str, int, int, int, int, int, str, str]]:
        root = f"{self.prefix}{FILES_DIR}/"
        for name in sorted(self.members):
            member = self.members[name]
            if not member.isreg() or not name.startswith(root):
                continue
            data = self._extract(member)
            if len(data) <= TAR_CACHE_LIMIT and self.cached + len(data) <= TAR_CACHE_TOTAL:
                self.cache[name] = data
                self.cached += len(data)
            size, md5, sha = _hash_chunks([data])
            rel = "/" + name[len(root) :]
            yield (
                rel,
                size,
                member.mode & 0o7777,
                member.uid,
                member.gid,
                int(member.mtime),
                md5,
                sha,
            )

    def read(self, path: str) -> bytes:
        name = f"{self.prefix}{FILES_DIR}/{path.lstrip('/')}"
        if name in self.cache:
            return self.cache[name]
        return self._extract(self.members[name])

    def close(self) -> None:
        self.tar.close()


class Snapshot:
    """A loaded collection: computed file entries, manifest and integrity errors."""

    def __init__(
        self,
        host: str,
        source: Path,
        files: dict[str, FileEntry],
        integrity_errors: list[IntegrityError],
        reader: _DirReader | _TarReader,
    ) -> None:
        self.host = host
        self.source = source
        self.files = files
        self.integrity_errors = integrity_errors
        self._reader = reader

    def __enter__(self) -> Snapshot:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._reader.close()

    def exists(self, path: str) -> bool:
        return path in self.files

    def read_bytes(self, path: str) -> bytes:
        if path not in self.files:
            raise FileNotFoundError(path)
        return self._reader.read(path)

    def read_text(self, path: str) -> str:
        return self.read_bytes(path).decode("utf-8", errors="replace")

    def children(self, directory: str) -> list[str]:
        """Collected files directly inside ``directory``, sorted."""
        prefix = directory.rstrip("/") + "/"
        return sorted(p for p in self.files if p.startswith(prefix) and "/" not in p[len(prefix) :])

    def is_elf(self, path: str) -> bool:
        return self.read_bytes(path)[:4] == b"\x7fELF"


def _load_manifest(data: bytes, source: Path) -> dict[str, Any]:
    try:
        manifest = json.loads(data)
    except json.JSONDecodeError as exc:
        raise CollectionError(f"{source}: manifest is not valid JSON: {exc}") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        raise CollectionError(f"{source}: manifest needs a 'files' list")
    if not all(isinstance(e, dict) and isinstance(e.get("path"), str) for e in manifest["files"]):
        raise CollectionError(f"{source}: every manifest file entry needs a 'path'")
    return manifest


def load_snapshot(source: str | Path) -> Snapshot:
    """Load a collection from a directory or a .tar.gz archive."""
    path = Path(source)
    reader: _DirReader | _TarReader
    if path.is_dir():
        if not (path / MANIFEST).is_file():
            raise CollectionError(f"{path} has no {MANIFEST}")
        reader = _DirReader(path)
    elif path.is_file():
        reader = _TarReader(path)
    else:
        raise CollectionError(f"no such collection: {path}")
    manifest = _load_manifest(reader.manifest_bytes(), path)
    host = str(manifest.get("host") or path.name.removesuffix(".tar.gz").removesuffix(".tgz"))
    listed = {entry["path"]: entry for entry in manifest["files"]}
    files: dict[str, FileEntry] = {}
    errors: list[IntegrityError] = []
    for rel, size, mode, uid, gid, mtime, md5, sha in reader.scan():
        expected = listed.get(rel)
        if expected is None:
            errors.append(IntegrityError(host, rel, "unlisted-file", "present but not in manifest"))
            files[rel] = FileEntry(rel, size, mode, uid, gid, mtime, md5, sha)
            continue
        if int(expected.get("size", size)) != size:
            errors.append(
                IntegrityError(
                    host, rel, "size-mismatch", f"manifest {expected['size']}, collected {size}"
                )
            )
        bad = []
        if expected.get("sha256") and expected["sha256"] != sha:
            bad.append(f"sha256 manifest {expected['sha256'][:16]}..., recomputed {sha[:16]}...")
        if expected.get("md5") and expected["md5"] != md5:
            bad.append(f"md5 manifest {expected['md5']}, recomputed {md5}")
        if bad:
            errors.append(IntegrityError(host, rel, "hash-mismatch", "; ".join(bad)))
        files[rel] = FileEntry(
            rel,
            size,
            int(expected.get("mode", mode)),
            int(expected.get("uid", uid)),
            int(expected.get("gid", gid)),
            int(expected.get("mtime", mtime)),
            md5,
            sha,
        )
    for rel in sorted(set(listed) - set(files)):
        errors.append(
            IntegrityError(host, rel, "missing-file", "listed in manifest, not collected")
        )
    errors.sort(key=lambda e: (e.path, e.kind))
    return Snapshot(host, path, files, errors, reader)


def write_collection(
    out_dir: Path,
    host: str,
    entries: Iterable[tuple[str, bytes, int, int, int, int]],
) -> None:
    """Write files and a matching manifest. Entries are (path, data, mode, uid, gid, mtime)."""
    files_root = out_dir / FILES_DIR
    manifest_files = []
    for path, data, mode, uid, gid, mtime in sorted(entries, key=lambda e: e[0]):
        target = files_root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(mode)
        size, md5, sha = _hash_chunks([data])
        manifest_files.append(
            {
                "path": path,
                "size": size,
                "mode": mode,
                "uid": uid,
                "gid": gid,
                "mtime": mtime,
                "md5": md5,
                "sha256": sha,
            }
        )
    _write_manifest(out_dir, host, manifest_files)


def _write_manifest(out_dir: Path, host: str, files: list[dict[str, Any]]) -> None:
    payload = {"host": host, "files": files}
    (out_dir / MANIFEST).write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n")


def refresh_manifest(root: Path) -> None:
    """Rewrite the manifest of a directory collection from the files on disk.

    Mode, uid, gid and mtime are kept from the old manifest when the file was already listed.
    """
    old = json.loads((root / MANIFEST).read_text())
    known = {entry["path"]: entry for entry in old["files"]}
    reader = _DirReader(root)
    files = []
    for rel, size, mode, uid, gid, mtime, md5, sha in reader.scan():
        previous = known.get(rel, {})
        files.append(
            {
                "path": rel,
                "size": size,
                "mode": previous.get("mode", mode),
                "uid": previous.get("uid", uid),
                "gid": previous.get("gid", gid),
                "mtime": previous.get("mtime", mtime),
                "md5": md5,
                "sha256": sha,
            }
        )
    _write_manifest(root, old["host"], files)


def write_tarball(src_dir: Path, dest: Path) -> None:
    """Pack a directory collection into a deterministic .tar.gz (sorted, zeroed owner and time)."""
    names = [MANIFEST]
    files_root = src_dir / FILES_DIR
    for dirpath, dirnames, filenames in os.walk(files_root):
        dirnames.sort()
        for name in sorted(filenames):
            names.append((Path(dirpath) / name).relative_to(src_dir).as_posix())
    names = [names[0], *sorted(names[1:])]
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for name in names:
                data = (src_dir / name).read_bytes()
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = (src_dir / name).stat().st_mode & 0o7777
                info.mtime = 0
                tar.addfile(info, io.BytesIO(data))
    dest.write_bytes(buffer.getvalue())
