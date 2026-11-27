from __future__ import annotations

import json
from pathlib import Path

import pytest

from debledger.snapshot import (
    CollectionError,
    load_snapshot,
    refresh_manifest,
    write_tarball,
)


def test_clean_collection_has_no_integrity_errors(fleet_dir):
    with load_snapshot(fleet_dir / "web01") as snap:
        assert snap.host == "web01"
        assert snap.integrity_errors == []
        assert len(snap.files) > 1400


def test_entry_hashes_are_recomputed(fleet_dir):
    with load_snapshot(fleet_dir / "web01") as snap:
        entry = snap.files["/usr/sbin/sshd"]
        import hashlib

        data = snap.read_bytes("/usr/sbin/sshd")
        assert entry.md5 == hashlib.md5(data, usedforsecurity=False).hexdigest()
        assert entry.sha256 == hashlib.sha256(data).hexdigest()
        assert entry.size == len(data)
        assert entry.mode == 0o755


def test_sha256_mismatch_is_an_integrity_error(host_copy):
    root = host_copy()
    target = root / "files/usr/sbin/sshd"
    target.write_bytes(target.read_bytes() + b"x")
    with load_snapshot(root) as snap:
        kinds = {(e.path, e.kind) for e in snap.integrity_errors}
    assert ("/usr/sbin/sshd", "hash-mismatch") in kinds
    assert ("/usr/sbin/sshd", "size-mismatch") in kinds


def test_same_size_tampering_is_a_hash_mismatch_only(host_copy):
    root = host_copy()
    target = root / "files/usr/sbin/sshd"
    data = bytearray(target.read_bytes())
    data[-1] ^= 0xFF
    target.write_bytes(bytes(data))
    with load_snapshot(root) as snap:
        errors = snap.integrity_errors
    assert [(e.path, e.kind) for e in errors] == [("/usr/sbin/sshd", "hash-mismatch")]
    assert "sha256" in errors[0].detail


def test_missing_and_unlisted_files_are_reported(host_copy):
    root = host_copy()
    (root / "files/etc/issue").unlink()
    (root / "files/etc/extra.conf").write_text("x")
    with load_snapshot(root) as snap:
        kinds = {(e.path, e.kind) for e in snap.integrity_errors}
    assert kinds == {("/etc/issue", "missing-file"), ("/etc/extra.conf", "unlisted-file")}


def test_refresh_manifest_clears_errors_and_keeps_metadata(host_copy):
    root = host_copy()
    (root / "files/etc/extra.conf").write_text("x")
    refresh_manifest(root)
    manifest = json.loads((root / "manifest.json").read_text())
    entry = next(e for e in manifest["files"] if e["path"] == "/home/deploy/.bashrc")
    assert entry["uid"] == 1001
    with load_snapshot(root) as snap:
        assert snap.integrity_errors == []
        assert "/etc/extra.conf" in snap.files


def test_tarball_loads_like_the_directory(fleet_dir, tmp_path):
    archive = tmp_path / "web01.tar.gz"
    write_tarball(fleet_dir / "web01", archive)
    with load_snapshot(fleet_dir / "web01") as a, load_snapshot(archive) as b:
        assert b.integrity_errors == []
        assert b.host == "web01"
        assert a.files == b.files
        assert a.read_bytes("/etc/pam.d/sshd") == b.read_bytes("/etc/pam.d/sshd")


def test_tarball_is_deterministic(fleet_dir, tmp_path):
    write_tarball(fleet_dir / "web02", tmp_path / "a.tar.gz")
    write_tarball(fleet_dir / "web02", tmp_path / "b.tar.gz")
    assert (tmp_path / "a.tar.gz").read_bytes() == (tmp_path / "b.tar.gz").read_bytes()


def test_tarball_tampering_is_detected(fleet_dir, tmp_path):
    import io
    import tarfile

    archive = tmp_path / "t.tar.gz"
    write_tarball(fleet_dir / "web01", archive)
    rebuilt = tmp_path / "bad.tar.gz"
    with tarfile.open(archive) as src, tarfile.open(rebuilt, "w:gz") as dst:
        for member in src:
            data = src.extractfile(member).read()
            if member.name == "files/etc/issue":
                data = b"tampered\n"
                member.size = len(data)
            dst.addfile(member, io.BytesIO(data))
    with load_snapshot(rebuilt) as snap:
        assert {e.path for e in snap.integrity_errors} == {"/etc/issue"}


def test_missing_manifest_is_a_collection_error(tmp_path: Path):
    with pytest.raises(CollectionError):
        load_snapshot(tmp_path)
    with pytest.raises(CollectionError):
        load_snapshot(tmp_path / "nope")


def test_manifest_entry_without_a_path_is_a_collection_error(fleet_dir, tmp_path):
    import shutil

    root = tmp_path / "web01"
    shutil.copytree(fleet_dir / "web01", root)
    manifest = json.loads((root / "manifest.json").read_text())
    manifest["files"].append({"size": 1})
    (root / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(CollectionError, match="needs a 'path'"):
        load_snapshot(root)


def test_tar_cache_stops_at_the_total_cap(fleet_dir, tmp_path, monkeypatch):
    from debledger import snapshot as module

    archive = tmp_path / "t.tar.gz"
    write_tarball(fleet_dir / "web01", archive)
    monkeypatch.setattr(module, "TAR_CACHE_TOTAL", 10_000)
    with load_snapshot(archive) as snap:
        reader = snap._reader
        assert 0 < reader.cached <= 10_000
        assert sum(len(v) for v in reader.cache.values()) == reader.cached
        assert snap.read_bytes("/etc/issue")
