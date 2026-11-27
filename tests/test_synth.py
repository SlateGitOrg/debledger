from __future__ import annotations

import json
from pathlib import Path

from debledger.dpkg import DpkgDatabase
from debledger.snapshot import load_snapshot
from debledger.synth import HOSTS, PLANTED_HOSTS, generate


def test_package_and_file_counts(truth):
    assert truth.package_count == 60
    assert 1400 <= truth.base_file_count <= 1700


def test_twelve_hosts_four_planted_eight_clean(truth):
    assert truth.hosts == HOSTS and len(HOSTS) == 12
    assert set(PLANTED_HOSTS) == {"web03", "web05", "web07", "web09"}
    assert len(truth.clean_hosts) == 8


def test_database_round_trips_through_the_parsers(fleet_dir):
    with load_snapshot(fleet_dir / "web01") as snap:
        db = DpkgDatabase.from_snapshot(snap)
    assert len(db.packages) == 60
    assert db.packages["openssh-server"].conffiles["/etc/ssh/sshd_config"]
    assert [(d.original, d.package) for d in db.diversions] == [("/usr/bin/vi", "nvi")]
    assert "/usr/sbin/sshd" in db.owners and db.owners["/usr/sbin/sshd"] == ["openssh-server"]


def test_status_file_contains_multiline_descriptions(fleet_dir):
    with load_snapshot(fleet_dir / "web01") as snap:
        text = snap.read_text("/var/lib/dpkg/status")
    assert "\n .\n" in text and text.count("Package: ") == 60


def test_generation_is_deterministic(tmp_path: Path):
    generate(tmp_path / "a")
    generate(tmp_path / "b")
    for host in ("web03", "web09"):
        assert (tmp_path / "a" / host / "manifest.json").read_bytes() == (
            tmp_path / "b" / host / "manifest.json"
        ).read_bytes()
    assert (tmp_path / "a" / "ground-truth.json").read_bytes() == (
        tmp_path / "b" / "ground-truth.json"
    ).read_bytes()


def test_seed_changes_blobs_and_benign_assignment(tmp_path: Path):
    generate(tmp_path / "a", seed=139)
    other = generate(tmp_path / "b", seed=7)
    a = json.loads((tmp_path / "a" / "web01" / "manifest.json").read_text())
    b = json.loads((tmp_path / "b" / "web01" / "manifest.json").read_text())
    assert a != b
    assert other.seed == 7


def test_ground_truth_file_lists_every_planted_item(fleet_dir, truth):
    data = json.loads((fleet_dir / "ground-truth.json").read_text())
    assert data["seed"] == 139
    assert {p["rule"] for p in data["planted"]} >= {
        "LEDGER-MODIFIED-BIN",
        "PAM-UNOWNED-MODULE",
        "CMD-EXEC-TMPFS",
        "CMD-FETCH-EXEC",
        "SSH-UNKNOWN-KEY",
        "LDPRELOAD-ENTRY",
        "SUDOERS-NOPASSWD",
    }
    assert data["clean_hosts"] == truth.clean_hosts


def test_planted_files_exist_only_on_their_hosts(fleet_dir):
    pam = "files/usr/lib/x86_64-linux-gnu/security/pam_unix2.so"
    have = {h for h in HOSTS if (fleet_dir / h / pam).exists()}
    assert have == {"web03", "web05"}
    assert (fleet_dir / "web07/files/root/.ssh/authorized_keys").exists()
    assert not (fleet_dir / "web01/files/root/.ssh/authorized_keys").exists()
