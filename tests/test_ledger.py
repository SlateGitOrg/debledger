from __future__ import annotations

import hashlib

import pytest

from debledger.dpkg import DpkgDatabase
from debledger.ledger import classify, summarize
from debledger.snapshot import load_snapshot, refresh_manifest


@pytest.fixture(scope="module")
def web03_verdicts(web03):
    return classify(web03, DpkgDatabase.from_snapshot(web03))


@pytest.fixture(scope="module")
def web01_verdicts(fleet_dir):
    with load_snapshot(fleet_dir / "web01") as snap:
        return classify(snap, DpkgDatabase.from_snapshot(snap))


def test_modified_binary_is_high(web03_verdicts):
    verdict = web03_verdicts["/usr/sbin/sshd"]
    assert verdict.cls == "owned-modified"
    assert verdict.severity == "high"
    assert verdict.package == "openssh-server"
    assert verdict.expected_md5 != verdict.actual_md5


def test_untouched_binary_is_owned_ok(web03_verdicts):
    assert web03_verdicts["/usr/sbin/cron"].cls == "owned-ok"
    assert (
        web03_verdicts["/usr/sbin/cron"].expected_md5 == web03_verdicts["/usr/sbin/cron"].actual_md5
    )


def test_edited_conffile_is_expected_not_high(web03_verdicts):
    verdict = web03_verdicts["/etc/ssh/sshd_config"]
    assert verdict.cls == "conffile-modified"
    assert verdict.severity == "info"


def test_conffile_diff_uses_the_packaged_original(web03_verdicts):
    diff = web03_verdicts["/etc/ssh/sshd_config"].diff
    assert diff is not None
    assert "--- /etc/ssh/sshd_config.dpkg-dist" in diff
    assert "-#PermitRootLogin prohibit-password" in diff
    assert "+PermitRootLogin no" in diff


def test_conffile_without_original_has_no_diff(web03_verdicts):
    verdict = web03_verdicts["/etc/pam.d/sshd"]
    assert verdict.cls == "conffile-modified"
    assert verdict.diff is None


def test_unedited_conffile_is_owned_ok(web01_verdicts):
    assert web01_verdicts["/etc/crontab"].cls == "owned-ok"


def test_diverted_vi_matches_the_diverted_files_package_hash(web01_verdicts, fleet_dir):
    with load_snapshot(fleet_dir / "web01") as snap:
        distrib = hashlib.md5(snap.read_bytes("/usr/bin/vi.distrib"), usedforsecurity=False)
        db = DpkgDatabase.from_snapshot(snap)
    away = web01_verdicts["/usr/bin/vi.distrib"]
    assert away.cls == "diverted"
    assert away.matches is True
    assert away.package == "vim-tiny"
    assert away.expected_md5 == distrib.hexdigest() == away.actual_md5
    assert db.md5sums["vim-tiny"]["/usr/bin/vi"] == away.expected_md5


def test_diverted_replacement_is_compared_with_the_diverter(web01_verdicts):
    replacement = web01_verdicts["/usr/bin/vi"]
    assert replacement.cls == "diverted"
    assert replacement.matches is True
    assert replacement.package == "nvi"


def test_tampered_diverted_file_is_high_not_a_modified_binary(host_copy):
    root = host_copy()
    (root / "files/usr/bin/vi.distrib").write_bytes(b"\x7fELFtrojan")
    refresh_manifest(root)
    with load_snapshot(root) as snap:
        verdict = classify(snap, DpkgDatabase.from_snapshot(snap))["/usr/bin/vi.distrib"]
    assert verdict.cls == "diverted"
    assert verdict.matches is False
    assert verdict.severity == "high"


def test_naive_diff_would_flag_vi_but_the_ledger_does_not(web01_verdicts):
    # /usr/bin/vi is listed by vim-tiny with vim's hash, yet the file on disk is nvi's.
    verdict = web01_verdicts["/usr/bin/vi"]
    assert (verdict.cls, verdict.severity, verdict.package) == ("diverted", "info", "nvi")
    assert verdict.matches is True


def test_unowned_executable_in_system_path(web03_verdicts):
    verdict = web03_verdicts["/usr/lib/x86_64-linux-gnu/security/pam_unix2.so"]
    assert verdict.cls == "unowned"
    assert verdict.severity == "high"
    assert verdict.reason == "executable-system-path"


def test_unowned_in_persistence_location(fleet_dir):
    with load_snapshot(fleet_dir / "web05") as snap:
        verdicts = classify(snap, DpkgDatabase.from_snapshot(snap))
    verdict = verdicts["/etc/systemd/system/dbus-helper.service"]
    assert (verdict.cls, verdict.reason, verdict.severity) == (
        "unowned",
        "persistence-location",
        "medium",
    )


def test_expected_unowned_files_have_no_verdict(web01_verdicts):
    for path in ("/home/deploy/.bashrc", "/home/deploy/.ssh/authorized_keys", "/root/.bashrc"):
        assert path not in web01_verdicts
    assert "/etc/ssh/sshd_config.dpkg-dist" not in web01_verdicts


def test_dpkg_database_files_are_not_classified(web01_verdicts):
    assert not any(path.startswith("/var/lib/dpkg/") for path in web01_verdicts)


def test_owned_missing_when_a_listed_file_is_deleted(host_copy):
    root = host_copy()
    (root / "files/usr/bin/scp").unlink()
    refresh_manifest(root)
    with load_snapshot(root) as snap:
        verdicts = classify(snap, DpkgDatabase.from_snapshot(snap))
    assert verdicts["/usr/bin/scp"].cls == "owned-missing"
    assert verdicts["/usr/bin/scp"].package == "openssh-client"


def test_modified_documentation_is_medium_not_high(host_copy):
    root = host_copy()
    path = root / "files/usr/share/doc/bash/copyright"
    path.write_text("changed\n")
    refresh_manifest(root)
    with load_snapshot(root) as snap:
        verdict = classify(snap, DpkgDatabase.from_snapshot(snap))["/usr/share/doc/bash/copyright"]
    assert (verdict.cls, verdict.severity) == ("owned-modified", "medium")


def test_summary_of_a_clean_host(web01_verdicts):
    summary = summarize(web01_verdicts)
    assert summary == {"conffile-modified": 1, "diverted": 2, "owned-ok": 1465, "unowned": 2}


def test_multiarch_info_files_are_found_by_listing_the_info_dir(host_copy):
    root = host_copy()
    info = root / "files/var/lib/dpkg/info"
    for suffix in (".list", ".md5sums"):
        (info / f"openssh-client{suffix}").rename(info / f"openssh-client:amd64{suffix}")
    refresh_manifest(root)
    with load_snapshot(root) as snap:
        db = DpkgDatabase.from_snapshot(snap)
    assert db.owners["/usr/bin/scp"] == ["openssh-client"]
    assert db.md5sums["openssh-client"]
