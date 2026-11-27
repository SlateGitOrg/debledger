from __future__ import annotations

import json
import re

import pytest

from debledger.cli import main
from debledger.fleet import discover, finding_rows, scan_fleet
from debledger.models import Finding
from debledger.report import fleet_markdown, short_labels
from debledger.snapshot import CollectionError

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def normalise(text: str) -> str:
    return re.sub(r"\s+", " ", ANSI.sub("", text)).strip()


def run(capsys, *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_discover_finds_directories_and_archives(fleet_dir):
    names = [p.name for p in discover(fleet_dir)]
    assert names[:3] == ["web01", "web02", "web03"]
    assert "web12.tar.gz" in names
    assert len(names) == 12


def test_fleet_covers_the_archive_host_too(fleet):
    assert [h.host for h in fleet.hosts] == [f"web{i:02d}" for i in range(1, 13)]
    web12 = next(h for h in fleet.hosts if h.host == "web12")
    assert web12.integrity_errors == [] and web12.file_count > 1400


def test_pam_finding_is_one_row_covering_web03_and_web05(fleet):
    rows = [r for r in fleet.rows if r.rule == "PAM-UNOWNED-MODULE"]
    assert len(rows) == 1
    assert rows[0].hosts == ("web03", "web05")
    assert rows[0].path == "/etc/pam.d/sshd"
    assert rows[0].severity == "high"


def test_single_host_findings_stay_single_host_rows(fleet):
    rows = {
        r.rule: r.hosts for r in fleet.rows if r.rule in ("LEDGER-MODIFIED-BIN", "SSH-UNKNOWN-KEY")
    }
    assert rows == {"LEDGER-MODIFIED-BIN": ("web03",), "SSH-UNKNOWN-KEY": ("web07",)}


def test_rows_ignore_line_numbers_when_grouping():
    a = Finding("h1", "R", "high", "/p", "m", line=3, subject="s")
    b = Finding("h2", "R", "high", "/p", "m", line=9, subject="s")
    (row,) = finding_rows([a, b])
    assert row.hosts == ("h1", "h2")


def test_rows_are_sorted_by_severity_then_rule(fleet):
    ranks = [("high", "medium", "low", "info").index(r.severity) for r in fleet.rows]
    assert ranks == sorted(ranks)


def test_markdown_matrix_marks_hosts(fleet):
    text = fleet_markdown(fleet, "medium")
    pam = next(line for line in text.splitlines() if "PAM-UNOWNED-MODULE" in line)
    cells = [c.strip() for c in pam.strip("|").split("|")]
    assert cells[4:] == [".", ".", "X", ".", "X", ".", ".", ".", ".", ".", ".", "."]
    assert "LEDGER-CONFFILE-EDITED" not in text


def test_short_labels_strip_common_prefix():
    assert short_labels(["web01", "web02"]) == ["01", "02"]
    assert short_labels(["alpha", "beta"]) == ["alpha", "beta"]
    assert short_labels(["only"]) == ["only"]


def test_json_is_sorted_by_host_severity_path(fleet_dir, capsys):
    code, out, _ = run(
        capsys, "fleet", str(fleet_dir), "--format", "json", "--min-severity", "info"
    )
    assert code == 0
    findings = json.loads(out)["findings"]
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    keys = [(f["host"], order[f["severity"]], f["path"]) for f in findings]
    assert keys == sorted(keys)
    assert len(findings) > 40


def test_json_is_byte_identical_across_runs(fleet_dir, capsys):
    first = run(capsys, "fleet", str(fleet_dir), "--format", "json")[1]
    second = run(capsys, "fleet", str(fleet_dir), "--format", "json")[1]
    assert first == second and first.endswith("}\n")


def test_json_is_identical_for_a_regenerated_fleet(tmp_path, fleet_dir, capsys):
    from debledger.synth import generate

    generate(tmp_path / "again", tarball_hosts=("web12",))
    one = run(capsys, "fleet", str(fleet_dir), "--format", "json")[1]
    two = run(capsys, "fleet", str(tmp_path / "again"), "--format", "json")[1]
    assert one == two


def test_scan_single_host_markdown(fleet_dir, capsys):
    code, out, _ = run(capsys, "scan", str(fleet_dir / "web03"))
    text = normalise(out)
    assert code == 0
    assert text.startswith("# web03")
    assert "LEDGER-MODIFIED-BIN | `/usr/sbin/sshd`" in text
    assert "LEDGER-CONFFILE-EDITED" not in text


def test_scan_json_has_integrity_section_and_counts(fleet_dir, capsys):
    out = run(capsys, "scan", str(fleet_dir / "web01"), "--format", "json")[1]
    data = json.loads(out)
    assert data["host"] == "web01" and data["integrity_errors"] == []
    assert data["ledger"]["diverted"] == 2


def test_scan_archive_directly(fleet_dir, capsys):
    out = run(capsys, "scan", str(fleet_dir / "web12.tar.gz"), "--format", "json")[1]
    assert json.loads(out)["host"] == "web12"


def test_fail_on_sets_exit_code(fleet_dir, capsys):
    assert run(capsys, "scan", str(fleet_dir / "web03"), "--fail-on", "high")[0] == 1
    assert run(capsys, "scan", str(fleet_dir / "web01"), "--fail-on", "high")[0] == 0
    assert run(capsys, "fleet", str(fleet_dir), "--fail-on", "medium")[0] == 1


def test_fail_on_reports_a_damaged_collection(host_copy, capsys):
    root = host_copy()
    (root / "files/etc/issue").write_text("x")
    assert run(capsys, "scan", str(root), "--fail-on", "high")[0] == 1


def test_no_allowlist_flag_surfaces_the_waived_items(fleet_dir, capsys):
    out = run(capsys, "scan", str(fleet_dir / "web01"), "--no-allowlist")[1]
    assert "SSH-UNKNOWN-KEY" in out


def test_explain_pam_file_names_the_line_and_the_module(fleet_dir, capsys):
    code, out, _ = run(capsys, "explain", "web05", "/etc/pam.d/sshd", "--root", str(fleet_dir))
    text = normalise(out)
    assert code == 0
    assert "class: conffile-modified" in text
    assert "line 4: auth sufficient pam_unix2.so" in text
    assert "(ledger: unowned)" in text
    assert "PAM-UNOWNED-MODULE: line 4" in text


def test_explain_shows_diff_for_a_conffile_with_original(fleet_dir, truth, capsys):
    note = "edited conffile /etc/ssh/sshd_config"
    host = next(h for h in truth.hosts if note in truth.benign[h])
    out = run(capsys, "explain", host, "/etc/ssh/sshd_config", "--root", str(fleet_dir))[1]
    assert "```diff" in out
    assert "-#PermitRootLogin prohibit-password" in out
    assert "+PermitRootLogin no" in out


def test_explain_json_and_unknown_path(fleet_dir, capsys):
    out = run(
        capsys, "explain", "web03", "/usr/sbin/sshd", "--root", str(fleet_dir), "--format", "json"
    )[1]
    data = json.loads(out)
    assert data["ledger"]["cls"] == "owned-modified"
    assert [f["rule"] for f in data["findings"]] == ["LEDGER-MODIFIED-BIN"]
    out = run(capsys, "explain", "web03", "/nope", "--root", str(fleet_dir))[1]
    assert "Not in the collection" in out


def test_explain_accepts_a_collection_path(fleet_dir, capsys):
    out = run(capsys, "explain", str(fleet_dir / "web09"), "/etc/ld.so.preload")[1]
    assert "libcext.so" in out and "(ledger: unowned)" in out


def test_errors_exit_2_with_a_message(tmp_path, capsys):
    code, _, err = run(capsys, "scan", str(tmp_path / "missing"))
    assert code == 2 and "no such collection" in err
    code, _, err = run(capsys, "explain", "web99", "/x", "--root", str(tmp_path))
    assert code == 2 and "no collection for host" in err


def test_empty_fleet_directory_is_an_error(tmp_path):
    with pytest.raises(CollectionError):
        scan_fleet(tmp_path)


def test_demo_prints_the_matrix_and_the_explanation(capsys):
    code, out, _ = run(capsys, "demo")
    assert code == 0
    assert "PAM-UNOWNED-MODULE" in out
    assert "$ debledger explain web05 /etc/pam.d/sshd" in out
    assert "line 4: auth sufficient pam_unix2.so" in out


def test_demo_out_directory_is_reusable(tmp_path, capsys):
    out_dir = tmp_path / "kept"
    run(capsys, "demo", "--out", str(out_dir))
    assert (out_dir / "web01" / "manifest.json").is_file()
    assert (out_dir / "allowlist.yaml").is_file()
    code, out, _ = run(capsys, "fleet", str(out_dir), "--fail-on", "high")
    assert code == 1 and "CMD-FETCH-EXEC" in out


def test_scan_loads_the_fleet_allowlist_like_fleet_does(fleet_dir, capsys):
    out = run(capsys, "scan", str(fleet_dir / "web01"))[1]
    assert "SSH-UNKNOWN-KEY" not in out and "app.service" not in out


def test_explain_loads_the_fleet_allowlist(fleet_dir, capsys):
    path = "/home/deploy/.ssh/authorized_keys"
    out = run(capsys, "explain", "web01", path, "--root", str(fleet_dir))[1]
    assert "SSH-UNKNOWN-KEY" not in out
    out = run(capsys, "explain", "web01", path, "--root", str(fleet_dir), "--no-allowlist")[1]
    assert "SSH-UNKNOWN-KEY" in out


def test_bad_allowlist_yaml_exits_2_without_a_traceback(fleet_dir, tmp_path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text("units: [a.service\n")
    code, out, err = run(capsys, "scan", str(fleet_dir / "web01"), "--allowlist", str(bad))
    assert code == 2 and out == ""
    assert err.startswith("debledger: ") and "not valid YAML" in err


def test_explain_does_not_take_severity_flags(fleet_dir, capsys):
    for flag in (["--fail-on", "high"], ["--min-severity", "info"]):
        with pytest.raises(SystemExit) as exc:
            main(["explain", "web03", "/usr/sbin/sshd", "--root", str(fleet_dir), *flag])
        assert exc.value.code == 2
    capsys.readouterr()
