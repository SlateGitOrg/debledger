from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from debledger.dpkg import (
    parse_diversions,
    parse_list,
    parse_md5sums,
    parse_stanza,
    parse_status,
)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def packages():
    return {p.name: p for p in parse_status((FIXTURES / "status").read_text())}


def test_status_fixture_has_three_stanzas(packages):
    assert sorted(packages) == ["bash", "openssh-server", "telnetd"]


def test_status_package_and_version(packages):
    assert packages["bash"].version == "5.1-6ubuntu1.1"
    assert packages["openssh-server"].version == "1:8.9p1-3ubuntu0.10"


def test_status_conffiles_with_md5(packages):
    assert packages["bash"].conffiles == {
        "/etc/bash.bashrc": "89269e1298235f1b12b4c16e4065ad0d",
        "/etc/skel/.bash_logout": "22bfb8c1dd94b5f3813a2b25da67463f",
        "/etc/skel/.bashrc": "ee35a240758f374832e809ae0668c4e1",
    }


def test_status_obsolete_conffile_is_flagged(packages):
    ssh = packages["openssh-server"]
    assert "/etc/init.d/ssh" in ssh.conffiles
    assert ssh.obsolete_conffiles == frozenset({"/etc/init.d/ssh"})


def test_status_continuation_lines_are_joined(packages):
    assert packages["bash"].fields["Pre-Depends"] == "libc6 (>= 2.34),\nlibtinfo6 (>= 6)"
    assert packages["openssh-server"].fields["Depends"] == (
        "adduser, libpam-modules,\nopenssh-client (= 1:8.9p1-3ubuntu0.10)"
    )


def test_status_description_keeps_paragraph_break(packages):
    description = packages["bash"].fields["Description"]
    assert description.splitlines()[0] == "GNU Bourne Again SHell"
    assert "\n\n" in description
    assert description.endswith("C shells.")


def test_status_installed_flag(packages):
    assert packages["bash"].installed
    assert not packages["telnetd"].installed
    assert packages["telnetd"].status == "deinstall ok config-files"


def test_stanza_rejects_malformed_lines():
    with pytest.raises(ValueError):
        parse_stanza(["no colon here"])
    with pytest.raises(ValueError):
        parse_stanza([" continuation first"])


def test_md5sums_become_absolute_paths():
    text = (
        "d41d8cd98f00b204e9800998ecf8427e  usr/bin/tool\n"
        "0123456789ABCDEF0123456789abcdef  etc/x y\n"
    )
    assert parse_md5sums(text) == {
        "/usr/bin/tool": "d41d8cd98f00b204e9800998ecf8427e",
        "/etc/x y": "0123456789abcdef0123456789abcdef",
    }


def test_list_skips_root_marker():
    assert parse_list("/.\n/usr\n/usr/bin/tool\n") == ["/usr", "/usr/bin/tool"]


def test_diversions_triples_and_local_marker():
    text = "/usr/bin/vi\n/usr/bin/vi.distrib\nnvi\n/bin/x\n/bin/x.real\n:\n"
    diversions = parse_diversions(text)
    assert [(d.original, d.diverted_to, d.package) for d in diversions] == [
        ("/usr/bin/vi", "/usr/bin/vi.distrib", "nvi"),
        ("/bin/x", "/bin/x.real", None),
    ]


field_names = st.from_regex(r"[A-Z][a-z]{2,8}(-[A-Z][a-z]{2,6})?", fullmatch=True)
field_values = st.from_regex(r"[A-Za-z0-9][A-Za-z0-9 ,.()=<>:-]{0,30}", fullmatch=True)


@settings(max_examples=60, deadline=None)
@given(st.dictionaries(field_names, field_values, min_size=1, max_size=6))
def test_stanza_roundtrip(fields):
    lines = [f"{name}: {value}" for name, value in fields.items()]
    parsed = parse_stanza(lines)
    assert parsed == {name.title(): value.strip() for name, value in fields.items()}
