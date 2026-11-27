"""Scan a directory of collections and group the same finding across hosts."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import RANK, Finding, severity_at_least
from .rules import Allowlist, HostReport, scan_collection
from .snapshot import MANIFEST, CollectionError

ARCHIVE_SUFFIXES = (".tar.gz", ".tgz")


@dataclass(frozen=True)
class FleetRow:
    """One finding identity (rule, severity, path, subject) and every host that shows it."""

    rule: str
    severity: str
    path: str
    subject: str
    hosts: tuple[str, ...]

    def sort_key(self) -> tuple[int, str, str, str]:
        return (-RANK[self.severity], self.rule, self.path, self.subject)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "path": self.path,
            "subject": self.subject,
            "hosts": list(self.hosts),
        }


@dataclass
class FleetReport:
    hosts: list[HostReport]
    rows: list[FleetRow]

    def to_dict(self, floor: str = "low") -> dict[str, Any]:
        return {
            "hosts": [h.host for h in self.hosts],
            "integrity_errors": [e.to_dict() for h in self.hosts for e in h.integrity_errors],
            "rows": [r.to_dict() for r in self.rows if severity_at_least(r.severity, floor)],
            "findings": [f.to_dict() for h in self.hosts for f in h.visible(floor)],
        }


def discover(directory: str | Path) -> list[Path]:
    """Collections inside a directory: sub-directories with a manifest, and .tar.gz archives."""
    root = Path(directory)
    if not root.is_dir():
        raise CollectionError(f"not a directory: {root}")
    found = []
    for child in sorted(root.iterdir()):
        if child.is_dir() and (child / MANIFEST).is_file():
            found.append(child)
        elif child.is_file() and child.name.endswith(ARCHIVE_SUFFIXES):
            found.append(child)
    return found


def group_rows(reports: list[HostReport]) -> list[FleetRow]:
    groups: dict[tuple[str, str, str, str], set[str]] = defaultdict(set)
    for report in reports:
        for finding in report.findings:
            groups[finding.key()].add(finding.host)
    rows = [
        FleetRow(rule, severity, path, subject, tuple(sorted(hosts)))
        for (rule, severity, path, subject), hosts in groups.items()
    ]
    return sorted(rows, key=FleetRow.sort_key)


def scan_fleet(directory: str | Path, allowlist: Allowlist | None = None) -> FleetReport:
    paths = discover(directory)
    if not paths:
        raise CollectionError(f"no collections found in {directory}")
    reports = [scan_collection(p, allowlist) for p in paths]
    names = [r.host for r in reports]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    if duplicates:
        raise CollectionError(f"duplicate host names: {', '.join(duplicates)}")
    reports.sort(key=lambda r: r.host)
    return FleetReport(reports, group_rows(reports))


def finding_rows(findings: list[Finding]) -> list[FleetRow]:
    """Group raw findings (used by tests and callers that already hold findings)."""
    groups: dict[tuple[str, str, str, str], set[str]] = defaultdict(set)
    for finding in findings:
        groups[finding.key()].add(finding.host)
    return sorted(
        (FleetRow(r, s, p, subj, tuple(sorted(h))) for (r, s, p, subj), h in groups.items()),
        key=FleetRow.sort_key,
    )
