"""Shared value types: severities, findings, integrity errors and ledger verdicts."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

SEVERITIES = ("info", "low", "medium", "high")
RANK = {name: index for index, name in enumerate(SEVERITIES)}


def severity_at_least(severity: str, floor: str) -> bool:
    return RANK[severity] >= RANK[floor]


@dataclass(frozen=True)
class IntegrityError:
    """A disagreement between the collection manifest and the files actually collected."""

    host: str
    path: str
    kind: str  # hash-mismatch | size-mismatch | missing-file | unlisted-file
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Verdict:
    """The ledger's opinion of one collected file."""

    path: str
    cls: str  # owned-ok | owned-modified | conffile-modified | diverted | owned-missing | unowned
    severity: str
    package: str | None = None
    expected_md5: str | None = None
    actual_md5: str | None = None
    detail: str = ""
    diff: str | None = None
    matches: bool | None = None
    reason: str | None = None  # for unowned: executable-system-path | persistence-location

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Finding:
    """One reportable observation on one host."""

    host: str
    rule: str
    severity: str
    path: str
    message: str
    line: int | None = None
    subject: str = ""

    def key(self) -> tuple[str, str, str, str]:
        """Identity used to group the same finding across hosts (line numbers excluded)."""
        return (self.rule, self.severity, self.path, self.subject)

    def sort_key(self) -> tuple[str, int, str, str, int, str]:
        return (self.host, -RANK[self.severity], self.path, self.rule, self.line or 0, self.subject)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
