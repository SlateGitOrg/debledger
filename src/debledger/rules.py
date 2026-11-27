"""Findings that combine the ledger verdicts with the parsed persistence configuration."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .commands import analyze_command
from .dpkg import DpkgDatabase
from .ledger import classify, summarize
from .models import Finding, IntegrityError, Verdict, severity_at_least
from .parsers import (
    config_kind,
    parse_config,
    resolve_pam_module,
    resolve_units,
)
from .snapshot import Snapshot, load_snapshot

ALLOWLIST_KEYS = {"units", "files", "ssh_keys", "cron_jobs"}
UNIT_NAME_SUFFIXES = (".service", ".socket", ".timer", ".path", ".target", ".mount", ".automount")


@dataclass
class Allowlist:
    """Known-good local items.

    ``units``, ``files`` and ``ssh_keys`` waive only the ownership finding (an unowned unit or
    file, an unrecognised key); the content of an allowlisted unit is still analysed. A
    ``cron_jobs`` entry is an exact command line and waives every finding about that command.
    """

    units: set[str] = field(default_factory=set)
    files: set[str] = field(default_factory=set)
    ssh_keys: set[str] = field(default_factory=set)
    cron_jobs: set[str] = field(default_factory=set)

    @classmethod
    def from_data(cls, data: Any) -> Allowlist:
        if data is None:
            return cls()
        if not isinstance(data, dict):
            raise ValueError("allowlist must be a mapping")
        unknown = set(data) - ALLOWLIST_KEYS
        if unknown:
            raise ValueError(f"unknown allowlist keys: {', '.join(sorted(unknown))}")

        def entries(key: str) -> set[str]:
            values = data.get(key) or []
            if not isinstance(values, list):
                raise ValueError(f"allowlist '{key}' must be a list")
            result = set()
            for value in values:
                if isinstance(value, dict):
                    value = value.get("fingerprint") or value.get("name") or value.get("path")
                if not isinstance(value, str):
                    raise ValueError(f"allowlist '{key}' entries must be strings")
                result.add(value)
            return result

        return cls(entries("units"), entries("files"), entries("ssh_keys"), entries("cron_jobs"))

    @classmethod
    def from_yaml(cls, path: str | Path) -> Allowlist:
        try:
            data = yaml.safe_load(Path(path).read_text())
        except yaml.YAMLError as exc:
            raise ValueError(f"{path}: allowlist is not valid YAML: {exc}") from exc
        return cls.from_data(data)

    def file_allowed(self, path: str) -> bool:
        return any(fnmatch.fnmatchcase(path, pattern) for pattern in self.files)


@dataclass
class HostReport:
    host: str
    integrity_errors: list[IntegrityError]
    findings: list[Finding]
    verdict_counts: dict[str, int]
    file_count: int

    def visible(self, floor: str = "info") -> list[Finding]:
        return sorted(
            (f for f in self.findings if severity_at_least(f.severity, floor)),
            key=Finding.sort_key,
        )

    def to_dict(self, floor: str = "info") -> dict[str, Any]:
        return {
            "host": self.host,
            "files": self.file_count,
            "ledger": self.verdict_counts,
            "integrity_errors": [e.to_dict() for e in self.integrity_errors],
            "findings": [f.to_dict() for f in self.visible(floor)],
        }


def _all_jobs_allowed(snap: Snapshot, path: str, allow: Allowlist) -> bool:
    kind = config_kind(path)
    if kind not in ("cron-system", "cron-user"):
        return False
    jobs = parse_config(snap, path, kind)
    return bool(jobs) and all(job.command in allow.cron_jobs for job in jobs)


def _ledger_findings(
    snap: Snapshot, verdicts: dict[str, Verdict], allow: Allowlist
) -> list[Finding]:
    host = snap.host
    findings: list[Finding] = []
    for path, v in verdicts.items():
        if v.cls == "owned-modified":
            rule = "LEDGER-MODIFIED-BIN" if v.severity == "high" else "LEDGER-MODIFIED-FILE"
            findings.append(
                Finding(host, rule, v.severity, path, v.detail, subject=v.package or "")
            )
        elif v.cls == "conffile-modified":
            findings.append(Finding(host, "LEDGER-CONFFILE-EDITED", "info", path, v.detail))
        elif v.cls == "diverted":
            if v.matches is False:
                findings.append(Finding(host, "LEDGER-DIVERTED-MISMATCH", "high", path, v.detail))
            else:
                findings.append(Finding(host, "LEDGER-DIVERTED", v.severity, path, v.detail))
        elif v.cls == "owned-missing":
            findings.append(Finding(host, "LEDGER-MISSING", v.severity, path, v.detail))
        elif v.cls == "unowned":
            if v.reason == "executable-system-path":
                findings.append(Finding(host, "LEDGER-UNOWNED-EXEC", "high", path, v.detail))
                continue
            name = path.rsplit("/", 1)[-1]
            if allow.file_allowed(path) or _all_jobs_allowed(snap, path, allow):
                continue
            if path.startswith("/etc/systemd/system/") and name.endswith(UNIT_NAME_SUFFIXES):
                if name in allow.units:
                    continue
                findings.append(
                    Finding(host, "PERSIST-UNOWNED-UNIT", "medium", path, v.detail, subject=name)
                )
            else:
                findings.append(Finding(host, "PERSIST-UNOWNED-FILE", v.severity, path, v.detail))
    return findings


def _command_findings(
    host: str, path: str, line: int | None, command: str, subject: str = ""
) -> list[Finding]:
    return [
        Finding(
            host, issue.rule, "high", path, f"{issue.detail}: {command}", line, subject or command
        )
        for issue in analyze_command(command)
    ]


def _cron_findings(
    snap: Snapshot, path: str, kind: str, verdict: Verdict | None, allow: Allowlist
) -> list[Finding]:
    host = snap.host
    jobs = parse_config(snap, path, kind)
    findings: list[Finding] = []
    for job in jobs:
        if job.command in allow.cron_jobs:
            continue
        findings.extend(_command_findings(host, path, job.line, job.command))
    return findings


def _pam_findings(snap: Snapshot, path: str, verdicts: dict[str, Verdict]) -> list[Finding]:
    findings = []
    for line in parse_config(snap, path, "pam"):
        resolved = resolve_pam_module(snap, line.module)
        if resolved is None:
            findings.append(
                Finding(
                    snap.host,
                    "PAM-MODULE-MISSING",
                    "medium",
                    path,
                    f"{line.type} line references {line.module}, which is not in the collection",
                    line.line,
                    line.module,
                )
            )
            continue
        verdict = verdicts.get(resolved)
        # No verdict means the ledger found nothing to say about an unowned file (for instance a
        # module under /opt or /tmp); an owned file always has one.
        if verdict is None or verdict.cls == "unowned":
            findings.append(
                Finding(
                    snap.host,
                    "PAM-UNOWNED-MODULE",
                    "high",
                    path,
                    f"{line.type} {line.control} {line.module} resolves to {resolved}, "
                    "which no installed package owns",
                    line.line,
                    resolved,
                )
            )
    return findings


def _sudoers_findings(snap: Snapshot, path: str) -> list[Finding]:
    findings = []
    for entry in parse_config(snap, path, "sudoers"):
        if not entry.nopasswd:
            continue
        severity = "high" if entry.all_commands else "medium"
        scope = "every command" if entry.all_commands else entry.command
        findings.append(
            Finding(
                snap.host,
                "SUDOERS-NOPASSWD",
                severity,
                path,
                f"{entry.who} may run {scope} as {entry.runas or 'root'} without a password",
                entry.line,
                f"{entry.who}:{entry.command}",
            )
        )
    return findings


def _key_findings(snap: Snapshot, path: str, allow: Allowlist) -> list[Finding]:
    findings = []
    for key in parse_config(snap, path, "authorized-keys"):
        if key.fingerprint in allow.ssh_keys:
            continue
        forced = key.options.get("command")
        severity = "high" if forced is not None else "medium"
        message = (
            f"{key.key_type} key {key.fingerprint} ({key.comment or 'no comment'}) not in allowlist"
        )
        if forced is not None:
            message += f"; forced command: {forced}"
        if "from" in key.options:
            message += f"; from: {key.options['from']}"
        findings.append(
            Finding(
                snap.host, "SSH-UNKNOWN-KEY", severity, path, message, key.line, key.fingerprint
            )
        )
    return findings


def _preload_findings(snap: Snapshot, path: str, verdicts: dict[str, Verdict]) -> list[Finding]:
    findings = []
    for entry in parse_config(snap, path, "ld-preload"):
        verdict = verdicts.get(entry.path)
        if verdict is None or verdict.cls in ("unowned", "owned-modified"):
            severity, note = "high", "is not a pristine packaged library"
        else:
            severity, note = "medium", "is a packaged library, but preloading is unusual"
        findings.append(
            Finding(
                snap.host,
                "LDPRELOAD-ENTRY",
                severity,
                path,
                f"every process loads {entry.path}, which {note}",
                entry.line,
                entry.path,
            )
        )
    return findings


def _apt_findings(
    snap: Snapshot, path: str, verdict: Verdict | None, allow: Allowlist
) -> list[Finding]:
    findings = []
    trusted = (verdict is not None and verdict.cls == "owned-ok") or allow.file_allowed(path)
    for hook in parse_config(snap, path, "apt-conf"):
        findings.extend(_command_findings(snap.host, path, hook.line, hook.command))
        if not trusted:
            findings.append(
                Finding(
                    snap.host,
                    "APT-HOOK-UNTRUSTED",
                    "medium",
                    path,
                    f"{hook.option} runs a command from an unpristine file: {hook.command}",
                    hook.line,
                    hook.command,
                )
            )
    return findings


def _parser_findings(
    snap: Snapshot, verdicts: dict[str, Verdict], allow: Allowlist
) -> list[Finding]:
    findings: list[Finding] = []
    for path in sorted(snap.files):
        kind = config_kind(path)
        if kind is None:
            continue
        verdict = verdicts.get(path)
        pristine = verdict is not None and verdict.cls == "owned-ok"
        if kind in ("cron-system", "cron-user"):
            findings.extend(_cron_findings(snap, path, kind, verdict, allow))
        elif kind == "systemd":
            for entry in parse_config(snap, path, kind):
                findings.extend(_command_findings(snap.host, path, entry.line, entry.command))
        elif kind == "pam":
            findings.extend(_pam_findings(snap, path, verdicts))
        elif kind == "sudoers":
            findings.extend(_sudoers_findings(snap, path))
        elif kind == "authorized-keys":
            findings.extend(_key_findings(snap, path, allow))
        elif kind == "ld-preload":
            findings.extend(_preload_findings(snap, path, verdicts))
        elif kind == "apt-conf":
            findings.extend(_apt_findings(snap, path, verdict, allow))
        elif kind == "shell-rc" or (kind == "shell-script" and not pristine):
            for line in parse_config(snap, path, kind):
                findings.extend(_command_findings(snap.host, path, line.line, line.text))
    return findings


def _override_findings(snap: Snapshot, allow: Allowlist) -> list[Finding]:
    findings = []
    for name, resolution in resolve_units(snap).items():
        if not resolution.shadowed or not resolution.effective.startswith(
            ("/etc/systemd/system/", "/run/systemd/system/")
        ):
            continue
        if name in allow.units:
            continue
        findings.append(
            Finding(
                snap.host,
                "SYSTEMD-OVERRIDE",
                "medium",
                resolution.effective,
                f"{name} overrides the packaged unit {resolution.shadowed[0]}",
                subject=name,
            )
        )
    return findings


def scan_snapshot(snap: Snapshot, allowlist: Allowlist | None = None) -> HostReport:
    """Run the ledger and every parser over one collection."""
    allow = allowlist or Allowlist()
    db = DpkgDatabase.from_snapshot(snap)
    verdicts = classify(snap, db)
    findings = _ledger_findings(snap, verdicts, allow)
    findings += _parser_findings(snap, verdicts, allow)
    findings += _override_findings(snap, allow)
    findings = sorted(set(findings), key=Finding.sort_key)
    return HostReport(
        snap.host, list(snap.integrity_errors), findings, summarize(verdicts), len(snap.files)
    )


def scan_collection(path: str | Path, allowlist: Allowlist | None = None) -> HostReport:
    with load_snapshot(path) as snap:
        return scan_snapshot(snap, allowlist)


__all__ = ["Allowlist", "HostReport", "scan_collection", "scan_snapshot"]
