"""Renderers: deterministic JSON and Markdown (no timestamps, sorted keys)."""

from __future__ import annotations

import json
import os
from typing import Any

from .fleet import FleetReport
from .models import Finding
from .rules import HostReport


def dumps(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def short_labels(hosts: list[str]) -> list[str]:
    """Strip the shared leading text from host names so matrix columns stay narrow."""
    if len(hosts) < 2:
        return list(hosts)
    prefix = os.path.commonprefix(hosts)
    prefix = prefix.rstrip("0123456789")
    if not prefix or any(h == prefix for h in hosts):
        return list(hosts)
    return [h[len(prefix) :] for h in hosts]


def host_markdown(report: HostReport, floor: str = "low") -> str:
    lines = [f"# {report.host}", ""]
    counts = ", ".join(f"{name} {n}" for name, n in report.verdict_counts.items())
    lines.append(f"{report.file_count} files collected. Ledger: {counts or 'no verdicts'}.")
    lines.append("")
    if report.integrity_errors:
        lines += ["## Collection integrity errors", ""]
        for error in report.integrity_errors:
            lines.append(f"- `{error.path}` {error.kind}: {error.detail}")
        lines.append("")
    findings = report.visible(floor)
    lines += [f"## Findings ({len(findings)} at {floor} or above)", ""]
    if not findings:
        lines.append("None.")
    else:
        lines += ["| Severity | Rule | Path | Line | Detail |", "|---|---|---|---|---|"]
        for f in findings:
            lines.append(
                f"| {f.severity} | {f.rule} | `{f.path}` | {f.line or ''} | {_cell(f.message)} |"
            )
    return "\n".join(lines) + "\n"


def fleet_markdown(report: FleetReport, floor: str = "low") -> str:
    labels = short_labels([h.host for h in report.hosts])
    header = ["Severity", "Rule", "Path", "Subject", *labels]
    lines = [
        f"Hosts: {', '.join(h.host for h in report.hosts)}",
        "",
        "| " + " | ".join(header) + " |",
        "|" + "|".join(["---"] * 4 + [":-:"] * len(labels)) + "|",
    ]
    for row in report.rows:
        if row.severity not in _at_least(floor):
            continue
        marks = ["X" if h.host in row.hosts else "." for h in report.hosts]
        subject = f"`{_cell(row.subject)}`" if row.subject else ""
        lines.append(
            f"| {row.severity} | {row.rule} | `{row.path}` | {subject} | "
            + " | ".join(marks)
            + " |"
        )
    errors = [e for h in report.hosts for e in h.integrity_errors]
    if errors:
        lines += ["", "Collection integrity errors:", ""]
        lines += [f"- {e.host} `{e.path}` {e.kind}: {e.detail}" for e in errors]
    return "\n".join(lines) + "\n"


def _at_least(floor: str) -> set[str]:
    from .models import RANK, SEVERITIES

    return {s for s in SEVERITIES if RANK[s] >= RANK[floor]}


def explain_markdown(info: dict[str, Any]) -> str:
    lines = [f"# {info['host']}: {info['path']}", ""]
    if not info["collected"]:
        return "\n".join([*lines, "Not in the collection.", ""])
    f = info["file"]
    lines.append(
        f"File: {f['size']} bytes, mode {f['mode']:04o}, uid {f['uid']}, gid {f['gid']}, "
        f"md5 {f['md5']}"
    )
    ledger = info["ledger"]
    lines += ["", "## Ledger", ""]
    if ledger is None:
        lines.append("No verdict: unowned file outside a persistence location.")
    else:
        lines.append(f"- class: {ledger['cls']} (severity {ledger['severity']})")
        if ledger["package"]:
            lines.append(f"- package: {ledger['package']}")
        if ledger["expected_md5"]:
            lines.append(f"- expected md5: {ledger['expected_md5']}")
        lines.append(f"- actual md5: {ledger['actual_md5']}")
        lines.append(f"- {ledger['detail']}")
        if ledger["diff"]:
            lines += ["", "```diff", ledger["diff"].rstrip("\n"), "```"]
        elif ledger["cls"] == "conffile-modified":
            lines.append("- packaged original not in the collection, no diff available")
    if info["kind"]:
        lines += ["", f"## Parsed as {info['kind']}", ""]
        if not info["parsed"]:
            lines.append("Nothing to report.")
        for row in info["parsed"]:
            lines.append("- " + _describe_row(row))
    lines += ["", "## Findings", ""]
    if not info["findings"]:
        lines.append("None.")
    for item in info["findings"]:
        finding = Finding(**item)
        where = f"line {finding.line}: " if finding.line else ""
        lines.append(f"- {finding.severity} {finding.rule}: {where}{finding.message}")
    return "\n".join(lines) + "\n"


def _describe_row(row: dict[str, Any]) -> str:
    line = f"line {row['line']}: " if "line" in row else ""
    if "module" in row:
        text = f"{row['type']} {row['control']} {row['module']} {row['args']}".rstrip()
        target = row.get("resolved") or "not in the collection"
        return f"{line}{text} -> {target} (ledger: {row.get('module_ledger') or 'n/a'})"
    if "fingerprint" in row:
        options = ",".join(f"{k}={v}" if v else k for k, v in sorted(row["options"].items()))
        return f"{line}{row['key_type']} {row['fingerprint']} options [{options}] {row['comment']}"
    if "schedule" in row:
        return f"{line}{row['schedule']} as {row['user']}: {row['command']}"
    if "directive" in row:
        return f"{line}{row['directive']}={row['command']}"
    if "nopasswd" in row:
        rule = f"{row['who']} {row['hosts']}=({row['runas']})"
        return f"{line}{rule} nopasswd={row['nopasswd']} {row['command']}"
    if "option" in row:
        return f"{line}{row['option']}: {row['command']}"
    if "path" in row:
        return f"{line}{row['path']} (ledger: {row.get('library_ledger', 'n/a')})"
    return f"{line}{row.get('text', row)}"
