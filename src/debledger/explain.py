"""Explain one path on one host: ledger verdict, parsed lines and the findings that cite it."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from .dpkg import DpkgDatabase
from .ledger import classify
from .parsers import config_kind, parse_config, resolve_pam_module
from .rules import Allowlist, scan_snapshot
from .snapshot import Snapshot


def explain_path(snap: Snapshot, path: str, allowlist: Allowlist | None = None) -> dict[str, Any]:
    """Collect everything known about ``path`` in one structure."""
    db = DpkgDatabase.from_snapshot(snap)
    verdicts = classify(snap, db)
    report = scan_snapshot(snap, allowlist)
    entry = snap.files.get(path)
    kind = config_kind(path) if entry else None
    parsed: list[dict[str, Any]] = []
    if kind is not None:
        for item in parse_config(snap, path, kind):
            row = asdict(item)
            if kind == "pam":
                resolved = resolve_pam_module(snap, item.module)
                row["resolved"] = resolved
                verdict = verdicts.get(resolved) if resolved else None
                row["module_ledger"] = verdict.cls if verdict else None
            elif kind == "ld-preload":
                verdict = verdicts.get(item.path)
                row["library_ledger"] = verdict.cls if verdict else "not collected"
            parsed.append(row)
    return {
        "host": snap.host,
        "path": path,
        "collected": entry is not None,
        "file": asdict(entry) if entry else None,
        "ledger": verdicts[path].to_dict() if path in verdicts else None,
        "kind": kind,
        "parsed": parsed,
        "findings": [f.to_dict() for f in report.findings if f.path == path],
    }
