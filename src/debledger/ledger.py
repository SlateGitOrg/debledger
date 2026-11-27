"""Classify every collected file against the dpkg ledger.

Classes: owned-ok, owned-modified, conffile-modified, diverted, owned-missing, unowned.
The ledger is the reference, so a modified binary is found without an intelligence feed. The three
sources of noise that break naive diffing are modelled explicitly: conffiles (edited on purpose,
compared to the status-file md5 and reported as expected), diversions (compared with the hash of
the file the package really shipped) and files that are unowned by design (home directories, user
crontabs, logs), which only count when they sit in a persistence location or are executables in a
system path.
"""

from __future__ import annotations

import difflib
from collections import Counter

from .dpkg import DPKG_DIR, DpkgDatabase, merged_path
from .models import Verdict
from .parsers import PACKAGE_SUFFIXES, is_unit_dropin_dir
from .snapshot import FileEntry, Snapshot

SYSTEM_EXEC_DIRS = (
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/libexec/",
)
# Directories where an unowned file is worth a look, with the baseline severity.
PERSISTENCE_DIRS = {
    "/etc/cron.d": "low",
    "/etc/cron.hourly": "low",
    "/etc/cron.daily": "low",
    "/etc/cron.weekly": "low",
    "/etc/cron.monthly": "low",
    "/etc/systemd/system": "medium",
    "/run/systemd/system": "medium",
    "/usr/lib/systemd/system": "medium",
    "/lib/systemd/system": "medium",
    "/etc/pam.d": "medium",
    "/etc/sudoers.d": "medium",
    "/etc/profile.d": "medium",
    "/etc/apt/apt.conf.d": "medium",
    "/etc/init.d": "medium",
    "/etc/update-motd.d": "medium",
    "/etc/ld.so.conf.d": "medium",
}
PERSISTENCE_FILES = {"/etc/ld.so.preload": "medium", "/etc/rc.local": "medium"}
MAX_DIFF_LINES = 120


def _persistence_severity(path: str) -> str | None:
    if path in PERSISTENCE_FILES:
        return PERSISTENCE_FILES[path]
    directory = path.rpartition("/")[0]
    if is_unit_dropin_dir(directory) and path.endswith(".conf"):
        return "medium"
    return PERSISTENCE_DIRS.get(directory)


def _is_executable(snapshot: Snapshot, entry: FileEntry) -> bool:
    return entry.executable or snapshot.is_elf(entry.path)


def _is_binary(snapshot: Snapshot, entry: FileEntry) -> bool:
    """A binary or library: high impact if modified."""
    name = entry.path.rsplit("/", 1)[-1]
    if ".so" in name and (name.endswith(".so") or ".so." in name):
        return True
    return snapshot.is_elf(entry.path) or (
        entry.executable and entry.path.startswith(SYSTEM_EXEC_DIRS)
    )


def _diff(snapshot: Snapshot, path: str) -> str | None:
    original = f"{path}.dpkg-dist"
    if not snapshot.exists(original):
        return None
    before = snapshot.read_text(original).splitlines(keepends=True)
    after = snapshot.read_text(path).splitlines(keepends=True)
    lines = list(difflib.unified_diff(before, after, fromfile=original, tofile=path))
    if len(lines) > MAX_DIFF_LINES:
        lines = [*lines[:MAX_DIFF_LINES], "... diff truncated\n"]
    return "".join(line if line.endswith("\n") else line + "\n" for line in lines)


def _owned(snapshot: Snapshot, db: DpkgDatabase, entry: FileEntry, key: str) -> Verdict:
    path = entry.path
    owners = db.owners[key]
    expectations = [(owner, *db.expected(owner, key)) for owner in owners]
    for owner, md5, _ in expectations:
        if md5 == entry.md5:
            return Verdict(path, "owned-ok", "info", owner, md5, entry.md5)
    checksummed = [e for e in expectations if e[1] is not None]
    if not checksummed:
        return Verdict(
            path, "owned-ok", "info", owners[0], None, entry.md5, detail="no checksum recorded"
        )
    owner, expected, is_conffile = checksummed[0]
    if is_conffile:
        return Verdict(
            path,
            "conffile-modified",
            "info",
            owner,
            expected,
            entry.md5,
            detail="conffile differs from the packaged version (edits are expected)",
            diff=_diff(snapshot, path),
        )
    severity = "high" if _is_binary(snapshot, entry) else "medium"
    return Verdict(
        path,
        "owned-modified",
        severity,
        owner,
        expected,
        entry.md5,
        detail=f"content differs from the md5 recorded by {owner}",
    )


def _diverted(
    db: DpkgDatabase,
    entry: FileEntry,
    key: str,
    original: str,
    diverted_to: str,
    diverter: str | None,
) -> Verdict:
    """Compare a diverted file with the hash the owning package recorded for the original path."""
    path = entry.path
    if key == diverted_to:
        shippers = [o for o in db.owners.get(original, []) if o != diverter]
        role = f"original of {original} moved aside"
    else:
        shippers = [diverter] if diverter else []
        role = f"replacement installed over diverted {original}"
    expected = None
    package = None
    for shipper in shippers:
        md5, _ = db.expected(shipper, original)
        if md5 is not None:
            expected, package = md5, shipper
            break
    if expected is None:
        return Verdict(
            path,
            "diverted",
            "low",
            diverter,
            None,
            entry.md5,
            detail=f"{role}; no packaged hash to compare",
        )
    matches = expected == entry.md5
    detail = f"{role}; diverted by {diverter or 'local admin'}; "
    detail += "matches" if matches else "does not match"
    detail += f" the md5 recorded by {package}"
    return Verdict(
        path,
        "diverted",
        "info" if matches else "high",
        package,
        expected,
        entry.md5,
        detail=detail,
        matches=matches,
    )


def _unowned(snapshot: Snapshot, entry: FileEntry) -> Verdict | None:
    path = entry.path
    if path.startswith(SYSTEM_EXEC_DIRS) and _is_executable(snapshot, entry):
        return Verdict(
            path,
            "unowned",
            "high",
            None,
            None,
            entry.md5,
            detail="executable in a system path that no installed package owns",
            reason="executable-system-path",
        )
    severity = _persistence_severity(path)
    if severity is not None:
        return Verdict(
            path,
            "unowned",
            severity,
            None,
            None,
            entry.md5,
            detail="file in a persistence location that no installed package owns",
            reason="persistence-location",
        )
    return None


def classify(snapshot: Snapshot, db: DpkgDatabase) -> dict[str, Verdict]:
    """Return a verdict for every collected file that the ledger has an opinion about.

    Files that are unowned and neither in a persistence location nor executable in a system path
    have no verdict: they are expected (logs, home directories, application data).
    """
    verdicts: dict[str, Verdict] = {}
    diverted_to = {d.diverted_to: d for d in db.diversions}
    diverted_from = {d.original: d for d in db.diversions}
    collected = {merged_path(p) for p in snapshot.files}
    for path in sorted(snapshot.files):
        if path.startswith(DPKG_DIR + "/") or path.endswith(PACKAGE_SUFFIXES):
            continue
        entry = snapshot.files[path]
        key = merged_path(path)  # the database is keyed by merged-/usr paths
        verdict: Verdict | None
        if key in diverted_to:
            d = diverted_to[key]
            verdict = _diverted(db, entry, key, d.original, d.diverted_to, d.package)
        elif key in diverted_from:
            d = diverted_from[key]
            verdict = _diverted(db, entry, key, d.original, d.diverted_to, d.package)
        elif key in db.owners:
            verdict = _owned(snapshot, db, entry, key)
        else:
            verdict = _unowned(snapshot, entry)
        if verdict is not None:
            verdicts[path] = verdict
    for expected_path, package in db.checksummed_files().items():
        if expected_path in collected or expected_path in diverted_from:
            continue
        expected, _ = db.expected(package, expected_path)
        verdicts[expected_path] = Verdict(
            expected_path,
            "owned-missing",
            "low",
            package,
            expected,
            None,
            detail=f"listed by {package} but not in the collection",
        )
    for d in db.diversions:
        if d.diverted_to in collected or d.original not in db.owners:
            continue
        verdicts[d.diverted_to] = Verdict(
            d.diverted_to,
            "owned-missing",
            "low",
            None,
            None,
            None,
            detail=f"diverted-away original of {d.original} is not in the collection",
        )
    return dict(sorted(verdicts.items()))


def summarize(verdicts: dict[str, Verdict]) -> dict[str, int]:
    counts = Counter(v.cls for v in verdicts.values())
    return {name: counts[name] for name in sorted(counts)}
