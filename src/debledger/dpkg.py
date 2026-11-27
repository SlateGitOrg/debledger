"""Parsers for the dpkg database: status, md5sums, file lists and diversions."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .snapshot import Snapshot

DPKG_DIR = "/var/lib/dpkg"
INFO_DIR = f"{DPKG_DIR}/info"


USR_MERGED = ("/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32")


def merged_path(path: str) -> str:
    """Map a path to its merged-/usr spelling: ``/lib/x`` and ``/usr/lib/x`` are the same file.

    On a merged-/usr system ``/bin``, ``/sbin`` and ``/lib*`` are symlinks into ``/usr`` while dpkg
    lists record whichever spelling each package was built with, so both sides of every ledger
    lookup go through this function.
    """
    for prefix in USR_MERGED:
        if path == prefix or path.startswith(prefix + "/"):
            return "/usr" + path
    return path


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    status: str
    conffiles: dict[str, str] = field(default_factory=dict)
    obsolete_conffiles: frozenset[str] = frozenset()
    fields: dict[str, str] = field(default_factory=dict)

    @property
    def installed(self) -> bool:
        return self.status.split()[-1:] == ["installed"]


@dataclass(frozen=True)
class Diversion:
    original: str
    diverted_to: str
    package: str | None  # None for a local diversion (dpkg-divert --local)


def _stanzas(text: str) -> Iterator[list[str]]:
    current: list[str] = []
    for line in text.splitlines():
        if line.strip() == "":
            if current:
                yield current
            current = []
        else:
            current.append(line)
    if current:
        yield current


def parse_stanza(lines: list[str]) -> dict[str, str]:
    """Parse one RFC 822-style stanza. Continuation lines are joined with newlines."""
    fields: dict[str, str] = {}
    last: str | None = None
    for line in lines:
        if line.startswith("#"):
            continue
        if line[0] in " \t":
            if last is None:
                raise ValueError(f"continuation line before any field: {line!r}")
            fragment = line[1:]
            fields[last] += "\n" + ("" if fragment.strip() == "." else fragment)
            continue
        name, sep, value = line.partition(":")
        if not sep:
            raise ValueError(f"malformed field line: {line!r}")
        last = name.strip().title()
        fields[last] = value.strip()
    return fields


def parse_conffiles(value: str) -> tuple[dict[str, str], frozenset[str]]:
    """Parse a Conffiles field into path -> md5, plus the set of obsolete entries."""
    result: dict[str, str] = {}
    obsolete: set[str] = set()
    for raw in value.splitlines():
        parts = raw.split()
        if len(parts) < 2:
            continue
        result[parts[0]] = parts[1]
        if "obsolete" in parts[2:]:
            obsolete.add(parts[0])
    return result, frozenset(obsolete)


def _multi_stems(snapshot: Snapshot, name: str) -> list[str]:
    """Info-file stems for a multi-arch package (``name:<arch>``), found by listing the info dir."""
    prefix = f"{INFO_DIR}/{name}:"
    stems = set()
    for path in snapshot.children(INFO_DIR):
        if path.startswith(prefix) and path.endswith((".list", ".md5sums")):
            stems.add(path[len(INFO_DIR) + 1 :].rsplit(".", 1)[0])
    return sorted(stems)


def parse_status(text: str) -> list[Package]:
    packages: dict[str, Package] = {}
    for stanza in _stanzas(text):
        fields = parse_stanza(stanza)
        name = fields.get("Package")
        if not name:
            continue
        conffiles, obsolete = parse_conffiles(fields.get("Conffiles", ""))
        packages[name] = Package(
            name=name,
            version=fields.get("Version", ""),
            status=fields.get("Status", ""),
            conffiles=conffiles,
            obsolete_conffiles=obsolete,
            fields=fields,
        )
    return list(packages.values())


def _absolute(path: str) -> str:
    return path if path.startswith("/") else "/" + path


def parse_md5sums(text: str) -> dict[str, str]:
    """Parse ``md5  relative/path`` lines into absolute path -> md5."""
    result: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        digest, _, path = line.partition(" ")
        path = path.lstrip(" *")
        if len(digest) == 32 and path:
            result[_absolute(path)] = digest.lower()
    return result


def parse_list(text: str) -> list[str]:
    paths = []
    for line in text.splitlines():
        line = line.strip()
        if line and line != "/.":
            paths.append(_absolute(line))
    return paths


def parse_diversions(text: str) -> list[Diversion]:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    diversions = []
    for index in range(0, len(lines) - 2, 3):
        original, diverted_to, package = lines[index : index + 3]
        diversions.append(Diversion(original, diverted_to, None if package == ":" else package))
    return diversions


@dataclass
class DpkgDatabase:
    packages: dict[str, Package]
    md5sums: dict[str, dict[str, str]]
    file_lists: dict[str, list[str]]
    diversions: list[Diversion]
    owners: dict[str, list[str]]
    """Every path in these structures is in merged-/usr form (see ``merged_path``)."""

    @classmethod
    def from_snapshot(cls, snapshot: Snapshot) -> DpkgDatabase:
        status = (
            snapshot.read_text(f"{DPKG_DIR}/status")
            if snapshot.exists(f"{DPKG_DIR}/status")
            else ""
        )
        installed = {p.name: p for p in parse_status(status) if p.installed}
        md5sums: dict[str, dict[str, str]] = {}
        file_lists: dict[str, list[str]] = {}
        owners: dict[str, list[str]] = {}
        for name, package in sorted(installed.items()):
            stems = [*_multi_stems(snapshot, name), name]
            sums: dict[str, str] = {}
            paths: list[str] = []
            for stem in stems:
                sums_path = f"{INFO_DIR}/{stem}.md5sums"
                list_path = f"{INFO_DIR}/{stem}.list"
                if snapshot.exists(sums_path):
                    sums = parse_md5sums(snapshot.read_text(sums_path))
                if snapshot.exists(list_path):
                    paths = parse_list(snapshot.read_text(list_path))
            sums = {merged_path(p): digest for p, digest in sums.items()}
            paths = [merged_path(p) for p in paths]
            package = replace(
                package,
                conffiles={merged_path(p): d for p, d in package.conffiles.items()},
                obsolete_conffiles=frozenset(merged_path(p) for p in package.obsolete_conffiles),
            )
            installed[name] = package
            md5sums[name] = sums
            file_lists[name] = paths
            claimed = set(paths) | set(sums) | set(package.conffiles)
            for path in claimed:
                owners.setdefault(path, []).append(name)
        for names in owners.values():
            names.sort()
        diversions_path = f"{DPKG_DIR}/diversions"
        diversions = [
            replace(d, original=merged_path(d.original), diverted_to=merged_path(d.diverted_to))
            for d in (
                parse_diversions(snapshot.read_text(diversions_path))
                if snapshot.exists(diversions_path)
                else []
            )
        ]
        return cls(installed, md5sums, file_lists, diversions, owners)

    def expected(self, package: str, path: str) -> tuple[str | None, bool]:
        """Return (expected md5 or None, is_conffile) for ``path`` as shipped by ``package``."""
        pkg = self.packages[package]
        if path in pkg.conffiles and path not in pkg.obsolete_conffiles:
            return pkg.conffiles[path], True
        return self.md5sums.get(package, {}).get(path), False

    def checksummed_files(self) -> dict[str, str]:
        """Every path that has a recorded checksum (or conffile md5) -> first owning package."""
        result: dict[str, str] = {}
        for name in sorted(self.packages):
            package = self.packages[name]
            for path in self.md5sums.get(name, {}):
                result.setdefault(path, name)
            for path in package.conffiles:
                if path not in package.obsolete_conffiles:
                    result.setdefault(path, name)
        return result
