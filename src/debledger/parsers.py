"""Parsers for persistence-bearing configuration: parsed, never grepped, so findings name lines."""

from __future__ import annotations

import base64
import binascii
import fnmatch
import hashlib
import re
from dataclasses import dataclass, field

from .snapshot import Snapshot

CRON_SPECIALS = frozenset(
    {"@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly"}
)
UNIT_DIRS = (
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
)
UNIT_SUFFIXES = (".service", ".socket", ".timer", ".path", ".target", ".mount", ".automount")
MULTIARCH = (
    "x86_64-linux-gnu",
    "aarch64-linux-gnu",
    "arm-linux-gnueabihf",
    "i386-linux-gnu",
    "powerpc64le-linux-gnu",
    "riscv64-linux-gnu",
    "s390x-linux-gnu",
)
PAM_DIRS = (
    *(f"/usr/lib/{arch}/security" for arch in MULTIARCH),
    *(f"/lib/{arch}/security" for arch in MULTIARCH),
    "/usr/lib/security",
    "/lib/security",
    "/usr/lib64/security",
    "/lib64/security",
)
KEY_TYPE_PREFIXES = ("ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-")
RC_NAMES = (".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".zshrc")
PACKAGE_SUFFIXES = (".dpkg-dist", ".dpkg-old", ".dpkg-new", ".dpkg-bak", ".ucf-dist", ".ucf-old")


# --- cron ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class CronJob:
    line: int
    schedule: str
    user: str | None
    command: str


_ENV_LINE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")


def parse_crontab(text: str, *, system: bool, default_user: str | None = None) -> list[CronJob]:
    """Parse a crontab. ``system`` crontabs (/etc/crontab, /etc/cron.d) carry a user column."""
    jobs: list[CronJob] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or _ENV_LINE.match(line):
            continue
        head = line.split(None, 1)
        if head[0] in CRON_SPECIALS:
            schedule, rest = head[0], (head[1] if len(head) > 1 else "")
        else:
            fields = line.split(None, 5)
            if len(fields) < 6:
                continue
            schedule, rest = " ".join(fields[:5]), fields[5]
        user = default_user
        command = rest.strip()
        if system:
            pieces = rest.split(None, 1)
            if len(pieces) < 2:
                continue
            user, command = pieces[0], pieces[1].strip()
        if command:
            jobs.append(CronJob(number, schedule, user, command))
    return jobs


# --- systemd ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ExecEntry:
    directive: str
    command: str
    line: int


@dataclass(frozen=True)
class Unit:
    name: str
    path: str
    execs: list[ExecEntry] = field(default_factory=list)
    wanted_by: list[str] = field(default_factory=list)


_EXEC_PREFIX = re.compile(r"^[@\-:+!]+")


def parse_unit(text: str, path: str) -> Unit:
    """Parse a unit file: ExecStart, ExecStartPre, ExecStartPost and [Install] WantedBy."""
    execs: list[ExecEntry] = []
    wanted_by: list[str] = []
    section = ""
    pending = ""
    pending_line = 0
    lines = text.splitlines()
    logical: list[tuple[int, str]] = []
    for number, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if pending:
            pending += " " + stripped.rstrip("\\").strip()
            if not stripped.endswith("\\"):
                logical.append((pending_line, pending))
                pending = ""
            continue
        if stripped.endswith("\\") and not stripped.startswith(("#", ";")):
            pending, pending_line = stripped.rstrip("\\").strip(), number
            continue
        logical.append((number, stripped))
    if pending:
        logical.append((pending_line, pending))
    for number, line in logical:
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if section == "Service" and key in ("ExecStart", "ExecStartPre", "ExecStartPost"):
            command = _EXEC_PREFIX.sub("", value)
            if command:
                execs.append(ExecEntry(key, command, number))
        elif section == "Install" and key == "WantedBy":
            wanted_by.extend(value.split())
    name = path.rsplit("/", 1)[-1]
    return Unit(name, path, execs, wanted_by)


@dataclass(frozen=True)
class UnitResolution:
    name: str
    effective: str
    shadowed: list[str]


def resolve_units(snapshot: Snapshot) -> dict[str, UnitResolution]:
    """Resolve unit names by precedence: /etc/systemd/system overrides the packaged unit."""
    found: dict[str, list[str]] = {}
    for directory in UNIT_DIRS:
        for path in snapshot.children(directory):
            name = path.rsplit("/", 1)[-1]
            if name.endswith(UNIT_SUFFIXES):
                found.setdefault(name, []).append(path)
    return {
        name: UnitResolution(name, paths[0], paths[1:]) for name, paths in sorted(found.items())
    }


# --- PAM ----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class PamLine:
    line: int
    type: str
    control: str
    module: str
    args: str


_PAM_LINE = re.compile(r"^-?(auth|account|password|session)\s+(\[[^\]]*\]|\S+)\s+(\S+)\s*(.*)$")


def parse_pam(text: str) -> list[PamLine]:
    """Parse a /etc/pam.d file. ``include`` and ``substack`` lines name other files, not modules."""
    result: list[PamLine] = []
    pending = ""
    pending_line = 0
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if pending:
            stripped = pending + " " + stripped
            number = pending_line
            pending = ""
        if stripped.endswith("\\"):
            pending, pending_line = stripped.rstrip("\\").strip(), number
            continue
        if not stripped or stripped.startswith(("#", "@include")):
            continue
        match = _PAM_LINE.match(stripped)
        if not match:
            continue
        kind, control, module, args = match.groups()
        if control in ("include", "substack"):
            continue
        result.append(PamLine(number, kind, control, module, args.strip()))
    return result


def pam_module_candidates(module: str) -> list[str]:
    if module.startswith("/"):
        return [module]
    return [f"{directory}/{module}" for directory in PAM_DIRS]


def resolve_pam_module(snapshot: Snapshot, module: str) -> str | None:
    for candidate in pam_module_candidates(module):
        if snapshot.exists(candidate):
            return candidate
    return None


# --- sudoers ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class SudoEntry:
    line: int
    who: str
    hosts: str
    runas: str
    nopasswd: bool
    command: str

    @property
    def all_commands(self) -> bool:
        return self.command == "ALL"


_SUDO_RULE = re.compile(r"^(\S+)\s+([^=\s]+)\s*=\s*(.*)$")
_SUDO_SKIP = ("Defaults", "Cmnd_Alias", "User_Alias", "Host_Alias", "Runas_Alias", "#include")


def parse_sudoers(text: str) -> list[SudoEntry]:
    entries: list[SudoEntry] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(_SUDO_SKIP) or line[0] == "@":
            continue
        match = _SUDO_RULE.match(line)
        if not match:
            continue
        who, hosts, rest = match.groups()
        runas = ""
        nopasswd = False
        for item in rest.split(","):
            item = item.strip()
            runas_match = re.match(r"^\(([^)]*)\)\s*(.*)$", item)
            if runas_match:
                runas, item = runas_match.group(1), runas_match.group(2)
            while True:
                tag = re.match(r"^([A-Z_]+):\s*(.*)$", item)
                if not tag:
                    break
                if tag.group(1) == "NOPASSWD":
                    nopasswd = True
                elif tag.group(1) == "PASSWD":
                    nopasswd = False
                item = tag.group(2)
            if item:
                entries.append(SudoEntry(number, who, hosts, runas, nopasswd, item))
    return entries


# --- authorized_keys ----------------------------------------------------------------------------


@dataclass(frozen=True)
class AuthorizedKey:
    line: int
    options: dict[str, str]
    key_type: str
    fingerprint: str
    comment: str


def _split_quoted(text: str, separators: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quoted = False
    for char in text:
        if char == '"':
            quoted = not quoted
            current.append(char)
        elif char in separators and not quoted:
            if current:
                parts.append("".join(current))
            current = []
        else:
            current.append(char)
    if current:
        parts.append("".join(current))
    return parts


def ssh_fingerprint(blob_b64: str) -> str:
    """OpenSSH SHA256 fingerprint of a base64 public key blob (unpadded base64)."""
    try:
        blob = base64.b64decode(blob_b64, validate=True)
    except (binascii.Error, ValueError):
        return "SHA256:invalid"
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def _parse_options(text: str) -> dict[str, str]:
    options: dict[str, str] = {}
    for item in _split_quoted(text, ","):
        name, sep, value = item.partition("=")
        options[name.strip()] = value.strip().strip('"') if sep else ""
    return options


def parse_authorized_keys(text: str) -> list[AuthorizedKey]:
    keys: list[AuthorizedKey] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tokens = _split_quoted(line, " \t")
        for index, token in enumerate(tokens):
            if token.startswith(KEY_TYPE_PREFIXES) and index + 1 < len(tokens):
                options = _parse_options(" ".join(tokens[:index])) if index else {}
                comment = " ".join(tokens[index + 2 :])
                keys.append(
                    AuthorizedKey(
                        number, options, token, ssh_fingerprint(tokens[index + 1]), comment
                    )
                )
                break
    return keys


# --- ld.so.preload, shell, apt ------------------------------------------------------------------


@dataclass(frozen=True)
class PreloadEntry:
    line: int
    path: str


def parse_ld_preload(text: str) -> list[PreloadEntry]:
    entries = []
    for number, raw in enumerate(text.splitlines(), 1):
        content = raw.split("#", 1)[0]
        for token in re.split(r"[\s:]+", content):
            if token:
                entries.append(PreloadEntry(number, token))
    return entries


@dataclass(frozen=True)
class ShellLine:
    line: int
    text: str


def parse_shell(text: str) -> list[ShellLine]:
    """Executable lines of a shell script: non-blank, non-comment."""
    return [
        ShellLine(number, raw.strip())
        for number, raw in enumerate(text.splitlines(), 1)
        if raw.strip() and not raw.strip().startswith("#")
    ]


def rc_additions(text: str, skeleton: str | None) -> list[ShellLine]:
    """Lines of a user's rc file that are not in the stock skeleton file."""
    stock = {line.text for line in parse_shell(skeleton)} if skeleton else set()
    return [line for line in parse_shell(text) if line.text not in stock]


@dataclass(frozen=True)
class AptHook:
    line: int
    option: str
    command: str


_APT_BLOCK = re.compile(
    r"([A-Za-z][\w:\-]*(?:Invoke|Pre-Install-Pkgs)[\w\-]*)\s*(?:::)?\s*\{([^}]*)\}"
)
_APT_LIST_ITEM = re.compile(
    r"([A-Za-z][\w:\-]*(?:Invoke|Pre-Install-Pkgs)[\w\-]*)\s*::\s*\"((?:[^\"\\]|\\.)*)\""
)
_APT_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _blank_comments(text: str) -> str:
    """Blank out comments outside quoted strings, keeping newlines so line numbers stay valid."""
    out: list[str] = []
    i = 0
    quoted = False
    while i < len(text):
        char = text[i]
        if quoted:
            out.append(char)
            if char == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 1
            elif char == '"':
                quoted = False
            i += 1
            continue
        if char == '"':
            quoted = True
            out.append(char)
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = len(text) if end == -1 else end + 2
            out.append(re.sub(r"[^\n]", " ", text[i:end]))
            i = end
            continue
        elif char == "#" or text.startswith("//", i):
            end = text.find("\n", i)
            end = len(text) if end == -1 else end
            out.append(" " * (end - i))
            i = end
            continue
        else:
            out.append(char)
        i += 1
    return "".join(out)


def parse_apt_conf(text: str) -> list[AptHook]:
    """Extract ``*Invoke`` hook commands from an apt.conf fragment."""
    clean = _blank_comments(text)
    hooks: list[AptHook] = []
    for match in _APT_BLOCK.finditer(clean):
        line = clean.count("\n", 0, match.start(2)) + 1
        for string in _APT_STRING.finditer(match.group(2)):
            line_of = line + match.group(2).count("\n", 0, string.start())
            hooks.append(AptHook(line_of, match.group(1), string.group(1).replace('\\"', '"')))
    for match in _APT_LIST_ITEM.finditer(clean):
        line = clean.count("\n", 0, match.start()) + 1
        hooks.append(AptHook(line, match.group(1), match.group(2).replace('\\"', '"')))
    hooks.sort(key=lambda h: (h.line, h.option, h.command))
    return hooks


# --- dispatch -----------------------------------------------------------------------------------


def is_unit_dropin_dir(directory: str) -> bool:
    """``/etc/systemd/system/X.service.d`` and the same under the other unit directories."""
    parent, _, name = directory.rpartition("/")
    return parent in UNIT_DIRS and name.endswith(tuple(f"{s}.d" for s in UNIT_SUFFIXES))


def config_kind(path: str) -> str | None:
    """Which parser applies to a path, or None. Package leftovers (.dpkg-dist) are skipped."""
    if path.endswith(PACKAGE_SUFFIXES):
        return None
    directory, _, name = path.rpartition("/")
    if path == "/etc/crontab" or directory == "/etc/cron.d":
        return "cron-system"
    if directory in ("/var/spool/cron/crontabs", "/var/spool/cron"):
        return "cron-user"
    if directory in (f"/etc/cron.{p}" for p in ("hourly", "daily", "weekly", "monthly")):
        return "shell-script"
    if directory in UNIT_DIRS and name.endswith(UNIT_SUFFIXES):
        return "systemd"
    if is_unit_dropin_dir(directory) and name.endswith(".conf"):
        return "systemd"
    if directory == "/etc/pam.d":
        return "pam"
    if path == "/etc/sudoers" or directory == "/etc/sudoers.d":
        return "sudoers"
    if name in ("authorized_keys", "authorized_keys2") and directory.endswith("/.ssh"):
        return "authorized-keys"
    if path == "/etc/ld.so.preload":
        return "ld-preload"
    if directory == "/etc/profile.d" or path == "/etc/rc.local":
        return "shell-script"
    if name in RC_NAMES and (directory == "/root" or fnmatch.fnmatchcase(directory, "/home/*")):
        return "shell-rc"
    if directory == "/etc/apt/apt.conf.d" or path == "/etc/apt/apt.conf":
        return "apt-conf"
    return None


def parse_config(snapshot: Snapshot, path: str, kind: str) -> list:
    """Parse one collected file according to its kind."""
    text = snapshot.read_text(path)
    name = path.rsplit("/", 1)[-1]
    if kind == "cron-system":
        return parse_crontab(text, system=True)
    if kind == "cron-user":
        return parse_crontab(text, system=False, default_user=name)
    if kind == "systemd":
        return parse_unit(text, path).execs
    if kind == "pam":
        return parse_pam(text)
    if kind == "sudoers":
        return parse_sudoers(text)
    if kind == "authorized-keys":
        return parse_authorized_keys(text)
    if kind == "ld-preload":
        return parse_ld_preload(text)
    if kind == "shell-script":
        return parse_shell(text)
    if kind == "shell-rc":
        skeleton_path = f"/etc/skel/{name}"
        skeleton = snapshot.read_text(skeleton_path) if snapshot.exists(skeleton_path) else None
        return rc_additions(text, skeleton)
    if kind == "apt-conf":
        return parse_apt_conf(text)
    raise ValueError(f"unknown config kind {kind!r}")
