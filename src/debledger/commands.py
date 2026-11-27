"""Static checks on a command line found in cron, systemd, shell startup files or apt hooks."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

TMP_PREFIXES = ("/dev/shm/", "/tmp/", "/var/tmp/")

_FETCHERS = r"(?:curl|wget|fetch|aria2c|lwp-download)"
_INTERPRETERS = r"(?:(?:ba|da|z|k|c|a)?sh|python[0-9.]*|perl|ruby|php|node)"
_FETCH_PIPE = re.compile(
    rf"\b{_FETCHERS}\b[^|;&\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:/\S*/)?{_INTERPRETERS}\b"
)
_FETCH_SUBST = re.compile(
    rf"(?:\b(?:ba|da|z)?sh\s+(?:-c\s+)?|\b{_INTERPRETERS}\s+-c\s+|\beval\s+|\bsource\s+|"
    rf"(?:^|\s)\.\s+)[\"']?(?:<\(|\$\()\s*{_FETCHERS}\b"
)
_WRAPPERS = {
    "nohup",
    "setsid",
    "sudo",
    "exec",
    "nice",
    "ionice",
    "env",
    "time",
    "timeout",
    "stdbuf",
    "command",
}
_SHELL_NAMES = {"sh", "bash", "dash", "zsh", "ksh", "csh", "ash"}
_INTERPRETER_NAMES = _SHELL_NAMES | {"python", "python3", "perl", "ruby", "php", "node"}
_ENV_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SEGMENT_SPLIT = re.compile(r"\|\||&&|[;|&\n]")


@dataclass(frozen=True)
class CommandIssue:
    rule: str
    detail: str


def _tokens(segment: str) -> list[str]:
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return segment.split()


def executed_paths(command: str, depth: int = 0) -> list[str]:
    """Paths that a command line executes (the program, or the script given to an interpreter)."""
    paths: list[str] = []
    for segment in _SEGMENT_SPLIT.split(command):
        tokens = _tokens(segment.strip())
        index = 0
        while index < len(tokens):
            token = tokens[index]
            base = token.rsplit("/", 1)[-1]
            if _ENV_ASSIGNMENT.match(token):
                index += 1
            elif base in _WRAPPERS:
                index += 1
                while index < len(tokens) and (
                    tokens[index].startswith("-") or tokens[index].isdigit()
                ):
                    index += 1
            else:
                break
        if index >= len(tokens):
            continue
        program = tokens[index]
        base = program.rsplit("/", 1)[-1]
        if base in _INTERPRETER_NAMES:
            rest = tokens[index + 1 :]
            if base in _SHELL_NAMES and "-c" in rest and depth < 3:
                position = rest.index("-c")
                if position + 1 < len(rest):
                    paths.extend(executed_paths(rest[position + 1], depth + 1))
                continue
            script = next((t for t in rest if not t.startswith("-")), None)
            if script is not None:
                paths.append(script)
        paths.append(program)
    return paths


def analyze_command(command: str) -> list[CommandIssue]:
    """Return the rule hits for a command line (download piped to an interpreter, tmpfs exec)."""
    issues: list[CommandIssue] = []
    if _FETCH_PIPE.search(command) or _FETCH_SUBST.search(command):
        issues.append(CommandIssue("CMD-FETCH-EXEC", "downloads a script and runs it directly"))
    for path in executed_paths(command):
        if path.startswith(TMP_PREFIXES):
            issues.append(
                CommandIssue("CMD-EXEC-TMPFS", f"executes {path} from a volatile directory")
            )
            break
    return issues
