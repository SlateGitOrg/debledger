"""Command line: scan, fleet, explain and demo."""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

from . import report as render
from .explain import explain_path
from .fleet import scan_fleet
from .models import RANK, SEVERITIES, severity_at_least
from .rules import Allowlist, scan_snapshot
from .snapshot import CollectionError, load_snapshot

ALLOWLIST_NAME = "allowlist.yaml"


def _add_common(parser: argparse.ArgumentParser, severity_flags: bool = True) -> None:
    parser.add_argument("--allowlist", help="YAML allowlist of known local units, keys and jobs")
    parser.add_argument("--no-allowlist", action="store_true", help="ignore any allowlist.yaml")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    if not severity_flags:
        return
    parser.add_argument("--min-severity", choices=SEVERITIES, default="low")
    parser.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        help="exit 1 if any finding is at or above this severity, or the collection is damaged",
    )


def _allowlist(args: argparse.Namespace, fleet_dir: Path | None) -> Allowlist | None:
    """Pick the allowlist: --allowlist, else ``allowlist.yaml`` in the fleet directory.

    The fleet directory is the one that holds the collections, so scan, explain and fleet all load
    the same file for the same host. ``--no-allowlist`` turns it off.
    """
    if args.no_allowlist:
        return None
    if args.allowlist:
        return Allowlist.from_yaml(args.allowlist)
    if fleet_dir is not None and (fleet_dir / ALLOWLIST_NAME).is_file():
        return Allowlist.from_yaml(fleet_dir / ALLOWLIST_NAME)
    return None


def _holding_dir(collection: Path) -> Path:
    """The directory that holds a collection (a host directory or a tarball)."""
    return collection.resolve().parent


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="debledger", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan one collection (directory or .tar.gz)")
    scan.add_argument("collection")
    _add_common(scan)

    fleet = sub.add_parser("fleet", help="scan every collection in a directory")
    fleet.add_argument("directory")
    _add_common(fleet)

    explain = sub.add_parser("explain", help="explain one path on one host")
    explain.add_argument("host", help="host name inside --root, or a path to a collection")
    explain.add_argument("path")
    explain.add_argument("--root", default=".", help="directory holding the host collections")
    _add_common(explain, severity_flags=False)

    demo = sub.add_parser("demo", help="generate the synthetic fleet, scan it, explain one path")
    demo.add_argument("--out", help="keep the generated collections in this directory")
    demo.add_argument("--seed", type=int, default=139)
    _add_common(demo)
    return parser


def _find_collection(host: str, root: str) -> Path:
    direct = Path(host)
    if direct.exists():
        return direct
    for candidate in (Path(root) / host, Path(root) / f"{host}.tar.gz", Path(root) / f"{host}.tgz"):
        if candidate.exists():
            return candidate
    raise CollectionError(f"no collection for host {host!r} under {root}")


def _exit_code(args: argparse.Namespace, severities: list[str], damaged: bool) -> int:
    if args.fail_on is None:
        return 0
    if damaged or any(severity_at_least(s, args.fail_on) for s in severities):
        return 1
    return 0


def _run_scan(args: argparse.Namespace) -> int:
    path = Path(args.collection)
    allow = _allowlist(args, _holding_dir(path))
    with load_snapshot(path) as snap:
        report = scan_snapshot(snap, allow)
    if args.format == "json":
        sys.stdout.write(render.dumps(report.to_dict(args.min_severity)))
    else:
        sys.stdout.write(render.host_markdown(report, args.min_severity))
    visible = [f.severity for f in report.visible(args.min_severity)]
    return _exit_code(args, visible, bool(report.integrity_errors))


def _run_fleet(args: argparse.Namespace) -> int:
    allow = _allowlist(args, Path(args.directory))
    fleet = scan_fleet(args.directory, allow)
    if args.format == "json":
        sys.stdout.write(render.dumps(fleet.to_dict(args.min_severity)))
    else:
        sys.stdout.write(render.fleet_markdown(fleet, args.min_severity))
    severities = [r.severity for r in fleet.rows if RANK[r.severity] >= RANK[args.min_severity]]
    return _exit_code(args, severities, any(h.integrity_errors for h in fleet.hosts))


def _run_explain(args: argparse.Namespace) -> int:
    collection = _find_collection(args.host, args.root)
    allow = _allowlist(args, _holding_dir(collection))
    with load_snapshot(collection) as snap:
        info = explain_path(snap, args.path, allow)
    if args.format == "json":
        sys.stdout.write(render.dumps(info))
    else:
        sys.stdout.write(render.explain_markdown(info))
    return 0


def _run_demo(args: argparse.Namespace) -> int:
    from .synth import generate

    def run(directory: Path) -> int:
        generate(directory, seed=args.seed, tarball_hosts=("web12",))
        allow = _allowlist(args, directory)
        fleet = scan_fleet(directory, allow)
        if args.format == "json":
            sys.stdout.write(render.dumps(fleet.to_dict(args.min_severity)))
            return 0
        sys.stdout.write(f"$ debledger fleet {directory.name}\n\n")
        sys.stdout.write(render.fleet_markdown(fleet, args.min_severity))
        sys.stdout.write("\n$ debledger explain web05 /etc/pam.d/sshd\n\n")
        collection = _find_collection("web05", str(directory))
        with load_snapshot(collection) as snap:
            sys.stdout.write(render.explain_markdown(explain_path(snap, "/etc/pam.d/sshd", allow)))
        return 0

    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        return run(out)
    with tempfile.TemporaryDirectory(prefix="debledger-") as tmp:
        return run(Path(tmp) / "hosts")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handlers = {
        "scan": _run_scan,
        "fleet": _run_fleet,
        "explain": _run_explain,
        "demo": _run_demo,
    }
    try:
        return handlers[args.command](args)
    except (CollectionError, ValueError, OSError) as exc:
        sys.stderr.write(f"debledger: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
