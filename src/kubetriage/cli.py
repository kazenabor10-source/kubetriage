"""Command line entry point."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from kubetriage import __version__, collect, engine, report
from kubetriage.model import Severity

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kubetriage",
        description="Find the root cause of Kubernetes failures. Read-only.",
        epilog="Exit codes: 0 clean, 1 findings at or above --fail-on, 2 cluster not readable.",
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--context", help="kubeconfig context to use")
    source.add_argument("--snapshot", type=Path, help="diagnose a saved snapshot offline")
    parser.add_argument("-n", "--namespace", help="show one namespace and whatever affects it")
    parser.add_argument("--save", type=Path, help="also save what was read, for later analysis")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on", choices=("warning", "critical", "never"), default="critical")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        snapshot = (
            collect.load(args.snapshot) if args.snapshot else collect.from_cluster(args.context)
        )
        if args.save:
            collect.save(snapshot, args.save)
    except (collect.CollectError, OSError) as exc:
        print(f"kubetriage: {exc}", file=sys.stderr)
        return EXIT_ERROR

    findings = engine.diagnose(snapshot)
    if args.namespace:
        findings = engine.in_scope(findings, args.namespace)
    render = report.as_json if args.format == "json" else report.as_text
    print(render(findings, snapshot))

    if args.fail_on == "never":
        return EXIT_OK
    threshold = Severity[args.fail_on.upper()]
    return EXIT_FINDINGS if any(f.severity >= threshold for f in findings) else EXIT_OK
