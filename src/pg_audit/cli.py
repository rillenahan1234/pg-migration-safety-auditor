"""Command line interface."""

import argparse
import sys

from .runner import render, scan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pg-audit", description="Audit PostgreSQL migrations.")
    parser.add_argument("path", help="SQL file or directory of migrations")
    parser.add_argument("--format", choices=("md", "json", "sarif"), default="md")
    args = parser.parse_args(argv)
    try:
        findings = scan(args.path)
    except (OSError, ValueError) as exc:
        print(f"pg-audit: {exc}", file=sys.stderr)
        return 1
    print(render(findings, args.format))
    return 2 if any(f.severity == "ERROR" for f in findings) else 0
