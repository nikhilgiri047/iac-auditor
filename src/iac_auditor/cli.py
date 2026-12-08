"""Command line interface: ``iac-auditor scan <path>``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import reports
from .config import settings
from .engine import run_scan
from .parsing.loader import load_path
from .rules import SEVERITIES, all_rules

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

COLORS = {
    "critical": "\033[1;91m",
    "high": "\033[91m",
    "medium": "\033[93m",
    "low": "\033[96m",
    "info": "\033[90m",
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
}


def _paint(text: str, color: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{COLORS.get(color, '')}{text}{COLORS['reset']}"


def _print_text(result, use_color: bool) -> None:
    summary = result.summary
    print()
    print(_paint(f"  {settings.app_name} v{settings.version}", "bold", use_color))
    print(f"  Score {result.score}/100  grade {result.grade}   resources {len(result.project.resources)}   files {len(result.project.files)}")
    print(f"  Rules evaluated {result.rules_evaluated}   duration {result.duration_ms} ms")
    print()
    by_sev = summary.get("by_severity", {})
    print("  " + "  ".join(_paint(f"{level}: {by_sev.get(level, 0)}", level, use_color) for level in SEVERITIES))
    print()

    if not result.findings:
        print("  No findings. Infrastructure matches every enabled policy.")
        print()
        return

    for finding in result.findings:
        sev = _paint(f"[{finding.severity.upper():8}]", finding.severity, use_color)
        print(f"  {sev} {_paint(finding.rule_id, 'bold', use_color)} {finding.title}")
        print(f"           {finding.source}:{finding.line}  {finding.resource_id}")
        print(f"           {finding.message}")
        if finding.controls:
            print(_paint(f"           controls: {', '.join(finding.controls)}", "dim", use_color))
        print()

    if result.diagnostics:
        print("  Diagnostics:")
        for diag in result.diagnostics:
            print(f"    - {diag.get('file')}:{diag.get('line')} {diag.get('message')}")
        print()


def _load_target(path: str, files: Optional[List[str]]):
    root = Path(path)
    if root.is_file():
        return load_path(str(root.parent)) if root.suffix not in (".tf", ".yaml", ".yml", ".dockerfile") else _single(root)
    return load_path(str(root))


def _single(path: Path):
    from .parsing.loader import parse_files

    return parse_files([(path.name, path.read_text(encoding="utf-8", errors="replace"))])


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        project = _load_target(args.path, args.file)
    except FileNotFoundError:
        print(f"error: path not found: {args.path}", file=sys.stderr)
        return EXIT_ERROR
    except NotADirectoryError:
        print(f"error: not a directory: {args.path}", file=sys.stderr)
        return EXIT_ERROR

    result = run_scan(project)

    if args.format == "json":
        payload = json.dumps(result.to_dict(), indent=2, default=str)
    elif args.format == "sarif":
        payload = json.dumps(reports.to_sarif(result), indent=2, default=str)
    elif args.format == "markdown":
        payload = reports.to_markdown(result)
    else:
        payload = None

    if payload is not None:
        if args.output:
            Path(args.output).write_text(payload, encoding="utf-8")
            print(f"wrote {args.output}")
        else:
            print(payload)
    else:
        _print_text(result, use_color=not args.no_color)
        if args.output:
            Path(args.output).write_text(reports.to_markdown(result), encoding="utf-8")
            print(f"wrote {args.output}")

    if args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        for finding in result.findings:
            if SEVERITIES.index(finding.severity) <= threshold:
                return EXIT_FINDINGS
    if args.min_score is not None and result.score < args.min_score:
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_rules(args: argparse.Namespace) -> int:
    rules = sorted(all_rules(), key=lambda r: (SEVERITIES.index(r.meta.severity), r.meta.id))
    if args.format == "json":
        print(json.dumps([r.meta.to_dict() for r in rules], indent=2))
        return EXIT_OK
    for rule in rules:
        meta = rule.meta
        print(f"{meta.id:12} {meta.severity:8} {meta.category:12} {meta.title}")
        print(f"{'':12} {'/'.join(meta.formats)}")
    print(f"\n{len(rules)} rules")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iac-auditor",
        description="Static analysis for Terraform, Kubernetes and Dockerfile configurations.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {settings.version}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a directory or single IaC file")
    scan.add_argument("path", nargs="?", default=".", help="directory or file to scan")
    scan.add_argument("--file", action="append", help="explicit file(s) to include (repeatable)")
    scan.add_argument("--format", choices=["text", "json", "sarif", "markdown"], default="text")
    scan.add_argument("--output", "-o", help="write the report to a file")
    scan.add_argument(
        "--fail-on",
        choices=list(SEVERITIES),
        help="exit 1 if a finding at or above this severity exists (CI gate)",
    )
    scan.add_argument("--min-score", type=float, help="exit 1 if the posture score is below this value")
    scan.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    scan.set_defaults(func=cmd_scan)

    rules = sub.add_parser("rules", help="list the rule catalogue")
    rules.add_argument("--format", choices=["table", "json"], default="table")
    rules.set_defaults(func=cmd_rules)

    sub.add_parser("version", help="print the version").set_defaults(func=lambda _: _version())
    return parser


def _version() -> int:
    print(f"{settings.app_name} {settings.version}")
    return EXIT_OK


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
