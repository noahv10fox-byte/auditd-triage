"""Command line interface for auditd-triage."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from auditd_triage import __version__
from auditd_triage.analyzer import analyze
from auditd_triage.gate import (
    add_common_arguments,
    finish_output,
    load_config,
    resolve_min_severity,
)
from auditd_triage.parser import (
    ParsedAuditLog,
    looks_like_auditbeat,
    merge,
    parse_auditbeat,
    parse_text,
)

PROG = "auditd-triage"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Triage Linux auditd logs for rule tampering, denials and sensitive activity.",
    )
    parser.add_argument("files", nargs="+", help="auditd log or Auditbeat JSON lines files.")
    parser.add_argument(
        "--input-format",
        choices=("auto", "auditd", "auditbeat", "syslog"),
        default="auto",
        help=(
            "Input format: auditd text, syslog-prefixed auditd, or Auditbeat/ECS JSON "
            "(default: auto)."
        ),
    )
    add_common_arguments(parser, __version__, PROG)
    return parser


def render_text(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"Scanned {summary['files_scanned']} file(s): {summary['records']} record(s), "
        f"{summary['malformed_lines']} malformed line(s)."
    ]
    if not result["findings"]:
        lines.append("No suspicious auditd patterns found.")
        return "\n".join(lines)
    lines.append(f"Findings ({len(result['findings'])}):")
    for item in result["findings"]:
        examples = f" examples={' | '.join(item['examples'])}" if item["examples"] else ""
        lines.append(
            f"  [{item['severity'].upper()}] {item['rule']} ({item['count']}): "
            f"{item['message']}{examples}"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    min_severity = resolve_min_severity(args, config)
    parsed = ParsedAuditLog()
    errors: list[dict[str, str]] = []
    scanned = 0
    for raw_path in args.files:
        path = Path(raw_path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append({"path": raw_path, "error": str(exc)})
            print(f"warning: {raw_path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        use_json = args.input_format == "auditbeat" or (
            args.input_format == "auto" and looks_like_auditbeat(text)
        )
        if use_json:
            merge(parsed, parse_auditbeat(text, source=raw_path))
        else:
            merge(parsed, parse_text(text, source=raw_path))
    result = analyze(parsed.records, min_severity=min_severity)
    result["summary"]["malformed_lines"] = len(parsed.malformed_lines)
    return finish_output(
        result,
        args,
        PROG,
        __version__,
        render_text,
        scanned=scanned,
        errors=errors,
        config=config,
    )
