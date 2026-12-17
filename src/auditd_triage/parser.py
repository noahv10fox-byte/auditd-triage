"""Parse Linux auditd log lines into typed records."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_FIELD_RE = re.compile(r'(\b\w+)=("(?:[^"\\]|\\.)*"|\S+)')
_ESCAPE_RE = re.compile(r"\\(.)")


@dataclass(frozen=True)
class AuditRecord:
    """One parsed auditd log record."""

    source: str
    line: int
    event_type: str
    fields: dict[str, str]


@dataclass
class ParsedAuditLog:
    """Records and malformed lines from one or more files."""

    records: list[AuditRecord] = field(default_factory=list)
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        inner = value[1:-1]
        return _ESCAPE_RE.sub(r"\1", inner)
    return value


def parse_line(line: str, source: str, number: int) -> AuditRecord | None:
    """Parse one auditd line. Return None when it has no type field."""

    fields: dict[str, str] = {}
    for match in _FIELD_RE.finditer(line):
        fields[match.group(1)] = _unquote(match.group(2))
    event_type = fields.get("type", "").strip()
    if not event_type:
        return None
    return AuditRecord(source=source, line=number, event_type=event_type, fields=fields)


def parse_text(text: str, source: str = "<stdin>") -> ParsedAuditLog:
    """Parse a whole audit log file, keeping malformed lines."""

    parsed = ParsedAuditLog()
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        record = parse_line(line, source, number)
        if record is None:
            parsed.malformed_lines.append((source, number, line[:200]))
        else:
            parsed.records.append(record)
    return parsed


def merge(parsed: ParsedAuditLog, other: ParsedAuditLog) -> None:
    """Append records and malformed lines from another parsed log."""

    parsed.records.extend(other.records)
    parsed.malformed_lines.extend(other.malformed_lines)
