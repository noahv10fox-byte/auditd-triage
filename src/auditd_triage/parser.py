"""Parse Linux auditd log lines into typed records."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

_FIELD_RE = re.compile(r'(\b\w+)=("(?:[^"\\]|\\.)*"|\S+)')
_ESCAPE_RE = re.compile(r"\\(.)")
_SERIAL_RE = re.compile(r"audit\([^)]*?:(\d+)\)")
_EXECVE_ARG_RE = re.compile(r'\ba(\d+)=(?:"(?:[^"\\]|\\.)*"|([0-9A-Fa-f]+))(?=\s|$)')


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


def event_serial(record: AuditRecord) -> str | None:
    """Return the audit event serial from msg=audit(...) when present."""

    match = _SERIAL_RE.search(record.fields.get("msg", ""))
    return match.group(1) if match is not None else None


def decode_hex(text: str) -> str | None:
    """Decode printable UTF-8 from a hex audit argument, or return None."""

    if len(text) < 4 or len(text) % 2:
        return None
    try:
        raw = bytes.fromhex(text)
        decoded = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if not decoded or any(ord(char) < 32 or ord(char) >= 127 for char in decoded):
        return None
    return decoded


def parse_line(line: str, source: str, number: int) -> AuditRecord | None:
    """Parse one auditd line. Return None when it has no type field."""

    fields: dict[str, str] = {}
    for match in _FIELD_RE.finditer(line):
        fields[match.group(1)] = _unquote(match.group(2))
    event_type = fields.get("type", "").strip()
    if not event_type:
        return None
    if event_type.upper() == "EXECVE":
        decoded_keys: list[tuple[int, str]] = []
        for match in _EXECVE_ARG_RE.finditer(line):
            hex_value = match.group(2)
            if hex_value is None:
                continue
            decoded = decode_hex(hex_value)
            if decoded is not None:
                key = f"a{match.group(1)}"
                fields[key] = decoded
                decoded_keys.append((int(match.group(1)), key))
        if decoded_keys:
            fields["_hex_args"] = ",".join(key for _, key in sorted(decoded_keys))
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


def _text_field(value: object) -> str | None:
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (str, int, float)):
        text = str(value).strip()
        return text or None
    return None


def looks_like_auditbeat(text: str) -> bool:
    """Return True when the first non-empty line starts a JSON object."""

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line:
            return line.startswith("{")
    return False


def parse_auditbeat(text: str, source: str = "<stdin>") -> ParsedAuditLog:
    """Parse Auditbeat/ECS JSON lines or flat JSON audit records."""

    parsed = ParsedAuditLog()
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        if not isinstance(item, dict):
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        auditd = item.get("auditd")
        data = auditd.get("data") if isinstance(auditd, dict) else None
        fields: dict[str, str] = {}
        if isinstance(data, dict):
            for key, value in data.items():
                field_text = _text_field(value)
                if field_text is not None:
                    fields[str(key)] = field_text
        for key, value in item.items():
            if key in {"auditd", "event", "process", "user", "host", "@timestamp"}:
                continue
            text_value = _text_field(value)
            if text_value is not None and str(key) not in fields:
                fields[str(key)] = text_value
        process = item.get("process")
        if isinstance(process, dict):
            for source_key, target_key in (("name", "comm"), ("executable", "exe"), ("pid", "pid")):
                value = _text_field(process.get(source_key))
                if value is not None:
                    fields.setdefault(target_key, value)
            args = process.get("args")
            if isinstance(args, list):
                rendered = " ".join(str(arg) for arg in args if str(arg).strip())
                if rendered:
                    fields.setdefault("args", rendered)
        user = item.get("user")
        if isinstance(user, dict):
            for source_key, target_key in (("id", "uid"), ("name", "user")):
                value = _text_field(user.get(source_key))
                if value is not None:
                    fields.setdefault(target_key, value)
        event = item.get("event")
        action = event.get("action") if isinstance(event, dict) else None
        event_type: str | None = (
            fields.get("type")
            or fields.get("event_type")
            or _text_field(action)
            or _text_field(item.get("event_type"))
        )
        if not event_type:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        fields["type"] = event_type
        parsed.records.append(
            AuditRecord(source=source, line=number, event_type=event_type, fields=fields)
        )
    return parsed


def merge(parsed: ParsedAuditLog, other: ParsedAuditLog) -> None:
    """Append records and malformed lines from another parsed log."""

    parsed.records.extend(other.records)
    parsed.malformed_lines.extend(other.malformed_lines)
