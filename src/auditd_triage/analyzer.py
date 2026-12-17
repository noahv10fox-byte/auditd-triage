"""Heuristic triage of parsed auditd records."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from auditd_triage.parser import AuditRecord

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
SENSITIVE_TOOLS = {
    "base32",
    "base64",
    "insmod",
    "modprobe",
    "nc",
    "ncat",
    "netcat",
    "setcap",
    "socat",
    "xxd",
}
WATCH_TOKENS = (
    "audit",
    "cron",
    "ld.so",
    "passwd",
    "shadow",
    "ssh",
    "sudoers",
    "systemd",
)
TIME_TOOLS = {"date", "hwclock", "timedatectl"}
UNSET_AUID = 4294967295


def _basename(value: str) -> str:
    return value.rsplit("/", 1)[-1].strip().lower()


def _as_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value, 0)
    except ValueError:
        return None


def _example(record: AuditRecord, fields: tuple[str, ...]) -> str:
    parts = [f"{name}={record.fields.get(name, '?')}" for name in fields if name in record.fields]
    detail = " ".join(parts)
    return f"line {record.line}: {record.event_type} {detail}".strip()


def analyze(records: list[AuditRecord], min_severity: str = "low") -> dict[str, Any]:
    """Analyze auditd records and return a JSON-ready report."""

    counts: dict[str, int] = defaultdict(int)
    examples: dict[str, list[str]] = defaultdict(list)

    def hit(rule: str, record: AuditRecord, fields: tuple[str, ...]) -> None:
        counts[rule] += 1
        if len(examples[rule]) < 3:
            examples[rule].append(_example(record, fields))

    for record in records:
        fields = record.fields
        event = record.event_type.upper()

        if event == "CONFIG_CHANGE":
            hit("audit_rule_change", record, ("key", "op", "res", "auid", "exe"))
        if event == "SYSCALL":
            auid = _as_int(fields.get("auid"))
            uid = _as_int(fields.get("uid"))
            if auid is not None and uid is not None and 0 <= auid != UNSET_AUID and auid != uid:
                hit("identity_swap", record, ("auid", "uid", "comm", "exe"))
            tool = _basename(fields.get("comm", "")) or _basename(fields.get("exe", ""))
            if tool in SENSITIVE_TOOLS:
                hit("sensitive_tool_exec", record, ("comm", "exe", "key"))
            if fields.get("success", "").lower() in {"no", "0"}:
                hit("failed_syscall", record, ("syscall", "comm", "exe", "exit"))
            if _basename(fields.get("comm", "")) in TIME_TOOLS:
                hit("time_change", record, ("comm", "exe", "auid"))
        if event in {"AVC", "USER_AVC"}:
            hit("avc_denial", record, ("comm", "exe", "path", "key"))
        if event == "USER_LOGIN" and _as_int(fields.get("uid")) == 0:
            hit("root_login", record, ("uid", "addr", "exe", "terminal"))
        key = fields.get("key", "").lower()
        if key and any(token in key for token in WATCH_TOKENS):
            hit("sensitive_watch", record, ("type", "key", "comm", "exe"))

    meta = {
        "audit_rule_change": ("high", "audit configuration or rule change recorded"),
        "identity_swap": ("high", "effective uid differs from the login uid"),
        "avc_denial": ("medium", "SELinux or AppArmor access denial recorded"),
        "sensitive_tool_exec": ("medium", "sensitive network, encoding or kernel tool executed"),
        "sensitive_watch": ("medium", "event touches a sensitive watch key"),
        "time_change": ("medium", "system time tool recorded by audit"),
        "failed_syscall": ("low", "audited syscall failed"),
        "root_login": ("low", "login recorded with uid 0"),
    }
    threshold = SEVERITY_RANK.get(min_severity, 2)
    findings: list[dict[str, Any]] = []
    for rule, count in counts.items():
        severity, message = meta[rule]
        if SEVERITY_RANK[severity] > threshold:
            continue
        findings.append(
            {
                "rule": rule,
                "severity": severity,
                "count": count,
                "examples": examples[rule],
                "message": message,
            }
        )
    findings.sort(key=lambda item: (SEVERITY_RANK[item["severity"]], item["rule"]))
    by_severity = dict.fromkeys(SEVERITY_RANK, 0)
    by_rule: dict[str, int] = {}
    for item in findings:
        by_severity[item["severity"]] += 1
        by_rule[item["rule"]] = item["count"]
    return {
        "summary": {
            "files_scanned": 0,
            "records": len(records),
            "malformed_lines": 0,
            "findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "findings": findings,
    }
