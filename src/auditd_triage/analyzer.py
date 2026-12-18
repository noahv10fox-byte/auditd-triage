"""Heuristic triage of parsed auditd records."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from auditd_triage.parser import AuditRecord, event_serial

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
SENSITIVE_TOOLS = {
    "base32",
    "base64",
    "capsh",
    "chroot",
    "crictl",
    "ctr",
    "docker",
    "gdb",
    "insmod",
    "kexec",
    "ltrace",
    "modprobe",
    "mount",
    "nc",
    "ncat",
    "netcat",
    "nsenter",
    "podman",
    "runc",
    "setcap",
    "setpriv",
    "socat",
    "strace",
    "umount",
    "unshare",
    "xxd",
}
TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
LOADER_TOKENS = ("LD_PRELOAD=", "LD_LIBRARY_PATH=", "/etc/ld.so.preload")
CREDENTIAL_TOOLS = {
    "cachedump",
    "gsecdump",
    "lazagne",
    "mimipenguin",
    "mimipenguin.py",
    "mimipenguin.sh",
    "pypykatz",
    "secretsdump.py",
    "unshadow",
}
ENUMERATION_TOOLS = {
    "les.sh",
    "linenum",
    "linenum.sh",
    "linpeas",
    "linpeas.sh",
    "linux-exploit-suggester",
    "linux-exploit-suggester.sh",
    "pspy",
    "pspy32",
    "pspy64",
    "unix-privesc-check",
}
ACCOUNT_EVENTS = {
    "ACCT_LOCK",
    "ACCT_UNLOCK",
    "ADD_GROUP",
    "ADD_USER",
    "DEL_GROUP",
    "DEL_USER",
    "GRP_ADD",
    "GRP_DEL",
    "GRP_MGMT",
    "USER_MGMT",
}
AUDIT_STOP_TOKENS = (
    "stop auditd",
    "stop audit",
    "disable auditd",
    "disable audit",
    "mask auditd",
)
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


def _exec_tokens(records: list[AuditRecord]) -> list[str]:
    """Collect EXECVE arguments ordered by aN index."""

    collected: list[tuple[int, str]] = []
    for record in records:
        for key, value in record.fields.items():
            if len(key) > 1 and key[0] == "a" and key[1:].isdigit():
                collected.append((int(key[1:]), value))
    collected.sort(key=lambda pair: pair[0])
    return [value for _, value in collected]


def analyze(records: list[AuditRecord], min_severity: str = "low") -> dict[str, Any]:
    """Analyze auditd records and return a JSON-ready report."""

    counts: dict[str, int] = defaultdict(int)
    examples: dict[str, list[str]] = defaultdict(list)
    actors: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    exec_by_serial: dict[str, list[AuditRecord]] = defaultdict(list)
    for record in records:
        if record.event_type.upper() == "EXECVE":
            serial = event_serial(record)
            if serial is not None:
                exec_by_serial[serial].append(record)

    def hit(rule: str, record: AuditRecord, fields: tuple[str, ...]) -> None:
        counts[rule] += 1
        actor = record.fields.get("auid") or record.fields.get("uid") or record.fields.get("user")
        if actor and actor not in {"unset", str(UNSET_AUID)}:
            actors[rule][actor] += 1
        if len(examples[rule]) < 3:
            examples[rule].append(_example(record, fields))

    for record in records:
        fields = record.fields
        event = record.event_type.upper()
        tokens: list[str] = []
        serial = event_serial(record)
        if serial is not None and serial in exec_by_serial:
            tokens = _exec_tokens(exec_by_serial[serial])
        exec_binary = _basename(tokens[0]) if tokens else ""

        if event == "EXECVE":
            hex_args = fields.get("_hex_args")
            if hex_args:
                hit("hex_encoded_exec", record, ("_hex_args",))
        if event in ACCOUNT_EVENTS:
            hit("account_change", record, ("auid", "uid", "comm", "exe"))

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
            if tool in CREDENTIAL_TOOLS or exec_binary in CREDENTIAL_TOOLS:
                hit("credential_tool_exec", record, ("comm", "exe", "auid"))
            if tool in ENUMERATION_TOOLS or exec_binary in ENUMERATION_TOOLS:
                hit("enumeration_tool", record, ("comm", "exe", "auid"))
            if tool in {"systemctl", "service", "auditctl"}:
                joined = " ".join(tokens).lower()
                if tool == "auditctl":
                    stops_audit = " -e 0" in f" {joined}" or " -d" in f" {joined}"
                else:
                    stops_audit = any(marker in joined for marker in AUDIT_STOP_TOKENS)
                if stops_audit:
                    hit("auditd_stop", record, ("comm", "exe", "auid"))
            if fields.get("success", "").lower() in {"no", "0"}:
                hit("failed_syscall", record, ("syscall", "comm", "exe", "exit"))
            if _basename(fields.get("comm", "")) in TIME_TOOLS:
                hit("time_change", record, ("comm", "exe", "auid"))
            if (tokens and tokens[0].startswith(TEMP_PREFIXES)) or fields.get("exe", "").startswith(
                TEMP_PREFIXES
            ):
                hit("temp_execution", record, ("comm", "exe", "auid"))
            joined_tokens = " ".join(tokens)
            if any(token in joined_tokens for token in LOADER_TOKENS):
                hit("loader_injection", record, ("comm", "exe", "auid"))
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
        "hex_encoded_exec": ("medium", "EXECVE contains hex-encoded arguments"),
        "account_change": ("medium", "user or group account change recorded"),
        "credential_tool_exec": ("high", "credential dumping tool executed"),
        "enumeration_tool": ("medium", "host enumeration or privilege escalation tool executed"),
        "auditd_stop": ("high", "systemctl, service, or auditctl stops or disables auditing"),
        "temp_execution": (
            "high",
            "executed binary or argument comes from a world-writable temp path",
        ),
        "loader_injection": ("high", "EXECVE uses LD_PRELOAD, LD_LIBRARY_PATH, or ld.so.preload"),
    }
    threshold = SEVERITY_RANK.get(min_severity, 2)
    findings: list[dict[str, Any]] = []
    for rule, count in counts.items():
        severity, message = meta[rule]
        if SEVERITY_RANK[severity] > threshold:
            continue
        finding: dict[str, Any] = {
            "rule": rule,
            "severity": severity,
            "count": count,
            "examples": examples[rule],
            "message": message,
        }
        if actors.get(rule):
            finding["actor"] = max(actors[rule].items(), key=lambda pair: (pair[1], pair[0]))[0]
        findings.append(finding)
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
