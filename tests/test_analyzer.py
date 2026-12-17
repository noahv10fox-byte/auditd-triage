from typing import Any

from auditd_triage.analyzer import analyze
from auditd_triage.parser import parse_text


def analyze_text(text: str, min_severity: str = "low") -> dict[str, Any]:
    return analyze(parse_text(text).records, min_severity=min_severity)


def test_all_rules_and_examples() -> None:
    log = "\n".join(
        [
            "type=CONFIG_CHANGE msg=audit(1.1:1): auid=1000 key=audit-watch op=add_rule res=1",
            'type=SYSCALL msg=audit(1.1:2): syscall=59 success=yes auid=1000 uid=0 comm="sudo" '
            'exe="/usr/bin/sudo"',
            'type=SYSCALL msg=audit(1.1:3): syscall=59 success=yes auid=1000 uid=1000 comm="nc" '
            'exe="/usr/bin/nc" key="net"',
            "type=SYSCALL msg=audit(1.1:4): syscall=2 success=no exit=-13 auid=1000 uid=1000 "
            'comm="cat" exe="/usr/bin/cat"',
            "type=SYSCALL msg=audit(1.1:5): syscall=227 success=yes auid=0 uid=0 "
            'comm="timedatectl" exe="/usr/bin/timedatectl"',
            'type=AVC msg=audit(1.1:6): comm="httpd" exe="/usr/sbin/httpd" path="/etc/shadow"',
            'type=USER_LOGIN msg=audit(1.1:7): uid=0 addr=203.0.113.9 exe="/usr/bin/login"',
        ]
    )
    result = analyze_text(log)
    rules = {item["rule"]: item for item in result["findings"]}
    assert set(rules) == {
        "audit_rule_change",
        "identity_swap",
        "sensitive_tool_exec",
        "failed_syscall",
        "time_change",
        "avc_denial",
        "root_login",
        "sensitive_watch",
    }
    assert any(item["severity"] == "high" for item in result["findings"])
    assert result["findings"][0]["severity"] == "high"
    assert rules["identity_swap"]["count"] == 1
    assert rules["sensitive_tool_exec"]["count"] == 1
    assert rules["avc_denial"]["examples"]
    assert result["summary"]["records"] == 7
    assert result["summary"]["by_rule"]["root_login"] == 1


def test_severity_filter_and_benign_log() -> None:
    log = 'type=SYSCALL success=no exit=-2 auid=1000 uid=1000 comm="ls"'
    high = analyze_text(log, min_severity="high")
    assert high["findings"] == []
    low = analyze_text(log)
    assert [item["rule"] for item in low["findings"]] == ["failed_syscall"]

    benign = 'type=SYSCALL success=yes auid=1000 uid=1000 comm="cat" key="other"'
    assert analyze_text(benign)["findings"] == []


def test_invalid_numbers_and_duplicate_events_are_safe() -> None:
    log = "\n".join(
        [
            'type=SYSCALL auid=nope uid=0 comm="/usr/bin/date"',
            "type=USER_LOGIN uid=abc",
            'type=SYSCALL auid=-1 uid=0 comm="bash"',
            'type=SYSCALL auid=0 uid=0 comm="/usr/bin/base64"',
        ]
    )
    result = analyze_text(log)
    rules = {item["rule"]: item for item in result["findings"]}
    assert "identity_swap" not in rules
    assert rules["time_change"]["count"] == 1
    assert rules["sensitive_tool_exec"]["count"] == 1
    assert "root_login" not in rules


def test_default_min_severity_argument() -> None:
    result = analyze(parse_text('type=AVC comm="x"').records)
    assert result["findings"][0]["rule"] == "avc_denial"
