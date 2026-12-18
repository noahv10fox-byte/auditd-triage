import json
from pathlib import Path
from typing import Any

from auditd_triage.analyzer import analyze
from auditd_triage.cli import main
from auditd_triage.parser import AuditRecord, parse_auditbeat, parse_text


def test_syslog_prefix_and_nested_ecs_fields() -> None:
    line = (
        "Dec 18 00:00:01 host audit[123]: type=SYSCALL msg=audit(1700000000.123:99): "
        'arch=x86_64 syscall=59 success=yes uid=0 auid=1000 comm="bash" exe="/bin/bash"'
    )
    parsed = parse_text(line + "\n", source="syslog")
    assert len(parsed.records) == 1
    assert parsed.records[0].event_type == "SYSCALL"
    beat = parse_auditbeat(
        json.dumps(
            {
                "event": {"action": "executed"},
                "process": {
                    "name": "curl",
                    "executable": "/usr/bin/curl",
                    "pid": 12,
                    "args": ["curl", "-s"],
                },
                "user": {"id": "1000", "name": "alice"},
            }
        )
        + "\n",
        source="ecs.jsonl",
    )
    fields = beat.records[0].fields
    assert fields["comm"] == "curl"
    assert fields["exe"] == "/usr/bin/curl"
    assert fields["uid"] == "1000"
    assert fields["user"] == "alice"
    assert fields["args"] == "curl -s"


def test_temp_execution_loader_injection_and_actor() -> None:
    records = [
        AuditRecord(
            "a.log",
            1,
            "SYSCALL",
            {"comm": "bash", "exe": "/tmp/dropper", "auid": "1000", "msg": "audit(1.2:5)"},
        ),
        AuditRecord(
            "a.log",
            2,
            "EXECVE",
            {"a0": "/tmp/dropper", "a1": "LD_PRELOAD=/tmp/x.so", "msg": "audit(1.2:5)"},
        ),
        AuditRecord(
            "a.log",
            3,
            "SYSCALL",
            {"comm": "nsenter", "exe": "/usr/bin/nsenter", "auid": "1000", "msg": "audit(1.2:6)"},
        ),
        AuditRecord("a.log", 4, "EXECVE", {"a0": "/usr/bin/nsenter", "msg": "audit(1.2:6)"}),
    ]
    result = analyze(records)
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["temp_execution"]["severity"] == "high"
    assert rules["loader_injection"]["severity"] == "high"
    assert rules["sensitive_tool_exec"]["severity"] == "medium"
    assert rules["temp_execution"]["actor"] == "1000"


def test_cli_config_syslog_and_error(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "audit.log"
    log.write_text(
        "Dec 18 00:00:01 host audit[1]: type=SYSCALL msg=audit(1:2): syscall=59 "
        'success=yes uid=0 auid=1000 comm="bash" exe="/tmp/x"\n',
        encoding="utf-8",
    )
    assert main([str(log), "--input-format", "syslog", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["records"] == 1
    assert any(item["rule"] == "temp_execution" for item in payload["findings"])

    config = tmp_path / "config.json"
    config.write_text(
        json.dumps({"ignore": ["temp_execution", "identity_swap"], "fail_on": "high"}),
        encoding="utf-8",
    )
    assert main([str(log), "--config", str(config), "--json"]) == 0
    capsys.readouterr()
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert main([str(log), "--config", str(bad)]) == 2
    assert "error:" in capsys.readouterr().err
