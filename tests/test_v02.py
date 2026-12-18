import json
from pathlib import Path
from typing import Any

from auditd_triage.analyzer import analyze
from auditd_triage.cli import main
from auditd_triage.parser import (
    decode_hex,
    event_serial,
    looks_like_auditbeat,
    parse_auditbeat,
    parse_line,
    parse_text,
)

LOG = "\n".join(
    [
        "type=SYSCALL msg=audit(10.1:100): syscall=59 success=yes auid=1000 uid=1000 "
        'comm="systemctl" exe="/usr/bin/systemctl"',
        'type=EXECVE msg=audit(10.1:100): argc=3 a0="systemctl" a1="stop" a2="auditd"',
        "type=SYSCALL msg=audit(10.1:101): syscall=59 success=yes auid=1000 uid=1000 "
        'comm="bash" exe="/bin/bash"',
        "type=EXECVE msg=audit(10.1:101): argc=3 a0=62617368 a1=2d63 a2=6563686f",
        "type=SYSCALL msg=audit(10.1:102): syscall=59 success=yes auid=1000 uid=1000 "
        'comm="mimipenguin.sh" exe="/tmp/mimipenguin.sh"',
        "type=SYSCALL msg=audit(10.1:103): syscall=59 success=yes auid=1000 uid=1000 "
        'comm="linpeas.sh" exe="/tmp/linpeas.sh"',
        'type=ADD_USER msg=audit(10.1:104): auid=1000 uid=0 pid=1 comm="useradd" '
        'exe="/usr/sbin/useradd"',
        "type=SYSCALL msg=audit(10.1:105): syscall=59 success=yes auid=1000 uid=1000 "
        'comm="auditctl" exe="/sbin/auditctl"',
        'type=EXECVE msg=audit(10.1:105): argc=3 a0="auditctl" a1="-e" a2="0"',
    ]
)


def test_execve_hex_decoding_and_serial() -> None:
    record = parse_line(
        'type=EXECVE msg=audit(1.2:99): argc=2 a0=6563686f a1="ok" a2=ff', "a.log", 4
    )
    assert record is not None
    assert record.fields["a0"] == "echo"
    assert record.fields["a1"] == "ok"
    assert record.fields["_hex_args"] == "a0"
    assert event_serial(record) == "99"
    assert decode_hex("c3a9") is None
    assert decode_hex("4142") == "AB"
    assert decode_hex("ff") is None
    assert decode_hex("abc") is None
    assert decode_hex("00") is None


def test_new_audit_rules_with_correlation() -> None:
    result = analyze(parse_text(LOG).records)
    rules = {item["rule"] for item in result["findings"]}
    assert {
        "auditd_stop",
        "hex_encoded_exec",
        "credential_tool_exec",
        "enumeration_tool",
        "account_change",
    } <= rules
    by_rule = {item["rule"]: item for item in result["findings"]}
    assert by_rule["auditd_stop"]["severity"] == "high"
    assert by_rule["credential_tool_exec"]["severity"] == "high"
    assert by_rule["enumeration_tool"]["severity"] == "medium"
    assert by_rule["account_change"]["severity"] == "medium"
    assert by_rule["hex_encoded_exec"]["severity"] == "medium"
    assert "a0" in by_rule["hex_encoded_exec"]["examples"][0]

    harmless = "\n".join(
        [
            'type=SYSCALL msg=audit(2.1:1): auid=1000 uid=1000 comm="systemctl" '
            'exe="/usr/bin/systemctl"',
            'type=EXECVE msg=audit(2.1:1): argc=3 a0="systemctl" a1="status" a2="auditd"',
            'type=SYSCALL msg=audit(2.1:2): auid=1000 uid=1000 comm="auditctl" '
            'exe="/sbin/auditctl"',
            'type=EXECVE msg=audit(2.1:2): argc=3 a0="auditctl" a1="-e" a2="1"',
            "type=USER_LOGIN msg=audit(2.1:3): uid=0",
        ]
    )
    clean = analyze(parse_text(harmless).records)
    assert not {"auditd_stop", "hex_encoded_exec", "account_change"} & {
        item["rule"] for item in clean["findings"]
    }


def test_auditbeat_json_parsing() -> None:
    lines = "\n".join(
        [
            json.dumps(
                {
                    "type": "SYSCALL",
                    "msg": "audit(5.5:77):",
                    "comm": "nc",
                    "exe": "/usr/bin/nc",
                    "auid": 1000,
                    "uid": 1000,
                    "success": "yes",
                }
            ),
            json.dumps(
                {
                    "event": {"action": "changed-audit-configuration"},
                    "auditd": {"data": {"key": "audit-watch", "op": "add_rule"}},
                }
            ),
            json.dumps(["not", "object"]),
            json.dumps({"nothing": "useful"}),
            "broken",
            json.dumps({"auditd": {"data": {"type": "AVC", "comm": "httpd"}}, "flag": True}),
        ]
    )
    assert looks_like_auditbeat(lines)
    assert not looks_like_auditbeat("type=SYSCALL comm=cat\n")
    parsed = parse_auditbeat(lines, source="auditbeat.jsonl")
    assert [record.event_type for record in parsed.records] == [
        "SYSCALL",
        "changed-audit-configuration",
        "AVC",
    ]
    assert parsed.records[0].fields["comm"] == "nc"
    assert parsed.records[1].fields["key"] == "audit-watch"
    assert parsed.records[2].fields["flag"] == "true"
    assert [item[1] for item in parsed.malformed_lines] == [3, 4, 5]


def test_cli_jsonl_format_and_gate(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "audit.log"
    log.write_text(LOG + "\n", encoding="utf-8")
    assert main([str(log), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["records"] == 9
    total = payload["summary"]["findings"]

    assert main([str(log), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert len(sarif["runs"][0]["results"]) == total

    baseline = tmp_path / "baseline.json"
    assert main([str(log), "--write-baseline", str(baseline)]) == 0
    capsys.readouterr()
    assert main([str(log), "--baseline", str(baseline), "--fail-on", "any", "--json"]) == 0
    filtered = json.loads(capsys.readouterr().out)
    assert filtered["findings"] == []
    assert filtered["summary"]["baselined"] == total

    assert main([str(log), "--ignore", "auditd_stop,credential_*", "--json"]) == 0
    ignored = json.loads(capsys.readouterr().out)
    assert ignored["summary"]["ignored"] == 2
    assert main([str(log), "--fail-on", "high"]) == 1
    capsys.readouterr()
    assert main([str(log), "--min-severity", "high", "--json"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert all(item["severity"] == "high" for item in high["findings"])


def test_cli_auditbeat_autodetect_text_and_missing(tmp_path: Path, capsys: Any) -> None:
    beat = tmp_path / "auditbeat.jsonl"
    beat.write_text(
        json.dumps(
            {
                "type": "ADD_USER",
                "comm": "useradd",
                "exe": "/usr/sbin/useradd",
                "auid": 1000,
                "uid": 0,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    assert main([str(beat)]) == 0
    text = capsys.readouterr().out
    assert "account_change" in text
    assert "examples=" in text
    assert main([str(beat), "--input-format", "auditbeat", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["records"] == 1
    assert main([str(tmp_path / "missing.log"), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out
    assert "warning:" in captured.err
    clean = tmp_path / "clean.log"
    clean.write_text('type=SYSCALL success=yes auid=1000 uid=1000 comm="ls"\n', encoding="utf-8")
    assert main([str(clean)]) == 0
    assert "No suspicious auditd patterns found." in capsys.readouterr().out
