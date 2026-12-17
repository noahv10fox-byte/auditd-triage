import json
from pathlib import Path
from typing import Any

from auditd_triage import __version__
from auditd_triage.cli import main, render_text

SAMPLE = "\n".join(
    [
        "type=CONFIG_CHANGE msg=audit(1.1:1): auid=1000 key=audit-watch op=add_rule res=1",
        'type=SYSCALL msg=audit(1.1:2): syscall=59 success=yes auid=1000 uid=0 comm="sudo" '
        'exe="/usr/bin/sudo"',
        'type=AVC msg=audit(1.1:3): comm="httpd" exe="/usr/sbin/httpd" path="/etc/shadow"',
        "bad line",
    ]
)


def test_cli_json_and_min_severity(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "audit.log"
    log.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(log), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["records"] == 3
    assert payload["summary"]["malformed_lines"] == 1
    assert payload["errors"] == []
    assert payload["summary"]["by_severity"]["high"] == 2

    assert main([str(log), "--json", "--min-severity", "high"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert all(item["severity"] == "high" for item in high["findings"])


def test_cli_text_and_fail_on_findings(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "audit.log"
    log.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(log)]) == 0
    text = capsys.readouterr().out
    assert "Scanned 1 file(s): 3 record(s), 1 malformed line(s)." in text
    assert "Findings (" in text
    assert "[HIGH]" in text
    assert "identity_swap" in text
    assert "examples=" in text

    assert main([str(log), "--fail-on-findings"]) == 1
    assert "Findings (" in capsys.readouterr().out


def test_cli_clean_and_missing_file(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.log"
    clean.write_text('type=SYSCALL success=yes auid=1000 uid=1000 comm="cat"\n', encoding="utf-8")
    assert main([str(clean), "--fail-on-findings"]) == 0
    assert "No suspicious auditd patterns found." in capsys.readouterr().out

    code = main([str(tmp_path / "missing.log"), "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["summary"]["files_scanned"] == 0
    assert payload["errors"][0]["path"].endswith("missing.log")


def test_cli_version_and_bad_severity(tmp_path: Path, capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.1.0"
    assert "0.1.0" in capsys.readouterr().out

    try:
        main([str(tmp_path / "x"), "--min-severity", "urgent"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_render_text_without_findings() -> None:
    result = {
        "summary": {
            "files_scanned": 0,
            "records": 0,
            "malformed_lines": 0,
            "findings": 0,
            "by_severity": {"high": 0, "medium": 0, "low": 0},
            "by_rule": {},
        },
        "findings": [],
    }
    assert "No suspicious auditd patterns found." in render_text(result)
