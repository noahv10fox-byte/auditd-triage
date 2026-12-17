from auditd_triage.parser import ParsedAuditLog, merge, parse_line, parse_text

SAMPLE = (
    "type=SYSCALL msg=audit(1766000000.123:45): arch=c000003e syscall=59 success=yes "
    'auid=1000 uid=0 comm="curl" exe="/usr/bin/curl" key="network"'
)


def test_parse_quoted_and_plain_fields() -> None:
    record = parse_line(SAMPLE, "audit.log", 7)
    assert record is not None
    assert record.event_type == "SYSCALL"
    assert record.fields["comm"] == "curl"
    assert record.fields["exe"] == "/usr/bin/curl"
    assert record.fields["key"] == "network"
    assert record.fields["auid"] == "1000"
    assert record.line == 7


def test_parse_escaped_quotes_and_blank_malformed_lines() -> None:
    line = 'type=USER_CMD msg=audit(1.2:3): cmd="echo \\"hi\\"" uid=0'
    parsed = parse_text("\n".join([line, "", "not an audit line", "type=NOFIELDS x=y"]), "a.log")
    assert len(parsed.records) == 2
    assert parsed.records[0].fields["cmd"] == 'echo "hi"'
    assert parsed.records[1].event_type == "NOFIELDS"
    assert parsed.malformed_lines == [("a.log", 3, "not an audit line")]


def test_parse_line_without_type_is_none_and_merge() -> None:
    assert parse_line("just some text", "x", 1) is None
    target = ParsedAuditLog()
    merge(target, parse_text(SAMPLE + "\n", source="a"))
    merge(target, parse_text("bad\n", source="b"))
    assert len(target.records) == 1
    assert target.malformed_lines == [("b", 1, "bad")]
