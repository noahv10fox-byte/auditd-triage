# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-17

### Added

- Parse Linux auditd key=value log lines, including quoted values and record types.
- Detect audit rule changes, identity switches, AVC denials, sensitive watch keys, sensitive tool execution, time changes, failed syscalls and root logins.
- Severity levels with `--min-severity` filtering and `--fail-on-findings` for CI use.
- Text and JSON reports.
- CLI entry point `auditd-triage`.

[0.1.0]: https://github.com/noahv10fox-byte/auditd-triage/releases/tag/v0.1.0
