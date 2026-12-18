# Changelog

All notable changes to this project are documented in this file.

## [0.2.0] - 2026-12-18

### Added

- Added EXECVE hex decoding and serial-based SYSCALL/EXECVE correlation.
- Added Auditbeat/ECS JSON parser and `--input-format {auto,auditd,auditbeat}`.
- Added `hex_encoded_exec`, `account_change`, `credential_tool_exec`, `enumeration_tool`, and `auditd_stop` rules.
- Added common CI gate: `--format text|json|sarif`, `--fail-on`, `--min-severity`, `--ignore`, `--baseline`/`--write-baseline`.

### Changed

- Raised the coverage gate to 90% branch coverage and added gate, fuzz, and edge-case tests.
- Updated README with new input formats, gate options, a real output example, and declared limits.

## [0.1.0] - 2026-12-16

Initial release.

[0.2.0]: https://github.com/noahv10fox-byte/auditd-triage/releases/tag/v0.2.0
[0.1.0]: https://github.com/noahv10fox-byte/auditd-triage/releases/tag/v0.1.0
