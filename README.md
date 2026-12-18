# auditd-triage

`auditd-triage` is an offline Python CLI that triages Linux auditd logs and Auditbeat/ECS JSON lines. It correlates SYSCALL and EXECVE records, decodes hex arguments, and flags high-risk activity. Version **0.2.0**.

It reads local files only. It never edits configuration, runs external tools, or contacts the network.

## What it checks

- Parses Linux auditd key=value lines with quoted values and record types, and Auditbeat/ECS JSON lines (auto-detected).
- Decodes hex-encoded EXECVE arguments and correlates records by event serial.
- Detects audit rule changes, identity swaps, AVC denials, sensitive watch keys, sensitive tool execution, time changes, failed syscalls, and root logins.
- **high** – `credential_tool_exec` and `auditd_stop` (systemctl, service, or auditctl stopping auditd).
- **medium** – `hex_encoded_exec`, `account_change`, and `enumeration_tool`.

Malformed or unreadable records are counted and reported, not raised as errors.

## Input formats

Linux auditd raw log lines and Auditbeat/ECS JSON lines with fields such as `auditd.data.*` or flattened `auditd_data_*`; `--input-format {auto,auditd,auditbeat}`.

## Install

Python 3.10 or newer is required. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
auditd-triage /var/log/audit/audit.log
auditd-triage auditbeat.jsonl --input-format auditbeat --fail-on high
auditd-triage audit.log --min-severity medium --format sarif
auditd-triage audit.log --write-baseline auditd-baseline.json
python -m auditd_triage audit.log
```

### Common CI gate options

| Option | Meaning |
| --- | --- |
| `--format {text,json,sarif}` | Output format (default: `text`). `--json` is kept as an alias for `--format json`. |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low`). |
| `--fail-on {any,high,medium,low}` | Exit with status 1 when a remaining finding meets the threshold (`--fail-on-findings` is an alias for `--fail-on any`). |
| `--ignore RULE[,RULE]` | Drop findings whose rule matches the comma-separated names or glob patterns. |
| `--baseline FILE` | Hide findings whose fingerprint exists in a baseline JSON file. |
| `--write-baseline FILE` | Write the current finding fingerprints to FILE and exit 0. |
| `--version` | Print the version. |

Exit codes: `0` for a completed scan with no failing condition, `1` when a `--fail-on` condition is met by findings that remain after ignore, baseline, and severity filtering, and `2` when no input file could be read or the baseline file is invalid. Unreadable files produce warnings on stderr and entries in `errors`. `--write-baseline` always exits `0` after a successful scan.

Baseline entries store a truncated SHA-256 fingerprint of each finding, computed from stable fields only (rule, message, source, and similar values) and ignoring volatile fields such as line numbers, counts, examples, and timestamps. To refresh an accepted-risk baseline:

```bash
auditd-triage audit.log --write-baseline baseline.json
auditd-triage audit.log --baseline baseline.json --fail-on any --format sarif > report.sarif
```

### Real output example

Input `audit.log`:

```text
type=SYSCALL msg=audit(1700000001.100:42): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=900 uid=0 auid=1000 tty=pts0 comm="sh" exe="/bin/bash" key="exec"
type=EXECVE msg=audit(1700000001.100:42): argc=3 a0="sh" a1="-c" a2=6964203E202F6465762F6E756C6C
type=USER_CMD msg=audit(1700000002.200:43): pid=901 uid=0 auid=1000 cmd="systemctl stop auditd"
```

Command:

```bash
auditd-triage audit.log
```

Output:

```text
Scanned 1 file(s): 3 record(s), 0 malformed line(s).
Findings (2):
  [HIGH] identity_swap (1): effective uid differs from the login uid examples=line 1: SYSCALL auid=1000 uid=0 comm=sh exe=/bin/bash
  [MEDIUM] hex_encoded_exec (1): EXECVE contains hex-encoded arguments examples=line 2: EXECVE _hex_args=a2
```

## Tests and CI

```bash
ruff format --check .
ruff check .
mypy src
pytest -q --cov=auditd_triage --cov-branch --cov-fail-under=90
python -m build
```

The GitHub Actions workflow runs the same checks on Python 3.10, 3.11, and 3.12 and enforces 90% branch coverage. Tests cover parsers, analyzers, CLI behavior, gate and baseline logic, corrupt input, and seeded fuzz cases.

## Honest limits

- SYSCALL/EXECVE correlation only works when records with the same serial appear in the same input.
- Auditbeat field naming varies by version; unmapped fields fall back to generic key inspection.
- Hex decoding is best-effort and ignores arguments that are not valid hex strings.
- Detection is heuristic and meant to speed up human review; it is not a compliance certification or a replacement for reading the configuration.
