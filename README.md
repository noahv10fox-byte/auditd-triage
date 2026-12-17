# auditd-triage

`auditd-triage` is an offline Python CLI that triages Linux auditd logs. It
highlights audit rule changes, identity switches, AVC denials, sensitive watch
keys, sensitive tool execution, time changes, failed syscalls, and root logins.
Version **0.1.0**.

It reads local files only. It never changes audit rules, reads kernel memory,
or contacts the network.

## Input format

Each line must look like an auditd log record with `type=` and `key=value`
fields. Quoted values with escaped quotes are supported. Example:

```text
type=SYSCALL msg=audit(1766000002.002:11): arch=c000003e syscall=59 success=yes exit=0 auid=1000 uid=0 comm="sudo" exe="/usr/bin/sudo" key="privilege"
```

Blank lines are ignored. Lines without a `type` field are counted as
malformed. Multi-line audit events are not joined; each line is analyzed on
its own.

## Checks

- **high – `audit_rule_change`:** a `CONFIG_CHANGE` record is present.
- **high – `identity_swap`:** a `SYSCALL` record has a valid login uid (`auid`)
  that differs from the effective `uid`. The unset value `4294967295` is
  ignored.
- **medium – `avc_denial`:** an `AVC` or `USER_AVC` denial record is present.
- **medium – `sensitive_tool_exec`:** a `SYSCALL` ran `nc`, `ncat`, `netcat`,
  `socat`, `base64`, `base32`, `xxd`, `insmod`, `modprobe`, or `setcap`, based
  on `comm` or `exe`.
- **medium – `sensitive_watch`:** the `key` field contains a sensitive token
  such as `audit`, `sudoers`, `passwd`, `shadow`, `ssh`, `cron`, `systemd`, or
  `ld.so`.
- **medium – `time_change`:** a `SYSCALL` record has `comm` equal to `date`,
  `hwclock`, or `timedatectl`.
- **low – `failed_syscall`:** a `SYSCALL` record has `success=no` or `0`.
- **low – `root_login`:** a `USER_LOGIN` record has `uid=0`.

Findings are grouped per rule. Each finding has a count and up to three
examples with source line numbers.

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
auditd-triage audit.log
auditd-triage audit.log --json
auditd-triage audit.log --min-severity high
auditd-triage audit.log --fail-on-findings
python -m auditd_triage audit.log
```

Options:

| Option | Meaning |
| --- | --- |
| `--json` | Print a machine-readable JSON report |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low`) |
| `--fail-on-findings` | Exit with status 1 when at least one finding is reported |
| `--version` | Print the version |

Exit codes: `0` for a completed scan, `1` when `--fail-on-findings` is set and
findings remain, `2` when no input file could be read. Unreadable files produce
warnings on stderr and entries in `errors`.

### Real output example

Input `audit.log` had 5 records: a rule change, a `sudo` syscall with
`auid=1000 uid=0`, an `nc` execution with unset `auid`, an AVC denial for
`/etc/shadow`, and a failed `cat` syscall.

Command:

```bash
auditd-triage audit.log
```

Real output:

```text
Scanned 1 file(s): 5 record(s), 0 malformed line(s).
Findings (6):
  [HIGH] audit_rule_change (1): audit configuration or rule change recorded examples=line 1: CONFIG_CHANGE key=audit-watch op=add_rule res=1 auid=1000
  [HIGH] identity_swap (1): effective uid differs from the login uid examples=line 2: SYSCALL auid=1000 uid=0 comm=sudo exe=/usr/bin/sudo
  [MEDIUM] avc_denial (1): SELinux or AppArmor access denial recorded examples=line 4: AVC comm=httpd exe=/usr/sbin/httpd path=/etc/shadow
  [MEDIUM] sensitive_tool_exec (1): sensitive network, encoding or kernel tool executed examples=line 3: SYSCALL comm=nc exe=/usr/bin/nc key=network
  [MEDIUM] sensitive_watch (1): event touches a sensitive watch key examples=line 1: CONFIG_CHANGE type=CONFIG_CHANGE key=audit-watch
  [LOW] failed_syscall (1): audited syscall failed examples=line 5: SYSCALL syscall=2 comm=cat exe=/usr/bin/cat exit=-13
```

With `--json`, the report contains `summary`, `findings`, and `errors`. Each
finding has `rule`, `severity`, `count`, `examples`, and `message`.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=auditd_triage --cov-branch --cov-fail-under=85
```

CI runs these checks on Python 3.10, 3.11, and 3.12. A `v*` tag runs the
release workflow, checks the tag against `pyproject.toml`, builds the wheel and
source distribution, and uploads both to a GitHub release.

## Honest limits

- Rules are heuristic. A rule change, AVC denial, or root login can be normal
  administration. Review examples before you act.
- The parser understands single-line `key=value` audit records only. It does
  not join multi-record events by audit serial number, decode hex-encoded
  fields, or parse `ausearch` binary files.
- `identity_swap` flags any valid `auid` that differs from `uid`, including
  routine `sudo` use. It does not know which user is authorized.
- `sensitive_tool_exec` uses a fixed tool list and compares `comm` and `exe`
  base names. Renamed binaries, scripts, or other tools are not detected.
- `time_change` relies on `comm`. A direct syscall from a binary with a
  different name is not flagged.
- `failed_syscall` includes permission errors and routine failures. It has no
  baseline and no allowlist.
- `sensitive_watch` matches the `key` field only. It does not inspect the
  watched path if the rule did not label it with a key.
- There is no time window, correlation, severity scoring, or state between
  events. Each file is processed independently.
