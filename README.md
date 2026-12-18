# Linux Log Analyzer and System Health Monitor

A beginner-friendly, local CLI project for Linux administration and security monitoring.
It combines Python, Bash, `/proc`, `systemd`, `journalctl`, and `cron` without requiring a web server,
cloud account, Docker, or root account for normal demo use.

## Features

- SSH authentication analysis for `/var/log/auth.log` and relevant journal records
- Detection of failed and successful SSH logins and repeated attempts by source IP
- Failed `systemd` service detection and recent service errors
- `/proc` CPU, memory, and top-process monitoring
- Configurable file-permission, ownership, and unsafe-directory auditing
- Human-readable TXT and machine-readable JSON reports
- Bash automation for timestamped reports and cron
- Demo mode that uses a bundled sample authentication log

## Requirements

- Ubuntu 22.04 or 24.04 (or another modern Linux distribution)
- Python 3.10+
- `systemctl` and `journalctl` for service monitoring
- Optional Python packages for testing

## Installation

```bash
cd linux-log-analyzer
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
```

The project does not require third-party Python packages for normal operation.

## Quick Start

```bash
python3 main.py --demo ssh
python3 main.py --demo services
python3 main.py --demo health
python3 main.py --demo processes
python3 main.py --demo audit --path .
python3 main.py --demo report --format txt --path .
python3 main.py --demo report --format json --path . --output reports/demo.json
python3 main.py --demo all
```

The `--demo` flag causes SSH analysis to use `sample_logs/sample_auth.log`.
It does not change or simulate system services or process state.

## CLI Commands

```text
python3 main.py logs
python3 main.py ssh
python3 main.py services
python3 main.py health
python3 main.py processes
python3 main.py audit --path /home/student
python3 main.py report
python3 main.py report --format json
python3 main.py report --format txt
python3 main.py all
```

Threshold options can be placed before the command:

```bash
python3 main.py --threshold 3 --window 15 ssh
python3 main.py --memory-threshold 75 --cpu-threshold 90 health
```

## Module Overview

- `analyzer/ssh_analyzer.py` parses SSH lines and groups failed attempts.
- `analyzer/service_analyzer.py` invokes `systemctl` and `journalctl` read-only.
- `monitor/` reads `/proc/meminfo`, `/proc/stat`, and `/proc/[pid]/status`.
- `security/permission_auditor.py` scans a selected directory and never changes permissions.
- `reporting/` creates TXT/JSON reports and a final severity summary.
- `scripts/run_monitor.sh` executes a report and records errors.

## Permissions

- Demo mode, health checks, process checks, and audits of owned directories require no root.
- `/var/log/auth.log` commonly requires membership in the `adm` group or elevated privileges.
- `systemctl --failed` and `journalctl` may work for the current user, but some units expose
  additional data only to administrators.
- Auditing another user's directories can produce permission-denied entries. This is reported,
  not hidden.
- The tool never restarts services or changes file permissions.
- Group-writable directories are not automatically treated as unsafe; world-writable directories
  are reported unless the sticky bit is set (as is conventional for `/tmp`).

## Reports

TXT reports are intended for terminal reading and printing. JSON reports are intended for
automated processing. Reports include:

- Hostname, OS, and generation timestamp
- Authentication summary and suspicious IPs
- Failed systemd units
- CPU and memory statistics
- Top 10 memory-consuming processes
- Permission findings and scan errors
- Overall `HEALTHY`, `WARNING`, or `CRITICAL` status

Sanitized example files are available at `reports/sample_report.txt` and
`reports/sample_report.json`. Reports created from a real system can contain host and process
details; generated reports other than these checked-in samples are ignored by Git.

## Cron Automation

Run every 30 minutes:

```cron
*/30 * * * * /absolute/path/linux-log-analyzer/scripts/run_monitor.sh
```

Run once daily at 1:15 AM:

```cron
15 1 * * * /absolute/path/linux-log-analyzer/scripts/run_monitor.sh
```

Customize the audit directory and thresholds:

```bash
AUDIT_PATH=/home/student FAILED_THRESHOLD=3 WINDOW_MINUTES=15 \
  ./scripts/run_monitor.sh
```

The script activates `.venv` if present and writes execution output to `monitor.log`.
This project does not edit the user's crontab automatically.

## Testing

```bash
python3 -m pytest -q
```

Tests use sample logs and temporary directories, so they do not require real login failures
or intentionally broken services.
