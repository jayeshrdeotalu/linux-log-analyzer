# Implementation Guide

## Phase 1: CLI and Configuration

`config.py` stores default paths and thresholds. `main.py` uses `argparse` subcommands so each
operation works independently.

Run:

```bash
python3 main.py --help
```

## Phase 2: SSH Analysis

The SSH analyzer uses regular expressions to identify OpenSSH failed-password, invalid-user,
accepted-password, and accepted-publickey lines. It groups failed events by source IP and applies
the configured threshold.

Run:

```bash
python3 main.py --demo ssh --threshold 5
```

Permission: `/var/log/auth.log` may require `adm` group membership or elevated access.

## Phase 3: systemd

`systemctl --failed` retrieves failed units. `journalctl -u UNIT -n 5` retrieves a small number of
recent messages for each unit. It is read-only.

## Phase 4: CPU, Memory, and Processes

Memory values come from `/proc/meminfo`. CPU utilization is `(1 - idle_delta / total_delta) * 100`
between two `/proc/stat` snapshots. Processes are parsed from `/proc/[pid]/status` and sorted by
resident memory.

## Phase 5: Permission Auditing

The auditor calls `os.walk`, `Path.stat`, `pwd.getpwuid`, and `grp.getgrgid`. It scans only the
selected directory and reports denied entries. No `chmod` or `chown` operation is performed.

## Phase 6: Reports

The report generator combines module dictionaries. Formatters convert the same data into TXT or
JSON.

## Phase 7: Automation

`run_monitor.sh` activates the virtual environment if present, creates the report directory,
runs the CLI, and appends errors to `monitor.log`.

## Phase 8: Tests

Pytest tests use sample text and temporary directories. This keeps tests isolated from real login,
service, and permission state.
