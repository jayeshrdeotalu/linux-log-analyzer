# Architecture

## Data Flow

```text
CLI (main.py)
  |
  +--> analyzer/ssh_analyzer.py --> authentication events and suspicious IPs
  +--> analyzer/service_analyzer.py --> systemctl/journalctl status
  +--> monitor/memory_monitor.py --> /proc/meminfo
  +--> monitor/cpu_monitor.py --> /proc/stat
  +--> monitor/process_monitor.py --> /proc/[pid]/status
  +--> security/permission_auditor.py --> os.walk/stat/pwd/grp
  |
  +--> reporting/report_generator.py --> TXT or JSON report
```

## Separation of Concerns

`main.py` handles command-line parsing and terminal presentation. Analyzer classes obtain
authentication and service data. Monitor classes read Linux virtual filesystems. The permission
auditor inspects only a configured directory. The report generator combines module results and
calculates the final status.

## Status Calculation

- **CRITICAL**: suspicious IP, failed systemd service, or permission finding
- **WARNING**: memory or CPU exceeds its configured threshold
- **HEALTHY**: no critical issue and no threshold breach

This is intentionally simple for viva understanding. The thresholds and statuses do not replace
enterprise monitoring.

## Safety

Commands use argument arrays with `subprocess.run`, avoiding shell injection. File auditing uses
read-only `stat` and `os.walk`. Virtual filesystems `/proc`, `/sys`, and `/dev` are excluded.
No service or file is modified automatically.
