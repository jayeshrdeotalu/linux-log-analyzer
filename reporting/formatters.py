"""Text and JSON formatting helpers."""

import json
from typing import Any


def format_json(report: dict[str, Any], indent: int = 2) -> str:
    return json.dumps(report, indent=indent, ensure_ascii=False)


def format_text(report: dict[str, Any]) -> str:
    lines = [
        "LINUX LOG ANALYZER AND SYSTEM HEALTH MONITOR",
        "=" * 48,
        f"Generated: {report.get('generated_at')}",
        f"Hostname: {report.get('hostname')}",
        f"OS: {report.get('os')}",
        f"Overall status: {report.get('overall_status')}",
        "",
        "SSH AUTHENTICATION",
        "-" * 18,
    ]
    auth = report.get("authentication", {})
    lines.extend([
        f"Successful logins: {auth.get('successful_logins', 0)}",
        f"Failed attempts: {auth.get('failed_attempts', 0)}",
        f"Suspicious IPs: {len(auth.get('suspicious_ips', []))}",
    ])
    for item in auth.get("suspicious_ips", []):
        lines.append(
            f"[{item['severity']}] {item['source_ip']} - "
            f"{item['failed_attempts']} failures"
        )

    lines.extend(["", "SYSTEMD SERVICES", "-" * 18])
    services = report.get("failed_services", {})
    if services.get("error"):
        lines.append(f"[WARNING] {services['error']}")
    for item in services.get("failed_services", []):
        lines.append(f"[{item['severity']}] {item['service']} ({item['sub_status']})")
        if item.get("error"):
            lines.append(item["error"])

    lines.extend(["", "SYSTEM HEALTH", "-" * 18])
    memory = report.get("memory", {})
    lines.append(
        f"Memory: {memory.get('used_kb', 0)} KB used / "
        f"{memory.get('total_kb', 0)} KB total "
        f"({memory.get('utilization_percent', 0)}%)"
    )
    cpu = report.get("cpu")
    lines.append(f"CPU utilization: {cpu if cpu is not None else 'Unavailable'}%"
               if cpu is not None else "CPU utilization: Unavailable")

    lines.extend(["", "TOP 10 MEMORY-CONSUMING PROCESSES", "-" * 36])
    for process in report.get("processes", []):
        lines.append(
            f"PID {process['pid']} | {process['name']} | "
            f"{process['memory_mb']} MB | State {process['state']} | PPID {process['parent_pid']}"
        )

    lines.extend(["", "FILE PERMISSION AUDIT", "-" * 23])
    audit = report.get("permission_audit", {})
    lines.append(f"Files/directories scanned: {audit.get('scanned', 0)}")
    for item in audit.get("findings", []):
        lines.append(
            f"[{item['severity']}] {item['path']} | {item['owner']}:{item['group']} | "
            f"{item['permission_bits']} ({item['octal']}) | {item['issues']}"
        )
    for error in audit.get("errors", []):
        lines.append(f"[WARNING] {error}")

    lines.extend(["", "SUMMARY", "-" * 7])
    lines.append(report.get("summary", ""))
    return "\n".join(lines) + "\n"
