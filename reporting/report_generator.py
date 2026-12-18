"""Collect and write complete monitoring reports."""

from __future__ import annotations

import platform
import socket
from datetime import datetime
from pathlib import Path

from analyzer.auth_analyzer import analyze_auth_logs
from analyzer.service_analyzer import ServiceAnalyzer
from monitor.cpu_monitor import CPUMonitor
from monitor.memory_monitor import MemoryMonitor
from monitor.process_monitor import ProcessMonitor
from reporting.formatters import format_json, format_text
from security.permission_auditor import PermissionAuditor


class ReportGenerator:
    def __init__(
        self,
        auth_log_paths: list[Path],
        audit_path: Path,
        failed_threshold: int = 5,
        window_minutes: int = 10,
        memory_threshold: float = 80.0,
        cpu_threshold: float = 85.0,
        expected_owner: str | None = None,
    ) -> None:
        self.auth_log_paths = auth_log_paths
        self.audit_path = audit_path
        self.failed_threshold = failed_threshold
        self.window_minutes = window_minutes
        self.memory_threshold = memory_threshold
        self.cpu_threshold = cpu_threshold
        self.expected_owner = expected_owner

    def generate(self) -> dict:
        authentication = analyze_auth_logs(
            self.auth_log_paths,
            self.failed_threshold,
            self.window_minutes,
        )
        failed_services = ServiceAnalyzer().get_failed_services()
        memory = MemoryMonitor().read()
        cpu = CPUMonitor().read_current()
        processes = ProcessMonitor().top_processes()
        permission_audit = PermissionAuditor(
            self.audit_path,
            self.expected_owner,
        ).audit()

        critical = any(
            item.get("severity") == "CRITICAL"
            for item in authentication["suspicious_ips"]
        )
        critical = critical or any(
            item.get("severity") == "CRITICAL"
            for item in failed_services.get("failed_services", [])
        )
        critical = critical or any(
            item.get("severity") == "CRITICAL"
            for item in permission_audit["findings"]
        )
        warning = any(
            item.get("severity") == "WARNING"
            for item in authentication["suspicious_ips"]
        )
        warning = warning or any(
            item.get("severity") == "WARNING"
            for item in permission_audit["findings"]
        )

        memory_percent = memory.get("utilization_percent", 0)
        warning = warning or (
            memory_percent >= self.memory_threshold
            or (cpu is not None and cpu >= self.cpu_threshold)
        )
        if critical:
            overall_status = "CRITICAL"
            summary = "System has critical security or service issues requiring attention."
        elif warning:
            overall_status = "WARNING"
            summary = "System requires attention due to warning-level security or resource findings."
        else:
            overall_status = "HEALTHY"
            summary = "No critical issues or threshold breaches detected."

        return {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "hostname": socket.gethostname(),
            "os": f"{platform.system()} {platform.release()}",
            "authentication": authentication,
            "suspicious_ips": authentication["suspicious_ips"],
            "failed_services": failed_services,
            "cpu": cpu,
            "memory": memory,
            "processes": processes,
            "permission_audit": permission_audit,
            "overall_status": overall_status,
            "summary": summary,
        }

    @staticmethod
    def write(report: dict, output_path: Path, format_name: str) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        content = format_json(report) if format_name == "json" else format_text(report)
        output_path.write_text(content, encoding="utf-8")
        return output_path
