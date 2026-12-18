import json
from pathlib import Path
from unittest.mock import patch

from reporting.formatters import format_json, format_text
from reporting.report_generator import ReportGenerator


def test_report_formats(tmp_path):
    report = {
        "generated_at": "2026-01-01T00:00:00",
        "hostname": "test-host",
        "os": "Linux test",
        "authentication": {
            "successful_logins": 1,
            "failed_attempts": 2,
            "suspicious_ips": [],
        },
        "failed_services": {"failed_services": [], "error": None},
        "cpu": 10.0,
        "memory": {
            "used_kb": 100,
            "total_kb": 1000,
            "utilization_percent": 10.0,
        },
        "processes": [],
        "permission_audit": {"findings": [], "errors": [], "scanned": 1},
        "overall_status": "HEALTHY",
        "summary": "Healthy",
    }
    json_text = format_json(report)
    text_text = format_text(report)

    assert json.loads(json_text)["hostname"] == "test-host"
    assert "Overall status: HEALTHY" in text_text

    output = ReportGenerator.write(report, tmp_path / "report.txt", "txt")
    assert output.exists()


def test_warning_findings_do_not_escalate_report_to_critical(tmp_path):
    generator = ReportGenerator([], tmp_path)
    auth = {
        "successful_logins": 0,
        "failed_attempts": 5,
        "suspicious_ips": [{"source_ip": "192.0.2.1", "severity": "WARNING"}],
        "missing_logs": [],
    }
    with (
        patch("reporting.report_generator.analyze_auth_logs", return_value=auth),
        patch(
            "reporting.report_generator.ServiceAnalyzer.get_failed_services",
            return_value={"failed_services": [], "error": None},
        ),
        patch("reporting.report_generator.MemoryMonitor.read", return_value={"utilization_percent": 20}),
        patch("reporting.report_generator.CPUMonitor.read_current", return_value=10.0),
        patch("reporting.report_generator.ProcessMonitor.top_processes", return_value=[]),
        patch(
            "reporting.report_generator.PermissionAuditor.audit",
            return_value={"findings": [], "errors": [], "scanned": 0},
        ),
    ):
        report = generator.generate()

    assert report["overall_status"] == "WARNING"
