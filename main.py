#!/usr/bin/env python3
"""Command-line entry point for the Linux Log Analyzer."""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime
from pathlib import Path

import config
from analyzer.auth_analyzer import analyze_auth_logs
from analyzer.service_analyzer import ServiceAnalyzer
from monitor.cpu_monitor import CPUMonitor
from monitor.memory_monitor import MemoryMonitor
from monitor.process_monitor import ProcessMonitor
from reporting.formatters import format_json, format_text
from reporting.report_generator import ReportGenerator
from security.permission_auditor import PermissionAuditor


def setup_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.StreamHandler(), logging.FileHandler(config.REPORT_LOG)],
    )


def selected_auth_paths(demo: bool) -> list[Path]:
    if demo:
        return [Path(__file__).resolve().parent / "sample_logs" / "sample_auth.log"]
    return list(config.AUTH_LOG_PATHS)


def print_auth(auth: dict) -> None:
    print(f"Successful SSH logins: {auth['successful_logins']}")
    print(f"Failed SSH attempts: {auth['failed_attempts']}")
    if auth["missing_logs"]:
        print("Unavailable logs:")
        for path in auth["missing_logs"]:
            print(f"  - {path}")
    if auth["suspicious_ips"]:
        print("Suspicious IP addresses:")
        for item in auth["suspicious_ips"]:
            print(
                f"  [{item['severity']}] {item['source_ip']} - "
                f"{item['failed_attempts']} failures"
            )
    else:
        print("Suspicious IP addresses: none")


def print_services() -> None:
    result = ServiceAnalyzer().get_failed_services()
    if result["error"]:
        print(f"[WARNING] {result['error']}")
    if not result["failed_services"]:
        print("Failed systemd services: none")
        return
    for item in result["failed_services"]:
        print(f"[CRITICAL] {item['service']} ({item['sub_status']})")
        if item["error"]:
            print(item["error"])


def print_health(args: argparse.Namespace) -> None:
    memory = MemoryMonitor().read()
    cpu = CPUMonitor().read_current()
    if "error" in memory:
        print(f"[WARNING] Memory unavailable: {memory['error']}")
    else:
        print(
            f"Memory: {memory['used_kb']} KB used / {memory['total_kb']} KB "
            f"({memory['utilization_percent']}%)"
        )
        if memory["utilization_percent"] >= args.memory_threshold:
            print("[WARNING] Memory utilization exceeds threshold")
    print(f"CPU utilization: {cpu:.2f}% " if cpu is not None else "CPU utilization: unavailable")
    if cpu is not None and cpu >= args.cpu_threshold:
        print("[WARNING] CPU utilization exceeds threshold")


def print_processes() -> None:
    for process in ProcessMonitor().top_processes():
        print(
            f"PID {process['pid']} | {process['name']} | "
            f"{process['memory_mb']} MB | State {process['state']} | PPID {process['parent_pid']}"
        )


def print_audit(path: Path, expected_owner: str | None = None) -> None:
    result = PermissionAuditor(path, expected_owner).audit()
    print(f"Scanned: {result['scanned']} entries")
    if not result["findings"]:
        print("Permission findings: none")
    for item in result["findings"]:
        print(
            f"[{item['severity']}] {item['path']} | {item['owner']}:{item['group']} | "
            f"{item['permission_bits']} ({item['octal']}) | {item['issues']}"
        )
    for error in result["errors"]:
        print(f"[WARNING] {error}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Local Linux log analyzer and system health monitor"
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="use bundled sample authentication data",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=config.FAILED_LOGIN_THRESHOLD,
        help="failed SSH attempts required to flag an IP",
    )
    parser.add_argument(
        "--window",
        type=int,
        default=config.FAILED_LOGIN_WINDOW_MINUTES,
        help="analysis window in minutes",
    )
    parser.add_argument(
        "--memory-threshold",
        type=float,
        default=config.MEMORY_WARNING_PERCENT,
        help="memory warning percentage",
    )
    parser.add_argument(
        "--cpu-threshold",
        type=float,
        default=config.CPU_WARNING_PERCENT,
        help="CPU warning percentage",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("logs", help="analyze authentication and SSH logs")
    subparsers.add_parser("ssh", help="analyze SSH login events")
    subparsers.add_parser("services", help="show failed systemd services")
    subparsers.add_parser("health", help="show CPU and memory health")
    subparsers.add_parser("processes", help="show top memory-consuming processes")

    audit = subparsers.add_parser("audit", help="audit file permissions")
    audit.add_argument("--path", type=Path, default=config.DEFAULT_AUDIT_PATH)
    audit.add_argument("--owner", help="flag entries owned by anyone except this user")

    report = subparsers.add_parser("report", help="generate a complete report")
    report.add_argument("--format", choices=("txt", "json"), default="txt")
    report.add_argument("--output", type=Path)
    report.add_argument("--path", type=Path, default=Path.cwd())
    report.add_argument("--owner", help="flag entries owned by anyone except this user")

    subparsers.add_parser("all", help="run all independent checks")
    return parser


def main() -> int:
    setup_logging()
    args = build_parser().parse_args()
    auth_paths = selected_auth_paths(args.demo)

    try:
        if args.command in ("logs", "ssh"):
            auth = analyze_auth_logs(auth_paths, args.threshold, args.window)
            print_auth(auth)
        elif args.command == "services":
            print_services()
        elif args.command == "health":
            print_health(args)
        elif args.command == "processes":
            print_processes()
        elif args.command == "audit":
            print_audit(args.path.resolve(), args.owner)
        elif args.command == "report":
            generator = ReportGenerator(
                auth_paths,
                args.path,
                args.threshold,
                args.window,
                args.memory_threshold,
                args.cpu_threshold,
                args.owner,
            )
            report = generator.generate()
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            suffix = "json" if args.format == "json" else "txt"
            output = args.output or config.REPORTS_DIR / f"system_report_{timestamp}.{suffix}"
            ReportGenerator.write(report, output, args.format)
            print(output)
            print(format_json(report) if args.format == "json" else format_text(report))
        elif args.command == "all":
            print_auth(analyze_auth_logs(auth_paths, args.threshold, args.window))
            print_services()
            print_health(args)
            print_processes()
            print_audit(Path.cwd())
    except KeyboardInterrupt:
        logging.warning("Operation interrupted")
        return 130
    except Exception as exc:
        logging.exception("Unexpected monitoring error")
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
