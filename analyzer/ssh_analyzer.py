"""Authentication log and SSH login analysis."""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable


SSH_FAILED_PASSWORD = re.compile(
    r"(?P<timestamp>\w{3}\s+\d+\s+\d\d:\d\d:\d\d).*sshd(?:\[\d+\])?: "
    r"(?P<detail>Failed password|Invalid user|Accepted password|Accepted publickey).*"
)
SOURCE_IP = re.compile(r"\b(?:from\s+)(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+)\b")
USERNAME = re.compile(
    r"(?:Failed password for (?:invalid user )?|Invalid user |Accepted (?:password|publickey) for )"
    r"(?P<user>[^\s]+)"
)


class SSHAnalyzer:
    """Analyze authentication logs for SSH login activity."""

    def __init__(self, threshold: int = 5, window_minutes: int = 10) -> None:
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)

    def parse_line(self, line: str) -> dict | None:
        match = SSH_FAILED_PASSWORD.search(line)
        if not match:
            return None
        detail = match.group("detail")
        ip_match = SOURCE_IP.search(line)
        user_match = USERNAME.search(line)
        if "Invalid user" in detail or "Failed password" in detail:
            event_type = "failed"
        elif "Accepted" in detail:
            event_type = "success"
        else:
            return None
        timestamp = self._parse_timestamp(match.group("timestamp"))
        return {
            "timestamp": timestamp.isoformat(),
            "source_ip": ip_match.group("ip") if ip_match else "unknown",
            "username": user_match.group("user") if user_match else "unknown",
            "event_type": event_type,
            "failure_reason": detail if event_type == "failed" else None,
        }

    @staticmethod
    def _parse_timestamp(raw: str) -> datetime:
        try:
            parsed = datetime.strptime(f"{datetime.now().year} {raw}", "%Y %b %d %H:%M:%S")
            return parsed
        except ValueError:
            return datetime.now()

    def analyze(self, log_paths: Iterable[Path]) -> dict:
        events: list[dict] = []
        missing: list[str] = []
        for path in log_paths:
            if not path.exists():
                missing.append(str(path))
                continue
            try:
                with path.open("r", encoding="utf-8", errors="replace") as handle:
                    for line in handle:
                        event = self.parse_line(line)
                        if event:
                            events.append(event)
            except PermissionError:
                missing.append(f"{path} (permission denied)")

        failed_by_ip: dict[str, list[dict]] = {}
        suspicious: list[dict] = []
        for event in events:
            if event["event_type"] != "failed":
                continue
            ip = event["source_ip"]
            failed_by_ip.setdefault(ip, []).append(event)
        for ip, attempts in failed_by_ip.items():
            if ip == "unknown":
                continue
            dated_attempts = []
            for event in attempts:
                try:
                    timestamp = datetime.fromisoformat(event["timestamp"])
                except (TypeError, ValueError):
                    continue
                dated_attempts.append((timestamp, event))
            dated_attempts.sort(key=lambda item: item[0])
            max_in_window = 0
            left = 0
            for right, (timestamp, _) in enumerate(dated_attempts):
                while left <= right and timestamp - dated_attempts[left][0] > self.window:
                    left += 1
                max_in_window = max(max_in_window, right - left + 1)
            if max_in_window < self.threshold:
                continue
            suspicious.append({
                "source_ip": ip,
                "failed_attempts": max_in_window,
                "threshold": self.threshold,
                "window_minutes": int(self.window.total_seconds() // 60),
                "severity": "CRITICAL" if len(attempts) >= self.threshold * 2 else "WARNING",
            })

        return {
            "events": events,
            "successful_logins": sum(e["event_type"] == "success" for e in events),
            "failed_attempts": sum(e["event_type"] == "failed" for e in events),
            "suspicious_ips": suspicious,
            "missing_logs": missing,
        }
