"""systemd failed-service analysis."""

from __future__ import annotations

import subprocess
from datetime import datetime


class ServiceAnalyzer:
    """Read failed unit state using systemctl and journalctl."""

    def get_failed_services(self) -> dict:
        try:
            result = subprocess.run(
                ["systemctl", "--failed", "--no-legend", "--no-pager", "--plain"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return {"failed_services": [], "error": "systemctl is unavailable"}

        services = []
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            unit = parts[0]
            load = parts[1]
            active = parts[2] if len(parts) > 2 else "unknown"
            sub = parts[3] if len(parts) > 3 else "failed"
            services.append({
                "service": unit,
                "load": load,
                "status": active,
                "sub_status": sub,
                "timestamp": datetime.now().isoformat(),
                "error": self._unit_error(unit),
                "severity": "CRITICAL",
            })
        if result.returncode != 0 and not services:
            return {
                "failed_services": [],
                "error": result.stderr.strip() or "Unable to query systemd",
            }
        return {"failed_services": services, "error": None}

    @staticmethod
    def _unit_error(unit: str) -> str:
        try:
            result = subprocess.run(
                ["journalctl", "-u", unit, "-n", "5", "--no-pager", "-q"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if result.returncode == 0:
                lines = [line for line in result.stdout.splitlines() if line.strip()]
                return "\n".join(lines[-5:])
            return result.stderr.strip()
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return "journalctl is unavailable"
