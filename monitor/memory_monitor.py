"""Memory utilization monitoring using /proc/meminfo."""

from pathlib import Path


class MemoryMonitor:
    def __init__(self, meminfo_path: Path = Path("/proc/meminfo")) -> None:
        self.meminfo_path = meminfo_path

    def read(self) -> dict:
        values = {}
        try:
            for line in self.meminfo_path.read_text(encoding="utf-8").splitlines():
                key, _, rest = line.partition(":")
                if rest:
                    parts = rest.strip().split()
                    if parts:
                        values[key] = int(parts[0])
        except (FileNotFoundError, PermissionError, OSError) as exc:
            return {"error": str(exc)}

        total = values.get("MemTotal", 0)
        available = values.get("MemAvailable", values.get("MemFree", 0))
        used = max(total - available, 0)
        percent = (used / total * 100.0) if total else 0.0
        return {
            "total_kb": total,
            "available_kb": available,
            "used_kb": used,
            "utilization_percent": round(percent, 2),
        }
