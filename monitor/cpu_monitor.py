"""CPU utilization monitoring using /proc/stat."""

from pathlib import Path


class CPUMonitor:
    def __init__(self, stat_path: Path = Path("/proc/stat")) -> None:
        self.stat_path = stat_path

    def _snapshot(self) -> tuple[int, int] | None:
        try:
            for line in self.stat_path.read_text(encoding="utf-8").splitlines():
                if line.startswith("cpu "):
                    values = [int(value) for value in line.split()[1:]]
                    idle = values[3] + (values[4] if len(values) > 4 else 0)
                    total = sum(values)
                    return idle, total
        except (FileNotFoundError, PermissionError, OSError, ValueError):
            return None
        return None

    def calculate(self, first: tuple[int, int], second: tuple[int, int]) -> float:
        idle_delta = second[0] - first[0]
        total_delta = second[1] - first[1]
        if total_delta <= 0:
            return 0.0
        return round((1.0 - idle_delta / total_delta) * 100.0, 2)

    def read_current(self) -> float | None:
        first = self._snapshot()
        if first is None:
            return None
        import time
        time.sleep(0.5)
        second = self._snapshot()
        if second is None:
            return None
        return self.calculate(first, second)
