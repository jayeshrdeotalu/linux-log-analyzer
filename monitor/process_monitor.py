"""Process inspection using the Linux /proc filesystem."""

from pathlib import Path


class ProcessMonitor:
    def __init__(self, proc_path: Path = Path("/proc")) -> None:
        self.proc_path = proc_path

    def _read_status(self, pid: int) -> dict:
        status = self.proc_path / str(pid) / "status"
        values = {}
        try:
            for line in status.read_text(encoding="utf-8").splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    values[key] = value.strip()
        except (FileNotFoundError, PermissionError, OSError, ProcessLookupError):
            return {}
        return values

    def top_processes(self, limit: int = 10) -> list[dict]:
        processes = []
        try:
            pid_entries = (entry for entry in self.proc_path.iterdir() if entry.name.isdigit())
        except (PermissionError, OSError):
            return processes

        for entry in pid_entries:
            pid = int(entry.name)
            values = self._read_status(pid)
            if not values:
                continue
            try:
                memory_kb = int(values.get("VmRSS", "0 kB").split()[0])
            except (ValueError, IndexError):
                memory_kb = 0
            try:
                parent_pid = int(values.get("PPid", "0"))
            except ValueError:
                parent_pid = 0
            processes.append({
                "pid": pid,
                "name": values.get("Name", "unknown"),
                "memory_kb": memory_kb,
                "memory_mb": round(memory_kb / 1024.0, 2),
                "state": values.get("State", "unknown"),
                "parent_pid": parent_pid,
            })
        processes.sort(key=lambda item: item["memory_kb"], reverse=True)
        return processes[:limit]
