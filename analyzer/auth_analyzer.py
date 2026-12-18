"""General authentication log helpers."""

from pathlib import Path
from .ssh_analyzer import SSHAnalyzer


def analyze_auth_logs(
    log_paths: list[Path],
    threshold: int = 5,
    window_minutes: int = 10,
) -> dict:
    """Return a combined authentication summary."""
    return SSHAnalyzer(threshold, window_minutes).analyze(log_paths)
