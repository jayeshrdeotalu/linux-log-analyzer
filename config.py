"""Application configuration."""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
AUTH_LOG_PATHS = (Path("/var/log/auth.log"),)
REPORTS_DIR = PROJECT_ROOT / "reports"
DEFAULT_AUDIT_PATH = PROJECT_ROOT
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_MINUTES = 10
MEMORY_WARNING_PERCENT = 80.0
CPU_WARNING_PERCENT = 85.0
REPORT_LOG = PROJECT_ROOT / "monitor.log"
