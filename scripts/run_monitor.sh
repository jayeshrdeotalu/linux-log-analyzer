#!/usr/bin/env bash

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPORTS_DIR="${REPORTS_DIR:-$PROJECT_DIR/reports}"
LOG_FILE="${MONITOR_LOG:-$PROJECT_DIR/monitor.log}"
TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"
REPORT_JSON="$REPORTS_DIR/system_report_$TIMESTAMP.json"

mkdir -p "$REPORTS_DIR"

if [[ -f "$PROJECT_DIR/.venv/bin/activate" ]]; then
    # shellcheck disable=SC1091
    source "$PROJECT_DIR/.venv/bin/activate"
fi

cd "$PROJECT_DIR" || exit 1

python3 main.py --threshold "${FAILED_THRESHOLD:-5}" \
    --window "${WINDOW_MINUTES:-10}" \
    report --format json --output "$REPORT_JSON" \
    --path "${AUDIT_PATH:-$PROJECT_DIR}" \
    >>"$LOG_FILE" 2>&1
STATUS=$?

if [[ $STATUS -ne 0 ]]; then
    printf '[%s] Monitoring failed with status %d\n' "$(date --iso-8601=seconds)" "$STATUS" \
        >>"$LOG_FILE"
fi

exit "$STATUS"
