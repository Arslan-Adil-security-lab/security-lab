#!/bin/bash
set -euo pipefail
umask 077

cd /opt/linux-security-audit

REPORT_DIR="/var/lib/linux-security-audit/reports"
BASELINE="$REPORT_DIR/baseline.txt"
TIMESTAMP=$(date -u '+%Y%m%d-%H%M%S')
REPORT=$(mktemp "$REPORT_DIR/audit-$TIMESTAMP-XXXXXX.txt")
ANALYSIS="${REPORT%.txt}-analysis.txt"

echo "=== Linux Security Audit ==="

bash security-status.sh > "$REPORT"

if ! grep -q '^AUDIT_TIME=' "$REPORT" ||
   ! grep -q '^SSH_CONFIG_STATUS=OK$' "$REPORT" ||
   ! grep -q '^FIREWALL_STATUS=PASS$' "$REPORT" ||
   ! grep -q '^Netid ' "$REPORT" ||
   ! grep -q '^Default:' "$REPORT"; then
    echo "[ERROR] Security data collection failed or is incomplete"
    echo "Report: $REPORT"
    exit 1
fi

python3 analyzer.py "$REPORT" > "$ANALYSIS"

if grep -q '^\[ERROR\]' "$ANALYSIS"; then
    echo "[ERROR] Security analysis contains errors"
    grep '^\[ERROR\]' "$ANALYSIS"
    exit 1
fi

echo "=== Security Audit Summary ==="
grep -E '^\[(PASS|WARNING|REVIEW)\]' "$ANALYSIS" || true

echo "=== Firewall Change Detection ==="

if [ -f "$BASELINE" ]; then
    python3 compare.py "$BASELINE" "$REPORT"
else
    echo "[WARNING] Baseline not configured"
fi

echo "=== Audit Completed ==="
echo "Report: $REPORT"
echo "Analysis: $ANALYSIS"
