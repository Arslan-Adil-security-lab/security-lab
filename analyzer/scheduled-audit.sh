#!/bin/bash

set -euo pipefail
umask 077

ENV_FILE="${LSA_ENV_FILE:-/etc/linux-security-audit/lsa.env}"

if [ -f "$ENV_FILE" ]; then
    set -a
    . "$ENV_FILE"
    set +a
fi

LSA_HOME="${LSA_HOME:-/opt/linux-security-audit}"
REPORT_DIR="${LSA_REPORT_DIR:-/var/lib/linux-security-audit/reports}"
LSA_FINDINGS_FILE="${LSA_FINDINGS_FILE:-/var/lib/linux-security-audit/findings.jsonl}"

cd "$LSA_HOME"

BASELINE="$REPORT_DIR/baseline.txt"
TIMESTAMP=$(date -u '+%Y%m%d-%H%M%S')
REPORT=$(mktemp "$REPORT_DIR/audit-$TIMESTAMP-XXXXXX.txt")
ANALYSIS="${REPORT%.txt}-analysis.txt"

echo "=== Linux Security Audit ==="

if ! bash security-status.sh > "$REPORT"; then
    echo "[ERROR] Security data collection failed"
    echo "Report: $REPORT"
    exit 1
fi

if ! grep -q '^SCAN_ID=' "$REPORT" ||
   ! grep -q '^AUDIT_TIME=' "$REPORT" ||
   ! grep -q '^FIREWALL_STATUS=' "$REPORT"; then

    echo "[ERROR] Security data collection failed or is incomplete"
    echo "Report: $REPORT"
    exit 1
fi

python3 analyzer.py "$REPORT" \
    --jsonl "$LSA_FINDINGS_FILE" > "$ANALYSIS"

echo "=== Security Audit Summary ==="

grep -E '^\[(PASS|WARNING|REVIEW|ERROR)\]' "$ANALYSIS" || true

echo "=== Firewall Change Detection ==="

if [ -f "$BASELINE" ]; then
    python3 compare.py "$BASELINE" "$REPORT" \
        --jsonl "$LSA_FINDINGS_FILE"
else
    echo "[WARNING] Baseline not configured"
fi

echo "=== Audit Completed ==="
echo "Report: $REPORT"
echo "Analysis: $ANALYSIS"
