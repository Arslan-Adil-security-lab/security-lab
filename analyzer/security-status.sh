#!/bin/bash
[ "$EUID" -eq 0 ] || { echo "run as root" >&2; exit 1; }

HOSTNAME=$(hostname)
AUDIT_TIME=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

SCAN_ID=$(cat /proc/sys/kernel/random/uuid)
echo "SCAN_ID=$SCAN_ID"
echo "HOSTNAME=$HOSTNAME"
echo "AUDIT_TIME=$AUDIT_TIME"

FIREWALL_OUTPUT=$(ufw status 2>&1)
FIREWALL_EXIT_CODE=$?

if [ "$FIREWALL_EXIT_CODE" -ne 0 ]; then
    FIREWALL_STATUS="ERROR"
elif echo "$FIREWALL_OUTPUT" | grep -q '^Status: active$'; then
    FIREWALL_STATUS="PASS"
elif echo "$FIREWALL_OUTPUT" | grep -q '^Status: inactive$'; then
    FIREWALL_STATUS="WARNING"
else
    FIREWALL_STATUS="ERROR"
fi

echo "FIREWALL_STATUS=$FIREWALL_STATUS"

SSH_CONFIG=$(sshd -T 2>/dev/null)
SSH_EXIT_CODE=$?

if [ "$SSH_EXIT_CODE" -ne 0 ]; then
    echo "SSH_CONFIG_STATUS=ERROR"
else
    echo "SSH_CONFIG_STATUS=OK"

    echo "$SSH_CONFIG" | grep -E '^(passwordauthentication|pubkeyauthentication|permitrootlogin) ' | while read -r KEY VALUE; do
        case "$KEY" in
            passwordauthentication)
                echo "SSH_PASSWORD_AUTH=$VALUE"
                ;;
            pubkeyauthentication)
                echo "SSH_PUBLIC_KEY_AUTH=$VALUE"
                ;;
            permitrootlogin)
                echo "SSH_ROOT_LOGIN=$VALUE"
                ;;
        esac
    done
fi

PORTS_OUTPUT=$(ss -tulnp 2>&1) && echo "PORTS_STATUS=OK" || echo "PORTS_STATUS=ERROR"

echo "=== LISTENING_PORTS_BEGIN ==="
echo "$PORTS_OUTPUT"
echo "=== LISTENING_PORTS_END ==="

UFW_OUTPUT=$(ufw status verbose 2>&1) && echo "UFW_RULES_STATUS=OK" || echo "UFW_RULES_STATUS=ERROR"

echo "=== UFW_RULES_BEGIN ==="
echo "$UFW_OUTPUT"
echo "=== UFW_RULES_END ==="
