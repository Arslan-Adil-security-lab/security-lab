HOSTNAME=$(hostname)
AUDIT_TIME=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

echo "HOSTNAME=$HOSTNAME"
echo "AUDIT_TIME=$AUDIT_TIME"

FIREWALL_OUTPUT=$(sudo ufw status 2>&1)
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

SSH_CONFIG=$(sudo sshd -T 2>/dev/null)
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

echo "=== LISTENING_PORTS_BEGIN ==="
sudo ss -tulnp
echo "=== LISTENING_PORTS_END ==="

echo "=== UFW_RULES_BEGIN ==="
sudo ufw status verbose
echo "=== UFW_RULES_END ==="
