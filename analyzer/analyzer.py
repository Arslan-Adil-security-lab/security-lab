import sys

report_path = sys.argv[1] if len(sys.argv) > 1 else "reports/security-status.txt"

report = {}
listening_ports = []
ufw_rules = []

reading_ports = False
reading_ufw = False

# Read the security report
try:
    with open(report_path, "r") as file:
        for line in file:
            line = line.strip()

            # Listening Ports section
            if line == "=== LISTENING_PORTS_BEGIN ===":
                reading_ports = True
                continue

            if line == "=== LISTENING_PORTS_END ===":
                reading_ports = False
                continue

            if reading_ports:
                if line and not line.startswith("Netid"):
                    listening_ports.append(line)
                continue

            # UFW Rules section
            if line == "=== UFW_RULES_BEGIN ===":
                reading_ufw = True
                continue

            if line == "=== UFW_RULES_END ===":
                reading_ufw = False
                continue

            if reading_ufw:
                if line:
                    ufw_rules.append(line)
                continue

            # Key-Value data
            if "=" in line:
                key, value = line.split("=", 1)
                report[key] = value

except FileNotFoundError:
    print(f"[ERROR] Report file not found: {report_path}")
    sys.exit(1)

except PermissionError:
    print(f"[ERROR] Permission denied: {report_path}")
    sys.exit(1)


# Display collected data
print("=== Security Report ===")
print(report)
print("Firewall status:", report.get("FIREWALL_STATUS", "UNKNOWN"))


# Firewall Security Check
print("=== Firewall Security Check ===")

status = report.get("FIREWALL_STATUS", "ERROR")

if status == "PASS":
    print("[PASS] Firewall is active")
elif status == "WARNING":
    print("[WARNING] Firewall is inactive")
else:
    print("[ERROR] Firewall status could not be verified")


# SSH Security Checks
print("=== SSH Security Checks ===")

if report.get("SSH_CONFIG_STATUS") != "OK":
    print("[ERROR] SSH configuration could not be verified")
else:
    password_auth = report.get("SSH_PASSWORD_AUTH")
    public_key_auth = report.get("SSH_PUBLIC_KEY_AUTH")
    root_login = report.get("SSH_ROOT_LOGIN")

    if password_auth == "no":
        print("[PASS] SSH password authentication is disabled")
    elif password_auth == "yes":
        print("[WARNING] SSH password authentication is enabled")
    else:
        print("[ERROR] SSH password authentication status is unknown")

    if public_key_auth == "yes":
        print("[PASS] SSH public key authentication is enabled")
    elif public_key_auth == "no":
        print("[WARNING] SSH public key authentication is disabled")
    else:
        print("[ERROR] SSH public key authentication status is unknown")

    if root_login == "no":
        print("[PASS] SSH root login is disabled")
    elif root_login == "prohibit-password":
        print("[REVIEW] Root login is restricted to non-password authentication")
    elif root_login == "yes":
        print("[WARNING] SSH root login is allowed")
    else:
        print("[ERROR] SSH root login policy requires inspection")


# Listening Ports Analysis
print("=== Listening Ports Analysis ===")

for port in listening_ports:
    fields = port.split()

    if len(fields) < 5:
        print("[ERROR] Invalid port record:", port)
        continue

    local_address = fields[4]

    if local_address.startswith("0.0.0.0:"):
        print("[REVIEW] Listening on all IPv4 interfaces:", local_address)

    elif local_address.startswith("[::]:"):
        print("[REVIEW] Listening on all IPv6 interfaces:", local_address)

    elif local_address.startswith("127."):
        print("[INFO] IPv4 loopback listener:", local_address)

    elif local_address.startswith("[::1]:"):
        print("[INFO] IPv6 loopback listener:", local_address)

    else:
        print("[INFO] Specific interface listener:", local_address)


# SSH Port Exposure Check
print("=== SSH Port Exposure Check ===")

ssh_listeners = []

for port in listening_ports:
    fields = port.split()

    if len(fields) < 5:
        continue

    protocol = fields[0]
    local_address = fields[4]

    if protocol == "tcp" and local_address.endswith(":22"):
        ssh_listeners.append(local_address)

if not ssh_listeners:
    print("[WARNING] No TCP port 22 listener detected")
else:
    for address in ssh_listeners:
        if address.startswith("0.0.0.0:") or address.startswith("[::]:"):
            print(f"[REVIEW] SSH listens on all interfaces: {address}")
        else:
            print(f"[INFO] SSH listener: {address}")


# Firewall Rules Analysis
print("=== Firewall Rules Analysis ===")

if not ufw_rules:
    print("[ERROR] No UFW rules data found in report")
else:
    for rule in ufw_rules:
        print(rule)

print("=== SSH Firewall Rule Details ===")

ssh_rules = []

for rule in ufw_rules:
    fields = rule.split()

    if len(fields) == 6 and fields[0] == "22/tcp":
        if fields[1] == "on":
            port = fields[0]
            interface = fields[2]
            action = fields[3] + " " + fields[4]
            source_ip = fields[5]

            ssh_rules.append(rule)

            print("Port:", port)
            print("Interface:", interface)
            print("Action:", action)
            print("Source IP:", source_ip)

if not ssh_rules:
    print("[REVIEW] No SSH rule matching the expected format")

print("=== SSH Firewall Security Assessment ===")

ssh_allow_rules = []
broad_access = False
unknown_rules = False

for rule in ufw_rules:
    fields = rule.split()

    if not fields:
        continue

    if fields[0] not in ("22/tcp", "22", "22/tcp (v6)", "OpenSSH", "OpenSSH (v6)"):
        continue

    if "ALLOW" not in fields or "IN" not in fields:
        continue

    ssh_allow_rules.append(rule)

    if "Anywhere" in rule or "0.0.0.0/0" in rule or "::/0" in rule:
        broad_access = True

    elif "10.0.2.2" not in fields:
        unknown_rules = True

default_deny = any(
    "Default:" in rule and "deny (incoming)" in rule
    for rule in ufw_rules
)

if report.get("FIREWALL_STATUS") != "PASS":
    print("[ERROR] Active firewall not verified")

elif broad_access:
    print("[WARNING] Broad SSH access rule detected")

elif unknown_rules:
    print("[REVIEW] Additional SSH allow rule requires inspection")

elif not default_deny:
    print("[REVIEW] Default incoming deny policy not verified")

elif not ssh_allow_rules:
    print("[REVIEW] No explicit SSH allow rule detected")

else:
    print("[PASS] Expected restricted SSH rule detected")
    print("[INFO] Source IP: 10.0.2.2")
    print("[INFO] Default incoming policy: deny")
