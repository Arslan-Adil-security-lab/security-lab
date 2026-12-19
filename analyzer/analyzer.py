import argparse
import json
import os
import sys


def read_report(path):
    report = {}
    ports = []
    rules = []
    section = None
    with open(path, "r") as file:
        for line in file:
            line = line.strip()
            if line == "=== LISTENING_PORTS_BEGIN ===":
                section = "ports"
            elif line == "=== UFW_RULES_BEGIN ===":
                section = "rules"
            elif line in ("=== LISTENING_PORTS_END ===", "=== UFW_RULES_END ==="):
                section = None
            elif section == "ports":
                if line and not line.startswith("Netid"):
                    ports.append(line)
            elif section == "rules":
                if line:
                    rules.append(line)
            elif "=" in line:
                key, value = line.split("=", 1)
                report[key] = value
    return report, ports, rules


def finding(report, check_id, status, detail, subject=""):
    return {
        "schema_version": 1,
        "scan_id": report.get("SCAN_ID", ""),
        "host": report.get("HOSTNAME", ""),
        "scanned_at": report.get("AUDIT_TIME", ""),
        "check_id": check_id,
        "status": status,
        "detail": detail,
        "subject": subject,
    }


def check_firewall(report):
    status = report.get("FIREWALL_STATUS", "ERROR")
    messages = {
        "PASS": "Firewall is active",
        "WARNING": "Firewall is inactive",
        "ERROR": "Firewall status could not be verified",
    }
    if status not in messages:
        status = "ERROR"
    return [finding(report, "fw.status", status, messages[status])]


def check_ssh(report):
    if report.get("SSH_CONFIG_STATUS") != "OK":
        return [finding(report, "collect.integrity", "ERROR", "SSH configuration could not be verified", "sshd")]
    checks = [
        ("ssh.password_auth", "SSH_PASSWORD_AUTH", {
            "no": ("PASS", "SSH password authentication is disabled"),
            "yes": ("WARNING", "SSH password authentication is enabled"),
        }, "SSH password authentication status is unknown"),
        ("ssh.pubkey_auth", "SSH_PUBLIC_KEY_AUTH", {
            "yes": ("PASS", "SSH public key authentication is enabled"),
            "no": ("WARNING", "SSH public key authentication is disabled"),
        }, "SSH public key authentication status is unknown"),
        ("ssh.root_login", "SSH_ROOT_LOGIN", {
            "no": ("PASS", "SSH root login is disabled"),
            "prohibit-password": ("REVIEW", "Root login is restricted to non-password authentication"),
            "yes": ("WARNING", "SSH root login is allowed"),
        }, "SSH root login policy requires inspection"),
    ]
    results = []
    for check_id, key, values, error in checks:
        status, detail = values.get(report.get(key), ("ERROR", error))
        results.append(finding(report, check_id, status, detail))
    return results


def check_ports(report, ports):
    if report.get("PORTS_STATUS") != "OK":
        return [finding(report, "collect.integrity", "ERROR", "Listening ports could not be collected", "ss")]
    results = []
    for port in ports:
        fields = port.split()
        if len(fields) < 5:
            results.append(finding(report, "collect.integrity", "ERROR", f"Invalid port record: {port}", port))
            continue
        protocol, address = fields[0], fields[4]
        if address.startswith("0.0.0.0:"):
            status, detail = "REVIEW", "Listening on all IPv4 interfaces:"
        elif address.startswith("[::]:"):
            status, detail = "REVIEW", "Listening on all IPv6 interfaces:"
        elif address.startswith("127."):
            status, detail = "INFO", "IPv4 loopback listener:"
        elif address.startswith("[::1]:"):
            status, detail = "INFO", "IPv6 loopback listener:"
        else:
            status, detail = "INFO", "Specific interface listener:"
        results.append(finding(report, "port.listener", status, f"{detail} {address}", f"{protocol} {address}"))
    return results


def check_ssh_exposure(report, ports, ssh_port):
    if report.get("PORTS_STATUS") != "OK":
        return []
    results = []
    for port in ports:
        fields = port.split()
        if len(fields) < 5 or fields[0] != "tcp":
            continue
        address = fields[4]
        if not address.endswith(f":{ssh_port}"):
            continue
        if address.startswith(("0.0.0.0:", "[::]:")):
            status, detail = "REVIEW", f"SSH listens on all interfaces: {address}"
        else:
            status, detail = "INFO", f"SSH listener: {address}"
        results.append(finding(report, "ssh.exposure", status, detail, address))
    if not results:
        results.append(finding(report, "ssh.exposure", "WARNING", f"No TCP port {ssh_port} listener detected"))
    return results


def ssh_rule_details(rules, ssh_port):
    return [rule.split() for rule in rules if len(rule.split()) == 6
            and rule.split()[:2] == [f"{ssh_port}/tcp", "on"]]


def check_rule_format(report, details):
    if details:
        return []
    return [finding(report, "fw.ssh_rule_format", "REVIEW", "No SSH rule matching the expected format")]


def check_ssh_firewall(report, rules, ssh_port, allowed_sources):
    targets = {str(ssh_port), f"{ssh_port}/tcp"}
    if ssh_port == 22:
        targets.add("OpenSSH")
    sources = []
    for rule in rules:
        fields = rule.split()
        if not fields or fields[0] not in targets or "ALLOW" not in fields or "IN" not in fields:
            continue
        index = fields.index("IN") + 1
        sources.append(fields[index] if index < len(fields) else "")
    default_deny = any("Default:" in rule and "deny (incoming)" in rule for rule in rules)
    if report.get("FIREWALL_STATUS") != "PASS":
        status, detail = "ERROR", "Active firewall not verified"
    elif any(source in ("Anywhere", "0.0.0.0/0", "::/0") for source in sources):
        status, detail = "WARNING", "Broad SSH access rule detected"
    elif any(source not in allowed_sources for source in sources):
        status, detail = "REVIEW", "Additional SSH allow rule requires inspection"
    elif not default_deny:
        status, detail = "REVIEW", "Default incoming deny policy not verified"
    elif not sources:
        status, detail = "REVIEW", "No explicit SSH allow rule detected"
    else:
        status, detail = "PASS", "Expected restricted SSH rule detected"
    return [finding(report, "fw.ssh_rule", status, detail)]


def analyze(report, ports, rules, ssh_port, allowed_sources):
    findings = []
    seen = set()

    def emit(records):
        for record in records:
            key = (record["scan_id"], record["check_id"], record["subject"])
            if key not in seen:
                seen.add(key)
                findings.append(record)
                print(f'[{record["status"]}] {record["detail"]}')

    print("=== Security Report ===")
    print(report)
    print("Firewall status:", report.get("FIREWALL_STATUS", "UNKNOWN"))
    print("=== Firewall Security Check ===")
    emit(check_firewall(report))
    print("=== SSH Security Checks ===")
    emit(check_ssh(report))
    print("=== Listening Ports Analysis ===")
    emit(check_ports(report, ports))
    print("=== SSH Port Exposure Check ===")
    emit(check_ssh_exposure(report, ports, ssh_port))
    print("=== Firewall Rules Analysis ===")
    if report.get("UFW_RULES_STATUS") != "OK" or not rules:
        emit([finding(report, "collect.integrity", "ERROR", "No UFW rules data found in report", "ufw")])
    else:
        for rule in rules:
            print(rule)
        print("=== SSH Firewall Rule Details ===")
        details = ssh_rule_details(rules, ssh_port)
        for fields in details:
            print("Port:", fields[0])
            print("Interface:", fields[2])
            print("Action:", fields[3] + " " + fields[4])
            print("Source IP:", fields[5])
        emit(check_rule_format(report, details))
        print("=== SSH Firewall Security Assessment ===")
        assessment = check_ssh_firewall(report, rules, ssh_port, allowed_sources)
        emit(assessment)
        if assessment[0]["status"] == "PASS":
            print("[INFO] Source IP:", ",".join(sorted(allowed_sources)))
            print("[INFO] Default incoming policy: deny")
    return findings


def main():
    parser = argparse.ArgumentParser()
    report_dir = os.environ.get("LSA_REPORT_DIR", "/var/lib/linux-security-audit/reports")
    parser.add_argument("report", nargs="?", default=os.path.join(report_dir, "security-status.txt"))
    parser.add_argument("--jsonl")
    args = parser.parse_args()
    try:
        ssh_port = int(os.environ.get("LSA_SSH_PORT", "22"))
        if not 1 <= ssh_port <= 65535:
            raise ValueError("Invalid LSA_SSH_PORT")
        allowed_sources = {source.strip() for source in os.environ.get("LSA_ALLOWED_SSH_SOURCES", "").split(",") if source.strip()}
        report, ports, rules = read_report(args.report)
        if args.jsonl and not all(report.get(key) for key in ("SCAN_ID", "HOSTNAME", "AUDIT_TIME")):
            raise ValueError("Missing scan metadata")
        findings = analyze(report, ports, rules, ssh_port, allowed_sources)
        if args.jsonl:
            with open(args.jsonl, "a") as file:
                for record in findings:
                    file.write(json.dumps(record) + "\n")
    except (OSError, ValueError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
