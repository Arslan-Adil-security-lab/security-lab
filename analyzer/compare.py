import argparse
import json
import sys


def get_firewall_rules(path):
    report = {}
    rules = set()
    reading_ufw = False
    section_found = False

    with open(path, "r") as file:
        for line in file:
            line = line.strip()
            if line == "=== UFW_RULES_BEGIN ===":
                reading_ufw = True
                section_found = True
                continue
            if line == "=== UFW_RULES_END ===":
                reading_ufw = False
                continue
            if reading_ufw:
                if "ALLOW IN" in line or "DENY IN" in line:
                    rules.add(" ".join(line.split()))
            elif "=" in line:
                key, value = line.split("=", 1)
                report[key] = value

    if report.get("UFW_RULES_STATUS") == "ERROR":
        return report, None
    if not section_found or reading_ufw:
        raise ValueError("Invalid UFW report section")
    return report, rules


def compare_rules(report, baseline, current):
    findings = []
    for detail, rules in (("added", current - baseline), ("removed", baseline - current)):
        for rule in sorted(rules):
            findings.append({
                "schema_version": 1,
                "scan_id": report.get("SCAN_ID", ""),
                "host": report.get("HOSTNAME", ""),
                "scanned_at": report.get("AUDIT_TIME", ""),
                "check_id": "fw.change",
                "status": "CHANGE",
                "detail": detail,
                "subject": rule,
            })
    return findings


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("baseline")
    parser.add_argument("current")
    parser.add_argument("--jsonl")
    args = parser.parse_args()

    try:
        report, current = get_firewall_rules(args.current)
        print("=== Firewall Change Detection ===")
        if current is None:
            print("[WARNING] Firewall comparison skipped: UFW rules could not be collected")
            return 0
        _, baseline = get_firewall_rules(args.baseline)
        if baseline is None:
            raise ValueError("Baseline UFW rules could not be collected")
        if args.jsonl and not all(report.get(key) for key in ("SCAN_ID", "HOSTNAME", "AUDIT_TIME")):
            raise ValueError("Missing scan metadata")
        if args.jsonl and report.get("UFW_RULES_STATUS") != "OK":
            raise ValueError("Missing or invalid UFW_RULES_STATUS in current report")

        findings = compare_rules(report, baseline, current)
        if not findings:
            print("[INFO] No firewall rule changes detected")
        else:
            for record in findings:
                print(f'[CHANGE] {record["detail"].capitalize()}:', record["subject"])
        if args.jsonl:
            with open(args.jsonl, "a") as file:
                for record in findings:
                    file.write(json.dumps(record) + "\n")
    except (OSError, ValueError) as error:
        print(f"[ERROR] Could not compare reports: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
