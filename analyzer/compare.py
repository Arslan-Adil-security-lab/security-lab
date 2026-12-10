import sys

def get_firewall_rules(path):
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

            if reading_ufw and ("ALLOW IN" in line or "DENY IN" in line):
                rules.add(" ".join(line.split()))

    if not section_found or reading_ufw:
        raise ValueError("Invalid UFW report section")

    return rules


if len(sys.argv) != 3:
    print("Usage: python3 compare.py BASELINE CURRENT")
    sys.exit(1)

try:
    baseline = get_firewall_rules(sys.argv[1])
    current = get_firewall_rules(sys.argv[2])

except (FileNotFoundError, PermissionError, ValueError) as error:
    print(f"[ERROR] Could not compare reports: {error}")
    sys.exit(1)

added = current - baseline
removed = baseline - current

print("=== Firewall Change Detection ===")

if not added and not removed:
    print("[INFO] No firewall rule changes detected")
else:
    for rule in sorted(added):
        print("[CHANGE] Added:", rule)

    for rule in sorted(removed):
        print("[CHANGE] Removed:", rule)
