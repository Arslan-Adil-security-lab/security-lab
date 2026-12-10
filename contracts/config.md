# Configuration Contract

Configuration file: `/etc/linux-security-audit/lsa.env`
Format: KEY=VALUE

## Configuration Keys

| Key | Default | Consumer | Part |
|---|---|---|---|
| LSA_ENV_FILE | /etc/linux-security-audit/lsa.env | Scheduled audit, Collector | 1 |
| LSA_HOME | /opt/linux-security-audit | Scheduled audit | 1 |
| LSA_REPORT_DIR | /var/lib/linux-security-audit/reports | Analyzer | 1 |
| LSA_FINDINGS_FILE | /var/lib/linux-security-audit/findings.jsonl | Analyzer, Collector | 1 |
| LSA_AUTH_LOG | /var/log/auth.log | Collector | 1 |
| LSA_ATTEMPTS_FILE | /var/lib/linux-security-audit/ssh_attempts.jsonl | Collector | 1 |
| LSA_UNPARSED_FILE | /var/lib/linux-security-audit/ssh_unparsed.jsonl | Collector | 1 |
| LSA_ALLOWED_SSH_SOURCES | Empty | Analyzer | 1 |
| LSA_SSH_PORT | 22 | Analyzer | 1 |
| LSA_DB_FILE | /var/lib/linux-security-audit/security.duckdb | Collector | 2 |
| LSA_EXPORT_DIR | /var/lib/linux-security-audit/outbox | Collector | 3 |
| LSA_RCLONE_REMOTE | Empty | Export | 3 |

## Rules

- Priority: command-line arguments, lsa.env, environment variables, built-in defaults.
- Configuration keys may only be added.
- New keys must have safe defaults.
- LSA_ENV_FILE is supplied through the environment and must not be defined inside lsa.env.
- Lab-specific values belong in deploy/lsa.env.example, not in source code.
- LSA_ALLOWED_SSH_SOURCES accepts comma-separated values.
- If LSA_ALLOWED_SSH_SOURCES is empty, SSH allow rules receive REVIEW instead of PASS.
- If LSA_RCLONE_REMOTE is empty, keep exported files in the outbox, skip uploading and emit a WARNING.
- install.sh must not overwrite an existing lsa.env file.
- Never commit the actual lsa.env file.
- Configuration contract changes require approval from both contributors.
o

