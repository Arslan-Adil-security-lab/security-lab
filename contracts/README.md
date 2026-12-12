# Project Contract Rules

1. Only add new fields. Never remove or rename existing fields. Breaking changes require a schema_version increase and continued support for older versions.
2. Configuration keys may only be added, and every new key must have a safe default.
3. JSONL files remain the permanent interface, even after database integration.
4. Existing tests must not be removed. CI must run all tests on every pull request.
5. Extend install.sh instead of rewriting it. Installation must be idempotent and preserve existing data.
6. Preserve raw data without modification. Never delete or rotate raw files before verified cloud upload.
7. Use a single configurable rclone remote. Always use rclone copy, never rclone sync.
8. Open, append and close output files on each run. Readers must deduplicate records and skip and report malformed lines without crashing.
9. Services fail only when data collection fails. Security findings are data, not execution failures.
