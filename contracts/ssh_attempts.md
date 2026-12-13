# SSH Attempts Contract

Output file: `ssh_attempts.jsonl`
Producer: Collector
Format: JSON Lines
Schema version: 1

## Fields

| Field | Type | Description |
|---|---|---|
| schema_version | int | Schema version, currently 1 |
| host | string | Hostname from the log line |
| event_time | string | Event timestamp in UTC ISO 8601 format ending in Z |
| result | string | Failed or Accepted |
| method | string | Authentication method as recorded in the log |
| username | string | Username used in the attempt |
| invalid_user | bool | Whether the log contains "invalid user" |
| ip | string | Source IPv4 or IPv6 address |
| port | int | Source port |
| line_hash | string | SHA-256 hexadecimal hash of the raw UTF-8 string |
| occurrence | int | Occurrence number of an identical line within the file, starting at 1 |
| repeat_count | int | Number of attempts represented by the record, normally 1 |
| raw | string | Original log line without the trailing newline, decoded using lossy UTF-8 |

## Rules

- Unique key: (line_hash, occurrence).
- Authentication methods are not restricted to a fixed list.
- Hashes are calculated from the UTF-8 bytes of raw.
- Identical lines within the same file have separate occurrence numbers.
- For aggregated rsyslog messages, repeat_count equals the reported repetition count.
- For aggregated messages, event_time is the timestamp of the aggregated log line.
- Total attempts are calculated by summing repeat_count, not counting rows.
- Records are appended without overwriting existing data.
- Deduplication is performed during database ingestion in Part 2.
- Existing fields must not be removed or renamed.

- collector/samples/auth_sample.txt is frozen. New test cases must be added to separate fixture files. Changes require a contract PR.
