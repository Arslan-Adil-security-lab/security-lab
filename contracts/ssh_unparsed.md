# Unparsed SSH Logs Contract

Output file: `ssh_unparsed.jsonl`
Producer: Collector
Format: JSON Lines
Schema version: 1

## Fields

| Field | Type | Description |
|---|---|---|
| schema_version | int | Schema version, currently 1 |
| raw | string | Original log line without the trailing newline, decoded using lossy UTF-8 |
| line_hash | string | SHA-256 hexadecimal hash of the raw UTF-8 string |
| occurrence | int | Occurrence number of an identical line within the file, starting at 1 |

## Rules

- Unique key: (line_hash, occurrence).
- Store lines whose program field is sshd or sshd-session but which do not match the parser.
- Preserve raw data for future analysis and reprocessing.
- Hash calculation and occurrence rules are identical to the SSH attempts contract.
- Append records without overwriting existing data.
- Existing fields must not be removed or renamed.
