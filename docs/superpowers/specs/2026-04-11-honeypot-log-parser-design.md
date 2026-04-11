# Honeypot Log Parser — Design Spec

**Sub-project**: Honeypot Log Parser (structured events from container logs)
**Date**: 2026-04-11
**Status**: Approved

## Overview

A pluggable log parser system that transforms raw honeypot container logs into structured events. Background task polls container logs, parses them via service-type-specific parsers, stores structured entries, and auto-generates EventORM records that flow through the existing enrichment pipeline. Covers all 8 honeypot service types with dedicated parsers for Cowrie, Dionaea, and SNARE, plus a regex-based generic fallback.

Key capabilities:
- Pluggable parser interface with per-service-type implementations
- Background polling of container logs (60s interval, tracks offset per honeypot)
- Structured log storage in HoneypotLogEntryORM (isolated from raw logs)
- Automatic event bridge: parsed log entries generate EventORM records that feed the enrichment pipeline
- API for querying parsed logs with filtering and summary stats

## Parser Interface

### LogParser Protocol

```python
class LogParser(Protocol):
    def can_parse(self, service_type: str) -> bool: ...
    def parse(self, raw_log: str) -> list[ParsedLogEntry]: ...
```

### ParsedLogEntry Dataclass

| Field | Type | Description |
|-------|------|-------------|
| timestamp | datetime | When the event occurred |
| source_ip | str | Attacker IP address |
| event_type | str | Classified event type |
| service_type | str | Honeypot service type |
| session_id | str (nullable) | Session identifier if available |
| details | dict | Parser-specific fields |

### Concrete Parsers

**CowrieParser** (service_type: "ssh")
- Parses Cowrie JSON log lines
- Event types extracted:
  - `ssh_login_attempt` — details: {username, password, success}
  - `ssh_command` — details: {command, output}
  - `file_download` — details: {url, sha256, filename}
  - `session_open` / `session_close` — details: {session_id, duration}

**DionaeaParser** (service_type: "smb", "ftp")
- Parses Dionaea JSON log lines
- Event types extracted:
  - `smb_connection` / `ftp_connection` — details: {protocol, port}
  - `malware_upload` — details: {md5, sha256, file_size}
  - `exploit_attempt` — details: {protocol, vulnerability}

**SNAREParser** (service_type: "http", "https")
- Parses SNARE JSON log lines
- Event types extracted:
  - `http_request` — details: {method, path, user_agent, status_code}
  - `credential_submission` — details: {username, password, form_action}

**GenericParser** (service_type: "rdp", "smtp", "ics")
- Regex-based fallback for non-JSON log formats
- Extracts timestamps and source IPs from common log patterns
- Event type: `generic_interaction` — details: {raw_line}

### Parser Registry

`PARSER_REGISTRY: dict[str, LogParser]` mapping service_type to parser instance:
- "ssh" → CowrieParser
- "smb" → DionaeaParser
- "ftp" → DionaeaParser
- "http" → SNAREParser
- "https" → SNAREParser
- "rdp" → GenericParser
- "smtp" → GenericParser
- "ics" → GenericParser

## Data Models

### HoneypotLogEntryORM

| Field | Type | Description |
|-------|------|-------------|
| id | UUID (PK) | |
| honeypot_id | String | Parent honeypot |
| service_type | String | Honeypot service type |
| timestamp | DateTime | When event occurred in the log |
| source_ip | String | Attacker IP |
| event_type | String | Classified event type |
| session_id | String (nullable) | Session identifier |
| details | JSON String | Parser-specific fields |
| event_generated | Boolean | Whether EventORM was created from this |
| created_at | DateTime | When parsed |

### HoneypotORM Modification

Add column: `last_log_offset` (Integer, default 0) — tracks last line count collected to avoid re-parsing.

## Event Bridge

### Log-to-Event Mapping

| Log event_type | EventORM event_type | Severity |
|---|---|---|
| ssh_login_attempt (failed) | ssh_brute_force | medium |
| ssh_login_attempt (success) | ssh_login | high |
| ssh_command | honeypot_interaction | medium |
| file_download | malware_upload | high |
| smb_connection | honeypot_interaction | low |
| ftp_connection | honeypot_interaction | low |
| malware_upload | malware_upload | critical |
| exploit_attempt | smb_exploit | high |
| http_request | honeypot_interaction | low |
| credential_submission | credential_theft | high |
| generic_interaction | honeypot_interaction | low |
| session_open | honeypot_interaction | low |
| session_close | honeypot_interaction | low |

### Event Generation

For each new HoneypotLogEntryORM with `event_generated=False`:
1. Map event_type to EventORM event_type + severity using table above
2. Create EventORM with source=source_ip, payload={honeypot_id, session_id, ...details}
3. Set `event_generated=True`
4. The existing `_poll_events` background task picks up the new EventORM and runs it through the enrichment pipeline

## Background Task

**`_collect_honeypot_logs`** — added to main.py lifespan:
- Runs every `settings.log_collect_interval` seconds (default 60)
- For each honeypot with status="running":
  1. Fetch container logs via Docker SDK: `container.logs(tail=<new_lines_since_offset>)`
  2. Parse via PARSER_REGISTRY[honeypot.service_type]
  3. Store ParsedLogEntry → HoneypotLogEntryORM
  4. Generate EventORM for each entry (via event bridge mapping)
  5. Update honeypot.last_log_offset

## API Endpoints

Added to existing honeypots router (`/api/honeypots`):

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| GET | /honeypots/{id}/logs/parsed | viewer | List parsed entries (filters: event_type, source_ip, from_time, to_time, limit default 100) |
| GET | /honeypots/{id}/logs/parsed/stats | viewer | Summary: total entries, unique IPs, event type breakdown, time range |

## File Structure

```
backend/app/
  models/
    honeypot.py                # (modify) Add HoneypotLogEntryORM + last_log_offset column
  services/
    log_parsers/
      __init__.py              # PARSER_REGISTRY, LogParser protocol
      cowrie.py                # CowrieParser
      dionaea.py               # DionaeaParser
      snare.py                 # SNAREParser
      generic.py               # GenericParser
    log_collector.py           # Log collector + event bridge logic
  routers/
    honeypots.py               # (modify) Add parsed log endpoints
  core/
    config.py                  # (modify) Add log_collect_interval setting
backend/tests/
  test_log_parsers.py          # Parser unit tests with sample log data
  test_log_collector.py        # Collector + event bridge tests
  test_parsed_logs_api.py      # API endpoint tests
```

## Testing Strategy

- Unit tests for each parser with real sample log lines from each honeypot type
- Unit tests for event bridge mapping (log entry → correct EventORM event_type + severity)
- Integration test: collector polls mocked Docker logs → parsed entries + EventORM created
- Integration test: verify generated EventORM records are NOT already processed (processed=False)
- API tests: query parsed logs with filters, get stats
- Verify no real Docker calls in tests (mock container.logs)
