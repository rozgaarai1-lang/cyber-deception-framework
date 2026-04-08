# Incident Enrichment & Alerting — Design Spec

**Sub-project**: 3 of 6
**Date**: 2026-04-08
**Status**: Approved

## Overview

A pipeline-architecture enrichment and alerting system that transforms raw honeypot events into actionable intelligence. Events flow through four stages: **Enrichment → Correlation → Alert Management → SIEM Dispatch**. Each stage is an independent service with pluggable providers/connectors, following the existing service-per-concern pattern.

Key capabilities:
- Persistent attacker profiling with MITRE ATT&CK + custom deception TTP mapping
- Multi-source threat intelligence enrichment with caching and circuit breakers
- Correlation engine detecting cross-honeypot and cross-segment attack patterns
- Alert deduplication, aggregation, incident grouping, and severity auto-escalation
- Analyst feedback loop (false positive marking improves future enrichment)
- Pluggable SIEM connector framework (Splunk HEC, Elastic, Syslog/CEF, generic webhook)

## Data Models

### AttackerProfileORM

Persistent attacker identity, upserted on every event from a given IP.

| Field | Type | Description |
|-------|------|-------------|
| id | UUID (PK) | |
| ip_address | String (unique) | Attacker source IP |
| first_seen | DateTime | First event timestamp |
| last_seen | DateTime | Most recent event timestamp |
| total_events | Integer | Cumulative event count |
| threat_score | Float | 0.0–1.0 composite score |
| geo_country | String (nullable) | GeoIP country code |
| geo_city | String (nullable) | GeoIP city |
| geo_asn | String (nullable) | Autonomous system number/name |
| ttps | JSON | List of MITRE ATT&CK IDs + custom technique IDs |
| known_threat_intel | JSON | Cached external feed results |
| is_known_malicious | Boolean | Flagged by threat intel providers |
| false_positive | Boolean | Analyst-marked benign |
| notes | Text (nullable) | Analyst annotations |

### AttackerSessionORM

A single engagement session between an attacker and a honeypot.

| Field | Type | Description |
|-------|------|-------------|
| id | UUID (PK) | |
| attacker_id | UUID (FK → AttackerProfile) | |
| honeypot_id | String (FK) | Honeypot that was engaged |
| event_ids | JSON | List of event IDs in this session |
| started_at | DateTime | Session start |
| ended_at | DateTime (nullable) | Session end (null if active) |
| techniques_observed | JSON | MITRE + custom technique observations |
| interaction_depth | String (enum) | probe / shallow / deep / persistent |
| deception_awareness_score | Float | 0.0–1.0, how aware attacker seems of deception |

### AlertORM

Deduplicated, enriched alert derived from one or more correlated events.

| Field | Type | Description |
|-------|------|-------------|
| id | UUID (PK) | |
| title | String | Human-readable alert title |
| severity | String (enum) | low / medium / high / critical |
| status | String (enum) | open / acknowledged / investigating / resolved / false_positive |
| source_event_ids | JSON | Event IDs that produced this alert |
| attacker_id | UUID (FK, nullable) | Associated attacker profile |
| incident_id | UUID (FK, nullable) | Parent incident if grouped |
| enrichment_data | JSON | Full enrichment result snapshot |
| correlation_rule | String | Rule name that produced this alert |
| dedup_hash | String | Hash for deduplication matching |
| created_at | DateTime | |
| updated_at | DateTime | |
| acknowledged_by | String (nullable) | Analyst ID |
| resolved_by | String (nullable) | Analyst ID |
| suppressed_until | DateTime (nullable) | Suppression window end |

### IncidentORM

Groups related alerts into a single trackable incident.

| Field | Type | Description |
|-------|------|-------------|
| id | UUID (PK) | |
| title | String | |
| severity | String (enum) | low / medium / high / critical |
| status | String (enum) | open / investigating / contained / resolved |
| alert_ids | JSON | Child alert IDs |
| attacker_ids | JSON | Associated attacker profile IDs |
| escalation_level | String | Current escalation level |
| auto_escalated | Boolean | Whether severity was auto-escalated |
| created_at | DateTime | |
| updated_at | DateTime | |
| resolved_at | DateTime (nullable) | |
| resolution_notes | Text (nullable) | |

### SIEMConnectorConfigORM

Registered SIEM connector with health tracking.

| Field | Type | Description |
|-------|------|-------------|
| id | UUID (PK) | |
| name | String | Display name |
| connector_type | String (enum) | splunk_hec / elastic / syslog / webhook |
| config | JSON | Endpoint, credentials, format options |
| enabled | Boolean | |
| health_status | String | healthy / degraded / unhealthy |
| last_dispatch_at | DateTime (nullable) | |
| error_count | Integer | Consecutive failures |

## Pipeline Architecture

### Stage 1: Enrichment Providers (`app/services/enrichment/`)

Pluggable provider interface. Each provider implements:

```python
class EnrichmentProvider(Protocol):
    name: str
    async def enrich(self, event: dict, profile: AttackerProfileORM | None) -> EnrichmentFragment
```

**Built-in providers:**

1. **GeoIPProvider** — Resolves IP to country/city/ASN using local MaxMind-compatible GeoLite2 database. Pure-Python lookup, no external calls. Graceful fallback if DB not present.

2. **HistoricalProvider** — Queries AttackerProfileORM + AttackerSessionORM for prior activity. Returns: previous honeypots touched, total events, time since first seen, known TTPs, interaction depth history.

3. **ThreatIntelProvider** — Pluggable external feed interface:
   - Base class with `lookup(ip) -> ThreatIntelResult`
   - Concrete implementations: VirusTotal, AbuseIPDB
   - Results cached in AttackerProfileORM.known_threat_intel with configurable TTL (default 24h)
   - Async HTTP with timeout (5s default) + circuit breaker (5 consecutive failures → skip provider for 5min cooldown)

4. **TTPClassifier** — Maps event payload to MITRE ATT&CK IDs + custom deception techniques:
   - Rule-based mapping table (e.g., event_type="ssh_brute_force" → T1110.001)
   - Custom deception techniques: `deception:interaction-depth`, `deception:awareness-indicator`, `deception:evasion-attempt`
   - Returns `TechniqueObservation(mitre_id, custom_id, confidence, evidence)`

**Orchestration**: `EnrichmentPipeline.enrich(event)` runs all enabled providers concurrently via `asyncio.gather`, merges results into `EnrichmentResult` dataclass, upserts AttackerProfileORM, creates/updates AttackerSessionORM.

### Stage 2: Correlation Engine (`app/services/correlation/`)

Evaluates rules against enriched events to detect multi-event patterns.

```python
class CorrelationRule(Protocol):
    name: str
    def matches(self, enriched_event: EnrichmentResult, recent_alerts: list[AlertORM]) -> CorrelationMatch | None
```

**Built-in rules:**

1. **MultiHoneypotRule** — Same attacker hits 2+ honeypots within configurable window (default 1h) → severity bump to high
2. **RapidEscalationRule** — Attacker progresses from probe → deep interaction within N minutes (default 15) → severity high
3. **KnownThreatActorRule** — Threat intel flags IP as known malicious → auto-high severity
4. **LateralMovementRule** — Activity across multiple network segments → critical severity
5. **DeceptionAwareRule** — High deception_awareness_score (>0.7) suggests sophisticated attacker → severity bump

**Output**: `CorrelationMatch(rule_name, matched_event_ids, severity_override, incident_grouping_key)`

If no correlation rule matches, a default alert is still created from the enriched event at its original severity.

### Stage 3: Alert Manager (`app/services/alert_manager.py`)

Manages alert lifecycle with deduplication, aggregation, and incident grouping.

**Deduplication**: Hash-based using `sha256(attacker_ip + correlation_rule + time_bucket)` where time_bucket is configurable (default 5 min). If existing open alert matches hash, append event IDs rather than creating new alert.

**Aggregation**: Events from same attacker within the dedup window roll into same alert. Alert title and severity update to reflect the most severe event.

**Incident grouping**: Correlation matches with same `incident_grouping_key` (typically attacker_id) get grouped into an IncidentORM. New alerts auto-attach to open incidents for the same attacker.

**Severity auto-escalation**: If an incident accumulates 3+ high-severity alerts, auto-escalate to critical. Escalation ties into existing EscalationManager for approval workflow on containment actions.

**Suppression**: Analyst can set `suppressed_until` timestamp on an alert. Deduplication skips creating new alerts matching suppressed hash until window expires.

**Feedback loop**: When analyst marks alert as `false_positive`:
- Updates AlertORM status to `false_positive`
- Sets AttackerProfileORM.false_positive = True
- ThreatIntelProvider skips known false positive IPs
- EnrichmentPipeline tags future events from that IP with `fp_marked: true`

### Stage 4: SIEM Dispatch (`app/services/siem/`)

Pluggable connector framework for pushing alerts to external systems.

```python
class SIEMConnector(Protocol):
    connector_type: str
    async def serialize(self, alert: AlertORM, incident: IncidentORM | None) -> bytes
    async def dispatch(self, payload: bytes) -> DispatchResult
    async def health_check(self) -> HealthStatus
```

**Built-in connectors:**

1. **SplunkHECConnector** — Posts to Splunk HTTP Event Collector. JSON format with `source="cyber-deception-framework"`, configurable sourcetype.
2. **ElasticConnector** — Posts to Elasticsearch bulk API. Serializes to Elastic Common Schema (ECS).
3. **SyslogConnector** — Emits CEF-formatted messages over UDP/TCP. Compatible with ArcSight, QRadar, generic SIEM.
4. **WebhookConnector** — Generic HTTP POST with configurable headers/auth/body template. Covers Sentinel, PagerDuty, custom systems.

**Retry logic**: Exponential backoff (1s, 2s, 4s), max 3 attempts per dispatch. After 5 consecutive failures, connector marked `unhealthy`, alerts queued for retry when health recovers.

**Dispatch Router** (`app/services/siem/dispatch_router.py`):
- Routes alerts to connectors based on configurable rules: severity thresholds, event types, attacker attributes
- Default: all alerts to all enabled connectors
- Dispatches asynchronously, failed dispatches logged to audit trail

## API Layer

### Alerts Router (`app/routers/alerts.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | /api/alerts | List alerts (filters: status, severity, attacker_id, incident_id) |
| GET | /api/alerts/{id} | Alert detail with enrichment data |
| POST | /api/alerts/{id}/acknowledge | Analyst takes ownership |
| POST | /api/alerts/{id}/resolve | Close alert |
| POST | /api/alerts/{id}/false-positive | Mark false positive, triggers feedback loop |
| POST | /api/alerts/{id}/suppress | Set suppression window (duration in minutes) |

### Incidents Router (`app/routers/incidents.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | /api/incidents | List incidents (filters: status, severity) |
| GET | /api/incidents/{id} | Detail with child alerts and attacker profiles |
| POST | /api/incidents/{id}/escalate | Manual severity escalation |
| POST | /api/incidents/{id}/resolve | Close with resolution notes |

### Attackers Router (`app/routers/attackers.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | /api/attackers | List profiles (sort/filter by threat_score, last_seen, total_events) |
| GET | /api/attackers/{id} | Full profile with sessions, TTPs, timeline |
| GET | /api/attackers/{id}/sessions | Session history for an attacker |
| POST | /api/attackers/{id}/notes | Add analyst annotation |
| POST | /api/attackers/{id}/false-positive | Mark IP as benign |

### SIEM Router (`app/routers/siem.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | /api/siem/connectors | List connectors with health status |
| POST | /api/siem/connectors | Register new connector |
| PUT | /api/siem/connectors/{id} | Update connector config |
| DELETE | /api/siem/connectors/{id} | Remove connector |
| POST | /api/siem/connectors/{id}/test | Send test alert to verify connectivity |
| GET | /api/siem/connectors/{id}/health | Run health check |

## Integration with Existing Systems

### Event Ingestion Changes

`POST /api/events` pipeline becomes:

```
Event arrives → Validate → Persist EventORM
  → PlaybookEngine.process_event()          (existing)
  → EnrichmentPipeline.enrich(event)        (new)
  → CorrelationEngine.evaluate(enriched)    (new)
  → AlertManager.process(correlation_match) (new)
  → SIEM DispatchRouter.dispatch(alert)     (new)
```

### Background Tasks (added to main.py lifespan)

- `_dispatch_pending_alerts()` — every 15 seconds, sends queued alerts to SIEM connectors
- `_auto_escalate_incidents()` — every 30 seconds, checks incident severity thresholds and auto-escalates
- `_refresh_threat_intel()` — every 1 hour, refreshes stale cached threat intel for active attacker profiles

### Audit Integration

All state changes logged to existing AuditLogger with cryptographic chaining:
- Alert creation, acknowledgment, resolution, false positive marking
- Incident creation, escalation, resolution
- SIEM dispatch success/failure
- Attacker profile updates from enrichment

## File Structure

```
backend/app/
  models/
    enrichment.py          # AttackerProfileORM, AttackerSessionORM, AlertORM, IncidentORM, SIEMConnectorConfigORM + Pydantic schemas
  services/
    enrichment/
      __init__.py
      pipeline.py           # EnrichmentPipeline orchestrator
      providers.py          # GeoIPProvider, HistoricalProvider, ThreatIntelProvider, TTPClassifier
    correlation/
      __init__.py
      engine.py             # CorrelationEngine
      rules.py              # Built-in correlation rules
    alert_manager.py        # Alert dedup, aggregation, incident grouping, feedback loop
    siem/
      __init__.py
      connectors.py         # SplunkHEC, Elastic, Syslog, Webhook connectors
      dispatch_router.py    # Alert routing to connectors
  routers/
    alerts.py               # Alert lifecycle API
    incidents.py            # Incident management API
    attackers.py            # Attacker intelligence API
    siem.py                 # SIEM connector management API
backend/tests/
    test_enrichment.py
    test_correlation.py
    test_alert_manager.py
    test_siem_connectors.py
    test_alerts_api.py
    test_incidents_api.py
    test_attackers_api.py
    test_siem_api.py
```

## Testing Strategy

- Unit tests for each enrichment provider (mock external APIs)
- Unit tests for each correlation rule with crafted event sequences
- Unit tests for alert dedup/aggregation logic
- Unit tests for each SIEM connector serialization format
- Integration tests for full pipeline: event → enrichment → correlation → alert → dispatch
- Integration tests for all API endpoints
- Mock-based tests for threat intel providers (no real API calls in CI)
