# Simulation Mode — Design Spec

**Sub-project**: Simulation Mode (dry-run + scenario replay)
**Date**: 2026-04-11
**Status**: Approved

## Overview

A simulation engine that processes events through the full detection→response pipeline without production side effects. Actions are validated but not executed, alerts and incidents are computed but stored in isolated simulation tables, and SIEM dispatch is skipped. Supports single-event dry-run and batch replay of historical events for "what-if" analysis.

Key capabilities:
- Single-event simulation: process one synthetic event through the full pipeline
- Batch replay: replay historical events from a time window through the pipeline
- Isolated storage: simulation results stored in dedicated tables, never mixed with production data
- Full pipeline coverage: enrichment, correlation, alert management, and action planning all run in simulation
- Run-based model: each simulation is a named run with summary statistics and detailed results

## Data Models

### SimulationRunORM

| Field | Type | Description |
|-------|------|-------------|
| id | UUID (PK) | |
| name | String | User-provided label |
| mode | String (enum) | single_event / batch_replay |
| status | String (enum) | pending / running / completed / failed |
| config | JSON String | Playbook selection, time window, etc. |
| total_events | Integer | Number of events processed |
| created_by | String | User ID of creator |
| created_at | DateTime | |
| completed_at | DateTime (nullable) | |
| summary | JSON String | Counts: actions, alerts, incidents, enrichments |

### SimulationResultORM

| Field | Type | Description |
|-------|------|-------------|
| id | UUID (PK) | |
| run_id | String (FK) | Parent simulation run |
| result_type | String (enum) | action / alert / incident / enrichment |
| data | JSON String | Full serialized result object |
| event_id | String (nullable) | Input event that triggered this result |
| created_at | DateTime | |

## Simulation Engine

`SimulationEngine(db_session)` — orchestrator that reuses existing pipeline components with intercepted side effects.

### Methods

**`run_single_event(event_dict, config, run_id) -> list[SimulationResultORM]`**
Process one event through the full pipeline:
1. Run enrichment providers (GeoIP, Historical, TTP classifier run normally — they're read-only; ThreatIntel uses cache only). Capture EnrichmentResult without persisting profile/session changes.
2. Run correlation rules against enriched event. Capture matches without creating real alerts.
3. Compute what alert would be created (title, severity, dedup hash) without persisting.
4. Evaluate playbook triggers. For each matched action: call `validate()` but skip `execute()`, record what would have happened including approval requirements.
5. Store all results as SimulationResultORM entries.

**`run_batch_replay(config, run_id) -> list[SimulationResultORM]`**
Load historical events from EventORM by time window (from_time, to_time from config), replay each through `run_single_event` in chronological order. Accumulate results.

**`_simulate_action(action_def, event, playbook_id) -> dict`**
Mirrors `PlaybookEngine._execute_action` logic but returns:
```json
{
  "status": "simulated",
  "action_type": "isolate_segment",
  "params": {"segment_id": "seg-1"},
  "escalation": "high",
  "would_require_approval": true,
  "required_approvals": 1
}
```

**`_simulate_enrichment(event) -> dict`**
Runs enrichment pipeline but without DB writes. Creates a temporary in-memory profile for enrichment computation. Returns serialized EnrichmentResult.

**`_simulate_correlation(enriched) -> dict`**
Runs all correlation rules. Returns list of matches with rule names and severity overrides.

**`_simulate_alert(enriched, correlation) -> dict`**
Computes alert properties (title, severity, dedup_hash, incident_grouping_key) without persisting. Returns serialized alert object.

## API Endpoints

### Simulation Router (`/api/simulations`)

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| POST | /simulations | responder | Create and execute a simulation run |
| GET | /simulations | viewer | List simulation runs |
| GET | /simulations/{run_id} | viewer | Get run with summary |
| GET | /simulations/{run_id}/results | viewer | Get detailed results (optional type filter) |
| DELETE | /simulations/{run_id} | commander | Delete run and its results |

### POST /simulations — Single Event

```json
{
  "name": "Test lateral movement playbook",
  "mode": "single_event",
  "event": {
    "event_type": "lateral_movement",
    "source": "10.0.0.5",
    "severity": "critical",
    "payload": {"segments": ["seg-1", "seg-2"]}
  },
  "config": {"enabled_playbooks": ["all"]}
}
```

### POST /simulations — Batch Replay

```json
{
  "name": "Replay last 24h",
  "mode": "batch_replay",
  "config": {
    "from_time": "2026-04-10T00:00:00Z",
    "to_time": "2026-04-11T00:00:00Z",
    "enabled_playbooks": ["all"]
  }
}
```

### Response (Run Summary)

```json
{
  "id": "run-uuid",
  "name": "Test lateral movement playbook",
  "mode": "single_event",
  "status": "completed",
  "total_events": 1,
  "summary": {
    "total_results": 4,
    "actions": 2,
    "alerts": 1,
    "incidents": 1,
    "enrichments": 1,
    "actions_requiring_approval": 1
  },
  "created_by": "user-1",
  "created_at": "...",
  "completed_at": "..."
}
```

## Design Decisions

**Why wrapper, not mode flag:** Threading `simulation_mode` through every service method is invasive and error-prone. The wrapper approach intercepts at the action execution boundary — the one place where side effects happen — and reuses all existing validation, trigger evaluation, and enrichment logic unchanged.

**Why isolated tables:** Mixing simulated data with production data in a security framework is dangerous. Analysts need to trust that alerts are real. Separate tables eliminate any risk of confusion.

**Why enrichment runs normally:** GeoIP, Historical, and TTP classifier are read-only queries — they don't modify state. Running them gives realistic enrichment results. The only modification is that profile/session updates are skipped (computed in memory but not committed).

**Why batch replay uses existing EventORM:** Replaying real historical events gives the most realistic simulation. The engine reads events from the DB but writes results only to simulation tables.

## File Structure

```
backend/app/
  models/
    simulation.py              # SimulationRunORM, SimulationResultORM, schemas
  services/
    simulation_engine.py       # SimulationEngine orchestrator
  routers/
    simulations.py             # Simulation API endpoints
  core/
    config.py                  # (no changes needed)
backend/tests/
  test_simulation_models.py
  test_simulation_engine.py
  test_simulations_api.py
```

## Testing Strategy

- Unit tests for SimulationEngine: single event produces expected result types
- Unit tests for batch replay: multiple events produce accumulated results
- Unit tests for action simulation: verify validate() runs but execute() doesn't
- Integration tests for API: create run, list runs, get results, delete
- Verify production tables (AlertORM, IncidentORM, ContainmentRecordORM) are NOT modified during simulation
