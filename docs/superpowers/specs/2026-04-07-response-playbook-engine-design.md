# Response Playbook Engine — Design Spec

## Overview

Automated response engine for the Cyber Deception Framework. Evaluates trigger events against YAML-defined playbooks, executes action sequences gated by a 4-level escalation matrix with human-in-the-loop approval, and maintains a cryptographically chained audit trail. Sub-project 1 of 4 in the automated response system.

## Architecture

The engine runs inside the FastAPI backend as a service module. Playbooks are YAML config files; actions are Python classes with a common interface. Events arrive via API endpoint (real-time) or background poller (catch-up). The escalation matrix determines which actions auto-execute and which require human approval. Every decision is recorded in a dual-persistence audit log (DB + append-only chained file).

```
Events (API + Poller) → PlaybookEngine → Escalation Check
                                              ↓
                          low/medium: auto-execute → Audit Log
                          high/critical: create ApprovalRequest
                                              ↓
                              Approver (API) or Timeout → Audit Log
                                              ↓
                                   Commander Override (any state)
```

## Directory Structure

```
backend/
├── app/
│   ├── models/
│   │   └── response.py            # AuditLogORM, ApprovalRequestORM, EventORM, pydantic schemas
│   ├── routers/
│   │   ├── events.py              # POST /api/events, GET /api/events
│   │   ├── approvals.py           # CRUD + approve/reject/override
│   │   ├── playbooks.py           # List/get/enable/disable playbooks
│   │   └── audit.py               # Query audit trail + verify chain
│   ├── services/
│   │   ├── playbook_engine.py     # Core engine — load playbooks, evaluate triggers, orchestrate
│   │   ├── escalation.py          # Escalation matrix logic + approval timeout handler
│   │   ├── action_registry.py     # Action base class + registry
│   │   ├── actions/
│   │   │   ├── __init__.py
│   │   │   ├── isolate_segment.py # Stub — logs intent (real impl in sub-project 2)
│   │   │   ├── deploy_honeypot.py # Calls existing HoneypotManager.deploy()
│   │   │   ├── notify_soc.py      # Fires webhook
│   │   │   └── log_only.py        # Write to audit log, no side effects
│   │   └── audit_logger.py        # DB + cryptographically chained file logger
│   └── playbooks/                 # YAML playbook definitions
│       ├── high_engagement.yml
│       └── lateral_movement.yml
└── tests/
    ├── test_playbook_engine.py
    ├── test_escalation.py
    ├── test_audit_logger.py
    └── test_response_api.py
```

## Data Models

### EventORM

Inbound trigger events.

```python
class EventORM(Base):
    __tablename__ = "events"

    id: str                     # UUID
    event_type: str             # "engagement_threshold", "lateral_movement", "new_attacker"
    source: str                 # Which honeypot/segment
    severity: str               # "low", "medium", "high", "critical"
    payload: str                # JSON — full event data
    processed: bool             # Has the engine evaluated this?
    created_at: datetime
```

### ApprovalRequestORM

Pending human decisions for high/critical actions.

```python
class ApprovalRequestORM(Base):
    __tablename__ = "approval_requests"

    id: str                     # UUID
    playbook_id: str
    action_type: str
    escalation_level: str       # "high" or "critical"
    target: str                 # What will be acted on
    context: str                # JSON — attacker telemetry, trigger reason
    status: str                 # "pending", "approved", "rejected", "timed_out", "escalated"
    required_approvals: int     # 1 for high, 2 for critical
    current_approvals: int      # Tracks dual-approval progress
    approved_by: str            # JSON list of approver IDs
    timeout_seconds: int
    timeout_action: str         # "escalate" or "reject"
    created_at: datetime
    expires_at: datetime
    resolved_at: datetime | None
```

### AuditLogORM

Cryptographically chained audit trail.

```python
class AuditLogORM(Base):
    __tablename__ = "audit_log"

    id: str                     # UUID
    timestamp: datetime
    playbook_id: str
    action_type: str
    escalation_level: str
    decision: str               # "auto_executed", "approved", "rejected", "timed_out", "escalated", "overridden"
    approved_by: str | None     # User ID if human-approved
    target: str
    details: str                # JSON blob with full context
    previous_hash: str          # SHA-256 of previous entry
    entry_hash: str             # SHA-256 of this entry's content
```

### Pydantic Schemas

```python
class EventCreate(PydanticBase):
    event_type: str
    source: str
    severity: str               # Validated: low, medium, high, critical
    payload: dict

class EventResponse(PydanticBase):
    id: str
    event_type: str
    source: str
    severity: str
    payload: dict
    processed: bool
    created_at: datetime

class ApprovalResponse(PydanticBase):
    id: str
    playbook_id: str
    action_type: str
    escalation_level: str
    target: str
    context: dict
    status: str
    required_approvals: int
    current_approvals: int
    approved_by: list[str]
    timeout_seconds: int
    timeout_action: str
    created_at: datetime
    expires_at: datetime
    resolved_at: datetime | None

class ApproveRequest(PydanticBase):
    approver_id: str

class RejectRequest(PydanticBase):
    approver_id: str
    reason: str

class OverrideRequest(PydanticBase):
    commander_id: str
    decision: str               # "approve" or "reject"
    reason: str

class AuditEntryResponse(PydanticBase):
    id: str
    timestamp: datetime
    playbook_id: str
    action_type: str
    escalation_level: str
    decision: str
    approved_by: str | None
    target: str
    details: dict
    entry_hash: str

class ChainVerificationResponse(PydanticBase):
    total_entries: int
    valid_entries: int
    chain_intact: bool
    first_break_index: int | None
    db_file_consistent: bool
```

## Playbook YAML Format

```yaml
id: high_engagement
name: "High Engagement Response"
description: "Triggered when a honeypot sees sustained attacker engagement"
enabled: true

trigger:
  event_type: "engagement_threshold"
  conditions:
    - field: "payload.interactions_24h"
      operator: "gte"
      value: 50
    - field: "payload.unique_attackers_24h"
      operator: "gte"
      value: 3

actions:
  - type: "log_only"
    escalation: "low"
    params:
      message: "High engagement detected on {source}"

  - type: "deploy_honeypot"
    escalation: "medium"
    params:
      service_type: "ssh"
      segment_id: "{source_segment}"

  - type: "isolate_segment"
    escalation: "high"
    params:
      segment_id: "{source_segment}"

  - type: "notify_soc"
    escalation: "low"
    params:
      webhook_url: "{config.soc_webhook_url}"
      priority: "high"
```

**Condition operators:** `eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `contains`

**Template variables:** `{source}`, `{source_segment}`, `{event_type}`, `{severity}`, `{payload.X}`, `{config.X}` — resolved at execution time from the event and app config.

Actions execute in order. Each action's escalation level is checked against the matrix. If approval is required, execution pauses at that step and resumes when the approval resolves.

## Action System

### Base Class

```python
class Action:
    action_type: str

    async def validate(self, params: dict, context: dict) -> bool:
        """Check if action can execute (preconditions met)."""
        ...

    async def execute(self, params: dict, context: dict) -> dict:
        """Execute the action. Returns result dict for audit log."""
        ...

    async def rollback(self, params: dict, context: dict) -> None:
        """Undo the action if possible (best-effort)."""
        ...
```

### Action Registry

```python
ACTION_REGISTRY: dict[str, type[Action]] = {}

def register_action(cls: type[Action]) -> type[Action]:
    ACTION_REGISTRY[cls.action_type] = cls
    return cls
```

### Initial Actions

- **`log_only`** — writes message to audit log, no side effects
- **`deploy_honeypot`** — calls `HoneypotManager.deploy(segment_id, service_type)`, rollback calls `remove()`
- **`isolate_segment`** — stub implementation that logs intent and returns `{"status": "stub", "message": "..."}` (real network isolation in sub-project 2)
- **`notify_soc`** — `httpx.post()` to configured webhook URL with event context as JSON payload

## Escalation Matrix

4 levels with configurable defaults:

| Level | Behavior | Required Approvals | Timeout | On Timeout |
|---|---|---|---|---|
| `low` | Auto-execute, log | 0 | N/A | N/A |
| `medium` | Auto-execute, notify SOC | 0 | N/A | N/A |
| `high` | Require approval | 1 | 300s (5 min) | Escalate to critical |
| `critical` | Require dual approval | 2 | 600s (10 min) | Reject + alert commander |

Configurable via `app/core/config.py`:

```python
# Escalation settings
escalation_high_timeout: int = 300
escalation_high_timeout_action: str = "escalate"
escalation_critical_timeout: int = 600
escalation_critical_timeout_action: str = "reject"
soc_webhook_url: str = ""
```

## Engine Flow

### Startup
1. Load all YAML files from `app/playbooks/`
2. Validate schemas, register in memory
3. Start background poller (30-second interval)
4. Start approval timeout checker (10-second interval)

### Event Processing
1. Event arrives (via `POST /api/events` or poller picks up unprocessed)
2. Mark event as processed
3. For each enabled playbook:
   a. Check `event_type` matches
   b. Evaluate all conditions against event payload
   c. If all conditions pass → execute action sequence
4. For each action in sequence:
   a. Resolve template variables
   b. Check escalation level against matrix
   c. If `low`/`medium`: call `action.execute()`, write audit log
   d. If `high`/`critical`: create `ApprovalRequest`, pause sequence
   e. Store remaining actions as JSON in the approval's `context` for resumption

### Approval Resolution
When an approval is approved/rejected/overridden:
1. Write audit log entry
2. If approved: execute the action, then resume remaining actions in the sequence
3. If rejected: skip the action, resume remaining actions
4. If timed out + "escalate": create new approval at next level
5. If timed out + "reject": auto-reject, write audit log

### Commander Override
`POST /api/approvals/{id}/override` — force-approve or force-reject any approval regardless of current state. The override is recorded in the audit chain with `decision: "overridden"` and the commander's ID.

## API Endpoints

### Events (`/api/events`)

| Method | Path | Description |
|---|---|---|
| `POST /api/events` | Ingest trigger event, engine evaluates immediately |
| `GET /api/events` | List events (query: `?event_type=X&processed=false`) |

### Approvals (`/api/approvals`)

| Method | Path | Description |
|---|---|---|
| `GET /api/approvals` | List approvals (query: `?status=pending`) |
| `GET /api/approvals/{id}` | Get approval details + full context |
| `POST /api/approvals/{id}/approve` | Approve (body: `{approver_id}`) |
| `POST /api/approvals/{id}/reject` | Reject (body: `{approver_id, reason}`) |
| `POST /api/approvals/{id}/override` | Commander override (body: `{commander_id, decision, reason}`) |

### Playbooks (`/api/playbooks`)

| Method | Path | Description |
|---|---|---|
| `GET /api/playbooks` | List all loaded playbooks with status |
| `GET /api/playbooks/{id}` | Get playbook definition + recent executions |
| `POST /api/playbooks/{id}/enable` | Enable playbook |
| `POST /api/playbooks/{id}/disable` | Disable playbook |

### Audit (`/api/audit`)

| Method | Path | Description |
|---|---|---|
| `GET /api/audit` | Query audit trail (query: `?playbook_id=X&action_type=Y&from=T&to=T`) |
| `GET /api/audit/verify` | Verify hash chain integrity |

## Audit Logger

### Cryptographic Chaining

Each entry's hash: `SHA-256(timestamp + playbook_id + action_type + decision + target + details + previous_hash)`

Genesis entry uses `previous_hash = "0" * 64`.

### Dual Persistence

1. **DB** — `AuditLogORM` table, queryable via API
2. **File** — `backend/data/audit_chain.jsonl`, append-only, one JSON object per line

File is opened in append mode (`"a"`) and flushed after each write. The engine never reads from or modifies existing lines.

### Verification

`GET /api/audit/verify` reads the file line by line:
1. Recompute each entry's hash from its fields + previous hash
2. Compare against stored `entry_hash`
3. Cross-check file entries against DB records
4. Return: total entries, valid entries, chain intact (bool), first break index, DB-file consistency

## Dependencies

No new PyPI dependencies. Uses existing: `fastapi`, `sqlalchemy`, `aiosqlite`, `httpx`, `pyyaml` (add to pyproject.toml — needed for YAML parsing).

## Testing

### test_playbook_engine.py
- Load playbook from YAML, verify trigger conditions evaluate correctly
- Event matches playbook → actions execute in order
- Event doesn't match → no actions fire
- Disabled playbook is skipped
- Template variables resolve correctly in action params

### test_escalation.py
- Low/medium actions auto-execute without approval
- High action creates ApprovalRequest with required_approvals=1
- Critical action creates ApprovalRequest with required_approvals=2
- Approval resolves → action executes
- Rejection → action skipped, logged
- Timeout with "escalate" → level bumped, new approval created
- Timeout with "reject" → auto-rejected, logged
- Dual-approval: first approve increments current_approvals, second resolves
- Commander override works regardless of current state

### test_audit_logger.py
- Write entry, verify hash chain links correctly
- Write 5 entries, verify full chain
- Tamper with DB entry, verify() detects break
- File and DB stay in sync
- Genesis entry has previous_hash = "0" * 64

### test_response_api.py
- POST /api/events ingests event, engine evaluates
- GET /api/approvals returns pending items
- Approve/reject flow end-to-end
- Override endpoint works
- GET /api/playbooks lists loaded playbooks
- Enable/disable toggles work
- GET /api/audit returns filtered results
- GET /api/audit/verify returns chain status

All action implementations mocked in engine tests — testing orchestration, not side effects.
