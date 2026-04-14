# Deception Orchestration — Design Spec

**Sub-project**: 17
**Date**: 2026-04-14
**Status**: Approved

## Overview

An automated deception orchestration system that deploys coordinated honeypot campaigns in response to correlation signals or analyst commands. Campaigns deploy honeypots, credential baits, and decoy services along attacker paths, then dynamically extend breadcrumb trails as attackers engage. TTL-based lifecycle with incident-linked auto-extension and cooldown-based teardown.

Key capabilities:
- Auto-launch campaigns from correlation engine matches (LateralMovement, MultiHoneypot, KnownThreatActor, etc.)
- Manual campaign launch from analyst UI with approval workflow for critical-severity
- Dynamic breadcrumb trails that extend as attackers take bait and move deeper
- ML-recommended honeypot type selection via existing recommender model
- TTL-based lifecycle: auto-extend while attacker is active, cooldown after incident resolution, then teardown
- Analyst controls: pause, resume, manual teardown
- Full audit trail with cryptographic chaining

## Data Model

### DeceptionCampaignORM

| Field | Type | Description |
|-------|------|-------------|
| id | UUID (PK) | |
| title | String | Auto-generated or analyst-provided |
| status | String (enum) | pending / active / paused / completed / failed |
| trigger_type | String | correlation / manual |
| trigger_rule | String (nullable) | Correlation rule name that triggered campaign |
| incident_id | String (FK, nullable) | Linked incident |
| attacker_id | String (FK, nullable) | Target attacker profile |
| target_segments | JSON | Segment IDs where deception is deployed |
| campaign_config | JSON | Template config snapshot |
| deployed_resources | JSON | `{honeypots: [id,...], credentials: [id,...], decoys: [id,...]}` |
| breadcrumb_chain | JSON | Ordered list: `[{step: 1, honeypot_id, credential_id, status}]` |
| ttl_seconds | Integer | Campaign lifetime |
| cooldown_seconds | Integer | Grace period after incident resolution before teardown |
| expires_at | DateTime | Current expiration (auto-extended while attacker active) |
| created_at | DateTime | |
| updated_at | DateTime | |
| completed_at | DateTime (nullable) | |

### CampaignTemplate (Python dict, not ORM)

```python
{
    "id": "lateral_movement_trap",
    "name": "Lateral Movement Trap",
    "description": "Deploy honeypots in adjacent segments with credential breadcrumbs",
    "trigger_rules": ["LateralMovementRule", "MultiHoneypotRule"],
    "honeypot_types": ["cowrie", "dionaea"],
    "breadcrumb_types": ["credential", "network"],
    "depth": 3,
    "ttl_seconds": 7200,
    "cooldown_seconds": 1800,
    "requires_approval": false
}
```

## Campaign Orchestrator

### CampaignOrchestrator (`app/services/campaign_orchestrator.py`)

**`launch(attacker_id, incident_id, template, target_segments, trigger_type) -> DeceptionCampaignORM`**
1. Create campaign record with status="pending"
2. Check approval requirement: if template.requires_approval OR incident is critical-severity, create ApprovalRequestORM via existing EscalationManager and return pending campaign
3. Call `_deploy_phase_one(campaign)` to deploy initial resources
4. Set status="active", compute expires_at = now + ttl_seconds

**`_deploy_phase_one(campaign)`**
1. Query AttackerSessionORM to find segments the attacker has touched
2. Pick adjacent/nearby segments from target_segments list
3. Call ML recommender (`POST /predict/recommend`) with attacker TTP profile for optimal honeypot types. Fall back to template.honeypot_types if ML unavailable.
4. Deploy honeypots via HoneypotManager (container) or VmManager (VM mode)
5. Deploy decoy services in target segments via decoy_network module
6. Plant credential baits via CredentialManager — credentials contain connection info pointing to newly deployed honeypots
7. Record all resource IDs in campaign.deployed_resources
8. Initialize breadcrumb_chain with step 1 entries

**`extend_breadcrumbs(campaign, new_session: AttackerSessionORM)`**
1. Called when attacker engages a campaign honeypot
2. If current chain depth < template max depth:
   - Deploy next-hop honeypot in a deeper segment
   - Plant new credential baits on the honeypot the attacker just reached
   - Append new step to breadcrumb_chain
   - Refresh campaign expires_at
3. Log extension to AuditLogger

**`check_expirations()`** — background task
1. Active campaigns with linked incident still open AND attacker has events in last 1 hour: extend expires_at by ttl_seconds
2. Active campaigns past expires_at with incident resolved: if now > expires_at + cooldown_seconds, call _teardown
3. Active campaigns past expires_at with no incident link: call _teardown

**`_teardown(campaign)`**
1. Stop and remove deployed honeypots via HoneypotManager/VmManager
2. Remove deployed decoy services
3. Delete credential baits via CredentialManager
4. Set status="completed", completed_at=now
5. Log teardown to AuditLogger

**`pause(campaign_id)` / `resume(campaign_id)`**
- Pause: set status="paused", stop breadcrumb extension. Resources stay deployed.
- Resume: set status="active", re-enable breadcrumb extension, refresh expires_at.

## Campaign Templates

Defined in `app/services/campaign_templates.py` as a Python list. 3 built-in templates:

### 1. lateral_movement_trap
- **Triggers**: LateralMovementRule, MultiHoneypotRule
- **Honeypot types**: cowrie (SSH), dionaea (SMB)
- **Breadcrumbs**: credential baits (SSH keys, DB passwords)
- **Depth**: 3 hops
- **TTL**: 2 hours, cooldown 30 minutes
- **Approval**: not required

### 2. apt_engagement
- **Triggers**: KnownThreatActorRule, DeceptionAwareRule
- **Honeypot types**: cowrie, dionaea, snare (HTTP), rdphoney (RDP)
- **Breadcrumbs**: credential + network (decoy services)
- **Depth**: 5 hops
- **TTL**: 4 hours, cooldown 1 hour
- **Approval**: required (high-value attacker engagement)

### 3. rapid_response
- **Triggers**: RapidEscalationRule
- **Honeypot types**: same type as attacked honeypot
- **Breadcrumbs**: credential baits only
- **Depth**: 2 hops
- **TTL**: 1 hour, cooldown 15 minutes
- **Approval**: not required

## API Layer

### Campaigns Router (`app/routers/campaigns.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | /api/campaigns | List campaigns (filters: status, attacker_id, incident_id) |
| GET | /api/campaigns/{id} | Detail with deployed resources and breadcrumb chain |
| POST | /api/campaigns | Manual launch: {analyst_id, attacker_id, template_id, target_segments} |
| POST | /api/campaigns/{id}/pause | Pause campaign (analyst control) |
| POST | /api/campaigns/{id}/resume | Resume paused campaign |
| POST | /api/campaigns/{id}/teardown | Manual early teardown |
| GET | /api/campaigns/templates | List available campaign templates |

## Integration Points

### Correlation Auto-Trigger (events.py)

After alert manager processes an enriched event in `ingest_event()`:
1. Check if correlation match rule_name matches any template's trigger_rules
2. Check no active campaign already exists for this attacker
3. If both conditions met: auto-launch campaign with the matched template

### Breadcrumb Extension Hook (enrichment pipeline)

When `EnrichmentPipeline.enrich()` creates an AttackerSessionORM for a honeypot:
1. Check if honeypot_id is in any active campaign's deployed_resources.honeypots
2. If match: call `CampaignOrchestrator.extend_breadcrumbs(campaign, session)`

### Background Task (main.py)

`_check_campaign_expirations()` — runs every 30 seconds:
- Extends TTL for active campaigns with recent attacker activity
- Tears down expired campaigns after cooldown period

### Audit Integration

All campaign state changes logged to existing AuditLogger:
- campaign_launch, campaign_deploy, breadcrumb_extend, campaign_pause, campaign_resume, campaign_teardown
- Full cryptographic chaining with existing audit chain

## File Structure

```
backend/app/
  models/
    campaign.py                # DeceptionCampaignORM + Pydantic schemas
  services/
    campaign_orchestrator.py   # Core orchestration engine
    campaign_templates.py      # Built-in campaign template definitions
  routers/
    campaigns.py               # Campaign management API
backend/tests/
  test_campaign_models.py
  test_campaign_orchestrator.py
  test_campaign_templates.py
  test_campaigns_api.py
  test_campaign_integration.py
```

## Testing Strategy

- Unit tests for campaign model CRUD and schema validation
- Unit tests for orchestrator: launch, deploy, extend, teardown (mock HoneypotManager, CredentialManager, decoy_network)
- Unit tests for template matching logic
- Integration tests for correlation auto-trigger flow
- Integration tests for breadcrumb extension on attacker engagement
- Integration tests for TTL extension and expiration teardown
- API integration tests for all campaign endpoints
