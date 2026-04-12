# Frontend Dashboard Phase B — Design Spec

**Sub-project**: Frontend Dashboard Phase B (Operational + Config Views)
**Date**: 2026-04-12
**Status**: Approved

## Overview

Adds 5 operational/config page groups to the existing Phase A dashboard: Honeypots, Containment, Simulations, SIEM, and Settings (Users + API Keys). Sidebar reorganized into Operations and Config sections. Same tech stack and patterns as Phase A.

## Sidebar Reorganization

Two section headers with lucide icons:

**Operations:**
- AlertTriangle — Alerts (existing)
- Shield — Incidents (existing)
- Users — Attackers (existing)
- Server — Honeypots (new)
- ShieldBan — Containment (new)

**Config:**
- FlaskConical — Simulations (new)
- Radio — SIEM (new)
- Settings2 — Settings (new)

## New Routes

| Path | Component | Auth |
|------|-----------|------|
| `/honeypots` | HoneypotsPage | viewer |
| `/honeypots/:id` | HoneypotDetailPage | viewer |
| `/containment` | ContainmentPage | viewer |
| `/simulations` | SimulationsPage | viewer |
| `/simulations/:id` | SimulationDetailPage | viewer |
| `/siem` | SIEMPage | viewer |
| `/settings` | SettingsPage | viewer (writes: commander) |

## Pages

### Honeypots Page

Table columns: service_type (badge), segment_id, status (StatusBadge), host_port, fingerprint_profile_id, created_at (TimeAgo).

Actions (responder+):
- Deploy: form dialog with segment select, service_type select, optional fingerprint_profile_id, optional credential_bait_ids
- Stop / Remove per honeypot

Click row → HoneypotDetailPage.

Query: `["honeypots"]` → `GET /api/honeypots`
Mutations: POST /api/honeypots, POST /api/honeypots/{id}/stop, DELETE /api/honeypots/{id}

### Honeypot Detail Page

- Status card: service_type, segment, host_port, container_id, fingerprint, credentials, created/stopped timestamps
- Raw logs card: `GET /api/honeypots/{id}/logs` displayed in monospace pre block
- Parsed logs card: table of recent parsed entries from `GET /api/honeypots/{id}/logs/parsed` — source_ip, event_type, timestamp, details
- Parsed log stats: `GET /api/honeypots/{id}/logs/parsed/stats` — total entries, unique IPs, event type breakdown
- WebSocket: subscribe to `honeypot:{id}` for live log updates

### Containment Page

Table columns: containment_type (badge), target, status (StatusBadge), ttl_seconds, expires_at (TimeAgo), created_at.

Actions:
- Release (responder+): per containment, with reason input
- Flush All (commander): button at top, confirmation dialog

Click row → detail view (inline expandable, not separate page): firewall rules table + sinkhole entries table.

Query: `["containment"]` → `GET /api/containment`
Detail: `GET /api/containment/{id}` returns containment + rules + sinkholes
Mutations: POST /api/containment/{id}/release, POST /api/containment/flush

### Simulations Page

Table columns: name, mode (badge: single_event/batch_replay), status (StatusBadge), total_events, created_at (TimeAgo).

Actions (responder+):
- New Simulation: form with name, mode toggle, event JSON textarea (single_event) or time range pickers (batch_replay)
- Delete (commander)

Click row → SimulationDetailPage.

Query: `["simulations"]` → `GET /api/simulations`
Mutation: POST /api/simulations, DELETE /api/simulations/{id}

### Simulation Detail Page

- Summary card: name, mode, status, total_events, summary stats (actions/alerts/incidents/enrichments/actions_requiring_approval)
- Results tabs by type: Enrichment, Alerts, Incidents, Actions
- Each tab shows filtered results as cards with JSON data display
- Filter: `GET /api/simulations/{id}/results?result_type=alert`

Query: `["simulations", id]` → `GET /api/simulations/{id}`
Results: `["simulations", id, "results", type]` → `GET /api/simulations/{id}/results`

### SIEM Page

Table columns: name, connector_type (badge: splunk_hec/elastic/syslog/webhook), enabled (toggle icon), health_status (color dot: healthy=green, degraded=yellow, unhealthy=red), error_count, last_dispatch_at (TimeAgo).

Actions (commander):
- Create: form dialog with name, connector_type select, config JSON textarea, enabled toggle
- Edit: same form, pre-populated
- Delete: with confirmation
- Test: sends test alert, shows success/error result
- Health Check: runs health check, updates status

Query: `["siem"]` → `GET /api/siem/connectors`
Mutations: POST/PUT/DELETE /api/siem/connectors, POST .../test, GET .../health

### Settings Page

Tabbed layout with two tabs:

**Users Tab** (commander for write actions):
- Table: username, email, role (badge), is_active (toggle icon), last_login_at (TimeAgo), created_at
- Actions: Register new user (form: username, email, password, role select), Change role (dropdown), Toggle active, Delete
- Query: `["users"]` → `GET /api/users`
- Mutations: POST /api/auth/register, PUT /api/users/{id}/role, PUT /api/users/{id}/active, DELETE /api/users/{id}

**API Keys Tab**:
- Table: name, key_prefix, role (badge), is_active, created_by, last_used_at (TimeAgo)
- Actions (commander): Create (form: name, role select — shows plaintext key ONCE in success dialog with copy button), Revoke
- Non-commanders see only their own keys
- Query: `["keys"]` → `GET /api/keys`
- Mutations: POST /api/keys, DELETE /api/keys/{id}

## File Structure (additions)

```
frontend/src/
  pages/
    HoneypotsPage.tsx
    HoneypotDetailPage.tsx
    ContainmentPage.tsx
    SimulationsPage.tsx
    SimulationDetailPage.tsx
    SIEMPage.tsx
    SettingsPage.tsx
  components/
    layout/
      Sidebar.tsx              # (modify) Add grouped sections
  App.tsx                      # (modify) Add new routes
```

## Design Decisions

**Inline containment detail vs separate page**: Containment records have simple sub-data (rules + sinkholes). An expandable row is more ergonomic than navigating to a detail page for 2 small tables.

**Settings tabs vs separate pages**: Users and API Keys are related admin functions. Tabs keep them together without cluttering the sidebar.

**Simulation results as tabs**: Grouping by result_type (enrichment/alert/incident/action) matches how analysts think about simulation output — "what alerts would fire?" vs "what actions would trigger?".
