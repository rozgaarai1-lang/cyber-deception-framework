# Frontend Dashboard Phase B Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add Honeypots, Containment, Simulations, SIEM, and Settings pages to the existing dashboard with grouped sidebar navigation.

**Architecture:** Same patterns as Phase A — TanStack Query for data, shared components for badges, mutations for actions. Sidebar updated with Operations/Config sections. 7 new page files + sidebar/router modifications.

**Tech Stack:** React 18, TypeScript, Vite, shadcn/ui + Tailwind, React Router, TanStack Query, Axios

---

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
  components/layout/
    Sidebar.tsx                # (modify) Grouped sections
  App.tsx                      # (modify) Add routes
```

---

### Task 1: Sidebar Reorganization + Router Update

**Files:**
- Modify: `frontend/src/components/layout/Sidebar.tsx`
- Modify: `frontend/src/App.tsx`
- Create stubs for all 7 new pages

- [ ] **Step 1: Update Sidebar with grouped sections**

Replace `frontend/src/components/layout/Sidebar.tsx`. The new sidebar has two sections ("Operations" and "Config") with section headers. Add imports for new icons: `Server, ShieldBan, FlaskConical, Radio, Settings2` from lucide-react.

Two nav arrays:
```typescript
const operationsNav = [
  { to: "/alerts", label: "Alerts", icon: AlertTriangle },
  { to: "/incidents", label: "Incidents", icon: Shield },
  { to: "/attackers", label: "Attackers", icon: Users },
  { to: "/honeypots", label: "Honeypots", icon: Server },
  { to: "/containment", label: "Containment", icon: ShieldBan },
];

const configNav = [
  { to: "/simulations", label: "Simulations", icon: FlaskConical },
  { to: "/siem", label: "SIEM", icon: Radio },
  { to: "/settings", label: "Settings", icon: Settings2 },
];
```

Render with section headers:
```tsx
<nav className="flex-1 space-y-4 px-3 py-4">
  <div>
    <p className="px-3 mb-1 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Operations</p>
    <div className="space-y-1">{operationsNav.map(...)}</div>
  </div>
  <div>
    <p className="px-3 mb-1 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Config</p>
    <div className="space-y-1">{configNav.map(...)}</div>
  </div>
</nav>
```

- [ ] **Step 2: Create stub pages**

Create 7 stub files, each exporting a simple component with PageHeader:

`HoneypotsPage.tsx`: `<PageHeader title="Honeypots" />`
`HoneypotDetailPage.tsx`: "Honeypot Detail"
`ContainmentPage.tsx`: `<PageHeader title="Containment" />`
`SimulationsPage.tsx`: `<PageHeader title="Simulations" />`
`SimulationDetailPage.tsx`: "Simulation Detail"
`SIEMPage.tsx`: `<PageHeader title="SIEM Connectors" />`
`SettingsPage.tsx`: `<PageHeader title="Settings" />`

- [ ] **Step 3: Update App.tsx with new routes**

Add imports for all 7 new pages. Add routes inside the protected layout:

```typescript
<Route path="/honeypots" element={<HoneypotsPage />} />
<Route path="/honeypots/:id" element={<HoneypotDetailPage />} />
<Route path="/containment" element={<ContainmentPage />} />
<Route path="/simulations" element={<SimulationsPage />} />
<Route path="/simulations/:id" element={<SimulationDetailPage />} />
<Route path="/siem" element={<SIEMPage />} />
<Route path="/settings" element={<SettingsPage />} />
```

- [ ] **Step 4: Verify build**

Run: `cd frontend && npm run build`

- [ ] **Step 5: Commit**

```bash
cd frontend && git add src/
git commit -m "feat(frontend): add grouped sidebar and Phase B page stubs"
```

---

### Task 2: Honeypots Pages

**Files:**
- Modify: `frontend/src/pages/HoneypotsPage.tsx`
- Modify: `frontend/src/pages/HoneypotDetailPage.tsx`

- [ ] **Step 1: Implement HoneypotsPage**

Table: service_type (Badge), segment_id, status (StatusBadge), host_port, created_at (TimeAgo). Query: `["honeypots"]` → `GET /api/honeypots`. Click → `/honeypots/{id}`.

Deploy form: dialog/inline form with service_type select (ssh/smb/http/https/rdp/smtp/ics/ftp), segment_id input, optional fingerprint_profile_id input. POST /api/honeypots. Responder+ role check using `useAuth()`.

Stop/Remove buttons per row (responder+). Mutations with query invalidation.

- [ ] **Step 2: Implement HoneypotDetailPage**

Card layout:
- Status card: all honeypot fields
- Raw logs card: `GET /api/honeypots/{id}/logs` → monospace pre block with max-height scroll
- Parsed logs card: `GET /api/honeypots/{id}/logs/parsed?limit=50` → table: source_ip, event_type, timestamp, details (truncated)
- Stats card: `GET /api/honeypots/{id}/logs/parsed/stats` → total entries, unique IPs, event type counts

WebSocket: subscribe to `honeypot:{id}` via `useWebSocket().client?.subscribe([...])` in useEffect.

- [ ] **Step 3: Verify build**

Run: `cd frontend && npm run build`

- [ ] **Step 4: Commit**

```bash
cd frontend && git add src/pages/HoneypotsPage.tsx src/pages/HoneypotDetailPage.tsx
git commit -m "feat(frontend): implement honeypots page with deploy, logs, and parsed stats"
```

---

### Task 3: Containment Page

**Files:**
- Modify: `frontend/src/pages/ContainmentPage.tsx`

- [ ] **Step 1: Implement ContainmentPage**

Table: containment_type (Badge), target, status (StatusBadge), ttl_seconds, expires_at (TimeAgo), created_at (TimeAgo). Query: `["containment"]` → `GET /api/containment`.

Expandable row detail: on click, fetch `GET /api/containment/{id}` → show firewall_rules table (chain, rule_spec, direction, active) and sinkhole_entries table (domain_pattern, sinkhole_ip, active) below the row.

Actions:
- Release per containment (responder+): POST /api/containment/{id}/release with reason input
- Flush All (commander): button in PageHeader, confirmation window.alert or simple confirm, POST /api/containment/flush

Role check via `useAuth()`.

- [ ] **Step 2: Verify build**

Run: `cd frontend && npm run build`

- [ ] **Step 3: Commit**

```bash
cd frontend && git add src/pages/ContainmentPage.tsx
git commit -m "feat(frontend): implement containment page with expandable detail and flush"
```

---

### Task 4: Simulations Pages

**Files:**
- Modify: `frontend/src/pages/SimulationsPage.tsx`
- Modify: `frontend/src/pages/SimulationDetailPage.tsx`

- [ ] **Step 1: Implement SimulationsPage**

Table: name, mode (Badge: single_event blue, batch_replay purple), status (StatusBadge), total_events, created_at (TimeAgo). Query: `["simulations"]` → `GET /api/simulations`. Click → `/simulations/{id}`.

New Simulation form (responder+):
- Name input
- Mode toggle: "Single Event" / "Batch Replay"
- If single_event: textarea for event JSON (pre-filled with example)
- If batch_replay: from_time and to_time datetime-local inputs
- Submit: POST /api/simulations with appropriate body

Delete button per row (commander).

- [ ] **Step 2: Implement SimulationDetailPage**

Summary card: name, mode, status, total_events, summary stats (actions, alerts, incidents, enrichments, actions_requiring_approval — displayed as metric cards).

Results section with 4 tab buttons: Enrichment, Alerts, Incidents, Actions. Each tab fetches `GET /api/simulations/{id}/results?result_type={type}` and displays results as a list of Cards showing the JSON data in a readable format.

Query keys: `["simulations", id]` for summary, `["simulations", id, "results", activeTab]` for results.

- [ ] **Step 3: Verify build**

Run: `cd frontend && npm run build`

- [ ] **Step 4: Commit**

```bash
cd frontend && git add src/pages/SimulationsPage.tsx src/pages/SimulationDetailPage.tsx
git commit -m "feat(frontend): implement simulations page with create form and result viewer"
```

---

### Task 5: SIEM Page

**Files:**
- Modify: `frontend/src/pages/SIEMPage.tsx`

- [ ] **Step 1: Implement SIEMPage**

Table: name, connector_type (Badge with colors: splunk_hec=orange, elastic=blue, syslog=gray, webhook=green), enabled (green/gray dot), health_status (green/yellow/red dot), error_count, last_dispatch_at (TimeAgo). Query: `["siem"]` → `GET /api/siem/connectors`.

Commander actions:
- Create: form with name input, connector_type select (splunk_hec/elastic/syslog/webhook), config textarea (JSON), enabled toggle. POST /api/siem/connectors.
- Edit: same form, pre-populated. PUT /api/siem/connectors/{id}.
- Delete: confirm then DELETE /api/siem/connectors/{id}.
- Test: button per row. POST /api/siem/connectors/{id}/test → show success/error in alert.
- Health Check: button per row. GET /api/siem/connectors/{id}/health → show result.

All write actions gated on commander role.

- [ ] **Step 2: Verify build**

Run: `cd frontend && npm run build`

- [ ] **Step 3: Commit**

```bash
cd frontend && git add src/pages/SIEMPage.tsx
git commit -m "feat(frontend): implement SIEM connector management page"
```

---

### Task 6: Settings Page (Users + API Keys)

**Files:**
- Modify: `frontend/src/pages/SettingsPage.tsx`

- [ ] **Step 1: Implement SettingsPage with tabs**

Two-tab layout. Active tab tracked in state (default "users"). Tab buttons styled with border-bottom highlight.

**Users Tab**:
- Table: username, email, role (Badge: viewer=gray, analyst=blue, responder=orange, commander=red), is_active (green/gray dot), last_login_at (TimeAgo), created_at.
- Query: `["users"]` → `GET /api/users` (only visible to commanders — non-commanders see "Access denied" message)
- Commander actions: Register (form: username, email, password, role select → POST /api/auth/register), Change Role (select per row → PUT /api/users/{id}/role), Toggle Active (PUT /api/users/{id}/active), Delete (DELETE /api/users/{id})

**API Keys Tab**:
- Table: name, key_prefix (monospace), role (Badge), is_active, created_by, last_used_at (TimeAgo).
- Query: `["keys"]` → `GET /api/keys`
- Commander actions: Create (form: name, role select → POST /api/keys — on success, show the plaintext key in a highlighted box with "Copy" button and warning "This key will only be shown once"), Revoke (DELETE /api/keys/{id})

- [ ] **Step 2: Verify build**

Run: `cd frontend && npm run build`

- [ ] **Step 3: Commit**

```bash
cd frontend && git add src/pages/SettingsPage.tsx
git commit -m "feat(frontend): implement settings page with users and API keys management"
```

---

### Task 7: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Update frontend section**

Update the `src/pages/` line in CLAUDE.md's frontend section to reflect all pages:

```markdown
  - `src/pages/` — LoginPage, AlertsPage, IncidentsPage, AttackersPage, HoneypotsPage, ContainmentPage, SimulationsPage, SIEMPage, SettingsPage + detail pages
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with frontend Phase B pages"
```
