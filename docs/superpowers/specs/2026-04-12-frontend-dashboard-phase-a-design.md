# Frontend Dashboard Phase A — Design Spec

**Sub-project**: Frontend Dashboard Phase A (Core Shell + Critical Views)
**Date**: 2026-04-12
**Status**: Approved

## Overview

React SPA dashboard for SOC analysts. Dark-themed sidebar layout with real-time WebSocket updates. Covers login/auth, alert queue, incident management, and attacker intelligence views. Built with React 18, TypeScript, Vite, shadcn/ui + Tailwind, React Router, and TanStack Query.

Phase A scope: auth, app shell, alerts, incidents, attackers. Phase B (later): honeypot management, SIEM config, simulations, containment, admin.

## Tech Stack

- React 18 + TypeScript (strict mode)
- Vite (existing setup)
- shadcn/ui + Tailwind CSS (dark theme)
- React Router v6 (routing)
- TanStack Query v5 (server state, caching, refetch)
- Axios (API client with auth interceptor)
- Native WebSocket (real-time feeds)

## App Shell & Auth

### Layout

Dark-themed sidebar (always visible, left side) + main content area. Sidebar contains:
- Logo/title
- Nav links: Alerts (with unread count badge), Incidents, Attackers
- Connection status indicator (green dot = WS connected, red = disconnected)
- Bottom: current user display + logout button

Top bar within main content: page title + action buttons (contextual per page).

### Auth Flow

1. `LoginPage` — username/password form, calls `POST /api/auth/login`
2. Stores JWT tokens in memory (React state, not localStorage)
3. `AuthProvider` context — holds accessToken, refreshToken, user (id, username, role)
4. Provides `login()`, `logout()`, `refreshAuth()` functions
5. `ProtectedRoute` wrapper — redirects to `/login` if not authenticated
6. `apiClient` — axios instance with interceptor: attaches `Authorization: Bearer` header, auto-refreshes on 401 response

### API Client (`lib/api.ts`)

Axios instance configured with:
- Base URL: `/api` (Vite proxy handles forwarding to backend)
- Request interceptor: attach Bearer token from auth context
- Response interceptor: on 401, attempt token refresh via `POST /api/auth/refresh`. If refresh fails, logout and redirect to login.

### Routing

| Path | Component | Auth Required |
|------|-----------|---------------|
| `/login` | LoginPage | No |
| `/alerts` | AlertsPage | Yes (default after login) |
| `/alerts/:id` | AlertDetailPage | Yes |
| `/incidents` | IncidentsPage | Yes |
| `/incidents/:id` | IncidentDetailPage | Yes |
| `/attackers` | AttackersPage | Yes |
| `/attackers/:id` | AttackerDetailPage | Yes |

## Pages

### Alerts Page

Primary analyst view. Table with columns:
- Severity (color-coded SeverityBadge)
- Title
- Attacker IP
- Correlation rule
- Status (StatusBadge)
- Created at (relative time)

Features:
- Filter bar: severity dropdown, status dropdown, search by IP/title
- Click row → AlertDetailPage
- Action buttons (role-gated): acknowledge, resolve, mark false-positive, suppress
- Real-time: new alerts appear at top with highlight animation

TanStack Query: `useQuery(["alerts", filters])` → `GET /api/alerts?severity=&status=`

### Alert Detail Page

- Full alert fields + enrichment data (threat score, techniques, geo)
- Linked incident (clickable chip → IncidentDetailPage)
- Linked attacker profile (clickable chip → AttackerDetailPage)
- Source event IDs
- Action buttons: acknowledge, resolve, false-positive (role-gated)

TanStack Query: `useQuery(["alerts", id])` → `GET /api/alerts/{id}`
Mutations: `useMutation` for acknowledge/resolve/false-positive → `POST /api/alerts/{id}/...`

### Incidents Page

Table with columns:
- Severity (SeverityBadge)
- Title
- Status (StatusBadge)
- Alert count
- Auto-escalated flag
- Created at

Filter by severity, status. Click → IncidentDetailPage.

TanStack Query: `useQuery(["incidents", filters])` → `GET /api/incidents`

### Incident Detail Page

- Incident fields (title, severity, status, escalation level, resolution notes)
- Child alerts table (clickable rows → AlertDetailPage)
- Linked attacker profiles
- Actions: escalate, resolve (role-gated)

### Attackers Page

Table with columns:
- IP address
- Threat score (color gradient: 0-0.3 green, 0.3-0.6 yellow, 0.6+ red)
- Total events
- First seen / Last seen
- TTPs (tag pills showing MITRE IDs)
- Known malicious flag
- False positive flag

Sort by threat_score (default desc) or last_seen. Click → AttackerDetailPage.

TanStack Query: `useQuery(["attackers"])` → `GET /api/attackers?sort_by=threat_score`

### Attacker Detail Page

- Full profile fields (IP, geo, ASN, threat score, notes)
- Sessions timeline (table: honeypot, interaction depth, start/end, techniques)
- TTP list with MITRE IDs
- Known threat intel data (AbuseIPDB score, VT results)
- Actions: add note, mark false-positive, refresh intel (role-gated)

## WebSocket Integration

### `useWebSocket` Hook

```typescript
function useWebSocket(token: string): { connected: boolean; subscribe: (channels: string[]) => void }
```

- Connects to `ws://host/ws?token={accessToken}` on mount
- Subscribes to `["alerts", "incidents", "attackers"]` by default
- On event received: `queryClient.invalidateQueries({ queryKey: [channel] })`
- Reconnects on disconnect with exponential backoff (1s, 2s, 4s, max 30s)
- Returns `connected` boolean for status indicator

### Real-time UX

- New alert appears: table re-fetches, new row has subtle highlight animation (fade from blue to transparent over 2s)
- Incident updated: table re-fetches
- Attacker profile updated: table re-fetches
- Connection lost: red dot in sidebar, toast notification "Real-time connection lost, reconnecting..."
- Connection restored: green dot, toast "Connected"

## Shared Components

### SeverityBadge

Color-coded badge: critical=red, high=orange, medium=yellow, low=gray. Used across all pages.

### StatusBadge

Status badge: open=blue, acknowledged=purple, investigating=yellow, resolved=green, false_positive=gray.

### DataTable

Wrapper around shadcn/ui Table with:
- Column sorting (click header to toggle asc/desc)
- Row click handler (navigate to detail page)
- Loading skeleton state
- Empty state message

### PageHeader

Page title (h1) + optional action buttons on the right side.

### TimeAgo

Displays relative timestamps ("5 minutes ago", "2 hours ago"). Updates every minute.

## File Structure

```
frontend/src/
  main.tsx                         # Entry, mounts App
  App.tsx                          # QueryClientProvider + AuthProvider + Router
  lib/
    api.ts                         # Axios instance with auth interceptor
    websocket.ts                   # WebSocket client class with reconnect
  hooks/
    useAuth.ts                     # AuthProvider + useAuth hook
    useWebSocket.ts                # WebSocket hook with TanStack Query integration
  pages/
    LoginPage.tsx
    AlertsPage.tsx
    AlertDetailPage.tsx
    IncidentsPage.tsx
    IncidentDetailPage.tsx
    AttackersPage.tsx
    AttackerDetailPage.tsx
  components/
    layout/
      AppShell.tsx                 # Sidebar + top bar + Outlet
      Sidebar.tsx                  # Nav links + badges + connection status
    shared/
      SeverityBadge.tsx
      StatusBadge.tsx
      DataTable.tsx
      PageHeader.tsx
      TimeAgo.tsx
    ui/                            # Shadcn/ui generated components
  styles/
    globals.css                    # Tailwind base + shadcn theme
```

## Dependencies to Add

```json
{
  "dependencies": {
    "react-router-dom": "^6.20",
    "@tanstack/react-query": "^5.0",
    "axios": "^1.6",
    "class-variance-authority": "^0.7",
    "clsx": "^2.0",
    "tailwind-merge": "^2.0",
    "lucide-react": "^0.300",
    "date-fns": "^3.0"
  },
  "devDependencies": {
    "tailwindcss": "^3.4",
    "postcss": "^8.4",
    "autoprefixer": "^10.4",
    "@tailwindcss/forms": "^0.5"
  }
}
```

## Design Decisions

**Tokens in memory, not localStorage**: Prevents XSS from stealing tokens. Trade-off: user must re-login on page refresh. Acceptable for a SOC dashboard that's typically kept open continuously.

**TanStack Query + WebSocket invalidation**: WebSocket events trigger `invalidateQueries` rather than directly updating state. This ensures data consistency — the refetch gets the latest server state including any concurrent changes.

**No SSR/Next.js**: This is a SPA behind auth, consumed by SOC analysts. No SEO needed. Vite is already configured and faster for dev.

**Phase A/B split**: Getting core analyst views working first provides immediate value. Operational/admin views are Phase B.
