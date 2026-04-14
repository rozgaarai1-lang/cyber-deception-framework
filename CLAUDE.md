# Cyber Deception Framework

## Project Architecture

Monorepo with three main components:

### `/backend` — FastAPI Backend
- **Stack**: Python 3.12, FastAPI, uvicorn, SQLAlchemy async, Docker SDK
- **Package manager**: Poetry
- **Entry point**: `app/main.py` — creates the FastAPI app, initializes DB, mounts routers
- **Structure**:
  - `app/routers/` — API route modules (all routes prefixed with `/api`)
    - `health.py` — health check
    - `segments.py` — network segment CRUD
    - `honeypots.py` — honeypot deployment, status, logs
    - `suggestions.py` — ML-driven deployment suggestions
  - `app/models/` — SQLAlchemy ORM models + pydantic schemas
    - `database.py` — async SQLite engine and session
    - `honeypot.py` — Honeypot, Segment, DeploymentSuggestion models
  - `app/services/` — business logic
    - `honeypot_manager.py` — Docker container lifecycle
    - `network_manager.py` — Docker bridge networks per segment
    - `container_configs.py` — 8 service types: Cowrie (SSH), Dionaea (SMB/FTP), SNARE (HTTP/HTTPS), RDPHoney (RDP), Mailoney (SMTP), Conpot (ICS/SCADA)
    - `credential_manager.py` — credential bait management with usage tracking
    - `decoy_network.py` — lightweight decoy services for network realism (echo HTTP, ICMP, DNS)
  - `app/routers/fingerprints.py` — fingerprint profile CRUD (customizable honeypot identity/banners)
  - `app/routers/credentials.py` — credential bait API (create, check, list, delete)
  - `app/routers/decoys.py` — decoy service API (deploy, list, remove per segment)
  - `app/models/honeypot.py` — Honeypot, Segment, DeploymentSuggestion, FingerprintProfile, CredentialBait, DecoyService models
  - `app/core/` — configuration and shared dependencies
  - `tests/` — pytest test suite
- **Response Engine**:
  - `app/services/playbook_engine.py` — YAML playbook loading + trigger evaluation
  - `app/services/escalation.py` — 4-level escalation matrix (low/medium/high/critical)
  - `app/services/audit_logger.py` — cryptographically chained dual-persistence audit log
  - `app/services/actions/` — pluggable action types (log_only, deploy_honeypot, isolate_segment, notify_soc)
  - `app/playbooks/` — YAML playbook definitions
  - `app/routers/events.py` — event ingestion
  - `app/routers/approvals.py` — human-in-the-loop approval workflow
  - `app/routers/playbooks_api.py` — playbook management
  - `app/routers/audit.py` — audit trail query + chain verification
- **Containment System**:
  - `app/services/iptables_manager.py` — CDF-CONTAINMENT iptables chain management
  - `app/services/containment_manager.py` — orchestrates isolation, firewall rules, DNS sinkhole with TTL
  - `app/services/dns_sinkhole.py` — standalone async UDP DNS responder
  - `app/services/actions/firewall_rule.py` — managed firewall rule action
  - `app/services/actions/dns_sinkhole_action.py` — DNS sinkhole action
  - `app/routers/containment.py` — containment lifecycle API (list, release, flush)
- **Incident Enrichment & Alerting**:
  - `app/services/enrichment/pipeline.py` — 4-stage enrichment pipeline orchestrator
  - `app/services/enrichment/providers.py` — GeoIP, historical, threat intel, TTP classifier providers
  - `app/services/enrichment/threat_feeds/` — pluggable threat intel feeds
    - `abuseipdb.py` — AbuseIPDB IP reputation (abuse score, reports, ISP)
    - `virustotal.py` — VirusTotal IP + file hash analysis (malware detection ratios)
  - Circuit breaker (5 failures → 5min cooldown) + rate limiter (1000/day AbuseIPDB, 4/min VT)
  - Background refresh of stale intel for active attacker profiles (hourly)
  - `POST /api/attackers/{id}/refresh-intel` — force refresh for specific attacker
  - `app/services/correlation/engine.py` — correlation engine with 5 built-in rules
  - `app/services/correlation/rules.py` — MultiHoneypot, RapidEscalation, KnownThreatActor, LateralMovement, DeceptionAware
  - `app/services/alert_manager.py` — alert dedup, aggregation, incident grouping, false positive feedback
  - `app/services/siem/connectors.py` — Splunk HEC, Elastic, Syslog/CEF, Webhook connectors
  - `app/services/siem/dispatch_router.py` — routes alerts to enabled SIEM connectors
  - `app/routers/alerts.py` — alert lifecycle API (list, acknowledge, resolve, false-positive, suppress)
  - `app/routers/incidents.py` — incident management API (list, escalate, resolve)
  - `app/routers/attackers.py` — attacker intelligence API (profiles, sessions, notes)
  - `app/routers/siem.py` — SIEM connector management API (CRUD, health, test)
  - `app/models/enrichment.py` — AttackerProfile, AttackerSession, Alert, Incident, SIEMConnectorConfig models
- **Authentication & RBAC**:
  - `app/core/security.py` — get_current_user, require_role dependencies, CurrentUser dataclass
  - `app/models/auth.py` — UserORM, APIKeyORM, role hierarchy, request/response schemas
  - `app/services/auth_service.py` — password hashing (bcrypt), JWT encode/decode, user registration, admin seeding
  - `app/services/api_key_service.py` — API key creation (SHA256 hash storage), validation, revocation
  - `app/routers/auth.py` — login, refresh, register (commander-only), me, password change
  - `app/routers/users.py` — user management CRUD (commander-only)
  - `app/routers/api_keys.py` — API key management (commander creates, users list own)
  - 4-tier role hierarchy: viewer < analyst < responder < commander
  - JWT access tokens (30min) + refresh tokens (7 days) + API keys (X-API-Key header)
  - Default admin account seeded on first startup (admin/changeme)
- **Simulation Mode**:
  - `app/services/simulation_engine.py` — simulation orchestrator (single-event dry-run + batch replay)
  - `app/models/simulation.py` — SimulationRun, SimulationResult models
  - `app/routers/simulations.py` — simulation API (create, list, get results, delete)
  - Processes events through enrichment, correlation, alert computation, and action evaluation without side effects
  - Results stored in isolated simulation tables, never mixed with production data
- **Honeypot Log Parser**:
  - `app/services/log_parsers/` — pluggable parser interface with 4 implementations
    - `cowrie.py` — Cowrie SSH JSON logs (login attempts, commands, file downloads, sessions)
    - `dionaea.py` — Dionaea SMB/FTP JSON logs (connections, malware, exploits)
    - `snare.py` — SNARE HTTP/HTTPS JSON logs (requests, credential submissions)
    - `generic.py` — regex-based fallback for RDP/SMTP/ICS (IP + timestamp extraction)
  - `app/services/log_collector.py` — background polling + event bridge (parsed logs → EventORM → enrichment pipeline)
  - `app/models/honeypot.py` — HoneypotLogEntryORM for structured log storage
  - `GET /api/honeypots/{id}/logs/parsed` — query parsed logs with filters
  - `GET /api/honeypots/{id}/logs/parsed/stats` — log summary statistics
- **Attack Replay & Forensics**:
  - `app/models/forensics.py` — ForensicArtifactORM, SessionTimelineEntry
  - `app/services/forensic_service.py` — artifact capture (SHA256 dedup), timeline assembly, file storage
  - `app/routers/forensics.py` — timeline API, artifact CRUD, file download, VT analysis trigger
  - Artifacts stored at `data/artifacts/{sha256[:2]}/{sha256}` (filesystem, deduplicated)
  - Log collector auto-captures artifact metadata on file_download/malware_upload events
  - Frontend: Timeline tab + Artifacts card in AttackerDetailPage
- **Container Anti-Fingerprinting (Level 2)**:
  - `app/models/hardening.py` — HardeningProfileORM, DockerHardeningConfig, validation schemas
  - `app/services/artifact_generator.py` — Level 2 artifact generation:
    - Level 1: /etc (passwd, shadow, group, hostname, hosts, os-release, machine-id, resolv.conf, nsswitch.conf, sysctl.conf), /proc (version, uptime, cgroup, environ, cmdline, mountinfo), /var/log (syslog, auth.log, kern.log), bash histories, cron, home dirs
    - Level 2: dpkg/rpm package database, binary wtmp/btmp/lastlog login records, fake systemctl/journalctl wrappers, dynamic /proc updater (uptime, loadavg, meminfo, stat), Docker leak removal (/.dockerenv, mountinfo, metadata blocking), TCP/IP sysctl tuning
  - `app/services/hardening_service.py` — orchestrates profile → Docker config (MAC spoofing, ro/rw volume mounts, cap_drop ALL + NET_ADMIN/SYS_ADMIN for leak removal)
  - `app/services/os_templates/` — JSON OS identity templates with 80+ packages, 22 systemd units, sysctl tuning, mountinfo per OS
  - `app/routers/hardening.py` — hardening profile CRUD API + template listing
  - Init wrapper orchestrates 7 phases: Docker leak removal → sysctl tuning → wrapper install → process stubs (exec -a named) → /proc updater → env setup → honeypot exec
  - Artifacts stored at `data/hardening/{honeypot_id}/`, cleaned up on stop
  - Linux hosts: full hardening including /proc mounts. Non-Linux: proc mounts skipped with warning
- **VM-Based Honeypots (Hybrid)**:
  - `app/models/vm_image.py` — VMImageORM, schemas for golden image registry
  - `app/services/vm_manager.py` — VM lifecycle via libvirt (deploy, stop, remove, status)
  - `app/services/vm_image_registry.py` — golden image registration, COW cloning, cloud-init ISO generation
  - `app/services/cloud_init.py` — Jinja2-based cloud-init user-data/meta-data generation
  - `app/services/vm_agent_listener.py` — background task reading virtio-serial sockets from VM agents
  - `app/routers/vm_images.py` — VM image CRUD API
  - `cloud-init/` — Jinja2 templates for VM customization at boot
  - `agent/` — standalone stealth agent for VM honeypots
    - 5 monitors: auth (SSH logins), process (creation), file (modifications/downloads), network (/proc/net/tcp), command (shell children)
    - Transport: virtio-serial primary (invisible to network tools), TCP fallback for dev
    - Stealth: process name `systemd-journald-audit` via prctl, PyInstaller-compiled binary
  - Deployment mode: `deployment_mode: "container" | "vm"` per honeypot
  - Platform detection: auto-detects KVM/libvirt, falls back to container-only on Windows/Mac
  - VM events feed into same EventORM → Enrichment → Correlation → Alert pipeline
- **Deception Orchestration**:
  - `app/models/campaign.py` — DeceptionCampaignORM with lifecycle tracking, breadcrumb chain, TTL/cooldown
  - `app/services/campaign_orchestrator.py` — deploy, extend breadcrumbs, teardown, TTL management
  - `app/services/campaign_templates.py` — 3 built-in templates (lateral_movement_trap, apt_engagement, rapid_response)
  - `app/routers/campaigns.py` — campaign lifecycle API (list, create, pause, resume, teardown, templates)
  - Auto-triggers from correlation engine matches in event ingestion pipeline
  - Dynamic breadcrumb trails extend as attackers engage campaign honeypots
  - ML-recommended honeypot placement via existing recommender model
  - TTL-based lifecycle with incident-linked extension and cooldown teardown
- **Real-time WebSocket Feeds**:
  - `app/core/event_bus.py` — in-process async pub/sub with wildcard channel support
  - `app/services/ws_manager.py` — WebSocket connection + subscription manager
  - `app/routers/ws.py` — WebSocket endpoint at `/ws?token=<jwt>`
  - 6 channels: alerts, incidents, attackers, honeypot:{id}, events, containment
  - JWT authentication on connect, channel-based subscriptions, 30s heartbeat
- **Multi-Tenancy**:
  - `app/models/tenant.py` — TenantORM with slug-based identification
  - `app/core/tenant_db.py` — TenantDB scoped session wrapper with automatic tenant_id filtering and insertion
  - `app/core/security.py` — CurrentUser carries tenant_id from JWT; `get_current_user`, `require_role`, `require_superadmin` dependencies
  - `app/routers/tenants.py` — tenant CRUD (superadmin-only)
  - `app/routers/auth.py` — login, refresh, register (commander-only), password change
  - `app/routers/users.py` — user management CRUD (commander-only)
  - `app/routers/api_keys.py` — API key management
  - Row-level isolation: all 24 operational models have `tenant_id` column; TENANT_SCOPED_MODELS auto-filter per tenant, TENANT_TIERED_MODELS allow global + tenant-owned
  - 22 routers migrated to `get_tenant_db` dependency; 4 exempt (auth, tenants, health, ws)
  - Superadmin role (tenant_id=None) bypasses scoping for cross-tenant access
  - 4-tier role hierarchy: viewer < analyst < responder < commander; superadmin above all
- **Run**: `cd backend && poetry run uvicorn app.main:app --reload --port 8000`
- **Test**: `cd backend && poetry run pytest`
- **Requires**: Docker daemon running for honeypot deployment

### `/frontend` — React Frontend
- **Stack**: React 18, TypeScript, Vite, shadcn/ui + Tailwind CSS, React Router v6, TanStack Query v5
- **Entry point**: `src/main.tsx`
- **Dev proxy**: Vite proxies `/api/*` to `http://localhost:8000`, `/ws` to `ws://localhost:8000`
- **Structure**:
  - `src/hooks/useAuth.tsx` — AuthProvider with JWT token management
  - `src/hooks/useWebSocket.ts` — WebSocket hook with TanStack Query cache invalidation
  - `src/lib/api.ts` — Axios client with auth interceptor and token refresh
  - `src/lib/websocket.ts` — WebSocket client with exponential backoff reconnect
  - `src/components/layout/` — AppShell sidebar layout
  - `src/components/shared/` — SeverityBadge, StatusBadge, PageHeader, TimeAgo
  - `src/pages/` — LoginPage, AlertsPage, IncidentsPage, AttackersPage, HoneypotsPage, ContainmentPage, SimulationsPage, SIEMPage, SettingsPage + detail pages
- **Run**: `cd frontend && npm run dev`
- **Build**: `cd frontend && npm run build`

### `/ml` — ML Analytics Engine
- **Stack**: Python 3.12, scikit-learn, PyTorch, FastAPI, pydantic, numpy
- **Package manager**: Poetry
- **Structure** (domain-grouped):
  - `ml/anomaly/` — anomaly detection (IsolationForest + Autoencoder ensemble)
  - `ml/threat/` — threat sophistication classifier (GBT, 3-class: script_kiddie/intermediate/apt)
  - `ml/recommender/` — honeypot deployment recommender (GBR)
  - `ml/service/` — FastAPI inference service (port 8001)
  - `ml/registry/` — model registry (registry.json in artifacts/)
  - `ml/utils/` — shared preprocessing helpers
  - `ml/artifacts/` — trained model files (.gitignored)
- **Usage**: imported by the backend as a Poetry path dependency
- **Train models**:
  - `cd ml && poetry run python -m ml.anomaly.train --samples 10000`
  - `cd ml && poetry run python -m ml.threat.train --samples 5000`
  - `cd ml && poetry run python -m ml.recommender.train --segments 15`
- **Run inference service**: `cd ml && poetry run uvicorn ml.service.app:app --port 8001`
- **Test**: `cd ml && poetry run pytest`
- **Inference endpoints**:
  - `POST /predict/anomaly` — anomaly score for a network flow
  - `POST /predict/threat` — classify attacker sophistication
  - `POST /predict/recommend` — suggest honeypot deployments
  - `GET /health` — service health check
  - `GET /models` — list loaded model versions

## Dependency Graph

```
frontend  -->  /api proxy  -->  backend  -->  ml (path dependency)
                                          ml/service (port 8001, standalone inference)
```

## Development Setup

1. Install Python 3.12 and Poetry
2. Install Node.js (LTS)
3. Backend: `cd backend && poetry install`
4. Frontend: `cd frontend && npm install`
5. ML: `cd ml && poetry install`

## Conventions

- All backend API routes use the `/api` prefix
- Python code uses pydantic models for data validation
- Frontend uses TypeScript strict mode
