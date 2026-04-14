# Multi-Tenancy — Design Spec

**Sub-project**: 18a
**Date**: 2026-04-14
**Status**: Approved

## Overview

Row-level multi-tenancy with automatic query scoping. Every tenant's data is isolated via a `tenant_id` column on all operational models. A `TenantDB` session wrapper transparently enforces filtering on all queries and sets `tenant_id` on all inserts. Existing routes migrate by swapping the DB dependency — no query changes needed.

Key capabilities:
- TenantORM with slug-based identification
- UserORM and APIKeyORM gain `tenant_id` (API keys inherit tenant from creator)
- `superadmin` role above `commander` for cross-tenant operations
- TenantDB wrapper: auto-filters selects, auto-sets tenant_id on inserts
- Tiered models (fingerprint profiles, hardening profiles, VM images) support both global (tenant_id=null) and tenant-owned resources
- Superadmin tenant CRUD + seed-admin endpoint
- Default tenant seeded on first startup, existing data migrated to it

## Data Model

### TenantORM

| Field | Type | Description |
|-------|------|-------------|
| id | UUID (PK) | |
| name | String (unique) | Display name |
| slug | String (unique) | URL-safe identifier |
| enabled | Boolean | Disable to freeze tenant |
| created_at | DateTime | |

### Auth Changes

- `UserORM` gets `tenant_id` (String, nullable — null for superadmin)
- `APIKeyORM` gets `tenant_id` (String, nullable — inherited from creating user)
- Role hierarchy: `viewer < analyst < responder < commander < superadmin`
- `CurrentUser` dataclass gets `tenant_id: str | None`
- `get_current_user` extracts `tenant_id` from JWT claims or API key record
- New dependency `require_superadmin` for cross-tenant endpoints

### Tenant-Scoped Models (get `tenant_id` column)

**Strict scoping** (tenant_id NOT NULL for tenant users):
- HoneypotORM, SegmentORM, EventORM, AlertORM, IncidentORM
- AttackerProfileORM, AttackerSessionORM, DeceptionCampaignORM
- SIEMConnectorConfigORM, ContainmentRecordORM, FirewallRuleORM, SinkholeEntryORM
- ApprovalRequestORM, AuditLogORM, ForensicArtifactORM
- CredentialBaitORM, DecoyServiceORM, HoneypotLogEntryORM

**Tiered scoping** (nullable tenant_id — null means global/shared):
- FingerprintProfileORM, HardeningProfileORM, SimulationRunORM, VMImageORM

## TenantDB Scoped Session

### TenantDB (`app/core/tenant_db.py`)

Wraps `AsyncSession` with a `tenant_id`. Enforces isolation automatically:

- **execute() interception**: For SELECT on tenant-scoped models, appends `.where(Model.tenant_id == self.tenant_id)`. For tiered models, appends `.where(or_(Model.tenant_id == self.tenant_id, Model.tenant_id == None))`.
- **add() interception**: For tenant-scoped ORM instances, sets `instance.tenant_id = self.tenant_id` before insert.
- **Passthrough**: All other session methods (`commit`, `flush`, `delete`, `refresh`) delegate unchanged.

### Scoped Model Registry

```python
TENANT_SCOPED_MODELS = {HoneypotORM, SegmentORM, EventORM, AlertORM, ...}
TENANT_TIERED_MODELS = {FingerprintProfileORM, HardeningProfileORM, ...}
```

The wrapper inspects the query's FROM clause to determine model set membership.

### Dependency Injection

```python
async def get_tenant_db(
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> TenantDB:
    if user.tenant_id is None:
        return TenantDB(db, tenant_id=None, scoped=False)
    return TenantDB(db, tenant_id=user.tenant_id, scoped=True)
```

### Superadmin Bypass

Superadmin users (tenant_id=None) get an unscoped `TenantDB` that passes all queries through without filtering. Superadmin-only endpoints use `require_superadmin` dependency.

## API Layer

### Tenant Router (`app/routers/tenants.py`) — superadmin only

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | /api/tenants | List all tenants |
| POST | /api/tenants | Create tenant |
| GET | /api/tenants/{id} | Get tenant detail |
| PUT | /api/tenants/{id} | Update tenant (name, enabled) |
| DELETE | /api/tenants/{id} | Soft-disable tenant (enabled=false) |
| POST | /api/tenants/{id}/seed-admin | Create initial commander user for tenant |

### Registration Flow

1. Superadmin creates tenant via `POST /api/tenants`
2. Superadmin seeds commander user via `POST /api/tenants/{id}/seed-admin`
3. Tenant commander creates additional users via existing `POST /api/auth/register`
4. All tenant user operations automatically scoped by TenantDB

### Existing Route Migration

- All routers switch from `Depends(get_db)` to `Depends(get_tenant_db)`
- No query changes needed — TenantDB handles filtering transparently
- Auth endpoints (`/api/auth/*`) stay on raw `get_db` (login is pre-tenant-context)
- Health endpoint stays on raw `get_db`

## Default Tenant Seeding

On first startup:
1. If no tenants exist, create "Default" tenant (slug: "default")
2. Existing seeded admin user gets `tenant_id=None` (superadmin)
3. A data migration sets all existing rows' `tenant_id` to the default tenant's ID

## Config

```python
    # Multi-tenancy
    default_tenant_name: str = "Default"
    default_tenant_slug: str = "default"
```

## File Structure

```
backend/app/
  models/
    tenant.py              # TenantORM + Pydantic schemas
  core/
    tenant_db.py           # TenantDB scoped session wrapper
    security.py            # (modify) Add superadmin role, tenant_id to CurrentUser
    config.py              # (modify) Add tenant settings
  routers/
    tenants.py             # Tenant CRUD API (superadmin only)
  services/
    auth_service.py        # (modify) Seed default tenant + superadmin
  All existing routers     # (modify) Switch get_db → get_tenant_db
  All existing models      # (modify) Add tenant_id columns
backend/tests/
  test_tenant_models.py
  test_tenant_db.py
  test_tenants_api.py
  test_tenant_isolation.py
```

## Testing Strategy

- Unit tests for TenantORM CRUD and schema validation
- Unit tests for TenantDB: verify auto-filtering on select, auto-setting on insert, tiered model handling, superadmin bypass
- API tests for tenant CRUD endpoints (superadmin only, 403 for non-superadmin)
- Isolation tests: create 2 tenants, insert data for each, verify tenant A cannot see tenant B's data through any endpoint
- Migration test: verify existing data gets default tenant_id after seeding
