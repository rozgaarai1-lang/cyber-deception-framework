# Authentication & RBAC — Design Spec

**Sub-project**: Authentication & Role-Based Access Control
**Date**: 2026-04-09
**Status**: Approved

## Overview

JWT + API key hybrid authentication with a 4-tier role hierarchy (viewer < analyst < responder < commander) mapped to SOC team structure. Uses FastAPI's `Depends()` pattern for auth resolution and role enforcement. Passwords hashed with bcrypt via passlib. Self-contained — no external auth server.

Key capabilities:
- JWT access/refresh token authentication for human users
- API key authentication for service-to-service integrations (ML service, SIEM connectors)
- 4-tier role hierarchy matching the existing escalation matrix
- Role enforcement via dependency injection — no middleware, follows existing patterns
- Auto-seed default commander account on first startup
- All existing endpoints protected with appropriate role requirements

## Data Models

### UserORM

| Field | Type | Description |
|-------|------|-------------|
| id | UUID (PK) | |
| username | String (unique) | Login username |
| email | String (unique) | User email |
| hashed_password | String | bcrypt hash via passlib |
| role | String (enum) | viewer / analyst / responder / commander |
| is_active | Boolean | Account enabled/disabled |
| created_at | DateTime | |
| last_login_at | DateTime (nullable) | |

### APIKeyORM

| Field | Type | Description |
|-------|------|-------------|
| id | UUID (PK) | |
| name | String | Display name for the key |
| key_hash | String | SHA256 of the full key — plaintext never stored |
| key_prefix | String | First 8 chars for identification (e.g., `cdf_ab12...`) |
| role | String (enum) | viewer / analyst / responder / commander |
| is_active | Boolean | Key enabled/disabled |
| created_by | String | User ID of creator |
| created_at | DateTime | |
| last_used_at | DateTime (nullable) | |

## Authentication Flows

### JWT Flow (Human Users)

1. `POST /api/auth/login` with `{username, password}`
2. Backend verifies password against bcrypt hash
3. Returns `{access_token, refresh_token, token_type: "bearer", role}`
4. Access token: 30 minute expiry, JWT claims: `{sub: user_id, role, exp, type: "access"}`
5. Refresh token: 7 day expiry, JWT claims: `{sub: user_id, type: "refresh"}`
6. Client sends `Authorization: Bearer <access_token>` on subsequent requests
7. `POST /api/auth/refresh` with refresh token → new access token

### API Key Flow (Service Integrations)

1. Commander creates key via `POST /api/keys` → response includes plaintext key once
2. Backend stores SHA256 hash + first 8 chars prefix
3. Client sends `X-API-Key: cdf_xxxxxxxx...` header on requests
4. Backend hashes received key, looks up by hash, extracts role
5. No token exchange — stateless per-request auth

### Auth Resolution Order

Single FastAPI dependency `get_current_user()`:
1. Check `Authorization: Bearer <jwt>` header → decode JWT, validate, return user
2. Check `X-API-Key` header → hash, lookup, return synthetic user from key
3. Neither present → HTTP 401

Returns `CurrentUser(id, username, role)` dataclass used by all downstream dependencies.

## Role Hierarchy

```
commander > responder > analyst > viewer
```

`require_role(minimum_role)` dependency factory checks resolved user's role against hierarchy. A commander passes any role check. A viewer only passes `require_role("viewer")`.

### Role-to-Endpoint Mapping

| Role | Permissions |
|------|------------|
| viewer | All GET endpoints (read-only access to everything) |
| analyst | viewer + acknowledge/resolve alerts, add attacker notes, mark false positives |
| responder | analyst + approve escalations, deploy/stop/remove honeypots, manage containment, deploy decoys, manage credentials |
| commander | responder + override approvals, flush containment, manage playbooks, CRUD users/API keys, SIEM connector config, fingerprint profiles |

### Unprotected Endpoints

- `POST /api/auth/login`
- `POST /api/auth/refresh`
- `GET /api/health`

## API Endpoints

### Auth Router (`/api/auth`)

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| POST | /login | none | Authenticate, return tokens |
| POST | /refresh | none (refresh token in body) | Exchange refresh → access token |
| POST | /register | commander | Create new user account |
| GET | /me | any authenticated | Current user profile |
| PUT | /me/password | any authenticated | Change own password |

### Users Router (`/api/users`) — commander only

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | / | List all users |
| GET | /{user_id} | Get user detail |
| PUT | /{user_id}/role | Change user role |
| PUT | /{user_id}/active | Enable/disable user |
| DELETE | /{user_id} | Remove user |

### API Keys Router (`/api/keys`)

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | / | any authenticated | List keys (commanders see all, others see own) |
| POST | / | commander | Create new API key (returns plaintext once) |
| DELETE | /{key_id} | commander | Revoke key |

## Integration with Existing Routers

Every existing router gets auth dependencies added to route functions. No business logic changes — only adding `Depends(get_current_user)` or `Depends(require_role("..."))` parameters.

### Specific protections:

**Viewer-level (GET only):**
- `GET /api/events`, `GET /api/alerts`, `GET /api/incidents`, `GET /api/attackers/*`
- `GET /api/honeypots`, `GET /api/segments`, `GET /api/suggestions`
- `GET /api/containment/*`, `GET /api/audit/*`, `GET /api/playbooks`
- `GET /api/siem/connectors`, `GET /api/fingerprints`, `GET /api/credentials`, `GET /api/decoys`

**Analyst-level:**
- `POST /api/alerts/{id}/acknowledge`, `POST /api/alerts/{id}/resolve`, `POST /api/alerts/{id}/false-positive`, `POST /api/alerts/{id}/suppress`
- `POST /api/incidents/{id}/resolve`
- `POST /api/attackers/{id}/notes`, `POST /api/attackers/{id}/false-positive`

**Responder-level:**
- `POST /api/events` (event ingestion)
- `POST /api/honeypots`, `POST /api/honeypots/{id}/stop`, `DELETE /api/honeypots/{id}`
- `POST /api/approvals/{id}/approve`, `POST /api/approvals/{id}/reject`
- `POST /api/containment/*`, `POST /api/decoys`, `DELETE /api/decoys/{id}`
- `POST /api/suggestions/{id}/approve`, `POST /api/suggestions/{id}/reject`
- `POST /api/incidents/{id}/escalate`
- `POST /api/credentials`, `POST /api/credentials/check`, `DELETE /api/credentials/{id}`

**Commander-level:**
- `POST /api/approvals/{id}/override`
- `POST /api/containment/flush`
- `POST /api/playbooks/{id}/enable`, `POST /api/playbooks/{id}/disable`
- All SIEM connector management (POST/PUT/DELETE `/api/siem/connectors/*`)
- All fingerprint profile management (POST/PUT/DELETE `/api/fingerprints/*`)
- `POST /api/suggestions/generate`
- All user and API key management

## Startup Seeding

On first startup (empty users table), auto-create:
- Username: `admin`
- Password: `changeme`
- Role: `commander`
- Log warning: `"Default admin account created — change password immediately"`

## Password Handling

- Library: `passlib` with bcrypt scheme
- Hash on registration/password change
- Verify on login
- No plaintext storage anywhere

## JWT Configuration

- Library: `python-jose` with HS256 algorithm
- Secret key: `settings.jwt_secret_key` (must be set via environment variable)
- Access token expiry: `settings.jwt_access_token_expire_minutes` (default 30)
- Refresh token expiry: `settings.jwt_refresh_token_expire_days` (default 7)

## File Structure

```
backend/app/
  models/
    auth.py                    # UserORM, APIKeyORM, Pydantic schemas
  services/
    auth_service.py            # Password hashing, JWT encode/decode, user CRUD
    api_key_service.py         # API key creation, validation, CRUD
  routers/
    auth.py                    # Login, refresh, register, me, password change
    users.py                   # User management (commander only)
    api_keys.py                # API key management
  core/
    security.py                # get_current_user, require_role dependencies
    config.py                  # (modify) Add JWT/auth settings
  # Existing routers modified to add auth dependencies
backend/tests/
  test_auth_models.py
  test_auth_service.py
  test_api_key_service.py
  test_auth_api.py
  test_users_api.py
  test_api_keys_api.py
  test_role_enforcement.py     # Verify each role can/can't access appropriate endpoints
```

## Testing Strategy

- Unit tests for password hashing, JWT encode/decode
- Unit tests for API key creation and validation
- Integration tests for login/refresh/register flows
- Integration tests for user and API key CRUD
- Role enforcement tests: for each role level, verify access to allowed endpoints and 403 on forbidden endpoints
- Seeding test: verify admin account created on empty DB
