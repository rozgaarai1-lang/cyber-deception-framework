# Attack Replay & Forensics Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add timeline assembly and forensic artifact management for attacker session replay, with SHA256-deduplicated file storage and VirusTotal analysis.

**Architecture:** ForensicService assembles timelines from existing HoneypotLogEntryORM + AttackerSessionORM + ForensicArtifactORM records sorted chronologically. Artifacts stored on filesystem at `data/artifacts/{sha256[:2]}/{sha256}` with DB metadata. Log collector triggers artifact capture on file events. API at `/api/forensics`.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy async, filesystem storage, hashlib

---

## File Structure

```
backend/app/
  models/
    forensics.py               # ForensicArtifactORM + schemas
  services/
    forensic_service.py        # ForensicService (capture, timeline, listing)
    log_collector.py           # (modify) Trigger artifact capture on file events
  routers/
    forensics.py               # Forensics API
  core/
    config.py                  # (modify) Add artifacts_dir setting
frontend/src/
  pages/
    AttackerDetailPage.tsx     # (modify) Add Timeline tab + Artifacts card
backend/tests/
  test_forensic_models.py
  test_forensic_service.py
  test_forensics_api.py
```

---

### Task 1: Forensic Models + Config

**Files:**
- Create: `backend/app/models/forensics.py`
- Modify: `backend/app/core/config.py`
- Test: `backend/tests/test_forensic_models.py`

- [ ] **Step 1: Add config setting**

Add to `backend/app/core/config.py` before `class Config:`:
```python
    # Forensics settings
    artifacts_dir: str = "data/artifacts"
```

- [ ] **Step 2: Create forensic models**

Create `backend/app/models/forensics.py` with:

**ForensicArtifactORM** (table "forensic_artifacts"): id (UUID PK), attacker_id (nullable), honeypot_id, session_id (nullable), sha256 (unique), md5, file_name, file_size (Integer), file_type, storage_path, captured_at, vt_result (JSON String nullable, default None).

**ForensicArtifactResponse** (from_attributes): all fields + JSON validator for vt_result.

**SessionTimelineEntry** (Pydantic, NOT ORM): timestamp (datetime), entry_type (str), data (dict).

Follow existing patterns from `app/models/enrichment.py`.

- [ ] **Step 3: Create tests**

Create `backend/tests/test_forensic_models.py` with 4 tests:
1. test_artifact_crud — create + fetch
2. test_artifact_unique_sha256 — duplicate raises
3. test_artifact_response_parses_json — vt_result JSON parsing
4. test_timeline_entry_creation — Pydantic model creates correctly

Standard async DB fixture with all model imports.

- [ ] **Step 4: Run tests, commit**

Run: `cd backend && poetry run pytest tests/test_forensic_models.py -v`
Commit: `feat: add forensic artifact model and timeline entry schema`

---

### Task 2: Forensic Service

**Files:**
- Create: `backend/app/services/forensic_service.py`
- Test: `backend/tests/test_forensic_service.py`

- [ ] **Step 1: Create ForensicService**

`ForensicService(db_session)` with:

**`capture_artifact(honeypot_id, attacker_id, session_id, file_bytes, file_name) -> ForensicArtifactORM`**:
- Compute SHA256 + MD5 of file_bytes
- Check if SHA256 exists in DB → return existing if so (dedup)
- Create directory `{settings.artifacts_dir}/{sha256[:2]}/`
- Write file_bytes to `{settings.artifacts_dir}/{sha256[:2]}/{sha256}`
- Detect file_type: check first bytes for magic numbers (b"MZ"→"PE32", b"\x7fELF"→"ELF", b"#!"→"script", else "unknown")
- Create ForensicArtifactORM with storage_path as relative path
- Commit, return

**`get_timeline(attacker_id, session_id=None) -> list[SessionTimelineEntry]`**:
- Query AttackerSessionORM for attacker (filter session_id if provided)
- For each session: add session_start entry (with honeypot_id, interaction_depth) and session_end entry (with duration if ended_at exists)
- Query HoneypotLogEntryORM matching attacker sessions' honeypot_ids. Filter by source_ip = attacker's ip_address (need to join AttackerProfileORM to get IP)
- Query ForensicArtifactORM for attacker_id
- Add enrichment entry with AttackerProfileORM data (threat_score, ttps, is_known_malicious)
- Sort all entries by timestamp
- Return list[SessionTimelineEntry]

**`list_artifacts(attacker_id=None, honeypot_id=None) -> list[ForensicArtifactORM]`**: Filter + return.

**`get_artifact_content(sha256) -> bytes | None`**: Look up storage_path from DB, read file, return bytes. Return None if not found.

- [ ] **Step 2: Create tests**

Create `backend/tests/test_forensic_service.py` with 7 async tests (DB fixture imports all models including forensics):

1. test_capture_artifact — capture bytes, verify ORM created + file on disk
2. test_capture_artifact_dedup — same SHA256 twice, only 1 record + 1 file
3. test_capture_detects_file_type — PE32 magic bytes detected
4. test_get_timeline_returns_entries — seed attacker + session + log entries, verify timeline has mixed entry_types sorted by timestamp
5. test_get_timeline_session_filter — 2 sessions, filter by session_id, only that session's entries
6. test_list_artifacts_filter — seed artifacts for 2 attackers, filter by attacker_id
7. test_get_artifact_content — capture, then retrieve bytes, verify match

Use `tmp_path` fixture or override `settings.artifacts_dir` to a temp directory for file tests.

- [ ] **Step 3: Run tests, commit**

Run: `cd backend && poetry run pytest tests/test_forensic_service.py -v`
Commit: `feat: add forensic service with artifact capture, timeline assembly, and dedup`

---

### Task 3: Forensics API Router

**Files:**
- Create: `backend/app/routers/forensics.py`
- Modify: `backend/app/main.py` (mount router)
- Test: `backend/tests/test_forensics_api.py`

- [ ] **Step 1: Create forensics router**

`backend/app/routers/forensics.py`:
- `GET /forensics/timeline/{attacker_id}` (viewer) — return list[SessionTimelineEntry]
- `GET /forensics/timeline/{attacker_id}/{session_id}` (viewer) — filtered timeline
- `GET /forensics/artifacts` (viewer) — list with optional attacker_id, honeypot_id query params
- `GET /forensics/artifacts/{sha256}` (analyst) — single artifact metadata, 404 if not found
- `GET /forensics/artifacts/{sha256}/download` (analyst) — StreamingResponse with file content, 404 if not found. Set `Content-Disposition: attachment; filename={file_name}` and `Content-Type: application/octet-stream`.
- `POST /forensics/artifacts/{sha256}/analyze` (responder) — trigger VirusTotal hash lookup via `VirusTotalFeed.lookup_hash(sha256)`, update vt_result, return updated artifact

Use `from fastapi.responses import StreamingResponse` for download.

Mount in main.py: `from app.routers import forensics` + `app.include_router(forensics.router, prefix="/api")`.

- [ ] **Step 2: Create tests**

Create `backend/tests/test_forensics_api.py` with 7 tests. Standard app fixture with auth override + docker mocks + all model imports:

1. test_get_timeline — seed attacker + session + log entry, GET timeline, verify entries present
2. test_get_timeline_empty — nonexistent attacker, verify empty list (not 404)
3. test_list_artifacts — seed 2 artifacts, GET list, verify count
4. test_list_artifacts_filter — seed artifacts for 2 attackers, filter, verify 1
5. test_get_artifact_metadata — seed, GET by sha256, verify fields
6. test_get_artifact_not_found — 404 for nonexistent sha256
7. test_download_artifact — seed artifact + file on disk, GET download, verify bytes match

For download test: override `settings.artifacts_dir` to a temp dir, write a test file there.

- [ ] **Step 3: Run tests, commit**

Run: `cd backend && poetry run pytest tests/test_forensics_api.py -v`
Commit: `feat: add forensics API with timeline, artifacts, and file download`

---

### Task 4: Log Collector Integration

**Files:**
- Modify: `backend/app/services/log_collector.py`

- [ ] **Step 1: Add artifact capture on file events**

In `log_collector.py`, inside `collect_for_honeypot`, after creating the EventORM for entries with event_type `file_download` or `malware_upload`:

```python
            if entry.event_type in ("file_download", "malware_upload"):
                sha256 = entry.details.get("sha256", "")
                if sha256:
                    from app.services.forensic_service import ForensicService
                    from app.models.enrichment import AttackerProfileORM
                    forensic_svc = ForensicService(self.db)
                    # Look up attacker by IP
                    attacker_result = await self.db.execute(
                        select(AttackerProfileORM).where(AttackerProfileORM.ip_address == entry.source_ip)
                    )
                    attacker = attacker_result.scalar_one_or_none()
                    attacker_id = attacker.id if attacker else None
                    # Create metadata-only artifact (no file bytes available from log)
                    await forensic_svc.capture_artifact(
                        honeypot_id=honeypot_id,
                        attacker_id=attacker_id,
                        session_id=entry.session_id,
                        file_bytes=b"",  # metadata only
                        file_name=entry.details.get("filename", entry.details.get("url", "unknown")),
                    )
```

The capture_artifact method handles dedup, so repeated events with the same SHA256 won't create duplicates.

- [ ] **Step 2: Run existing log collector tests to verify no regression**

Run: `cd backend && poetry run pytest tests/test_log_collector.py -v`

- [ ] **Step 3: Commit**

Commit: `feat: integrate forensic artifact capture into log collector for file events`

---

### Task 5: Frontend Timeline + Artifacts

**Files:**
- Modify: `frontend/src/pages/AttackerDetailPage.tsx`

- [ ] **Step 1: Add Timeline tab and Artifacts card**

In AttackerDetailPage, add a new tab "Timeline" alongside existing content. When active:
- Fetch `GET /api/forensics/timeline/{attacker_id}` via TanStack Query
- Render chronological list of entries with visual markers:
  - session_start: blue left border, "Session started on {honeypot_id}"
  - log: gray left border, event_type + details summary
  - artifact: orange left border, file_name + sha256 + download link
  - enrichment: purple left border, threat_score + TTPs
  - session_end: blue left border, "Session ended"

Add an "Artifacts" card below the timeline:
- Fetch `GET /api/forensics/artifacts?attacker_id={id}` 
- Table: file_name, sha256 (truncated + monospace), file_size, file_type, captured_at (TimeAgo)
- Download link per row: `<a href="/api/forensics/artifacts/{sha256}/download">`

- [ ] **Step 2: Verify build**

Run: `cd frontend && npm run build`

- [ ] **Step 3: Commit**

Commit: `feat(frontend): add attacker timeline replay and forensic artifacts view`

---

### Task 6: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add forensics documentation**

Add after the Honeypot Log Parser section:

```markdown
- **Attack Replay & Forensics**:
  - `app/models/forensics.py` — ForensicArtifactORM, SessionTimelineEntry
  - `app/services/forensic_service.py` — artifact capture (SHA256 dedup), timeline assembly, file storage
  - `app/routers/forensics.py` — timeline API, artifact CRUD, file download, VT analysis trigger
  - Artifacts stored at `data/artifacts/{sha256[:2]}/{sha256}` (filesystem, deduplicated)
  - Log collector auto-captures artifact metadata on file_download/malware_upload events
  - Frontend: Timeline tab + Artifacts card in AttackerDetailPage
```

- [ ] **Step 2: Commit**

Commit: `docs: update CLAUDE.md with attack replay & forensics documentation`
