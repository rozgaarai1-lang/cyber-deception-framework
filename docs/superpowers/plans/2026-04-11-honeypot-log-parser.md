# Honeypot Log Parser Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Parse raw honeypot container logs into structured events that automatically feed the enrichment pipeline, with pluggable parsers for all 8 service types.

**Architecture:** Pluggable parser registry (4 parser classes covering 8 service types) + background polling task that collects logs, parses them, stores structured entries, and generates EventORM records. Parsed log API endpoints added to existing honeypots router.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy async, Docker SDK, regex + JSON parsing

---

## File Structure

```
backend/app/
  models/
    honeypot.py                    # (modify) Add HoneypotLogEntryORM + last_log_offset + schemas
  services/
    log_parsers/
      __init__.py                  # ParsedLogEntry, LogParser protocol, PARSER_REGISTRY
      cowrie.py                    # CowrieParser for SSH
      dionaea.py                   # DionaeaParser for SMB/FTP
      snare.py                     # SNAREParser for HTTP/HTTPS
      generic.py                   # GenericParser for RDP/SMTP/ICS
    log_collector.py               # LogCollector service + event bridge
  routers/
    honeypots.py                   # (modify) Add parsed log endpoints
  core/
    config.py                      # (modify) Add log_collect_interval
backend/tests/
  test_log_parsers.py
  test_log_collector.py
  test_parsed_logs_api.py
```

---

### Task 1: Parser Interface and Cowrie Parser

**Files:**
- Create: `backend/app/services/log_parsers/__init__.py`
- Create: `backend/app/services/log_parsers/cowrie.py`
- Test: `backend/tests/test_log_parsers.py`

- [ ] **Step 1: Write failing tests for ParsedLogEntry and CowrieParser**

Create `backend/tests/test_log_parsers.py`:

```python
import json
from datetime import datetime, timezone

import pytest

from app.services.log_parsers import ParsedLogEntry, PARSER_REGISTRY
from app.services.log_parsers.cowrie import CowrieParser


# --- ParsedLogEntry ---

def test_parsed_log_entry_creation():
    entry = ParsedLogEntry(
        timestamp=datetime.now(timezone.utc),
        source_ip="10.0.0.1",
        event_type="ssh_login_attempt",
        service_type="ssh",
        session_id="abc123",
        details={"username": "root", "password": "admin", "success": False},
    )
    assert entry.source_ip == "10.0.0.1"
    assert entry.event_type == "ssh_login_attempt"
    assert entry.details["username"] == "root"


# --- CowrieParser ---

def test_cowrie_can_parse():
    parser = CowrieParser()
    assert parser.can_parse("ssh") is True
    assert parser.can_parse("http") is False


def test_cowrie_parse_login_attempt():
    parser = CowrieParser()
    log_line = json.dumps({
        "eventid": "cowrie.login.failed",
        "timestamp": "2026-04-10T12:00:00.000000Z",
        "src_ip": "192.168.1.100",
        "username": "root",
        "password": "password123",
        "session": "sess001",
    })
    entries = parser.parse(log_line)
    assert len(entries) == 1
    assert entries[0].event_type == "ssh_login_attempt"
    assert entries[0].source_ip == "192.168.1.100"
    assert entries[0].details["username"] == "root"
    assert entries[0].details["password"] == "password123"
    assert entries[0].details["success"] is False


def test_cowrie_parse_login_success():
    parser = CowrieParser()
    log_line = json.dumps({
        "eventid": "cowrie.login.success",
        "timestamp": "2026-04-10T12:00:00.000000Z",
        "src_ip": "192.168.1.100",
        "username": "admin",
        "password": "secret",
        "session": "sess002",
    })
    entries = parser.parse(log_line)
    assert len(entries) == 1
    assert entries[0].details["success"] is True


def test_cowrie_parse_command():
    parser = CowrieParser()
    log_line = json.dumps({
        "eventid": "cowrie.command.input",
        "timestamp": "2026-04-10T12:01:00.000000Z",
        "src_ip": "192.168.1.100",
        "input": "cat /etc/passwd",
        "session": "sess001",
    })
    entries = parser.parse(log_line)
    assert len(entries) == 1
    assert entries[0].event_type == "ssh_command"
    assert entries[0].details["command"] == "cat /etc/passwd"


def test_cowrie_parse_file_download():
    parser = CowrieParser()
    log_line = json.dumps({
        "eventid": "cowrie.session.file_download",
        "timestamp": "2026-04-10T12:02:00.000000Z",
        "src_ip": "192.168.1.100",
        "url": "http://evil.com/payload.sh",
        "shasum": "a1b2c3d4e5f6",
        "session": "sess001",
    })
    entries = parser.parse(log_line)
    assert len(entries) == 1
    assert entries[0].event_type == "file_download"
    assert entries[0].details["sha256"] == "a1b2c3d4e5f6"


def test_cowrie_parse_session_open():
    parser = CowrieParser()
    log_line = json.dumps({
        "eventid": "cowrie.session.connect",
        "timestamp": "2026-04-10T12:00:00.000000Z",
        "src_ip": "192.168.1.100",
        "session": "sess001",
    })
    entries = parser.parse(log_line)
    assert len(entries) == 1
    assert entries[0].event_type == "session_open"


def test_cowrie_parse_multiline():
    parser = CowrieParser()
    lines = "\n".join([
        json.dumps({"eventid": "cowrie.login.failed", "timestamp": "2026-04-10T12:00:00Z", "src_ip": "10.0.0.1", "username": "root", "password": "p1", "session": "s1"}),
        json.dumps({"eventid": "cowrie.login.failed", "timestamp": "2026-04-10T12:00:01Z", "src_ip": "10.0.0.1", "username": "root", "password": "p2", "session": "s1"}),
    ])
    entries = parser.parse(lines)
    assert len(entries) == 2


def test_cowrie_parse_invalid_json_skipped():
    parser = CowrieParser()
    entries = parser.parse("not json\n{also bad")
    assert len(entries) == 0


def test_cowrie_in_parser_registry():
    assert "ssh" in PARSER_REGISTRY
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_log_parsers.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Create parser interface**

Create `backend/app/services/log_parsers/__init__.py`:

```python
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol


@dataclass
class ParsedLogEntry:
    timestamp: datetime
    source_ip: str
    event_type: str
    service_type: str
    session_id: str | None = None
    details: dict = field(default_factory=dict)


class LogParser(Protocol):
    def can_parse(self, service_type: str) -> bool: ...
    def parse(self, raw_log: str) -> list[ParsedLogEntry]: ...


# Registry populated by parser modules
PARSER_REGISTRY: dict[str, LogParser] = {}


def _register_parsers():
    from app.services.log_parsers.cowrie import CowrieParser
    from app.services.log_parsers.dionaea import DionaeaParser
    from app.services.log_parsers.snare import SNAREParser
    from app.services.log_parsers.generic import GenericParser

    cowrie = CowrieParser()
    PARSER_REGISTRY["ssh"] = cowrie

    dionaea = DionaeaParser()
    PARSER_REGISTRY["smb"] = dionaea
    PARSER_REGISTRY["ftp"] = dionaea

    snare = SNAREParser()
    PARSER_REGISTRY["http"] = snare
    PARSER_REGISTRY["https"] = snare

    generic = GenericParser()
    PARSER_REGISTRY["rdp"] = generic
    PARSER_REGISTRY["smtp"] = generic
    PARSER_REGISTRY["ics"] = generic


_register_parsers()
```

- [ ] **Step 4: Create CowrieParser**

Create `backend/app/services/log_parsers/cowrie.py`:

```python
import json
from datetime import datetime, timezone

from app.services.log_parsers import ParsedLogEntry


class CowrieParser:
    def can_parse(self, service_type: str) -> bool:
        return service_type == "ssh"

    def parse(self, raw_log: str) -> list[ParsedLogEntry]:
        entries = []
        for line in raw_log.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue

            eventid = data.get("eventid", "")
            timestamp = self._parse_timestamp(data.get("timestamp", ""))
            src_ip = data.get("src_ip", "unknown")
            session_id = data.get("session")

            if eventid in ("cowrie.login.failed", "cowrie.login.success"):
                entries.append(ParsedLogEntry(
                    timestamp=timestamp, source_ip=src_ip,
                    event_type="ssh_login_attempt", service_type="ssh",
                    session_id=session_id,
                    details={
                        "username": data.get("username", ""),
                        "password": data.get("password", ""),
                        "success": eventid == "cowrie.login.success",
                    },
                ))
            elif eventid == "cowrie.command.input":
                entries.append(ParsedLogEntry(
                    timestamp=timestamp, source_ip=src_ip,
                    event_type="ssh_command", service_type="ssh",
                    session_id=session_id,
                    details={"command": data.get("input", "")},
                ))
            elif eventid == "cowrie.session.file_download":
                entries.append(ParsedLogEntry(
                    timestamp=timestamp, source_ip=src_ip,
                    event_type="file_download", service_type="ssh",
                    session_id=session_id,
                    details={
                        "url": data.get("url", ""),
                        "sha256": data.get("shasum", ""),
                        "filename": data.get("outfile", ""),
                    },
                ))
            elif eventid == "cowrie.session.connect":
                entries.append(ParsedLogEntry(
                    timestamp=timestamp, source_ip=src_ip,
                    event_type="session_open", service_type="ssh",
                    session_id=session_id, details={},
                ))
            elif eventid == "cowrie.session.closed":
                entries.append(ParsedLogEntry(
                    timestamp=timestamp, source_ip=src_ip,
                    event_type="session_close", service_type="ssh",
                    session_id=session_id,
                    details={"duration": data.get("duration", 0)},
                ))

        return entries

    def _parse_timestamp(self, ts: str) -> datetime:
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            return datetime.now(timezone.utc)
```

- [ ] **Step 5: Create stub parsers so __init__.py imports work**

Create `backend/app/services/log_parsers/dionaea.py`:

```python
import json
from datetime import datetime, timezone

from app.services.log_parsers import ParsedLogEntry


class DionaeaParser:
    def can_parse(self, service_type: str) -> bool:
        return service_type in ("smb", "ftp")

    def parse(self, raw_log: str) -> list[ParsedLogEntry]:
        entries = []
        for line in raw_log.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue

            timestamp = self._parse_timestamp(data.get("timestamp", ""))
            src_ip = data.get("remote_host", data.get("src_ip", "unknown"))
            connection_type = data.get("connection_type", "")
            protocol = data.get("connection_protocol", data.get("protocol", "unknown"))

            if "download" in data.get("eventid", "") or data.get("md5"):
                entries.append(ParsedLogEntry(
                    timestamp=timestamp, source_ip=src_ip,
                    event_type="malware_upload", service_type=protocol if protocol in ("smb", "ftp") else "smb",
                    details={
                        "md5": data.get("md5", ""),
                        "sha256": data.get("sha256", ""),
                        "file_size": data.get("file_size", 0),
                    },
                ))
            elif "exploit" in data.get("eventid", ""):
                entries.append(ParsedLogEntry(
                    timestamp=timestamp, source_ip=src_ip,
                    event_type="exploit_attempt",
                    service_type=protocol if protocol in ("smb", "ftp") else "smb",
                    details={"protocol": protocol, "vulnerability": data.get("exploit", "unknown")},
                ))
            elif src_ip != "unknown":
                svc = "ftp" if "ftp" in protocol.lower() else "smb"
                entries.append(ParsedLogEntry(
                    timestamp=timestamp, source_ip=src_ip,
                    event_type=f"{svc}_connection", service_type=svc,
                    details={"protocol": protocol, "port": data.get("remote_port", 0)},
                ))

        return entries

    def _parse_timestamp(self, ts: str) -> datetime:
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            return datetime.now(timezone.utc)
```

Create `backend/app/services/log_parsers/snare.py`:

```python
import json
from datetime import datetime, timezone

from app.services.log_parsers import ParsedLogEntry


class SNAREParser:
    def can_parse(self, service_type: str) -> bool:
        return service_type in ("http", "https")

    def parse(self, raw_log: str) -> list[ParsedLogEntry]:
        entries = []
        for line in raw_log.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue

            timestamp = self._parse_timestamp(data.get("timestamp", ""))
            src_ip = data.get("peer", data.get("src_ip", "unknown")).split(":")[0] if data.get("peer") else data.get("src_ip", "unknown")

            if data.get("post_data") and any(k in str(data.get("post_data", "")).lower() for k in ("password", "pass", "user", "login")):
                post = data.get("post_data", {})
                if isinstance(post, str):
                    try:
                        post = json.loads(post)
                    except (json.JSONDecodeError, ValueError):
                        post = {"raw": post}
                entries.append(ParsedLogEntry(
                    timestamp=timestamp, source_ip=src_ip,
                    event_type="credential_submission", service_type="http",
                    details={
                        "username": post.get("username", post.get("user", "")),
                        "password": post.get("password", post.get("pass", "")),
                        "form_action": data.get("path", ""),
                    },
                ))
            else:
                entries.append(ParsedLogEntry(
                    timestamp=timestamp, source_ip=src_ip,
                    event_type="http_request", service_type="http",
                    details={
                        "method": data.get("method", "GET"),
                        "path": data.get("path", "/"),
                        "user_agent": data.get("user_agent", ""),
                        "status_code": data.get("status", 200),
                    },
                ))

        return entries

    def _parse_timestamp(self, ts: str) -> datetime:
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            return datetime.now(timezone.utc)
```

Create `backend/app/services/log_parsers/generic.py`:

```python
import re
from datetime import datetime, timezone

from app.services.log_parsers import ParsedLogEntry

IP_PATTERN = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
TIMESTAMP_PATTERNS = [
    re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"),
    re.compile(r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"),
]


class GenericParser:
    def can_parse(self, service_type: str) -> bool:
        return service_type in ("rdp", "smtp", "ics")

    def parse(self, raw_log: str) -> list[ParsedLogEntry]:
        entries = []
        for line in raw_log.strip().split("\n"):
            line = line.strip()
            if not line:
                continue

            ip_match = IP_PATTERN.search(line)
            source_ip = ip_match.group(1) if ip_match else "unknown"

            timestamp = datetime.now(timezone.utc)
            for pattern in TIMESTAMP_PATTERNS:
                ts_match = pattern.search(line)
                if ts_match:
                    try:
                        timestamp = datetime.fromisoformat(ts_match.group(1))
                        if timestamp.tzinfo is None:
                            timestamp = timestamp.replace(tzinfo=timezone.utc)
                    except ValueError:
                        pass
                    break

            if source_ip != "unknown":
                entries.append(ParsedLogEntry(
                    timestamp=timestamp, source_ip=source_ip,
                    event_type="generic_interaction", service_type="generic",
                    details={"raw_line": line[:500]},
                ))

        return entries
```

- [ ] **Step 6: Run tests**

Run: `cd backend && poetry run pytest tests/test_log_parsers.py -v`
Expected: All 10 tests PASS

- [ ] **Step 7: Commit**

```bash
cd backend && git add app/services/log_parsers/ tests/test_log_parsers.py
git commit -m "feat: add pluggable log parsers for Cowrie, Dionaea, SNARE, and generic"
```

---

### Task 2: Remaining Parser Tests

**Files:**
- Modify: `backend/tests/test_log_parsers.py` (add Dionaea, SNARE, Generic tests)

- [ ] **Step 1: Add tests for all parsers**

Append to `backend/tests/test_log_parsers.py`:

```python
from app.services.log_parsers.dionaea import DionaeaParser
from app.services.log_parsers.snare import SNAREParser
from app.services.log_parsers.generic import GenericParser


# --- DionaeaParser ---

def test_dionaea_can_parse():
    parser = DionaeaParser()
    assert parser.can_parse("smb") is True
    assert parser.can_parse("ftp") is True
    assert parser.can_parse("ssh") is False


def test_dionaea_parse_connection():
    parser = DionaeaParser()
    log_line = json.dumps({
        "eventid": "dionaea.connection.tcp.accept",
        "timestamp": "2026-04-10T12:00:00Z",
        "remote_host": "10.0.0.5",
        "connection_protocol": "smb",
        "remote_port": 55123,
    })
    entries = parser.parse(log_line)
    assert len(entries) == 1
    assert entries[0].event_type == "smb_connection"
    assert entries[0].source_ip == "10.0.0.5"


def test_dionaea_parse_malware():
    parser = DionaeaParser()
    log_line = json.dumps({
        "eventid": "dionaea.download.complete",
        "timestamp": "2026-04-10T12:00:00Z",
        "remote_host": "10.0.0.5",
        "md5": "d41d8cd98f00b204e9800998ecf8427e",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb924",
        "file_size": 45056,
    })
    entries = parser.parse(log_line)
    assert len(entries) == 1
    assert entries[0].event_type == "malware_upload"
    assert entries[0].details["sha256"] == "e3b0c44298fc1c149afbf4c8996fb924"


def test_dionaea_in_registry():
    assert "smb" in PARSER_REGISTRY
    assert "ftp" in PARSER_REGISTRY


# --- SNAREParser ---

def test_snare_can_parse():
    parser = SNAREParser()
    assert parser.can_parse("http") is True
    assert parser.can_parse("https") is True
    assert parser.can_parse("ssh") is False


def test_snare_parse_http_request():
    parser = SNAREParser()
    log_line = json.dumps({
        "timestamp": "2026-04-10T12:00:00Z",
        "peer": "10.0.0.5:54321",
        "method": "GET",
        "path": "/admin/login",
        "user_agent": "Mozilla/5.0",
        "status": 200,
    })
    entries = parser.parse(log_line)
    assert len(entries) == 1
    assert entries[0].event_type == "http_request"
    assert entries[0].details["method"] == "GET"
    assert entries[0].details["path"] == "/admin/login"
    assert entries[0].source_ip == "10.0.0.5"


def test_snare_parse_credential_submission():
    parser = SNAREParser()
    log_line = json.dumps({
        "timestamp": "2026-04-10T12:00:00Z",
        "peer": "10.0.0.5:54321",
        "method": "POST",
        "path": "/login",
        "post_data": {"username": "admin", "password": "secret123"},
    })
    entries = parser.parse(log_line)
    assert len(entries) == 1
    assert entries[0].event_type == "credential_submission"
    assert entries[0].details["username"] == "admin"
    assert entries[0].details["password"] == "secret123"


def test_snare_in_registry():
    assert "http" in PARSER_REGISTRY
    assert "https" in PARSER_REGISTRY


# --- GenericParser ---

def test_generic_can_parse():
    parser = GenericParser()
    assert parser.can_parse("rdp") is True
    assert parser.can_parse("smtp") is True
    assert parser.can_parse("ics") is True
    assert parser.can_parse("ssh") is False


def test_generic_parse_extracts_ip():
    parser = GenericParser()
    entries = parser.parse("2026-04-10T12:00:00 Connection from 192.168.1.50 on port 3389\n")
    assert len(entries) == 1
    assert entries[0].source_ip == "192.168.1.50"
    assert entries[0].event_type == "generic_interaction"


def test_generic_parse_no_ip_skipped():
    parser = GenericParser()
    entries = parser.parse("Some log line with no IP address\n")
    assert len(entries) == 0


def test_generic_in_registry():
    assert "rdp" in PARSER_REGISTRY
    assert "smtp" in PARSER_REGISTRY
    assert "ics" in PARSER_REGISTRY
```

- [ ] **Step 2: Run tests**

Run: `cd backend && poetry run pytest tests/test_log_parsers.py -v`
Expected: All 22 tests PASS

- [ ] **Step 3: Commit**

```bash
cd backend && git add tests/test_log_parsers.py
git commit -m "test: add comprehensive parser tests for Dionaea, SNARE, and Generic"
```

---

### Task 3: Log Entry Model and Config

**Files:**
- Modify: `backend/app/models/honeypot.py` (add HoneypotLogEntryORM + last_log_offset + schemas)
- Modify: `backend/app/core/config.py` (add log_collect_interval)

- [ ] **Step 1: Add config setting**

Add to `backend/app/core/config.py` before `class Config:`:

```python
    # Log collection settings
    log_collect_interval: int = 60
```

- [ ] **Step 2: Add HoneypotLogEntryORM to honeypot models**

Add to `backend/app/models/honeypot.py` after `DecoyServiceORM`:

```python
class HoneypotLogEntryORM(Base):
    __tablename__ = "honeypot_log_entries"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    honeypot_id = Column(String, nullable=False)
    service_type = Column(String, nullable=False)
    timestamp = Column(DateTime, nullable=False)
    source_ip = Column(String, nullable=False)
    event_type = Column(String, nullable=False)
    session_id = Column(String, nullable=True)
    details = Column(String, nullable=False, default="{}")
    event_generated = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
```

Add `last_log_offset` column to `HoneypotORM`:

```python
    last_log_offset = Column(Integer, nullable=False, default=0)
```

Add Pydantic schemas:

```python
class HoneypotLogEntryResponse(PydanticBase):
    id: str
    honeypot_id: str
    service_type: str
    timestamp: datetime
    source_ip: str
    event_type: str
    session_id: str | None
    details: dict
    event_generated: bool
    created_at: datetime
    model_config = {"from_attributes": True}

    @field_validator("details", mode="before")
    @classmethod
    def parse_details(cls, v):
        if isinstance(v, str):
            import json
            return json.loads(v)
        return v


class LogStatsResponse(PydanticBase):
    total_entries: int
    unique_ips: int
    event_type_counts: dict[str, int]
    earliest: datetime | None
    latest: datetime | None
```

Add `Boolean` to the SQLAlchemy imports at the top of the file if not already present.

- [ ] **Step 3: Commit**

```bash
cd backend && git add app/models/honeypot.py app/core/config.py
git commit -m "feat: add HoneypotLogEntryORM model and log collection config"
```

---

### Task 4: Log Collector Service

**Files:**
- Create: `backend/app/services/log_collector.py`
- Test: `backend/tests/test_log_collector.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_log_collector.py`:

```python
import json
import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock, AsyncMock

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.honeypot import HoneypotORM, HoneypotLogEntryORM, SegmentORM
from app.models.response import EventORM
from app.services.log_collector import LogCollector, EVENT_TYPE_MAPPING


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot  # noqa: F401
    import app.models.response  # noqa: F401
    import app.models.containment  # noqa: F401
    import app.models.enrichment  # noqa: F401
    import app.models.auth  # noqa: F401
    import app.models.simulation  # noqa: F401
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


def _seed_honeypot(db, hp_id="hp-1", service_type="ssh"):
    hp = HoneypotORM(
        id=hp_id, container_id="container-123", segment_id="seg-1",
        service_type=service_type, status="running", host_port=10000,
        container_image="cowrie/cowrie:latest", last_log_offset=0,
        created_at=datetime.now(timezone.utc),
    )
    db.add(hp)
    return hp


@pytest.mark.asyncio
async def test_event_type_mapping():
    assert EVENT_TYPE_MAPPING["ssh_login_attempt"]["failed"]["event_type"] == "ssh_brute_force"
    assert EVENT_TYPE_MAPPING["ssh_login_attempt"]["success"]["event_type"] == "ssh_login"
    assert EVENT_TYPE_MAPPING["malware_upload"]["event_type"] == "malware_upload"
    assert EVENT_TYPE_MAPPING["credential_submission"]["event_type"] == "credential_theft"


@pytest.mark.asyncio
async def test_collect_creates_log_entries(db):
    _seed_honeypot(db)
    await db.commit()

    mock_docker = MagicMock()
    mock_container = MagicMock()
    cowrie_log = json.dumps({
        "eventid": "cowrie.login.failed",
        "timestamp": "2026-04-10T12:00:00Z",
        "src_ip": "10.0.0.5",
        "username": "root",
        "password": "pass",
        "session": "s1",
    })
    mock_container.logs.return_value = cowrie_log.encode()
    mock_docker.containers.get.return_value = mock_container

    collector = LogCollector(db, mock_docker)
    count = await collector.collect_for_honeypot("hp-1")
    assert count >= 1

    result = await db.execute(select(HoneypotLogEntryORM).where(HoneypotLogEntryORM.honeypot_id == "hp-1"))
    entries = list(result.scalars().all())
    assert len(entries) >= 1
    assert entries[0].source_ip == "10.0.0.5"


@pytest.mark.asyncio
async def test_collect_generates_events(db):
    _seed_honeypot(db)
    await db.commit()

    mock_docker = MagicMock()
    mock_container = MagicMock()
    cowrie_log = json.dumps({
        "eventid": "cowrie.login.failed",
        "timestamp": "2026-04-10T12:00:00Z",
        "src_ip": "10.0.0.5",
        "username": "root",
        "password": "pass",
        "session": "s1",
    })
    mock_container.logs.return_value = cowrie_log.encode()
    mock_docker.containers.get.return_value = mock_container

    collector = LogCollector(db, mock_docker)
    await collector.collect_for_honeypot("hp-1")

    result = await db.execute(select(EventORM))
    events = list(result.scalars().all())
    assert len(events) >= 1
    assert events[0].event_type == "ssh_brute_force"
    assert events[0].source == "10.0.0.5"


@pytest.mark.asyncio
async def test_collect_updates_offset(db):
    _seed_honeypot(db)
    await db.commit()

    mock_docker = MagicMock()
    mock_container = MagicMock()
    mock_container.logs.return_value = json.dumps({
        "eventid": "cowrie.login.failed", "timestamp": "2026-04-10T12:00:00Z",
        "src_ip": "10.0.0.1", "username": "root", "password": "p", "session": "s1",
    }).encode()
    mock_docker.containers.get.return_value = mock_container

    collector = LogCollector(db, mock_docker)
    await collector.collect_for_honeypot("hp-1")

    result = await db.execute(select(HoneypotORM).where(HoneypotORM.id == "hp-1"))
    hp = result.scalar_one()
    assert hp.last_log_offset > 0


@pytest.mark.asyncio
async def test_collect_marks_event_generated(db):
    _seed_honeypot(db)
    await db.commit()

    mock_docker = MagicMock()
    mock_container = MagicMock()
    mock_container.logs.return_value = json.dumps({
        "eventid": "cowrie.login.failed", "timestamp": "2026-04-10T12:00:00Z",
        "src_ip": "10.0.0.1", "username": "root", "password": "p", "session": "s1",
    }).encode()
    mock_docker.containers.get.return_value = mock_container

    collector = LogCollector(db, mock_docker)
    await collector.collect_for_honeypot("hp-1")

    result = await db.execute(select(HoneypotLogEntryORM))
    entries = list(result.scalars().all())
    assert all(e.event_generated for e in entries)


@pytest.mark.asyncio
async def test_collect_all_running(db):
    _seed_honeypot(db, "hp-1", "ssh")
    _seed_honeypot(db, "hp-2", "http")
    await db.commit()

    mock_docker = MagicMock()
    mock_container = MagicMock()
    mock_container.logs.return_value = b""
    mock_docker.containers.get.return_value = mock_container

    collector = LogCollector(db, mock_docker)
    total = await collector.collect_all()
    assert total == 0  # no logs, but no errors
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_log_collector.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Create log collector**

Create `backend/app/services/log_collector.py`:

```python
import asyncio
import json
import uuid
from datetime import datetime, timezone
from functools import partial

import docker
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.honeypot import HoneypotLogEntryORM, HoneypotORM
from app.models.response import EventORM
from app.services.log_parsers import PARSER_REGISTRY, ParsedLogEntry


EVENT_TYPE_MAPPING = {
    "ssh_login_attempt": {
        "failed": {"event_type": "ssh_brute_force", "severity": "medium"},
        "success": {"event_type": "ssh_login", "severity": "high"},
    },
    "ssh_command": {"event_type": "honeypot_interaction", "severity": "medium"},
    "file_download": {"event_type": "malware_upload", "severity": "high"},
    "smb_connection": {"event_type": "honeypot_interaction", "severity": "low"},
    "ftp_connection": {"event_type": "honeypot_interaction", "severity": "low"},
    "malware_upload": {"event_type": "malware_upload", "severity": "critical"},
    "exploit_attempt": {"event_type": "smb_exploit", "severity": "high"},
    "http_request": {"event_type": "honeypot_interaction", "severity": "low"},
    "credential_submission": {"event_type": "credential_theft", "severity": "high"},
    "generic_interaction": {"event_type": "honeypot_interaction", "severity": "low"},
    "session_open": {"event_type": "honeypot_interaction", "severity": "low"},
    "session_close": {"event_type": "honeypot_interaction", "severity": "low"},
}


def _map_to_event(entry: ParsedLogEntry) -> tuple[str, str]:
    """Map a parsed log entry to EventORM event_type + severity."""
    mapping = EVENT_TYPE_MAPPING.get(entry.event_type, {"event_type": "honeypot_interaction", "severity": "low"})
    if isinstance(mapping, dict) and "failed" in mapping:
        # Nested mapping (e.g., ssh_login_attempt)
        success = entry.details.get("success", False)
        sub = mapping["success"] if success else mapping["failed"]
        return sub["event_type"], sub["severity"]
    return mapping["event_type"], mapping["severity"]


class LogCollector:
    def __init__(self, db_session: AsyncSession, docker_client: docker.DockerClient):
        self.db = db_session
        self.docker = docker_client

    async def collect_for_honeypot(self, honeypot_id: str) -> int:
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
        )
        honeypot = result.scalar_one_or_none()
        if not honeypot or not honeypot.container_id:
            return 0

        parser = PARSER_REGISTRY.get(honeypot.service_type)
        if not parser:
            return 0

        try:
            container = await asyncio.to_thread(
                self.docker.containers.get, honeypot.container_id
            )
            tail = max(1, 200)  # fetch last 200 lines each cycle
            raw_logs = await asyncio.to_thread(
                partial(container.logs, tail=tail)
            )
            raw_text = raw_logs.decode("utf-8", errors="replace")
        except Exception:
            return 0

        if not raw_text.strip():
            return 0

        # Parse logs
        lines = raw_text.strip().split("\n")
        offset = honeypot.last_log_offset
        new_lines = lines[offset:]
        if not new_lines:
            return 0

        raw_new = "\n".join(new_lines)
        entries = parser.parse(raw_new)

        count = 0
        for entry in entries:
            # Store parsed log entry
            log_entry = HoneypotLogEntryORM(
                id=str(uuid.uuid4()),
                honeypot_id=honeypot_id,
                service_type=entry.service_type,
                timestamp=entry.timestamp,
                source_ip=entry.source_ip,
                event_type=entry.event_type,
                session_id=entry.session_id,
                details=json.dumps(entry.details),
                event_generated=False,
                created_at=datetime.now(timezone.utc),
            )
            self.db.add(log_entry)

            # Generate EventORM
            event_type, severity = _map_to_event(entry)
            payload = {
                "honeypot_id": honeypot_id,
                "service_type": entry.service_type,
                "session_id": entry.session_id,
                **entry.details,
            }
            event = EventORM(
                id=str(uuid.uuid4()),
                event_type=event_type,
                source=entry.source_ip,
                severity=severity,
                payload=json.dumps(payload),
                processed=False,
                created_at=entry.timestamp,
            )
            self.db.add(event)
            log_entry.event_generated = True
            count += 1

        # Update offset
        honeypot.last_log_offset = len(lines)
        await self.db.commit()
        return count

    async def collect_all(self) -> int:
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.status == "running")
        )
        honeypots = list(result.scalars().all())
        total = 0
        for hp in honeypots:
            count = await self.collect_for_honeypot(hp.id)
            total += count
        return total
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_log_collector.py -v`
Expected: All 6 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/services/log_collector.py tests/test_log_collector.py
git commit -m "feat: add log collector service with event bridge"
```

---

### Task 5: Parsed Log API Endpoints and Background Task

**Files:**
- Modify: `backend/app/routers/honeypots.py` (add parsed log endpoints)
- Modify: `backend/app/main.py` (add background task)
- Test: `backend/tests/test_parsed_logs_api.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_parsed_logs_api.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.honeypot import HoneypotLogEntryORM, HoneypotORM


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot  # noqa: F401
    import app.models.response  # noqa: F401
    import app.models.containment  # noqa: F401
    import app.models.enrichment  # noqa: F401
    import app.models.auth  # noqa: F401
    import app.models.simulation  # noqa: F401
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def app(db):
    from app.main import app as real_app
    async def override_get_db():
        yield db
    real_app.dependency_overrides[get_db] = override_get_db
    from app.core.security import get_current_user, CurrentUser
    async def override_auth():
        return CurrentUser(id="test-admin", username="admin", role="commander")
    real_app.dependency_overrides[get_current_user] = override_auth
    mock_docker = MagicMock()
    from app.routers.segments import get_docker_client as seg_docker
    from app.routers.honeypots import get_docker_client as hp_docker
    from app.routers.suggestions import get_docker_client as sug_docker
    from app.routers.decoys import get_docker_client as decoy_docker
    real_app.dependency_overrides[seg_docker] = lambda: mock_docker
    real_app.dependency_overrides[hp_docker] = lambda: mock_docker
    real_app.dependency_overrides[sug_docker] = lambda: mock_docker
    real_app.dependency_overrides[decoy_docker] = lambda: mock_docker
    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def _seed(db):
    hp = HoneypotORM(
        id="hp-1", container_id="c1", segment_id="seg-1", service_type="ssh",
        status="running", host_port=10000, container_image="cowrie:latest",
        last_log_offset=0, created_at=datetime.now(timezone.utc),
    )
    db.add(hp)
    now = datetime.now(timezone.utc)
    for i in range(5):
        db.add(HoneypotLogEntryORM(
            id=str(uuid.uuid4()), honeypot_id="hp-1", service_type="ssh",
            timestamp=now - timedelta(minutes=i),
            source_ip=f"10.0.0.{i+1}",
            event_type="ssh_login_attempt" if i < 3 else "ssh_command",
            session_id=f"sess-{i}",
            details=json.dumps({"username": "root", "password": f"p{i}"}),
            event_generated=True, created_at=now,
        ))
    await db.commit()


@pytest.mark.asyncio
async def test_get_parsed_logs(client, db):
    await _seed(db)
    resp = await client.get("/api/honeypots/hp-1/logs/parsed")
    assert resp.status_code == 200
    assert len(resp.json()) == 5


@pytest.mark.asyncio
async def test_get_parsed_logs_filter_event_type(client, db):
    await _seed(db)
    resp = await client.get("/api/honeypots/hp-1/logs/parsed?event_type=ssh_command")
    assert resp.status_code == 200
    assert len(resp.json()) == 2
    for entry in resp.json():
        assert entry["event_type"] == "ssh_command"


@pytest.mark.asyncio
async def test_get_parsed_logs_filter_source_ip(client, db):
    await _seed(db)
    resp = await client.get("/api/honeypots/hp-1/logs/parsed?source_ip=10.0.0.1")
    assert resp.status_code == 200
    assert len(resp.json()) == 1


@pytest.mark.asyncio
async def test_get_parsed_logs_limit(client, db):
    await _seed(db)
    resp = await client.get("/api/honeypots/hp-1/logs/parsed?limit=2")
    assert resp.status_code == 200
    assert len(resp.json()) == 2


@pytest.mark.asyncio
async def test_get_parsed_logs_stats(client, db):
    await _seed(db)
    resp = await client.get("/api/honeypots/hp-1/logs/parsed/stats")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_entries"] == 5
    assert data["unique_ips"] == 5
    assert "ssh_login_attempt" in data["event_type_counts"]
    assert "ssh_command" in data["event_type_counts"]


@pytest.mark.asyncio
async def test_get_parsed_logs_not_found(client):
    resp = await client.get("/api/honeypots/nonexistent/logs/parsed")
    assert resp.status_code == 200  # returns empty list, not 404
    assert resp.json() == []
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_parsed_logs_api.py -v`
Expected: FAIL — no route for `/logs/parsed`

- [ ] **Step 3: Add parsed log endpoints to honeypots router**

Add to `backend/app/routers/honeypots.py`:

Import additions at the top:
```python
from app.models.honeypot import HoneypotCreate, HoneypotORM, HoneypotResponse, HoneypotLogEntryORM, HoneypotLogEntryResponse, LogStatsResponse
from sqlalchemy import func
```

Add new endpoints after the existing `get_honeypot_logs` endpoint:

```python
@router.get("/{honeypot_id}/logs/parsed", response_model=list[HoneypotLogEntryResponse])
async def get_parsed_logs(
    honeypot_id: str,
    event_type: str | None = None,
    source_ip: str | None = None,
    limit: int = 100,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    query = select(HoneypotLogEntryORM).where(
        HoneypotLogEntryORM.honeypot_id == honeypot_id
    ).order_by(HoneypotLogEntryORM.timestamp.desc())
    if event_type:
        query = query.where(HoneypotLogEntryORM.event_type == event_type)
    if source_ip:
        query = query.where(HoneypotLogEntryORM.source_ip == source_ip)
    query = query.limit(limit)
    result = await db.execute(query)
    return [HoneypotLogEntryResponse.model_validate(e) for e in result.scalars().all()]


@router.get("/{honeypot_id}/logs/parsed/stats", response_model=LogStatsResponse)
async def get_parsed_log_stats(
    honeypot_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    base = select(HoneypotLogEntryORM).where(HoneypotLogEntryORM.honeypot_id == honeypot_id)

    # Total count
    count_result = await db.execute(
        select(func.count(HoneypotLogEntryORM.id)).where(HoneypotLogEntryORM.honeypot_id == honeypot_id)
    )
    total = count_result.scalar() or 0

    # Unique IPs
    ip_result = await db.execute(
        select(func.count(func.distinct(HoneypotLogEntryORM.source_ip))).where(
            HoneypotLogEntryORM.honeypot_id == honeypot_id
        )
    )
    unique_ips = ip_result.scalar() or 0

    # Event type counts
    type_result = await db.execute(
        select(HoneypotLogEntryORM.event_type, func.count(HoneypotLogEntryORM.id)).where(
            HoneypotLogEntryORM.honeypot_id == honeypot_id
        ).group_by(HoneypotLogEntryORM.event_type)
    )
    event_type_counts = {row[0]: row[1] for row in type_result.all()}

    # Time range
    time_result = await db.execute(
        select(
            func.min(HoneypotLogEntryORM.timestamp),
            func.max(HoneypotLogEntryORM.timestamp),
        ).where(HoneypotLogEntryORM.honeypot_id == honeypot_id)
    )
    time_row = time_result.one()

    return LogStatsResponse(
        total_entries=total,
        unique_ips=unique_ips,
        event_type_counts=event_type_counts,
        earliest=time_row[0],
        latest=time_row[1],
    )
```

- [ ] **Step 4: Add background task to main.py**

Add after the `_auto_escalate_incidents` function:

```python
async def _collect_honeypot_logs():
    from app.services.log_collector import LogCollector
    import docker
    while True:
        try:
            docker_client = docker.from_env()
            async with async_session_factory() as db:
                collector = LogCollector(db, docker_client)
                await collector.collect_all()
        except Exception:
            pass
        await asyncio.sleep(settings.log_collect_interval)
```

Add to the lifespan function:
```python
    log_task = asyncio.create_task(_collect_honeypot_logs())
```

And cancel it in the yield cleanup:
```python
    log_task.cancel()
```

- [ ] **Step 5: Run tests**

Run: `cd backend && poetry run pytest tests/test_parsed_logs_api.py -v`
Expected: All 6 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/routers/honeypots.py app/main.py tests/test_parsed_logs_api.py
git commit -m "feat: add parsed log API endpoints and log collection background task"
```

---

### Task 6: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add log parser documentation**

Add after the Simulation Mode section in CLAUDE.md:

```markdown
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
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with honeypot log parser documentation"
```
