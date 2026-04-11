"""Tests for the log collector service."""

import json
import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base


# Import ALL model modules so metadata.create_all sees every table
import app.models.honeypot
import app.models.response
import app.models.containment
import app.models.enrichment
import app.models.auth
import app.models.simulation

from app.models.honeypot import HoneypotLogEntryORM, HoneypotORM
from app.models.response import EventORM
from app.services.log_collector import EVENT_TYPE_MAPPING, LogCollector, _map_to_event
from app.services.log_parsers import ParsedLogEntry


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


def _seed_honeypot(db: AsyncSession, hp_id: str = "hp-001", service_type: str = "ssh") -> HoneypotORM:
    hp = HoneypotORM(
        id=hp_id,
        container_id="container-abc",
        segment_id="seg-001",
        service_type=service_type,
        status="running",
        host_port=10022,
        container_image="cowrie/cowrie:latest",
        last_log_offset=0,
    )
    db.add(hp)
    return hp


def _mock_docker(log_bytes: bytes = b"") -> MagicMock:
    client = MagicMock()
    container = MagicMock()
    container.logs.return_value = log_bytes
    client.containers.get.return_value = container
    return client


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_event_type_mapping():
    """Verify key mappings exist and have correct structure."""
    assert "ssh_login_attempt" in EVENT_TYPE_MAPPING
    assert isinstance(EVENT_TYPE_MAPPING["ssh_login_attempt"], dict)
    assert EVENT_TYPE_MAPPING["ssh_login_attempt"]["failed"] == ("ssh_brute_force", "medium")
    assert EVENT_TYPE_MAPPING["ssh_login_attempt"]["success"] == ("ssh_login", "high")
    assert EVENT_TYPE_MAPPING["ssh_command"] == ("honeypot_interaction", "medium")
    assert EVENT_TYPE_MAPPING["malware_upload"] == ("malware_upload", "critical")
    assert EVENT_TYPE_MAPPING["exploit_attempt"] == ("smb_exploit", "high")
    assert EVENT_TYPE_MAPPING["credential_submission"] == ("credential_theft", "high")


@pytest.mark.asyncio
async def test_collect_creates_log_entries(db_session):
    """Mock container.logs with Cowrie JSON, verify HoneypotLogEntryORM created."""
    _seed_honeypot(db_session)
    await db_session.commit()

    cowrie_line = json.dumps({
        "eventid": "cowrie.login.failed",
        "src_ip": "10.0.0.1",
        "session": "sess-001",
        "timestamp": "2026-01-15T10:30:00.000Z",
        "username": "root",
        "password": "toor",
    })
    docker_client = _mock_docker(cowrie_line.encode("utf-8"))

    collector = LogCollector(db_session, docker_client)
    count = await collector.collect_for_honeypot("hp-001")

    assert count == 1

    result = await db_session.execute(select(HoneypotLogEntryORM))
    entries = result.scalars().all()
    assert len(entries) == 1
    assert entries[0].honeypot_id == "hp-001"
    assert entries[0].event_type == "ssh_login_attempt"
    assert entries[0].source_ip == "10.0.0.1"


@pytest.mark.asyncio
async def test_collect_generates_events(db_session):
    """Verify EventORM created with correct event_type."""
    _seed_honeypot(db_session)
    await db_session.commit()

    cowrie_line = json.dumps({
        "eventid": "cowrie.login.failed",
        "src_ip": "10.0.0.5",
        "session": "sess-002",
        "timestamp": "2026-01-15T10:30:00.000Z",
        "username": "admin",
        "password": "admin",
    })
    docker_client = _mock_docker(cowrie_line.encode("utf-8"))

    collector = LogCollector(db_session, docker_client)
    await collector.collect_for_honeypot("hp-001")

    result = await db_session.execute(select(EventORM))
    events = result.scalars().all()
    assert len(events) == 1
    assert events[0].event_type == "ssh_brute_force"
    assert events[0].severity == "medium"
    assert events[0].source == "honeypot:hp-001"


@pytest.mark.asyncio
async def test_collect_updates_offset(db_session):
    """Verify last_log_offset increases after collection."""
    _seed_honeypot(db_session)
    await db_session.commit()

    cowrie_line = json.dumps({
        "eventid": "cowrie.login.failed",
        "src_ip": "10.0.0.1",
        "session": "sess-003",
        "timestamp": "2026-01-15T10:30:00.000Z",
        "username": "root",
        "password": "pass",
    })
    docker_client = _mock_docker(cowrie_line.encode("utf-8"))

    collector = LogCollector(db_session, docker_client)
    await collector.collect_for_honeypot("hp-001")

    result = await db_session.execute(
        select(HoneypotORM).where(HoneypotORM.id == "hp-001")
    )
    hp = result.scalar_one()
    assert hp.last_log_offset == 1


@pytest.mark.asyncio
async def test_collect_marks_event_generated(db_session):
    """Verify event_generated=True on log entries."""
    _seed_honeypot(db_session)
    await db_session.commit()

    cowrie_line = json.dumps({
        "eventid": "cowrie.command.input",
        "src_ip": "10.0.0.1",
        "session": "sess-004",
        "timestamp": "2026-01-15T10:35:00.000Z",
        "input": "ls -la",
    })
    docker_client = _mock_docker(cowrie_line.encode("utf-8"))

    collector = LogCollector(db_session, docker_client)
    await collector.collect_for_honeypot("hp-001")

    result = await db_session.execute(select(HoneypotLogEntryORM))
    entries = result.scalars().all()
    assert len(entries) == 1
    assert entries[0].event_generated is True


@pytest.mark.asyncio
async def test_collect_all_running(db_session):
    """Two honeypots with empty logs produce no errors."""
    _seed_honeypot(db_session, hp_id="hp-001")
    _seed_honeypot(db_session, hp_id="hp-002")
    await db_session.commit()

    docker_client = _mock_docker(b"")

    collector = LogCollector(db_session, docker_client)
    total = await collector.collect_all()
    assert total == 0

    # Verify no log entries created
    result = await db_session.execute(select(HoneypotLogEntryORM))
    assert len(result.scalars().all()) == 0
