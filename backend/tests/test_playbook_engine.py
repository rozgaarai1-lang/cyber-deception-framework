import pytest
import pytest_asyncio
from pathlib import Path
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.services.playbook_engine import PlaybookEngine
from app.services.audit_logger import AuditLogger


@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def audit_file(tmp_path: Path) -> Path:
    return tmp_path / "audit_chain.jsonl"


@pytest.fixture
def playbook_dir(tmp_path: Path) -> Path:
    d = tmp_path / "playbooks"
    d.mkdir()
    (d / "test_playbook.yml").write_text("""
id: test_playbook
name: "Test Playbook"
description: "For testing"
enabled: true
trigger:
  event_type: "engagement_threshold"
  conditions:
    - field: "payload.interactions_24h"
      operator: "gte"
      value: 50
actions:
  - type: "log_only"
    escalation: "low"
    params:
      message: "Test triggered on {source}"
""")
    (d / "disabled_playbook.yml").write_text("""
id: disabled_playbook
name: "Disabled"
description: "Should not fire"
enabled: false
trigger:
  event_type: "engagement_threshold"
  conditions: []
actions:
  - type: "log_only"
    escalation: "low"
    params:
      message: "Should not appear"
""")
    return d


@pytest_asyncio.fixture
async def engine(db_session, audit_file, playbook_dir):
    logger = AuditLogger(db_session, audit_file)
    eng = PlaybookEngine(db_session, logger, playbook_dir)
    eng.load_playbooks()
    return eng


@pytest.mark.asyncio
async def test_load_playbooks(engine):
    assert "test_playbook" in engine.playbooks
    assert "disabled_playbook" in engine.playbooks


@pytest.mark.asyncio
async def test_event_matches_playbook(engine):
    event = {
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "high",
        "payload": {"interactions_24h": 60, "unique_attackers_24h": 5},
    }
    results = await engine.process_event(event)
    assert len(results) == 1
    assert results[0]["playbook_id"] == "test_playbook"


@pytest.mark.asyncio
async def test_event_no_match(engine):
    event = {
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "low",
        "payload": {"interactions_24h": 10, "unique_attackers_24h": 1},
    }
    results = await engine.process_event(event)
    assert len(results) == 0


@pytest.mark.asyncio
async def test_disabled_playbook_skipped(engine):
    event = {
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "high",
        "payload": {"interactions_24h": 100, "unique_attackers_24h": 10},
    }
    results = await engine.process_event(event)
    playbook_ids = [r["playbook_id"] for r in results]
    assert "disabled_playbook" not in playbook_ids


@pytest.mark.asyncio
async def test_template_variables_resolved(engine, audit_file):
    event = {
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "high",
        "payload": {"interactions_24h": 60, "unique_attackers_24h": 5},
    }
    await engine.process_event(event)
    entries = await engine.audit_logger.get_all()
    assert len(entries) == 1
    assert "hp-001" in entries[0].details
