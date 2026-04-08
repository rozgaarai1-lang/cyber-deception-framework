import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.containment import ContainmentRecordORM, FirewallRuleORM, SinkholeEntryORM
from app.models.database import Base
from app.services.audit_logger import AuditLogger
from app.services.containment_manager import ContainmentManager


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
def mock_iptables():
    ipt = AsyncMock()
    ipt.add_rule = AsyncMock()
    ipt.remove_rule = AsyncMock()
    ipt.flush_chain = AsyncMock()
    ipt.ensure_chain_exists = AsyncMock()
    return ipt


@pytest.fixture
def mock_sinkhole():
    sh = MagicMock()
    sh.add_sinkhole = MagicMock()
    sh.remove_sinkhole = MagicMock()
    return sh


@pytest.fixture
def audit_file(tmp_path: Path) -> Path:
    return tmp_path / "audit.jsonl"


@pytest_asyncio.fixture
async def manager(db_session, mock_iptables, mock_sinkhole, audit_file):
    logger = AuditLogger(db_session, audit_file)
    return ContainmentManager(db_session, mock_iptables, logger, mock_sinkhole)


@pytest.mark.asyncio
async def test_isolate_segment(manager, mock_iptables, db_session):
    record = await manager.isolate_segment("seg-001", "172.20.1.0/24", ttl=3600, created_by="pb-test")
    assert record.containment_type == "segment_isolation"
    assert record.status == "active"
    assert record.target == "seg-001"
    assert mock_iptables.add_rule.call_count == 2
    result = await db_session.execute(select(FirewallRuleORM).where(FirewallRuleORM.containment_id == record.id))
    rules = result.scalars().all()
    assert len(rules) == 2


@pytest.mark.asyncio
async def test_add_firewall_rule(manager, mock_iptables, db_session):
    record = await manager.add_firewall_rule("-s 10.0.0.5 -j DROP", "both", "10.0.0.5", ttl=1800, created_by="pb-test")
    assert record.containment_type == "firewall_rule"
    mock_iptables.add_rule.assert_called_once()
    result = await db_session.execute(select(FirewallRuleORM).where(FirewallRuleORM.containment_id == record.id))
    assert len(result.scalars().all()) == 1


@pytest.mark.asyncio
async def test_sinkhole_segment(manager, mock_iptables, mock_sinkhole, db_session):
    record = await manager.sinkhole_segment("seg-001", "172.20.1.0/24", ["*.evil.com", "bad.org"], "127.0.0.1", ttl=3600, created_by="pb-test")
    assert record.containment_type == "dns_sinkhole"
    mock_iptables.add_rule.assert_called_once()
    assert mock_sinkhole.add_sinkhole.call_count == 2
    result = await db_session.execute(select(SinkholeEntryORM).where(SinkholeEntryORM.containment_id == record.id))
    assert len(result.scalars().all()) == 2


@pytest.mark.asyncio
async def test_release(manager, mock_iptables, db_session):
    record = await manager.isolate_segment("seg-001", "172.20.1.0/24", ttl=3600, created_by="pb-test")
    released = await manager.release(record.id, reason="manual")
    assert released.status == "released"
    assert released.release_reason == "manual"
    assert released.released_at is not None
    assert mock_iptables.remove_rule.call_count == 2
    result = await db_session.execute(select(FirewallRuleORM).where(FirewallRuleORM.containment_id == record.id))
    for rule in result.scalars().all():
        assert rule.active is False


@pytest.mark.asyncio
async def test_release_sinkhole(manager, mock_iptables, mock_sinkhole, db_session):
    record = await manager.sinkhole_segment("seg-001", "172.20.1.0/24", ["*.evil.com"], "127.0.0.1", ttl=3600, created_by="pb-test")
    await manager.release(record.id)
    mock_sinkhole.remove_sinkhole.assert_called_once_with("*.evil.com")


@pytest.mark.asyncio
async def test_check_expirations(manager, mock_iptables, db_session):
    record = await manager.isolate_segment("seg-001", "172.20.1.0/24", ttl=3600, created_by="pb-test")
    record.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
    await db_session.commit()
    await manager.check_expirations()
    result = await db_session.execute(select(ContainmentRecordORM).where(ContainmentRecordORM.id == record.id))
    updated = result.scalar_one()
    assert updated.status == "released"
    assert updated.release_reason == "expired"


@pytest.mark.asyncio
async def test_flush_all(manager, mock_iptables, db_session):
    await manager.isolate_segment("seg-001", "172.20.1.0/24", ttl=3600, created_by="pb-test")
    await manager.isolate_segment("seg-002", "172.20.2.0/24", ttl=3600, created_by="pb-test")
    count = await manager.flush_all()
    assert count == 2
    mock_iptables.flush_chain.assert_called_once()
    result = await db_session.execute(select(ContainmentRecordORM).where(ContainmentRecordORM.status == "active"))
    assert len(result.scalars().all()) == 0


@pytest.mark.asyncio
async def test_audit_trail_created(manager, audit_file):
    await manager.isolate_segment("seg-001", "172.20.1.0/24", ttl=3600, created_by="pb-test")
    lines = audit_file.read_text().strip().split("\n")
    assert len(lines) >= 1
    entry = json.loads(lines[0])
    assert entry["action_type"] == "isolate_segment"
