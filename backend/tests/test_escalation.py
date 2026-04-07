import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.response import ApprovalRequestORM
from app.services.audit_logger import AuditLogger
from app.services.escalation import EscalationManager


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


@pytest_asyncio.fixture
async def escalation(db_session, audit_file):
    logger = AuditLogger(db_session, audit_file)
    return EscalationManager(db_session, logger)


@pytest.mark.asyncio
async def test_low_does_not_require_approval(escalation):
    assert escalation.requires_approval("low") is False

@pytest.mark.asyncio
async def test_medium_does_not_require_approval(escalation):
    assert escalation.requires_approval("medium") is False

@pytest.mark.asyncio
async def test_high_requires_approval(escalation):
    assert escalation.requires_approval("high") is True

@pytest.mark.asyncio
async def test_critical_requires_approval(escalation):
    assert escalation.requires_approval("critical") is True

@pytest.mark.asyncio
async def test_create_high_approval(escalation, db_session):
    approval = await escalation.create_approval("pb-1", "isolate_segment", "high", "seg-001", {"event": {"source": "hp-001"}}, [])
    assert approval.required_approvals == 1
    assert approval.status == "pending"
    assert approval.timeout_action == "escalate"

@pytest.mark.asyncio
async def test_create_critical_approval(escalation, db_session):
    approval = await escalation.create_approval("pb-1", "isolate_segment", "critical", "seg-001", {}, [])
    assert approval.required_approvals == 2
    assert approval.timeout_action == "reject"

@pytest.mark.asyncio
async def test_approve_high(escalation, db_session):
    approval = await escalation.create_approval("pb-1", "isolate_segment", "high", "seg-001", {}, [])
    result = await escalation.approve(approval.id, "user-1")
    assert result.status == "approved"
    assert result.current_approvals == 1

@pytest.mark.asyncio
async def test_reject(escalation, db_session):
    approval = await escalation.create_approval("pb-1", "isolate_segment", "high", "seg-001", {}, [])
    result = await escalation.reject(approval.id, "user-1", "Not appropriate")
    assert result.status == "rejected"

@pytest.mark.asyncio
async def test_dual_approval_critical(escalation, db_session):
    approval = await escalation.create_approval("pb-1", "isolate_segment", "critical", "seg-001", {}, [])
    result = await escalation.approve(approval.id, "user-1")
    assert result.status == "pending"
    assert result.current_approvals == 1
    result = await escalation.approve(approval.id, "user-2")
    assert result.status == "approved"
    assert result.current_approvals == 2

@pytest.mark.asyncio
async def test_commander_override_approve(escalation, db_session):
    approval = await escalation.create_approval("pb-1", "isolate_segment", "critical", "seg-001", {}, [])
    result = await escalation.override(approval.id, "commander-1", "approve", "Urgent")
    assert result.status == "approved"

@pytest.mark.asyncio
async def test_commander_override_reject(escalation, db_session):
    approval = await escalation.create_approval("pb-1", "isolate_segment", "high", "seg-001", {}, [])
    result = await escalation.override(approval.id, "commander-1", "reject", "Not needed")
    assert result.status == "rejected"

@pytest.mark.asyncio
async def test_check_timeouts_escalate(escalation, db_session):
    approval = await escalation.create_approval("pb-1", "isolate_segment", "high", "seg-001", {}, [])
    approval.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
    await db_session.commit()
    await escalation.check_timeouts()
    result = await db_session.execute(select(ApprovalRequestORM).where(ApprovalRequestORM.id == approval.id))
    original = result.scalar_one()
    assert original.status == "timed_out"
    all_result = await db_session.execute(select(ApprovalRequestORM).where(ApprovalRequestORM.status == "pending"))
    escalated = all_result.scalars().all()
    assert len(escalated) == 1
    assert escalated[0].escalation_level == "critical"

@pytest.mark.asyncio
async def test_check_timeouts_reject(escalation, db_session):
    approval = await escalation.create_approval("pb-1", "isolate_segment", "critical", "seg-001", {}, [])
    approval.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
    await db_session.commit()
    await escalation.check_timeouts()
    result = await db_session.execute(select(ApprovalRequestORM).where(ApprovalRequestORM.id == approval.id))
    updated = result.scalar_one()
    assert updated.status == "timed_out"
