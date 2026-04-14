"""Tests for CampaignOrchestrator."""

import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.campaign import CampaignStatus, DeceptionCampaignORM
from app.models.database import Base
from app.models.enrichment import AttackerProfileORM, IncidentORM
from app.services.campaign_orchestrator import CampaignOrchestrator

TEMPLATE = {
    "id": "lateral_movement_trap",
    "name": "Lateral Movement Trap",
    "trigger_rules": ["LateralMovementRule"],
    "honeypot_types": ["cowrie", "dionaea"],
    "breadcrumb_types": ["credential"],
    "depth": 3,
    "ttl_seconds": 7200,
    "cooldown_seconds": 1800,
}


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
def honeypot_manager():
    mgr = AsyncMock()
    hp_mock = MagicMock()
    hp_mock.id = "hp-deployed-1"
    mgr.deploy.return_value = hp_mock
    mgr.stop.return_value = None
    return mgr


@pytest.fixture
def credential_manager():
    mgr = AsyncMock()
    cred_mock = MagicMock()
    cred_mock.id = "cred-deployed-1"
    mgr.create.return_value = cred_mock
    return mgr


@pytest.fixture
def orchestrator(db_session, honeypot_manager, credential_manager):
    return CampaignOrchestrator(db_session, honeypot_manager, credential_manager)


# ------------------------------------------------------------------
# Tests
# ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_launch_creates_campaign(orchestrator, db_session):
    campaign = await orchestrator.launch(
        attacker_id="atk-1",
        incident_id="inc-1",
        template=TEMPLATE,
        target_segments=["seg-1"],
        trigger_type="correlation",
    )
    assert campaign.id is not None
    assert campaign.status == CampaignStatus.active.value
    assert campaign.attacker_id == "atk-1"


@pytest.mark.asyncio
async def test_launch_calls_deploy(orchestrator, honeypot_manager):
    await orchestrator.launch(
        attacker_id="atk-1",
        incident_id="inc-1",
        template=TEMPLATE,
        target_segments=["seg-1"],
        trigger_type="correlation",
    )
    honeypot_manager.deploy.assert_called()
    assert honeypot_manager.deploy.call_count >= 1


@pytest.mark.asyncio
async def test_launch_calls_credential_create(orchestrator, credential_manager):
    await orchestrator.launch(
        attacker_id="atk-1",
        incident_id="inc-1",
        template=TEMPLATE,
        target_segments=["seg-1"],
        trigger_type="correlation",
    )
    credential_manager.create.assert_called()
    call_kwargs = credential_manager.create.call_args
    assert "username" in call_kwargs.kwargs or len(call_kwargs.args) > 0


@pytest.mark.asyncio
async def test_extend_adds_step(orchestrator, db_session, honeypot_manager):
    campaign = await orchestrator.launch(
        attacker_id="atk-1",
        incident_id="inc-1",
        template=TEMPLATE,
        target_segments=["seg-1"],
        trigger_type="correlation",
    )
    initial_chain = json.loads(campaign.breadcrumb_chain)
    initial_len = len(initial_chain)

    await orchestrator.extend_breadcrumbs(campaign, session=None)

    chain = json.loads(campaign.breadcrumb_chain)
    assert len(chain) == initial_len + 1


@pytest.mark.asyncio
async def test_extend_respects_max_depth(orchestrator, db_session):
    campaign = await orchestrator.launch(
        attacker_id="atk-1",
        incident_id="inc-1",
        template=TEMPLATE,
        target_segments=["seg-1"],
        trigger_type="correlation",
    )
    # Fill chain to max depth
    chain = json.loads(campaign.breadcrumb_chain)
    while len(chain) < TEMPLATE["depth"]:
        chain.append({"depth": len(chain) + 1, "honeypot_id": "hp-x", "credential_id": "c-x", "segment_id": "seg-1"})
    campaign.breadcrumb_chain = json.dumps(chain)
    await db_session.commit()

    await orchestrator.extend_breadcrumbs(campaign, session=None)

    after = json.loads(campaign.breadcrumb_chain)
    assert len(after) == TEMPLATE["depth"]


@pytest.mark.asyncio
async def test_teardown_completes(orchestrator, db_session, honeypot_manager):
    campaign = await orchestrator.launch(
        attacker_id="atk-1",
        incident_id="inc-1",
        template=TEMPLATE,
        target_segments=["seg-1"],
        trigger_type="correlation",
    )
    result = await orchestrator.teardown(campaign.id)
    assert result.status == CampaignStatus.completed.value
    assert result.completed_at is not None
    honeypot_manager.stop.assert_called()


@pytest.mark.asyncio
async def test_pause_and_resume(orchestrator, db_session):
    campaign = await orchestrator.launch(
        attacker_id="atk-1",
        incident_id="inc-1",
        template=TEMPLATE,
        target_segments=["seg-1"],
        trigger_type="correlation",
    )
    paused = await orchestrator.pause(campaign.id)
    assert paused.status == CampaignStatus.paused.value

    resumed = await orchestrator.resume(campaign.id)
    assert resumed.status == CampaignStatus.active.value


@pytest.mark.asyncio
async def test_check_expirations_extends_ttl(orchestrator, db_session):
    campaign = await orchestrator.launch(
        attacker_id="atk-1",
        incident_id="inc-1",
        template=TEMPLATE,
        target_segments=["seg-1"],
        trigger_type="correlation",
    )
    # Set expires_at to the past so it triggers expiration check
    campaign.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
    await db_session.commit()

    # Add an active attacker profile and open incident
    attacker = AttackerProfileORM(
        id="atk-1",
        ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc) - timedelta(hours=1),
        last_seen=datetime.now(timezone.utc),
    )
    incident = IncidentORM(
        id="inc-1",
        title="Test incident",
        severity="high",
        status="open",
    )
    db_session.add(attacker)
    db_session.add(incident)
    await db_session.commit()

    old_expires = campaign.expires_at
    await orchestrator.check_expirations()

    assert campaign.expires_at > old_expires


@pytest.mark.asyncio
async def test_check_expirations_tears_down_expired(orchestrator, db_session, honeypot_manager):
    campaign = await orchestrator.launch(
        attacker_id="atk-absent",
        incident_id="inc-absent",
        template=TEMPLATE,
        target_segments=["seg-1"],
        trigger_type="correlation",
    )
    # Set expires_at well past cooldown
    campaign.expires_at = datetime.now(timezone.utc) - timedelta(seconds=TEMPLATE["cooldown_seconds"] + 100)
    await db_session.commit()

    await orchestrator.check_expirations()

    # Re-fetch to see updated status
    from sqlalchemy import select
    result = await db_session.execute(
        select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign.id)
    )
    refreshed = result.scalar_one()
    assert refreshed.status == CampaignStatus.completed.value


@pytest.mark.asyncio
async def test_has_active_campaign_returns_true(orchestrator, db_session):
    await orchestrator.launch(
        attacker_id="atk-1",
        incident_id="inc-1",
        template=TEMPLATE,
        target_segments=["seg-1"],
        trigger_type="correlation",
    )
    assert await orchestrator.has_active_campaign("atk-1") is True
    assert await orchestrator.has_active_campaign("atk-nonexistent") is False
