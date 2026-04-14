import json
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.campaign import (
    CampaignCreate,
    CampaignResponse,
    CampaignStatus,
    DeceptionCampaignORM,
)


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.mark.asyncio
async def test_campaign_crud(db):
    campaign = DeceptionCampaignORM(
        id=str(uuid.uuid4()),
        title="SSH Lure Campaign",
        status="pending",
        trigger_type="manual",
        trigger_rule=None,
        incident_id="inc-1",
        attacker_id="atk-1",
        target_segments=json.dumps(["seg-1", "seg-2"]),
        campaign_config=json.dumps({"intensity": "high"}),
        deployed_resources=json.dumps({"honeypots": [], "credentials": [], "decoys": []}),
        breadcrumb_chain=json.dumps([]),
        ttl_seconds=7200,
        cooldown_seconds=1800,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(campaign)
    await db.commit()
    result = await db.execute(
        select(DeceptionCampaignORM).where(DeceptionCampaignORM.title == "SSH Lure Campaign")
    )
    fetched = result.scalar_one()
    assert fetched.status == "pending"
    assert fetched.trigger_type == "manual"
    assert fetched.incident_id == "inc-1"
    assert fetched.ttl_seconds == 7200


@pytest.mark.asyncio
async def test_campaign_status_transitions(db):
    cid = str(uuid.uuid4())
    campaign = DeceptionCampaignORM(
        id=cid,
        title="Lateral Movement Trap",
        status=CampaignStatus.pending.value,
        trigger_type="automatic",
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(campaign)
    await db.commit()

    # pending -> active
    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == cid))
    fetched = result.scalar_one()
    fetched.status = CampaignStatus.active.value
    fetched.updated_at = datetime.now(timezone.utc)
    await db.commit()

    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == cid))
    fetched = result.scalar_one()
    assert fetched.status == "active"

    # active -> paused
    fetched.status = CampaignStatus.paused.value
    fetched.updated_at = datetime.now(timezone.utc)
    await db.commit()

    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == cid))
    fetched = result.scalar_one()
    assert fetched.status == "paused"


def test_campaign_response_parses_json():
    resp = CampaignResponse.model_validate({
        "id": "c1",
        "title": "Test Campaign",
        "status": "active",
        "trigger_type": "manual",
        "trigger_rule": None,
        "incident_id": "inc-1",
        "attacker_id": "atk-1",
        "target_segments": '["seg-1", "seg-2"]',
        "campaign_config": '{"intensity": "high"}',
        "deployed_resources": '{"honeypots": ["hp-1"], "credentials": [], "decoys": []}',
        "breadcrumb_chain": '["step1", "step2"]',
        "ttl_seconds": 7200,
        "cooldown_seconds": 1800,
        "expires_at": None,
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc),
        "completed_at": None,
    })
    assert resp.target_segments == ["seg-1", "seg-2"]
    assert resp.campaign_config["intensity"] == "high"
    assert resp.deployed_resources["honeypots"] == ["hp-1"]
    assert resp.breadcrumb_chain == ["step1", "step2"]


def test_campaign_create_validates_template_id():
    req = CampaignCreate(
        analyst_id="analyst-1",
        attacker_id="atk-1",
        template_id="ssh_lure",
        target_segments=["seg-1", "seg-2"],
        title="My Campaign",
    )
    assert req.template_id == "ssh_lure"
    assert req.target_segments == ["seg-1", "seg-2"]
    assert req.title == "My Campaign"

    # title is optional
    req2 = CampaignCreate(
        analyst_id="analyst-1",
        attacker_id="atk-1",
        template_id="credential_breadcrumb",
        target_segments=["seg-3"],
    )
    assert req2.title is None
