import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.campaign import DeceptionCampaignORM
from app.models.enrichment import AttackerProfileORM, AttackerSessionORM
from app.models.honeypot import SegmentORM
from app.services.campaign_orchestrator import CampaignOrchestrator
from app.services.campaign_templates import get_template, get_templates_for_rule
from app.services.enrichment.pipeline import EnrichmentPipeline
from app.services.correlation.engine import CorrelationEngine
from app.services.alert_manager import AlertManager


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
async def test_correlation_match_finds_template():
    templates = get_templates_for_rule("LateralMovementRule")
    assert len(templates) >= 1
    assert templates[0]["id"] == "lateral_movement_trap"


@pytest.mark.asyncio
async def test_auto_trigger_creates_campaign(db):
    # Seed attacker with multi-honeypot activity (triggers MultiHoneypotRule)
    profile = AttackerProfileORM(
        id="atk-auto", ip_address="10.99.0.1",
        first_seen=datetime.now(timezone.utc) - timedelta(hours=2),
        last_seen=datetime.now(timezone.utc),
        total_events=5, threat_score=0.6,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(profile)
    for i, hp in enumerate(["hp-a", "hp-b"]):
        db.add(AttackerSessionORM(
            id=f"sess-{i}", attacker_id="atk-auto", honeypot_id=hp,
            event_ids=json.dumps([f"e{i}"]),
            started_at=datetime.now(timezone.utc) - timedelta(minutes=30),
            techniques_observed=json.dumps([]), interaction_depth="probe",
            deception_awareness_score=0.0,
        ))
    db.add(SegmentORM(id="seg-auto", name="Auto Segment", subnet="10.99.0.0/24"))
    await db.commit()

    # Run pipeline
    pipeline = EnrichmentPipeline(db)
    event = {"source": "10.99.0.1", "event_type": "ssh_brute_force", "severity": "high", "payload": {"honeypot_id": "hp-a"}}
    enriched = await pipeline.enrich(event)
    correlation = CorrelationEngine(db)
    match = await correlation.evaluate(enriched)
    alert_mgr = AlertManager(db)
    alert = await alert_mgr.process(enriched, match)

    # Auto-trigger campaign if template matches
    templates = get_templates_for_rule(match.rule_name)
    if templates:
        mock_hp = AsyncMock()
        hp_obj = MagicMock()
        hp_obj.id = "hp-camp-1"
        mock_hp.deploy.return_value = hp_obj
        mock_hp.stop = AsyncMock()

        mock_cred = AsyncMock()
        cred_obj = MagicMock()
        cred_obj.id = "cred-camp-1"
        mock_cred.create.return_value = cred_obj

        orch = CampaignOrchestrator(db, mock_hp, mock_cred)
        if not await orch.has_active_campaign(enriched.attacker_profile_id):
            campaign = await orch.launch(
                attacker_id=enriched.attacker_profile_id,
                incident_id=alert.incident_id,
                template=templates[0],
                target_segments=["seg-auto"],
                trigger_type="correlation",
            )
            assert campaign.status == "active"
            result = await db.execute(select(DeceptionCampaignORM))
            assert len(list(result.scalars().all())) == 1


@pytest.mark.asyncio
async def test_breadcrumb_extension_on_engagement(db):
    mock_hp = AsyncMock()
    hp_obj = MagicMock()
    hp_obj.id = "hp-ext-1"
    mock_hp.deploy.return_value = hp_obj
    mock_hp.stop = AsyncMock()

    mock_cred = AsyncMock()
    cred_obj = MagicMock()
    cred_obj.id = "cred-ext-1"
    mock_cred.create.return_value = cred_obj

    profile = AttackerProfileORM(
        id="atk-ext", ip_address="10.99.0.2",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.5,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(profile)
    for sid in ["seg-e1", "seg-e2", "seg-e3"]:
        db.add(SegmentORM(id=sid, name=sid, subnet="10.99.0.0/24"))
    await db.commit()

    orch = CampaignOrchestrator(db, mock_hp, mock_cred)
    template = get_template("lateral_movement_trap")
    campaign = await orch.launch(
        attacker_id="atk-ext", incident_id=None,
        template=template, target_segments=["seg-e1"],
        trigger_type="manual",
    )

    initial_len = len(json.loads(campaign.breadcrumb_chain))

    session = AttackerSessionORM(
        id=str(uuid.uuid4()), attacker_id="atk-ext", honeypot_id="hp-ext-1",
        event_ids=json.dumps(["e99"]), started_at=datetime.now(timezone.utc),
        techniques_observed=json.dumps([]), interaction_depth="deep",
        deception_awareness_score=0.0,
    )
    db.add(session)
    await db.commit()

    await orch.extend_breadcrumbs(campaign, session)

    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign.id))
    updated = result.scalar_one()
    assert len(json.loads(updated.breadcrumb_chain)) > initial_len
