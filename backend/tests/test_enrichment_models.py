import json
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import (
    AlertORM, AlertResponse, AlertStatus, AttackerProfileORM,
    AttackerProfileResponse, AttackerSessionORM, AttackerSessionResponse,
    IncidentORM, IncidentResponse, IncidentStatus, InteractionDepth,
    SIEMConnectorConfigORM, SIEMConnectorResponse,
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
async def test_attacker_profile_crud(db):
    profile = AttackerProfileORM(
        id=str(uuid.uuid4()), ip_address="192.168.1.100",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.5,
        geo_country="US", geo_city="New York", geo_asn="AS15169",
        ttps=json.dumps([{"mitre_id": "T1110.001", "confidence": 0.9}]),
        known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(profile)
    await db.commit()
    result = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.ip_address == "192.168.1.100"))
    fetched = result.scalar_one()
    assert fetched.threat_score == 0.5
    assert fetched.geo_country == "US"


@pytest.mark.asyncio
async def test_attacker_profile_unique_ip(db):
    p1 = AttackerProfileORM(
        id=str(uuid.uuid4()), ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.0,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(p1)
    await db.commit()
    p2 = AttackerProfileORM(
        id=str(uuid.uuid4()), ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.0,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(p2)
    with pytest.raises(Exception):
        await db.commit()


@pytest.mark.asyncio
async def test_attacker_session_crud(db):
    profile = AttackerProfileORM(
        id="profile-1", ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.0,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(profile)
    await db.commit()
    session = AttackerSessionORM(
        id=str(uuid.uuid4()), attacker_id="profile-1", honeypot_id="hp-1",
        event_ids=json.dumps(["evt-1", "evt-2"]),
        started_at=datetime.now(timezone.utc),
        techniques_observed=json.dumps([{"mitre_id": "T1110.001"}]),
        interaction_depth="deep", deception_awareness_score=0.3,
    )
    db.add(session)
    await db.commit()
    result = await db.execute(select(AttackerSessionORM).where(AttackerSessionORM.attacker_id == "profile-1"))
    fetched = result.scalar_one()
    assert fetched.interaction_depth == "deep"
    assert fetched.deception_awareness_score == 0.3


@pytest.mark.asyncio
async def test_alert_crud(db):
    alert = AlertORM(
        id=str(uuid.uuid4()), title="SSH brute force detected",
        severity="high", status="open",
        source_event_ids=json.dumps(["evt-1"]),
        enrichment_data=json.dumps({"geo": "US"}),
        correlation_rule="KnownThreatActorRule",
        dedup_hash="abc123",
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )
    db.add(alert)
    await db.commit()
    result = await db.execute(select(AlertORM).where(AlertORM.status == "open"))
    fetched = result.scalar_one()
    assert fetched.title == "SSH brute force detected"
    assert fetched.severity == "high"


@pytest.mark.asyncio
async def test_incident_crud(db):
    incident = IncidentORM(
        id=str(uuid.uuid4()), title="Multi-honeypot attack campaign",
        severity="critical", status="open",
        alert_ids=json.dumps(["alert-1", "alert-2"]),
        attacker_ids=json.dumps(["profile-1"]),
        escalation_level="critical", auto_escalated=True,
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )
    db.add(incident)
    await db.commit()
    result = await db.execute(select(IncidentORM).where(IncidentORM.severity == "critical"))
    fetched = result.scalar_one()
    assert fetched.auto_escalated is True


@pytest.mark.asyncio
async def test_siem_connector_config_crud(db):
    connector = SIEMConnectorConfigORM(
        id=str(uuid.uuid4()), name="Splunk Prod",
        connector_type="splunk_hec",
        config=json.dumps({"endpoint": "https://splunk.example.com:8088", "token": "abc"}),
        enabled=True, health_status="healthy", error_count=0,
    )
    db.add(connector)
    await db.commit()
    result = await db.execute(select(SIEMConnectorConfigORM).where(SIEMConnectorConfigORM.name == "Splunk Prod"))
    fetched = result.scalar_one()
    assert fetched.connector_type == "splunk_hec"


def test_attacker_profile_response_parses_json():
    resp = AttackerProfileResponse.model_validate({
        "id": "p1", "ip_address": "1.2.3.4",
        "first_seen": datetime.now(timezone.utc), "last_seen": datetime.now(timezone.utc),
        "total_events": 5, "threat_score": 0.7,
        "geo_country": "US", "geo_city": "NYC", "geo_asn": "AS1",
        "ttps": '[{"mitre_id": "T1110"}]',
        "known_threat_intel": '{"abuseipdb": {"score": 90}}',
        "is_known_malicious": True, "false_positive": False, "notes": None,
    })
    assert resp.ttps == [{"mitre_id": "T1110"}]
    assert resp.known_threat_intel["abuseipdb"]["score"] == 90


def test_alert_response_parses_json():
    resp = AlertResponse.model_validate({
        "id": "a1", "title": "Test", "severity": "high", "status": "open",
        "source_event_ids": '["e1"]',
        "attacker_id": None, "incident_id": None,
        "enrichment_data": '{"geo": "US"}',
        "correlation_rule": "rule1", "dedup_hash": "h1",
        "created_at": datetime.now(timezone.utc), "updated_at": datetime.now(timezone.utc),
        "acknowledged_by": None, "resolved_by": None, "suppressed_until": None,
    })
    assert resp.source_event_ids == ["e1"]
    assert resp.enrichment_data["geo"] == "US"
