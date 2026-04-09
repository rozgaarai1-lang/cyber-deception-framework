import json
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import AlertORM, IncidentORM, SIEMConnectorConfigORM
from app.services.siem.connectors import (
    DispatchResult,
    ElasticConnector,
    SplunkHECConnector,
    SyslogConnector,
    WebhookConnector,
)
from app.services.siem.dispatch_router import DispatchRouter


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


def _make_alert():
    return AlertORM(
        id=str(uuid.uuid4()), title="Test alert", severity="high", status="open",
        source_event_ids=json.dumps(["e1"]), attacker_id="p1",
        enrichment_data=json.dumps({"threat_score": 0.7}),
        correlation_rule="TestRule", dedup_hash="hash1",
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )


def _make_incident():
    return IncidentORM(
        id=str(uuid.uuid4()), title="Test incident", severity="high", status="open",
        alert_ids=json.dumps(["a1"]), attacker_ids=json.dumps(["p1"]),
        escalation_level="high", auto_escalated=False,
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )


# --- Serialization Tests ---

def test_splunk_hec_serializes():
    connector = SplunkHECConnector({"endpoint": "https://splunk:8088", "token": "abc", "sourcetype": "cdf"})
    alert = _make_alert()
    data = connector.serialize(alert, None)
    parsed = json.loads(data)
    assert parsed["source"] == "cyber-deception-framework"
    assert parsed["sourcetype"] == "cdf"
    assert parsed["event"]["severity"] == "high"


def test_elastic_serializes():
    connector = ElasticConnector({"endpoint": "https://elastic:9200", "index": "cdf-alerts"})
    alert = _make_alert()
    data = connector.serialize(alert, None)
    parsed = json.loads(data)
    assert parsed["event"]["kind"] == "alert"
    assert parsed["threat"]["framework"] == "cyber-deception-framework"


def test_syslog_serializes_cef():
    connector = SyslogConnector({"host": "syslog.local", "port": 514, "protocol": "udp"})
    alert = _make_alert()
    data = connector.serialize(alert, None)
    cef = data.decode("utf-8")
    assert cef.startswith("CEF:0|CDF|CyberDeceptionFramework|1.0|")
    assert "8" in cef  # CEF severity for "high"


def test_webhook_serializes():
    connector = WebhookConnector({"url": "https://hooks.example.com/alert", "headers": {"X-Api-Key": "secret"}})
    alert = _make_alert()
    data = connector.serialize(alert, None)
    parsed = json.loads(data)
    assert parsed["alert"]["severity"] == "high"
    assert parsed["source"] == "cyber-deception-framework"


# --- Dispatch Tests ---

@pytest.mark.asyncio
async def test_splunk_dispatch_success():
    connector = SplunkHECConnector({"endpoint": "https://splunk:8088", "token": "abc"})
    alert = _make_alert()
    payload = connector.serialize(alert, None)
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = AsyncMock(status_code=200, text="OK")
        result = await connector.dispatch(payload)
        assert result.success is True


@pytest.mark.asyncio
async def test_splunk_dispatch_failure():
    connector = SplunkHECConnector({"endpoint": "https://splunk:8088", "token": "abc"})
    alert = _make_alert()
    payload = connector.serialize(alert, None)
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.side_effect = Exception("Connection refused")
        result = await connector.dispatch(payload)
        assert result.success is False
        assert "Connection refused" in result.error


# --- Health Check Tests ---

@pytest.mark.asyncio
async def test_webhook_health_check_healthy():
    connector = WebhookConnector({"url": "https://hooks.example.com/alert"})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = AsyncMock(status_code=200)
        status = await connector.health_check()
        assert status == "healthy"


@pytest.mark.asyncio
async def test_webhook_health_check_unhealthy():
    connector = WebhookConnector({"url": "https://hooks.example.com/alert"})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.side_effect = Exception("Timeout")
        status = await connector.health_check()
        assert status == "unhealthy"


# --- DispatchRouter Tests ---

@pytest.mark.asyncio
async def test_dispatch_router_sends_to_enabled_connectors(db):
    db.add(SIEMConnectorConfigORM(
        id="c1", name="Test Webhook", connector_type="webhook",
        config=json.dumps({"url": "https://hooks.example.com"}),
        enabled=True, health_status="healthy", error_count=0,
    ))
    db.add(SIEMConnectorConfigORM(
        id="c2", name="Disabled Connector", connector_type="webhook",
        config=json.dumps({"url": "https://disabled.example.com"}),
        enabled=False, health_status="healthy", error_count=0,
    ))
    await db.commit()

    router = DispatchRouter(db)
    alert = _make_alert()
    db.add(alert)
    await db.commit()

    with patch("app.services.siem.connectors.WebhookConnector.dispatch", new_callable=AsyncMock) as mock_dispatch:
        mock_dispatch.return_value = DispatchResult(success=True)
        results = await router.dispatch(alert, None)
        assert len(results) == 1
        assert results[0]["connector_name"] == "Test Webhook"
        assert results[0]["success"] is True


@pytest.mark.asyncio
async def test_dispatch_router_tracks_errors(db):
    db.add(SIEMConnectorConfigORM(
        id="c1", name="Flaky", connector_type="webhook",
        config=json.dumps({"url": "https://flaky.example.com"}),
        enabled=True, health_status="healthy", error_count=4,
    ))
    await db.commit()

    router = DispatchRouter(db)
    alert = _make_alert()
    db.add(alert)
    await db.commit()

    with patch("app.services.siem.connectors.WebhookConnector.dispatch", new_callable=AsyncMock) as mock_dispatch:
        mock_dispatch.return_value = DispatchResult(success=False, error="timeout")
        results = await router.dispatch(alert, None)

    result = await db.execute(select(SIEMConnectorConfigORM).where(SIEMConnectorConfigORM.id == "c1"))
    connector = result.scalar_one()
    assert connector.error_count == 5
    assert connector.health_status == "unhealthy"
