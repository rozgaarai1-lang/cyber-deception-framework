import json
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio

from app.models.enrichment import AttackerProfileORM, AttackerSessionORM
from app.models.honeypot import SegmentORM


@pytest_asyncio.fixture
async def seeded_db(db_session):
    """Seed a segment and attacker profile with TTPs."""
    segment = SegmentORM(
        id="seg-1",
        name="DMZ",
        subnet="10.0.1.0/24",
        network_id="net-1",
    )
    db_session.add(segment)

    attacker = AttackerProfileORM(
        id="atk-1",
        ip_address="192.168.1.100",
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
        total_events=42,
        threat_score=0.8,
        ttps=json.dumps(["T1110", "T1046", "T1190", "T1210"]),
    )
    db_session.add(attacker)

    session = AttackerSessionORM(
        id="sess-1",
        attacker_id="atk-1",
        honeypot_id="hp-1",
        started_at=datetime.now(timezone.utc),
        techniques_observed=json.dumps(["T1110"]),
    )
    db_session.add(session)

    await db_session.commit()
    return db_session


def _make_mock_httpx_client(post_return=None, post_side_effect=None):
    """Create a mock httpx.AsyncClient context manager."""
    mock_client_instance = AsyncMock()
    if post_side_effect:
        mock_client_instance.post.side_effect = post_side_effect
    else:
        mock_client_instance.post.return_value = post_return

    mock_client_cm = AsyncMock()
    mock_client_cm.__aenter__ = AsyncMock(return_value=mock_client_instance)
    mock_client_cm.__aexit__ = AsyncMock(return_value=False)
    return mock_client_cm, mock_client_instance


@pytest.mark.asyncio
async def test_generate_suggestions_includes_attacker_context(seeded_db, client):
    """Verify that generate_suggestions returns 201 with enriched results."""
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.raise_for_status = MagicMock()
    mock_response.json.return_value = [
        {
            "segment_id": "seg-1",
            "service_type": "ssh",
            "priority_score": 0.9,
            "rationale": "High SSH attack volume",
        },
    ]

    mock_cm, mock_inst = _make_mock_httpx_client(post_return=mock_response)

    with patch("app.routers.suggestions.httpx.AsyncClient", return_value=mock_cm):
        resp = await client.post("/api/suggestions/generate")

    assert resp.status_code == 201
    data = resp.json()
    assert len(data) == 1
    assert data[0]["service_type"] == "ssh"
    assert data[0]["priority_score"] == 0.9


@pytest.mark.asyncio
async def test_generate_suggestions_sends_attack_stats(seeded_db, client):
    """Verify that the payload sent to ML service includes TTP intelligence."""
    captured_payloads = []

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.raise_for_status = MagicMock()
    mock_response.json.return_value = [
        {
            "segment_id": "seg-1",
            "service_type": "http",
            "priority_score": 0.85,
            "rationale": "HTTP scanning detected",
        },
    ]

    async def capture_post(url, **kwargs):
        captured_payloads.append(kwargs.get("json"))
        return mock_response

    mock_cm, mock_inst = _make_mock_httpx_client(post_side_effect=capture_post)

    with patch("app.routers.suggestions.httpx.AsyncClient", return_value=mock_cm):
        resp = await client.post("/api/suggestions/generate")

    assert resp.status_code == 201
    assert len(captured_payloads) == 1

    payload = captured_payloads[0]
    assert isinstance(payload, list)
    segment_data = payload[0]

    assert "top_attack_techniques" in segment_data
    assert "services_in_demand" in segment_data
    assert "T1110" in segment_data["top_attack_techniques"]
    assert "T1046" in segment_data["top_attack_techniques"]
    assert segment_data["attack_volume_24h"] == 42
    assert "ssh" in segment_data["services_in_demand"]
    assert "http" in segment_data["services_in_demand"]
