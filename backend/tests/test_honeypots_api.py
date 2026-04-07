from unittest.mock import patch, AsyncMock, MagicMock

import pytest


@pytest.mark.asyncio
async def test_create_segment(client):
    response = await client.post("/api/segments", json={
        "id": "seg-001",
        "name": "Test Segment",
        "subnet": "172.20.1.0/24",
    })
    assert response.status_code == 201
    data = response.json()
    assert data["id"] == "seg-001"
    assert data["name"] == "Test Segment"
    assert data["network_id"] == "net-test-123"


@pytest.mark.asyncio
async def test_create_duplicate_segment(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    response = await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1 Dup", "subnet": "172.20.1.0/24",
    })
    assert response.status_code == 409


@pytest.mark.asyncio
async def test_list_segments(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    await client.post("/api/segments", json={
        "id": "seg-002", "name": "Seg 2", "subnet": "172.20.2.0/24",
    })
    response = await client.get("/api/segments")
    assert response.status_code == 200
    assert len(response.json()) == 2


@pytest.mark.asyncio
async def test_get_segment(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    response = await client.get("/api/segments/seg-001")
    assert response.status_code == 200
    data = response.json()
    assert data["segment"]["id"] == "seg-001"
    assert data["honeypots"] == []


@pytest.mark.asyncio
async def test_get_nonexistent_segment(client):
    response = await client.get("/api/segments/seg-999")
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_deploy_honeypot(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    response = await client.post("/api/honeypots", json={
        "segment_id": "seg-001",
        "service_type": "ssh",
    })
    assert response.status_code == 201
    data = response.json()
    assert data["segment_id"] == "seg-001"
    assert data["service_type"] == "ssh"
    assert data["status"] == "running"
    assert data["container_id"] == "container-test-123"


@pytest.mark.asyncio
async def test_deploy_invalid_service_type(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    response = await client.post("/api/honeypots", json={
        "segment_id": "seg-001",
        "service_type": "invalid",
    })
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_deploy_to_nonexistent_segment(client):
    response = await client.post("/api/honeypots", json={
        "segment_id": "seg-999",
        "service_type": "ssh",
    })
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_list_honeypots(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    await client.post("/api/honeypots", json={
        "segment_id": "seg-001", "service_type": "ssh",
    })
    response = await client.get("/api/honeypots")
    assert response.status_code == 200
    assert len(response.json()) == 1


@pytest.mark.asyncio
async def test_stop_honeypot(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    deploy_resp = await client.post("/api/honeypots", json={
        "segment_id": "seg-001", "service_type": "ssh",
    })
    hp_id = deploy_resp.json()["id"]

    response = await client.post(f"/api/honeypots/{hp_id}/stop")
    assert response.status_code == 200
    assert response.json()["status"] == "stopped"


@pytest.mark.asyncio
async def test_get_honeypot_logs(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    deploy_resp = await client.post("/api/honeypots", json={
        "segment_id": "seg-001", "service_type": "ssh",
    })
    hp_id = deploy_resp.json()["id"]

    response = await client.get(f"/api/honeypots/{hp_id}/logs")
    assert response.status_code == 200
    assert "logs" in response.json()


@pytest.mark.asyncio
async def test_remove_honeypot(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    deploy_resp = await client.post("/api/honeypots", json={
        "segment_id": "seg-001", "service_type": "ssh",
    })
    hp_id = deploy_resp.json()["id"]

    response = await client.delete(f"/api/honeypots/{hp_id}")
    assert response.status_code == 204

    list_resp = await client.get("/api/honeypots")
    assert len(list_resp.json()) == 0


@pytest.mark.asyncio
async def test_delete_segment_cascades(client, mock_docker):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    await client.post("/api/honeypots", json={
        "segment_id": "seg-001", "service_type": "ssh",
    })

    mock_net = MagicMock()
    mock_docker.networks.get.return_value = mock_net

    response = await client.delete("/api/segments/seg-001")
    assert response.status_code == 204

    seg_resp = await client.get("/api/segments")
    assert len(seg_resp.json()) == 0
    hp_resp = await client.get("/api/honeypots")
    assert len(hp_resp.json()) == 0


@pytest.mark.asyncio
async def test_suggestion_generate_and_approve(client, mock_docker):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })

    ml_response = [
        {
            "segment_id": "seg-001",
            "service_type": "ssh",
            "priority_score": 0.95,
            "rationale": "high attack volume; very low coverage",
        }
    ]

    with patch("app.routers.suggestions.httpx.AsyncClient") as mock_httpx:
        mock_resp = MagicMock()
        mock_resp.json.return_value = ml_response
        mock_resp.raise_for_status = MagicMock()

        mock_client_instance = AsyncMock()
        mock_client_instance.post = AsyncMock(return_value=mock_resp)
        mock_client_instance.__aenter__ = AsyncMock(return_value=mock_client_instance)
        mock_client_instance.__aexit__ = AsyncMock(return_value=False)
        mock_httpx.return_value = mock_client_instance

        gen_resp = await client.post("/api/suggestions/generate")
        assert gen_resp.status_code == 201
        suggestions = gen_resp.json()
        assert len(suggestions) == 1
        assert suggestions[0]["status"] == "pending"

    sug_id = suggestions[0]["id"]
    approve_resp = await client.post(f"/api/suggestions/{sug_id}/approve")
    assert approve_resp.status_code == 200
    assert approve_resp.json()["suggestion"]["status"] == "deployed"
    assert approve_resp.json()["honeypot"]["segment_id"] == "seg-001"


@pytest.mark.asyncio
async def test_suggestion_reject(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })

    ml_response = [
        {
            "segment_id": "seg-001",
            "service_type": "http",
            "priority_score": 0.5,
            "rationale": "moderate coverage gap",
        }
    ]

    with patch("app.routers.suggestions.httpx.AsyncClient") as mock_httpx:
        mock_resp = MagicMock()
        mock_resp.json.return_value = ml_response
        mock_resp.raise_for_status = MagicMock()

        mock_client_instance = AsyncMock()
        mock_client_instance.post = AsyncMock(return_value=mock_resp)
        mock_client_instance.__aenter__ = AsyncMock(return_value=mock_client_instance)
        mock_client_instance.__aexit__ = AsyncMock(return_value=False)
        mock_httpx.return_value = mock_client_instance

        await client.post("/api/suggestions/generate")

    list_resp = await client.get("/api/suggestions?status=pending")
    sug_id = list_resp.json()[0]["id"]

    reject_resp = await client.post(f"/api/suggestions/{sug_id}/reject")
    assert reject_resp.status_code == 200
    assert reject_resp.json()["status"] == "rejected"

    hp_resp = await client.get("/api/honeypots")
    assert len(hp_resp.json()) == 0
