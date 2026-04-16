from unittest.mock import AsyncMock, patch
import pytest
from app.services.ml_client import MLClient


@pytest.mark.asyncio
async def test_predict_anomaly_success():
    client = MLClient()
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock:
        mock.return_value = AsyncMock(status_code=200, json=lambda: {"score": 0.95, "is_anomaly": True})
        result = await client.predict_anomaly({"source_ip": "10.0.0.1"})
        assert result["is_anomaly"] is True
        assert result["source"] == "ml_service"


@pytest.mark.asyncio
async def test_predict_anomaly_fallback_on_error():
    client = MLClient()
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock:
        mock.side_effect = Exception("Connection refused")
        result = await client.predict_anomaly({"source_ip": "10.0.0.1"})
        assert result["source"] == "fallback"
        assert result["is_anomaly"] is False


@pytest.mark.asyncio
async def test_circuit_breaker_opens():
    client = MLClient()
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock:
        mock.side_effect = Exception("down")
        for _ in range(6):
            await client.predict_anomaly({})
        assert client._is_open is True
        # Should return fallback without even trying
        result = await client.predict_threat({})
        assert result["source"] == "fallback"


@pytest.mark.asyncio
async def test_predict_threat_success():
    client = MLClient()
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock:
        mock.return_value = AsyncMock(status_code=200, json=lambda: {"class": "apt", "confidence": 0.92})
        result = await client.predict_threat({"ip": "10.0.0.1"})
        assert result["class"] == "apt"


@pytest.mark.asyncio
async def test_predict_recommend_fallback():
    client = MLClient()
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock:
        mock.side_effect = Exception("timeout")
        result = await client.predict_recommend({})
        assert result["recommendations"] == []
