"""Tests for AbuseIPDB and VirusTotal feed implementations."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.services.enrichment.threat_feeds.abuseipdb import AbuseIPDBFeed
from app.services.enrichment.threat_feeds.virustotal import VirusTotalFeed


def _mock_response(json_data: dict, status_code: int = 200) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_data
    resp.raise_for_status = MagicMock()
    if status_code >= 400:
        resp.raise_for_status.side_effect = Exception(f"HTTP {status_code}")
    return resp


# ---------------------------------------------------------------------------
# AbuseIPDB
# ---------------------------------------------------------------------------


class TestAbuseIPDBFeed:
    @pytest.mark.asyncio
    async def test_lookup_ip_malicious(self):
        mock_resp = _mock_response({
            "data": {"abuseConfidenceScore": 85, "ipAddress": "1.2.3.4"}
        })
        with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp):
            feed = AbuseIPDBFeed(api_key="test-key")
            result = await feed.lookup_ip("1.2.3.4")
        assert result.is_malicious is True
        assert result.confidence == 0.85
        assert result.provider == "abuseipdb"

    @pytest.mark.asyncio
    async def test_lookup_ip_benign(self):
        mock_resp = _mock_response({
            "data": {"abuseConfidenceScore": 0, "ipAddress": "8.8.8.8"}
        })
        with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp):
            feed = AbuseIPDBFeed(api_key="test-key")
            result = await feed.lookup_ip("8.8.8.8")
        assert result.is_malicious is False
        assert result.confidence == 0.0

    @pytest.mark.asyncio
    async def test_lookup_ip_error(self):
        with patch("httpx.AsyncClient.get", new_callable=AsyncMock, side_effect=Exception("timeout")):
            feed = AbuseIPDBFeed(api_key="test-key")
            with pytest.raises(Exception, match="timeout"):
                await feed.lookup_ip("1.2.3.4")

    @pytest.mark.asyncio
    async def test_lookup_hash_returns_none(self):
        feed = AbuseIPDBFeed(api_key="test-key")
        result = await feed.lookup_hash("abc123")
        assert result is None


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------


class TestVirusTotalFeed:
    @pytest.mark.asyncio
    async def test_lookup_ip_malicious(self):
        mock_resp = _mock_response({
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 5, "undetected": 70, "harmless": 5, "suspicious": 0
                    }
                }
            }
        })
        with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp):
            feed = VirusTotalFeed(api_key="test-key")
            result = await feed.lookup_ip("1.2.3.4")
        assert result.is_malicious is True
        assert result.confidence == pytest.approx(5 / 80)
        assert result.provider == "virustotal"

    @pytest.mark.asyncio
    async def test_lookup_ip_clean(self):
        mock_resp = _mock_response({
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0, "undetected": 10, "harmless": 70, "suspicious": 0
                    }
                }
            }
        })
        with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp):
            feed = VirusTotalFeed(api_key="test-key")
            result = await feed.lookup_ip("8.8.8.8")
        assert result.is_malicious is False
        assert result.confidence == 0.0

    @pytest.mark.asyncio
    async def test_lookup_hash_malware(self):
        mock_resp = _mock_response({
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 40, "undetected": 10, "harmless": 10, "suspicious": 0
                    }
                }
            }
        })
        with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp):
            feed = VirusTotalFeed(api_key="test-key")
            result = await feed.lookup_hash("abc123hash")
        assert result is not None
        assert result.is_malicious is True
        assert result.confidence == pytest.approx(40 / 60)

    @pytest.mark.asyncio
    async def test_lookup_hash_not_found(self):
        mock_resp = _mock_response({}, status_code=404)
        with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp):
            feed = VirusTotalFeed(api_key="test-key")
            result = await feed.lookup_hash("nonexistent")
        assert result is None
