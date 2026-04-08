import asyncio
import struct
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.services.dns_sinkhole import DNSSinkhole


@pytest.fixture
def sinkhole():
    return DNSSinkhole(listen_ip="127.0.0.1", listen_port=15353, upstream_dns="8.8.8.8")


def _build_dns_query(domain: str, txn_id: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txn_id, 0x0100, 1, 0, 0, 0)
    question = b""
    for label in domain.split("."):
        question += struct.pack("!B", len(label)) + label.encode()
    question += b"\x00"
    question += struct.pack("!HH", 1, 1)
    return header + question


def test_matches_domain_exact(sinkhole):
    assert sinkhole._matches_domain("evil.com", "evil.com") is True
    assert sinkhole._matches_domain("good.com", "evil.com") is False


def test_matches_domain_wildcard_all(sinkhole):
    assert sinkhole._matches_domain("anything.com", "*") is True
    assert sinkhole._matches_domain("other.org", "*") is True


def test_matches_domain_wildcard_subdomain(sinkhole):
    assert sinkhole._matches_domain("sub.evil.com", "*.evil.com") is True
    assert sinkhole._matches_domain("deep.sub.evil.com", "*.evil.com") is True
    assert sinkhole._matches_domain("evil.com", "*.evil.com") is False
    assert sinkhole._matches_domain("notevil.com", "*.evil.com") is False


def test_add_remove_sinkhole(sinkhole):
    sinkhole.add_sinkhole("evil.com", "127.0.0.1")
    assert "evil.com" in sinkhole.sinkhole_map
    sinkhole.remove_sinkhole("evil.com")
    assert "evil.com" not in sinkhole.sinkhole_map


def test_parse_domain_from_query(sinkhole):
    query = _build_dns_query("www.evil.com")
    domain = sinkhole._parse_query_domain(query)
    assert domain == "www.evil.com"


def test_build_sinkhole_response(sinkhole):
    query = _build_dns_query("evil.com", txn_id=0xABCD)
    sinkhole.add_sinkhole("evil.com", "10.0.0.99")
    response = sinkhole._build_response(query, "10.0.0.99")
    assert response[:2] == struct.pack("!H", 0xABCD)
    assert struct.pack("!4B", 10, 0, 0, 99) in response
