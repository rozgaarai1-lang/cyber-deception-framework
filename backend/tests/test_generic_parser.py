"""Tests for the generic log parser IP pattern validation."""

from app.services.log_parsers.generic import _IP_PATTERN


def test_ip_pattern_rejects_invalid():
    assert _IP_PATTERN.search("999.999.999.999") is None
    assert _IP_PATTERN.search("256.1.1.1") is None
    assert _IP_PATTERN.search("1.2.3.456") is None


def test_ip_pattern_accepts_valid():
    assert _IP_PATTERN.search("192.168.1.1") is not None
    assert _IP_PATTERN.search("10.0.0.1") is not None
    assert _IP_PATTERN.search("255.255.255.255") is not None
    assert _IP_PATTERN.search("0.0.0.0") is not None
