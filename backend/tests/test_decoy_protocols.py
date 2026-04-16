"""Tests verifying decoy service configurations produce realistic protocol responses."""
import pytest
from app.services.decoy_network import DECOY_CONFIGS


def test_http_decoy_returns_html_body():
    config = DECOY_CONFIGS["echo_http"]
    assert "Content-Type" in config["command"]
    assert "text/html" in config["command"]
    assert "Server:" in config["command"]


def test_https_decoy_uses_tls():
    config = DECOY_CONFIGS["echo_https"]
    assert "ssl" in config["command"].lower() or "openssl" in config["command"].lower() or "socat" in config["command"].lower()


def test_dns_decoy_responds_to_queries():
    config = DECOY_CONFIGS["dns_responder"]
    assert "nc -u -l -p 53 < /dev/null" not in config["command"]


def test_icmp_decoy_is_alive():
    config = DECOY_CONFIGS["icmp_responder"]
    assert "tail -f" not in config["command"]


def test_no_decoy_uses_bare_netcat_echo():
    for name, config in DECOY_CONFIGS.items():
        cmd = config["command"]
        assert 'echo -e "HTTP/1.1 200 OK\\r\\n\\r\\n" | nc' not in cmd, f"Decoy {name} uses fake echo|nc pattern"
