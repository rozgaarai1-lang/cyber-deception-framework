import pytest
from app.services.container_configs import CONTAINER_CONFIGS, VALID_SERVICE_TYPES


def test_ssh_config_exists():
    assert "ssh" in CONTAINER_CONFIGS
    assert CONTAINER_CONFIGS["ssh"].image == "cowrie/cowrie:latest"
    assert CONTAINER_CONFIGS["ssh"].internal_port == 2222


def test_smb_config_exists():
    assert "smb" in CONTAINER_CONFIGS
    assert CONTAINER_CONFIGS["smb"].internal_port == 445


def test_http_config_exists():
    assert "http" in CONTAINER_CONFIGS
    assert CONTAINER_CONFIGS["http"].internal_port == 80


def test_rdp_config_exists():
    assert "rdp" in CONTAINER_CONFIGS
    cfg = CONTAINER_CONFIGS["rdp"]
    assert cfg.internal_port == 3389


def test_smtp_config_exists():
    assert "smtp" in CONTAINER_CONFIGS
    cfg = CONTAINER_CONFIGS["smtp"]
    assert cfg.internal_port == 25


def test_ics_config_exists():
    assert "ics" in CONTAINER_CONFIGS
    cfg = CONTAINER_CONFIGS["ics"]
    assert cfg.internal_port == 502


def test_ftp_config_exists():
    assert "ftp" in CONTAINER_CONFIGS
    cfg = CONTAINER_CONFIGS["ftp"]
    assert cfg.internal_port == 21


def test_https_config_exists():
    assert "https" in CONTAINER_CONFIGS
    cfg = CONTAINER_CONFIGS["https"]
    assert cfg.internal_port == 443


def test_valid_service_types_matches_configs():
    assert VALID_SERVICE_TYPES == set(CONTAINER_CONFIGS.keys())


def test_all_configs_have_required_fields():
    for name, cfg in CONTAINER_CONFIGS.items():
        assert cfg.image, f"{name} missing image"
        assert cfg.internal_port > 0, f"{name} invalid port"
