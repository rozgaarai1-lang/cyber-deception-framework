"""Tests for the cloud-init generator."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from app.services.cloud_init import TEMPLATE_DIR, CloudInitGenerator


@pytest.fixture
def generator() -> CloudInitGenerator:
    return CloudInitGenerator()


def test_templates_exist() -> None:
    """Jinja2 template files must exist at TEMPLATE_DIR."""
    assert TEMPLATE_DIR.is_dir(), f"TEMPLATE_DIR missing: {TEMPLATE_DIR}"
    assert (TEMPLATE_DIR / "user-data.yaml.j2").is_file()
    assert (TEMPLATE_DIR / "meta-data.yaml.j2").is_file()


def test_generate_users_from_names() -> None:
    """generate_users should honour the supplied names and produce valid SSH keys."""
    names = ["alice", "bob", "charlie"]
    users = CloudInitGenerator.generate_users(human_user_names=names)
    assert len(users) == len(names)
    for user, expected_name in zip(users, names):
        assert user["name"] == expected_name
        assert user["ssh_pubkey"].startswith("ssh-ed25519 ")
        assert expected_name in user["ssh_pubkey"]


def test_generate_iso_creates_output(generator: CloudInitGenerator) -> None:
    """generate_iso must produce either an ISO file or a fallback directory."""
    with tempfile.TemporaryDirectory() as tmp:
        result = generator.generate_iso(
            honeypot_id="hp-test-001",
            hostname="decoy-web",
            mac_address="02:42:ac:11:00:02",
            output_dir=tmp,
        )
        assert result.exists(), f"Expected output at {result}"


def test_user_data_contains_hostname(generator: CloudInitGenerator) -> None:
    """Fallback user-data file must contain the hostname and usernames."""
    with tempfile.TemporaryDirectory() as tmp:
        users = CloudInitGenerator.generate_users(human_user_names=["testadmin"])
        result = generator.generate_iso(
            honeypot_id="hp-test-002",
            hostname="trap-server",
            mac_address="02:42:ac:11:00:03",
            users=users,
            output_dir=tmp,
        )
        # When result is a directory (fallback), inspect user-data
        if result.is_dir():
            ud = (result / "user-data").read_text(encoding="utf-8")
            assert "trap-server" in ud
            assert "testadmin" in ud
        else:
            # ISO was created — just confirm it's a real file
            assert result.stat().st_size > 0


def test_meta_data_contains_mac(generator: CloudInitGenerator) -> None:
    """Fallback meta-data file must contain the supplied MAC address."""
    mac = "aa:bb:cc:dd:ee:ff"
    with tempfile.TemporaryDirectory() as tmp:
        result = generator.generate_iso(
            honeypot_id="hp-test-003",
            hostname="decoy-db",
            mac_address=mac,
            output_dir=tmp,
        )
        if result.is_dir():
            md = (result / "meta-data").read_text(encoding="utf-8")
            assert mac in md
        else:
            assert result.stat().st_size > 0
