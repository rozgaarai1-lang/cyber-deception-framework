import random

import pytest

from app.services.artifact_generator import ArtifactGenerator
from app.services.os_templates import load_template


@pytest.fixture
def generator():
    return ArtifactGenerator()


@pytest.fixture
def ubuntu_template():
    return load_template("ubuntu_22_04")


@pytest.fixture
def centos_template():
    return load_template("centos_7")


@pytest.fixture
def profile():
    return {
        "hostname_pattern": "web-{nn}",
        "vendor_oui": "dell",
        "user_count": 8,
        "uptime_days": 30,
        "timezone": "America/New_York",
    }


def test_generate_creates_all_artifacts(generator, ubuntu_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-001", profile, ubuntu_template, str(tmp_path))
    assert root.exists()

    # etc files
    assert (root / "etc" / "passwd").exists()
    assert (root / "etc" / "shadow").exists()
    assert (root / "etc" / "group").exists()
    assert (root / "etc" / "hostname").exists()
    assert (root / "etc" / "hosts").exists()
    assert (root / "etc" / "os-release").exists()
    assert (root / "etc" / "machine-id").exists()
    assert (root / "etc" / "resolv.conf").exists()
    assert (root / "etc" / "nsswitch.conf").exists()

    # proc files
    assert (root / "proc" / "version").exists()
    assert (root / "proc" / "uptime").exists()
    assert (root / "proc" / "1" / "cgroup").exists()
    assert (root / "proc" / "1" / "environ").exists()
    assert (root / "proc" / "self" / "cgroup").exists()

    # logs
    assert (root / "var" / "log" / "syslog").exists()
    assert (root / "var" / "log" / "auth.log").exists()
    assert (root / "var" / "log" / "kern.log").exists()

    # bash histories
    assert (root / "root" / ".bash_history").exists()

    # cron
    assert (root / "var" / "spool" / "cron" / "crontabs" / "root").exists()

    # init wrapper
    assert (root / "cdf-init.sh").exists()


def test_passwd_has_correct_user_count(generator, ubuntu_template, profile, tmp_path):
    random.seed(42)
    profile["user_count"] = 10
    root = generator.generate("hp-002", profile, ubuntu_template, str(tmp_path))
    passwd_content = (root / "etc" / "passwd").read_text()
    lines = [l for l in passwd_content.strip().split("\n") if l]
    system_count = len(ubuntu_template["system_users"])
    assert len(lines) == system_count + 10


def test_hostname_pattern_replaced(generator, ubuntu_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-003", profile, ubuntu_template, str(tmp_path))
    hostname = (root / "etc" / "hostname").read_text().strip()
    assert hostname.startswith("web-")
    assert "{nn}" not in hostname
    assert len(hostname) == 6  # web-NN


def test_proc_cgroup_no_docker_references(generator, ubuntu_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-004", profile, ubuntu_template, str(tmp_path))
    cgroup = (root / "proc" / "1" / "cgroup").read_text()
    assert "docker" not in cgroup.lower()
    assert "containerd" not in cgroup.lower()
    assert "system.slice" in cgroup


def test_os_release_matches_template(generator, ubuntu_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-005", profile, ubuntu_template, str(tmp_path))
    os_release = (root / "etc" / "os-release").read_text()
    assert "Ubuntu 22.04" in os_release


def test_centos_uses_messages_not_syslog(generator, centos_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-006", profile, centos_template, str(tmp_path))
    assert (root / "var" / "log" / "messages").exists()
    assert not (root / "var" / "log" / "syslog").exists()


def test_centos_uses_wheel_group(generator, centos_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-007", profile, centos_template, str(tmp_path))
    groups = (root / "etc" / "group").read_text()
    assert "wheel:" in groups


def test_init_wrapper_has_exec(generator, ubuntu_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-008", profile, ubuntu_template, str(tmp_path))
    init = (root / "cdf-init.sh").read_text()
    assert init.startswith("#!/bin/sh")
    assert 'exec "$@"' in init
    assert "sleep 3600" in init


def test_syslog_entries_are_sorted(generator, ubuntu_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-009", profile, ubuntu_template, str(tmp_path))
    syslog = (root / "var" / "log" / "syslog").read_text().strip().split("\n")
    assert len(syslog) >= 200
    # Entries should be chronologically sorted (month day time format)
    for i in range(len(syslog) - 1):
        assert syslog[i] <= syslog[i + 1]


def test_uptime_reflects_profile(generator, ubuntu_template, profile, tmp_path):
    random.seed(42)
    profile["uptime_days"] = 45
    root = generator.generate("hp-010", profile, ubuntu_template, str(tmp_path))
    uptime = (root / "proc" / "uptime").read_text().strip()
    seconds = float(uptime.split()[0])
    assert seconds >= 45 * 86400
    assert seconds < 46 * 86400
