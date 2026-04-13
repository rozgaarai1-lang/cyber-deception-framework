import random
import struct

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


# ----------------------------------------------------------------
# Level 1 tests (original)
# ----------------------------------------------------------------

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
    assert init.startswith("#!/bin/bash") or init.startswith("#!/bin/sh")
    assert 'exec "$@"' in init


def test_syslog_entries_are_sorted(generator, ubuntu_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-009", profile, ubuntu_template, str(tmp_path))
    syslog = (root / "var" / "log" / "syslog").read_text().strip().split("\n")
    assert len(syslog) >= 200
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


# ----------------------------------------------------------------
# Level 2 tests (anti-pro hardening)
# ----------------------------------------------------------------

def test_package_db_dpkg_generated(generator, ubuntu_template, profile, tmp_path):
    """dpkg status file should exist and contain realistic packages."""
    random.seed(42)
    root = generator.generate("hp-l2-001", profile, ubuntu_template, str(tmp_path))
    status_file = root / "var" / "lib" / "dpkg" / "status"
    assert status_file.exists()
    content = status_file.read_text()
    assert "Package: bash" in content
    assert "Status: install ok installed" in content
    assert "Package: openssh-server" in content


def test_package_db_rpm_generated(generator, centos_template, profile, tmp_path):
    """CentOS should have RPM database stub."""
    random.seed(42)
    root = generator.generate("hp-l2-002", profile, centos_template, str(tmp_path))
    rpm_file = root / "var" / "lib" / "rpm" / "Packages"
    assert rpm_file.exists()
    assert rpm_file.stat().st_size > 0


def test_apt_cache_exists(generator, ubuntu_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-l2-003", profile, ubuntu_template, str(tmp_path))
    assert (root / "var" / "cache" / "apt" / "pkgcache.bin").exists()
    assert (root / "var" / "lib" / "apt" / "lists").exists()


def test_wtmp_has_binary_records(generator, ubuntu_template, profile, tmp_path):
    """wtmp should be binary with valid utmp record sizes (384 bytes each)."""
    random.seed(42)
    root = generator.generate("hp-l2-004", profile, ubuntu_template, str(tmp_path))
    wtmp = root / "var" / "log" / "wtmp"
    assert wtmp.exists()
    data = wtmp.read_bytes()
    assert len(data) > 0
    assert len(data) % 384 == 0  # Each record is exactly 384 bytes
    # First record should be BOOT_TIME (type=2)
    first_type = struct.unpack("=h", data[:2])[0]
    assert first_type == 2


def test_btmp_has_failed_logins(generator, ubuntu_template, profile, tmp_path):
    """btmp should contain failed login attempts."""
    random.seed(42)
    root = generator.generate("hp-l2-005", profile, ubuntu_template, str(tmp_path))
    btmp = root / "var" / "log" / "btmp"
    assert btmp.exists()
    data = btmp.read_bytes()
    assert len(data) > 0
    assert len(data) % 384 == 0


def test_lastlog_exists(generator, ubuntu_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-l2-006", profile, ubuntu_template, str(tmp_path))
    assert (root / "var" / "log" / "lastlog").exists()


def test_mountinfo_no_overlay(generator, ubuntu_template, profile, tmp_path):
    """mountinfo should look like a real server — no overlay filesystem."""
    random.seed(42)
    root = generator.generate("hp-l2-007", profile, ubuntu_template, str(tmp_path))
    mountinfo = root / "proc" / "1" / "mountinfo"
    assert mountinfo.exists()
    content = mountinfo.read_text()
    assert "overlay" not in content.lower()
    assert "docker" not in content.lower()
    assert "ext4" in content or "xfs" in content


def test_systemctl_wrapper_exists(generator, ubuntu_template, profile, tmp_path):
    """Fake systemctl should exist and contain list-units output."""
    random.seed(42)
    root = generator.generate("hp-l2-008", profile, ubuntu_template, str(tmp_path))
    systemctl = root / "usr" / "local" / "bin" / "systemctl"
    assert systemctl.exists()
    content = systemctl.read_text()
    assert "list-units" in content
    assert "ssh.service" in content
    assert "status" in content


def test_journalctl_wrapper_exists(generator, ubuntu_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-l2-009", profile, ubuntu_template, str(tmp_path))
    journalctl = root / "usr" / "local" / "bin" / "journalctl"
    assert journalctl.exists()
    content = journalctl.read_text()
    assert "--list-boots" in content
    assert "--disk-usage" in content


def test_proc_dynamic_updater_exists(generator, ubuntu_template, profile, tmp_path):
    """Proc updater script should handle uptime, loadavg, meminfo, stat."""
    random.seed(42)
    root = generator.generate("hp-l2-010", profile, ubuntu_template, str(tmp_path))
    updater = root / "opt" / "cdf" / "proc-updater.sh"
    assert updater.exists()
    content = updater.read_text()
    assert "proc_uptime" in content
    assert "proc_loadavg" in content
    assert "proc_meminfo" in content
    assert "MemTotal" in content


def test_docker_leak_removal_script(generator, ubuntu_template, profile, tmp_path):
    """Leak removal script should handle .dockerenv, mountinfo, metadata."""
    random.seed(42)
    root = generator.generate("hp-l2-011", profile, ubuntu_template, str(tmp_path))
    script = root / "opt" / "cdf" / "docker-leak-removal.sh"
    assert script.exists()
    content = script.read_text()
    assert ".dockerenv" in content
    assert "169.254.169.254" in content
    assert "mount --bind" in content
    assert "iptables" in content


def test_sysctl_conf_generated(generator, ubuntu_template, profile, tmp_path):
    """sysctl.conf should contain TCP/IP tuning parameters."""
    random.seed(42)
    root = generator.generate("hp-l2-012", profile, ubuntu_template, str(tmp_path))
    sysctl = root / "etc" / "sysctl.conf"
    assert sysctl.exists()
    content = sysctl.read_text()
    assert "net.ipv4.tcp_timestamps" in content
    assert "net.ipv4.ip_default_ttl" in content


def test_sysctl_apply_script(generator, ubuntu_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-l2-013", profile, ubuntu_template, str(tmp_path))
    apply_script = root / "opt" / "cdf" / "apply-sysctl.sh"
    assert apply_script.exists()
    content = apply_script.read_text()
    assert "/proc/sys/" in content


def test_init_wrapper_level2_phases(generator, ubuntu_template, profile, tmp_path):
    """Level 2 init wrapper should have all orchestration phases."""
    random.seed(42)
    root = generator.generate("hp-l2-014", profile, ubuntu_template, str(tmp_path))
    init = (root / "cdf-init.sh").read_text()
    assert "docker-leak-removal.sh" in init
    assert "apply-sysctl.sh" in init
    assert "proc-updater.sh" in init
    assert 'exec -a' in init  # Named process stubs
    assert 'exec "$@"' in init


def test_proc_cmdline_shows_init(generator, ubuntu_template, profile, tmp_path):
    """/proc/1/cmdline should show /sbin/init, not Docker entrypoint."""
    random.seed(42)
    root = generator.generate("hp-l2-015", profile, ubuntu_template, str(tmp_path))
    cmdline = (root / "proc" / "1" / "cmdline").read_text()
    assert "/sbin/init" in cmdline


def test_centos_has_yum_history(generator, centos_template, profile, tmp_path):
    random.seed(42)
    root = generator.generate("hp-l2-016", profile, centos_template, str(tmp_path))
    assert (root / "var" / "lib" / "yum" / "history").exists()
