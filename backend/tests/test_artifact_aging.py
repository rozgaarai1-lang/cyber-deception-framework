"""Tests for file mtime aging and log rotation artifacts."""

import gzip
import os
import random
import time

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
def profile():
    return {
        "hostname_pattern": "web-{nn}",
        "vendor_oui": "dell",
        "user_count": 3,
        "uptime_days": 30,
        "timezone": "America/New_York",
    }


@pytest.fixture
def populated_root(generator, profile, ubuntu_template, tmp_path):
    """Generate a full artifact tree for testing."""
    random.seed(42)
    return generator.generate("hp-age-test", profile, ubuntu_template, str(tmp_path))


# ----------------------------------------------------------------
# _age_filesystem tests
# ----------------------------------------------------------------


class TestAgeFilesystem:
    def test_mtimes_are_in_the_past(self, populated_root):
        """All file mtimes should be before now (not the generation instant)."""
        now = time.time()
        one_hour_ago = now - 3600
        for dirpath, _, filenames in os.walk(populated_root):
            for fname in filenames:
                fpath = os.path.join(dirpath, fname)
                mtime = os.path.getmtime(fpath)
                assert mtime < one_hour_ago, (
                    f"{fpath} has mtime too close to now "
                    f"(delta={now - mtime:.0f}s)"
                )

    def test_system_files_are_oldest(self, populated_root):
        """Critical system files should have the oldest mtimes."""
        etc_passwd = populated_root / "etc" / "passwd"
        var_log_syslog = populated_root / "var" / "log" / "syslog"
        assert etc_passwd.exists()
        assert var_log_syslog.exists()
        assert os.path.getmtime(etc_passwd) < os.path.getmtime(var_log_syslog), (
            "/etc/passwd should be older than /var/log/syslog"
        )

    def test_log_files_are_recent(self, populated_root):
        """Log files should be more recent than system config files."""
        hostname_file = populated_root / "etc" / "hostname"
        auth_log = populated_root / "var" / "log" / "auth.log"
        assert hostname_file.exists() and auth_log.exists()
        assert os.path.getmtime(auth_log) > os.path.getmtime(hostname_file)

    def test_standalone_age_call(self, generator, tmp_path):
        """_age_filesystem works on an arbitrary directory tree."""
        (tmp_path / "etc").mkdir()
        (tmp_path / "etc" / "passwd").write_text("root:x:0:0::/root:/bin/bash\n")
        (tmp_path / "var" / "log").mkdir(parents=True)
        (tmp_path / "var" / "log" / "syslog").write_text("log line\n")

        generator._age_filesystem(tmp_path, uptime_days=60)

        now = time.time()
        for fpath in [tmp_path / "etc" / "passwd", tmp_path / "var" / "log" / "syslog"]:
            assert os.path.getmtime(fpath) < now - 3600


# ----------------------------------------------------------------
# _generate_logrotate tests
# ----------------------------------------------------------------


class TestLogrotate:
    def test_logrotate_config_exists(self, populated_root):
        conf = populated_root / "etc" / "logrotate.d" / "rsyslog"
        assert conf.exists()
        content = conf.read_text(encoding="utf-8")
        assert "rotate 4" in content
        assert "weekly" in content
        assert "/var/log/syslog" in content

    def test_rotated_log_files_exist(self, populated_root):
        log_dir = populated_root / "var" / "log"
        for name in ["syslog.1", "auth.log.1", "kern.log.1"]:
            path = log_dir / name
            assert path.exists(), f"Missing rotated log: {name}"
            assert path.stat().st_size > 0

    def test_compressed_rotated_logs_exist(self, populated_root):
        log_dir = populated_root / "var" / "log"
        for name in ["syslog.2.gz", "auth.log.2.gz", "kern.log.2.gz"]:
            gz_path = log_dir / name
            assert gz_path.exists(), f"Missing compressed log: {name}"
            with gzip.open(gz_path, "rb") as f:
                data = f.read()
            assert len(data) > 0

    def test_standalone_logrotate(self, generator, tmp_path):
        """_generate_logrotate works independently."""
        generator._generate_logrotate(tmp_path, "test-host")
        assert (tmp_path / "etc" / "logrotate.d" / "rsyslog").exists()
        assert (tmp_path / "var" / "log" / "syslog.1").exists()
        assert (tmp_path / "var" / "log" / "auth.log.2.gz").exists()
