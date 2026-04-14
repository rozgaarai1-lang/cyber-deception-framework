"""Tests for APT-grade deception artifacts — traffic simulator, log grower,
app data seeder, human artifacts, and alert delay config."""

import json
import sqlite3
from pathlib import Path

import pytest

from app.services.app_data_seeder import AppDataSeeder
from app.services.human_artifacts import HumanArtifactGenerator
from app.services.artifact_generator import ArtifactGenerator


# ---------------------------------------------------------------------------
# AppDataSeeder tests
# ---------------------------------------------------------------------------

class TestAppDataSeeder:
    def test_seed_creates_database(self, tmp_path):
        seeder = AppDataSeeder()
        seeder.seed(tmp_path, {}, {})

        db_path = tmp_path / "var" / "lib" / "app" / "production.db"
        assert db_path.exists()

        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM users")
        user_count = cursor.fetchone()[0]
        assert 50 <= user_count <= 200

        cursor.execute("SELECT COUNT(*) FROM sessions")
        session_count = cursor.fetchone()[0]
        assert 20 <= session_count <= 50

        cursor.execute("SELECT COUNT(*) FROM audit_log")
        audit_count = cursor.fetchone()[0]
        assert 500 <= audit_count <= 2000
        conn.close()

    def test_seed_creates_env_file(self, tmp_path):
        seeder = AppDataSeeder()
        seeder.seed(tmp_path, {}, {})

        env_path = tmp_path / "opt" / "app" / ".env"
        assert env_path.exists()
        content = env_path.read_text(encoding="utf-8")
        assert "DATABASE_URL=postgresql://" in content
        assert "AWS_ACCESS_KEY_ID=AKIA" in content
        assert "SMTP_HOST=smtp.internal" in content

    def test_seed_creates_config_files(self, tmp_path):
        seeder = AppDataSeeder()
        seeder.seed(tmp_path, {}, {})

        nginx_conf = tmp_path / "etc" / "nginx" / "sites-enabled" / "app.conf"
        assert nginx_conf.exists()
        assert "proxy_pass" in nginx_conf.read_text(encoding="utf-8")

        pkg_json = tmp_path / "opt" / "app" / "package.json"
        assert pkg_json.exists()
        pkg = json.loads(pkg_json.read_text(encoding="utf-8"))
        assert pkg["name"] == "company-internal-app"
        assert "express" in pkg["dependencies"]

    def test_seed_creates_redis_dump(self, tmp_path):
        seeder = AppDataSeeder()
        seeder.seed(tmp_path, {}, {})

        rdb_path = tmp_path / "var" / "lib" / "redis" / "dump.rdb"
        assert rdb_path.exists()
        data = rdb_path.read_bytes()
        assert data.startswith(b"REDIS0011")

    def test_users_have_realistic_fields(self, tmp_path):
        seeder = AppDataSeeder()
        seeder.seed(tmp_path, {}, {})

        db_path = tmp_path / "var" / "lib" / "app" / "production.db"
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        cursor.execute("SELECT email, password_hash, role FROM users LIMIT 5")
        for email, pw_hash, role in cursor.fetchall():
            assert "@" in email
            assert pw_hash.startswith("$2b$12$")
            assert role in ("user", "admin", "manager", "viewer")
        conn.close()


# ---------------------------------------------------------------------------
# HumanArtifactGenerator tests
# ---------------------------------------------------------------------------

class TestHumanArtifactGenerator:
    def test_generates_ssh_known_hosts(self, tmp_path):
        gen = HumanArtifactGenerator()
        gen.generate(tmp_path, ["jsmith", "mchen"], "web-prod-01")

        for user in ["jsmith", "mchen"]:
            kh = tmp_path / "home" / user / ".ssh" / "known_hosts"
            assert kh.exists()
            content = kh.read_text(encoding="utf-8")
            assert "db-primary.internal" in content
            assert "ssh-" in content or "ecdsa-" in content

        # Root user too
        root_kh = tmp_path / "root" / ".ssh" / "known_hosts"
        assert root_kh.exists()

    def test_generates_git_config(self, tmp_path):
        gen = HumanArtifactGenerator()
        gen.generate(tmp_path, ["jsmith"], "web-prod-01")

        gitconfig = tmp_path / "home" / "jsmith" / ".gitconfig"
        assert gitconfig.exists()
        content = gitconfig.read_text(encoding="utf-8")
        assert "jsmith@company.com" in content
        assert "editor = vim" in content

    def test_generates_git_repo(self, tmp_path):
        gen = HumanArtifactGenerator()
        gen.generate(tmp_path, ["jsmith"], "web-prod-01")

        home = tmp_path / "home" / "jsmith"
        # Find the repo directory (name is random)
        repos = [d for d in home.iterdir() if d.is_dir() and (d / ".git").exists()]
        assert len(repos) == 1
        repo = repos[0]
        assert (repo / ".git" / "HEAD").exists()
        head_content = (repo / ".git" / "HEAD").read_text(encoding="utf-8")
        assert "refs/heads/main" in head_content
        assert (repo / ".git" / "config").exists()
        config = (repo / ".git" / "config").read_text(encoding="utf-8")
        assert "git@git.internal" in config

    def test_generates_vim_artifacts(self, tmp_path):
        gen = HumanArtifactGenerator()
        gen.generate(tmp_path, ["jsmith"], "web-prod-01")

        vimrc = tmp_path / "home" / "jsmith" / ".vimrc"
        assert vimrc.exists()
        assert "set number" in vimrc.read_text(encoding="utf-8")

        # Root also gets vim artifacts
        root_vimrc = tmp_path / "root" / ".vimrc"
        assert root_vimrc.exists()

    def test_generates_notes(self, tmp_path):
        gen = HumanArtifactGenerator()
        gen.generate(tmp_path, ["jsmith"], "web-prod-01")

        docs = tmp_path / "home" / "jsmith" / "Documents"
        # Notes are probabilistic, but docs dir should exist
        assert docs.exists()


# ---------------------------------------------------------------------------
# Traffic simulator and log grower tests (in ArtifactGenerator)
# ---------------------------------------------------------------------------

class TestTrafficAndLogScripts:
    def _make_generator_output(self, tmp_path) -> Path:
        gen = ArtifactGenerator()
        template = {
            "os_release": {"NAME": "Ubuntu", "VERSION": "22.04.3 LTS", "ID": "ubuntu"},
            "default_shell": "/bin/bash",
            "packages": [{"name": "bash", "version": "5.1-6ubuntu1.1", "arch": "amd64"}],
            "systemd_units": [{"name": "ssh.service", "state": "enabled", "running": True}],
            "sysctl": {"net.ipv4.ip_forward": "0"},
            "stub_processes": ["cron", "rsyslogd"],
            "human_user_names": ["jsmith", "mchen"],
            "mount_entries": ["/dev/sda1 / ext4 rw,relatime 0 0"],
        }
        profile = {
            "hostname_pattern": "web-prod-{nn}",
            "uptime_days": 30,
            "user_count": 2,
        }
        return gen.generate("test-hp", profile, template, str(tmp_path))

    def test_traffic_simulator_script_exists(self, tmp_path):
        root = self._make_generator_output(tmp_path)
        script = root / "opt" / "cdf" / "traffic-simulator.sh"
        assert script.exists()
        content = script.read_text(encoding="utf-8")
        assert "simulate_http" in content
        assert "simulate_dns" in content
        assert "INTERNAL_HOSTS" in content

    def test_log_grower_script_exists(self, tmp_path):
        root = self._make_generator_output(tmp_path)
        script = root / "opt" / "cdf" / "log-grower.sh"
        assert script.exists()
        content = script.read_text(encoding="utf-8")
        assert "append_syslog" in content
        assert "append_auth" in content
        assert "SYSLOG_MSGS" in content

    def test_init_wrapper_starts_traffic_and_logs(self, tmp_path):
        root = self._make_generator_output(tmp_path)
        init = root / "opt" / "cdf" / "init-wrapper.sh"
        assert init.exists()
        content = init.read_text(encoding="utf-8")
        assert "traffic-simulator.sh" in content
        assert "log-grower.sh" in content

    def test_app_data_seeder_integrated(self, tmp_path):
        root = self._make_generator_output(tmp_path)
        # App data seeder creates production.db
        db_path = root / "var" / "lib" / "app" / "production.db"
        assert db_path.exists()

    def test_human_artifacts_integrated(self, tmp_path):
        root = self._make_generator_output(tmp_path)
        # Human artifacts creates .ssh/known_hosts for users
        kh = root / "home" / "jsmith" / ".ssh" / "known_hosts"
        assert kh.exists()


# ---------------------------------------------------------------------------
# Alert delay config test
# ---------------------------------------------------------------------------

class TestAlertDelayConfig:
    def test_alert_delay_defaults_to_zero(self):
        from app.core.config import settings
        assert settings.alert_delay_min_seconds == 0
        assert settings.alert_delay_max_seconds == 0
