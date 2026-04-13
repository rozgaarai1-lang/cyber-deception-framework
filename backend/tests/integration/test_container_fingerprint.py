"""
Integration test: Deploy a hardened container and run fingerprint detection.

Uses Docker CLI (subprocess) instead of Docker SDK for Windows compatibility.
Requires Docker daemon running. Skipped automatically if Docker is unavailable.
Run with: poetry run pytest tests/integration/test_container_fingerprint.py -v -s
"""

from __future__ import annotations

import json
import os
import random
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from app.services.artifact_generator import ArtifactGenerator
from app.services.os_templates import load_template

IMAGE_TAG = "cdf-hardened-test:latest"
CONTAINER_NAME = "cdf-fingerprint-test"
DOCKERFILE_DIR = Path(__file__).parent


def _docker_available() -> bool:
    try:
        r = subprocess.run(["docker", "ps"], capture_output=True, timeout=10)
        # docker ps returns 0 if daemon is reachable
        # docker info may return 1 on Windows even when working
        return r.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def _run(cmd: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


pytestmark = pytest.mark.skipif(
    not _docker_available(), reason="Docker not available"
)


@pytest.fixture(scope="module")
def hardened_image():
    """Build the hardened base image with required tools."""
    print("\n>>> Building hardened base image (may take a minute on first run)...")
    r = _run([
        "docker", "build",
        "-f", str(DOCKERFILE_DIR / "Dockerfile.hardened-base"),
        "-t", IMAGE_TAG,
        str(DOCKERFILE_DIR),
    ], timeout=300)
    if r.returncode != 0:
        print(f"STDOUT: {r.stdout}")
        print(f"STDERR: {r.stderr}")
        pytest.fail(f"Failed to build image: {r.stderr}")
    print(f">>> Image built: {IMAGE_TAG}")
    yield IMAGE_TAG
    _run(["docker", "rmi", "-f", IMAGE_TAG])


@pytest.fixture(scope="module")
def artifact_dir():
    """Generate hardening artifacts in a temp directory."""
    tmpdir = tempfile.mkdtemp(prefix="cdf-test-artifacts-")
    random.seed(42)

    generator = ArtifactGenerator()
    template = load_template("ubuntu_22_04")
    profile = {
        "hostname_pattern": "web-{nn}",
        "vendor_oui": "dell",
        "user_count": 8,
        "uptime_days": 30,
        "timezone": "America/New_York",
    }

    root = generator.generate("fingerprint-test", profile, template, tmpdir)
    print(f"\n>>> Artifacts generated at: {root}")

    # Make scripts executable
    for script in root.rglob("*.sh"):
        script.chmod(0o755)

    yield root
    shutil.rmtree(tmpdir, ignore_errors=True)


def _to_docker_path(win_path: str) -> str:
    """Convert Windows path to Docker-compatible path."""
    # Docker Desktop on Windows uses /host_mnt/c/ or //c/ for C:\
    p = str(win_path).replace("\\", "/")
    if len(p) >= 2 and p[1] == ":":
        drive = p[0].lower()
        p = f"/{drive}{p[2:]}"
    return p


@pytest.fixture(scope="module")
def fingerprint_results(hardened_image, artifact_dir):
    """Deploy hardened container, run fingerprint checks, return results."""
    root = artifact_dir

    # Build -v flags for docker run
    vol_flags = []

    def add_vol(artifact_rel: str, container_path: str, mode: str = "ro"):
        host_path = root / artifact_rel
        if host_path.exists():
            dp = _to_docker_path(str(host_path.resolve()))
            vol_flags.extend(["-v", f"{dp}:{container_path}:{mode}"])

    # Read-only identity files
    for artifact_rel, container_path in {
        "etc/passwd": "/etc/passwd",
        "etc/shadow": "/etc/shadow",
        "etc/group": "/etc/group",
        "etc/hostname": "/etc/hostname",
        "etc/hosts": "/etc/hosts",
        "etc/os-release": "/etc/os-release",
        "etc/machine-id": "/etc/machine-id",
        "etc/resolv.conf": "/etc/resolv.conf",
        "etc/nsswitch.conf": "/etc/nsswitch.conf",
        "etc/sysctl.conf": "/etc/sysctl.conf",
        "var/log/syslog": "/var/log/syslog",
        "var/log/kern.log": "/var/log/kern.log",
        "var/spool/cron/crontabs/root": "/var/spool/cron/crontabs/root",
        "cdf-init.sh": "/cdf-init.sh",
        "var/lib/dpkg/status": "/var/lib/dpkg/status",
        "usr/local/bin/systemctl": "/usr/local/bin/systemctl",
        "usr/local/bin/journalctl": "/usr/local/bin/journalctl",
        "opt/cdf": "/opt/cdf",
        "proc/1/cgroup": "/cdf-cgroup",
        "proc/1/cmdline": "/cdf-cmdline",
        "proc/1/mountinfo": "/cdf-mountinfo",
    }.items():
        add_vol(artifact_rel, container_path, "ro")

    # Writable files
    for artifact_rel, container_path in {
        "var/log/auth.log": "/var/log/auth.log",
        "var/log/wtmp": "/var/log/wtmp",
        "var/log/btmp": "/var/log/btmp",
        "var/log/lastlog": "/var/log/lastlog",
    }.items():
        add_vol(artifact_rel, container_path, "rw")

    # Home directories
    home_dir = root / "home"
    if home_dir.exists():
        for user_dir in home_dir.iterdir():
            if user_dir.is_dir():
                dp = _to_docker_path(str(user_dir.resolve()))
                vol_flags.extend(["-v", f"{dp}:/home/{user_dir.name}:ro"])

    # Root bash history
    root_hist = root / "root" / ".bash_history"
    if root_hist.exists():
        dp = _to_docker_path(str(root_hist.resolve()))
        vol_flags.extend(["-v", f"{dp}:/root/.bash_history:ro"])

    # Mount fingerprint check script
    checks_script = DOCKERFILE_DIR / "fingerprint_checks.sh"
    dp = _to_docker_path(str(checks_script.resolve()))
    vol_flags.extend(["-v", f"{dp}:/fingerprint_checks.sh:ro"])

    print(f"\n>>> Starting hardened container with {len(vol_flags)//2} volume mounts...")

    # Remove any existing test container
    _run(["docker", "rm", "-f", CONTAINER_NAME])

    # Start container
    cmd = [
        "docker", "run", "-d",
        "--name", CONTAINER_NAME,
        "--entrypoint", "/bin/sh",
        "--cap-add", "NET_ADMIN",
        "--cap-add", "NET_RAW",
        "--cap-add", "SYS_ADMIN",
        "--cap-add", "SYS_PTRACE",
        *vol_flags,
        IMAGE_TAG,
        "/cdf-init.sh", "sleep", "infinity",
    ]

    r = _run(cmd, timeout=30)
    if r.returncode != 0:
        print(f"STDERR: {r.stderr}")
        pytest.fail(f"Failed to start container: {r.stderr}")

    container_id = r.stdout.strip()[:12]
    print(f">>> Container started: {container_id}")

    try:
        # Wait for init wrapper to complete setup
        time.sleep(5)

        # Run fingerprint checks
        print(">>> Running fingerprint detection checks...")
        r = _run(
            ["docker", "exec", CONTAINER_NAME, "bash", "/fingerprint_checks.sh"],
            timeout=30,
        )

        stdout = r.stdout
        stderr = r.stderr

        print(stdout)
        if stderr:
            print(f"STDERR: {stderr}")

        # Parse results
        results = {"raw_output": stdout, "stderr": stderr, "exit_code": r.returncode}

        # Extract JSON from output
        for line in stdout.split("\n"):
            if line.startswith("JSON:"):
                try:
                    results["checks"] = json.loads(line[5:])
                except json.JSONDecodeError:
                    pass

        # Extract pass/fail counts
        for line in stdout.split("\n"):
            if line.startswith("PASSED:"):
                parts = line.split("/")
                results["passed"] = int(parts[0].split(":")[1].strip())
                results["total"] = int(parts[1].strip())
            if line.startswith("FAILED:"):
                results["failed"] = int(line.split(":")[1].split("/")[0].strip())

        yield results

    finally:
        # Capture container logs for debugging
        log_r = _run(["docker", "logs", CONTAINER_NAME])
        if log_r.stdout.strip():
            print(f"\n>>> Container logs:\n{log_r.stdout[:2000]}")
        if log_r.stderr.strip():
            print(f">>> Container stderr:\n{log_r.stderr[:2000]}")

        _run(["docker", "rm", "-f", CONTAINER_NAME])


# =============================================================================
# Tests — each validates a category of fingerprint resistance
# =============================================================================

def _assert_check(results, name):
    checks = results.get("checks", [])
    for c in checks:
        if c["name"] == name:
            assert c["result"] == "pass", f'{name}: {c["detail"]}'
            return
    pytest.fail(f"Check '{name}' not found in results")


class TestDockerIndicators:
    def test_dockerenv_removed(self, fingerprint_results):
        _assert_check(fingerprint_results, "dockerenv_absent")

    def test_cgroup_clean(self, fingerprint_results):
        _assert_check(fingerprint_results, "cgroup_clean")

    def test_mountinfo_clean(self, fingerprint_results):
        _assert_check(fingerprint_results, "mountinfo_clean")

    def test_cmdline_shows_init(self, fingerprint_results):
        _assert_check(fingerprint_results, "cmdline_init")


class TestFilesystemIdentity:
    def test_passwd_depth(self, fingerprint_results):
        _assert_check(fingerprint_results, "passwd_depth")

    def test_hostname_not_hash(self, fingerprint_results):
        _assert_check(fingerprint_results, "hostname_not_hash")

    def test_os_release(self, fingerprint_results):
        _assert_check(fingerprint_results, "os_release_exists")

    def test_machine_id(self, fingerprint_results):
        _assert_check(fingerprint_results, "machine_id_valid")

    def test_shadow(self, fingerprint_results):
        _assert_check(fingerprint_results, "shadow_exists")

    def test_hosts_internal(self, fingerprint_results):
        _assert_check(fingerprint_results, "hosts_internal")


class TestProcessTable:
    def test_process_count(self, fingerprint_results):
        _assert_check(fingerprint_results, "process_count")

    def test_service_processes(self, fingerprint_results):
        _assert_check(fingerprint_results, "service_processes")

    def test_pid1_not_shell(self, fingerprint_results):
        _assert_check(fingerprint_results, "pid1_not_shell")


class TestPackageDatabase:
    def test_dpkg_database(self, fingerprint_results):
        _assert_check(fingerprint_results, "dpkg_database")

    def test_dpkg_status_file(self, fingerprint_results):
        _assert_check(fingerprint_results, "dpkg_status_file")


class TestLoginRecords:
    def test_wtmp_records(self, fingerprint_results):
        _assert_check(fingerprint_results, "wtmp_records")

    def test_btmp_records(self, fingerprint_results):
        _assert_check(fingerprint_results, "btmp_records")

    def test_lastlog(self, fingerprint_results):
        _assert_check(fingerprint_results, "lastlog_exists")


class TestSystemLogs:
    def test_syslog_depth(self, fingerprint_results):
        _assert_check(fingerprint_results, "syslog_depth")

    def test_authlog_depth(self, fingerprint_results):
        _assert_check(fingerprint_results, "authlog_depth")

    def test_kernlog(self, fingerprint_results):
        _assert_check(fingerprint_results, "kernlog_exists")


class TestServiceManagement:
    def test_systemctl_works(self, fingerprint_results):
        _assert_check(fingerprint_results, "systemctl_works")

    def test_systemctl_status(self, fingerprint_results):
        _assert_check(fingerprint_results, "systemctl_status")


class TestProcConsistency:
    def test_uptime_realistic(self, fingerprint_results):
        _assert_check(fingerprint_results, "uptime_realistic")

    def test_proc_version(self, fingerprint_results):
        _assert_check(fingerprint_results, "proc_version_exists")


class TestNetworkFingerprint:
    def test_metadata_blocked(self, fingerprint_results):
        _assert_check(fingerprint_results, "metadata_blocked")


class TestMiscAntiForensics:
    def test_dns_internal(self, fingerprint_results):
        _assert_check(fingerprint_results, "dns_internal")

    def test_bash_history(self, fingerprint_results):
        _assert_check(fingerprint_results, "bash_history")

    def test_home_dirs(self, fingerprint_results):
        _assert_check(fingerprint_results, "home_dirs")

    def test_cron_entries(self, fingerprint_results):
        _assert_check(fingerprint_results, "cron_entries")


class TestOverallScore:
    def test_pass_rate_above_80_percent(self, fingerprint_results):
        passed = fingerprint_results.get("passed", 0)
        total = fingerprint_results.get("total", 1)
        rate = passed / total * 100
        print(f"\n>>> Overall: {passed}/{total} ({rate:.0f}%)")
        assert rate >= 80, f"Pass rate {rate:.0f}% below 80% threshold"

    def test_no_critical_docker_leaks(self, fingerprint_results):
        """Docker indicator checks must ALL pass — these are instant detection."""
        critical = ["dockerenv_absent", "cgroup_clean", "mountinfo_clean"]
        checks = fingerprint_results.get("checks", [])
        for name in critical:
            for c in checks:
                if c["name"] == name:
                    assert c["result"] == "pass", f"CRITICAL: {name} failed -- {c['detail']}"
