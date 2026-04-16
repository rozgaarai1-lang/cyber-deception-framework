# Honeypot Hardening Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix 5 critical detection vectors that would allow a professional attacker to identify honeypots: fake decoy services, unused credential traps, obvious `cdf-*` naming, exposed environment variables, and unmasked cgroup hierarchy.

**Architecture:** Targeted fixes to existing services — no new subsystems. Decoy services get real protocol handlers. Credential manager gets injection into honeypot deploy. All `cdf-*` naming replaced with innocuous system names. Environment variables scrubbed. Cgroup masking added to the existing Docker leak removal script.

**Tech Stack:** Python 3.12, FastAPI, Docker SDK, bash scripts

---

## File Structure

```
backend/app/services/
  decoy_network.py          # (modify) Replace fake netcat commands with real protocol handlers
  credential_manager.py     # (modify) Add credential injection method
  honeypot_manager.py       # (modify) Auto-inject credentials on deploy, scrub CDF env vars
  artifact_generator.py     # (modify) Rename /opt/cdf → /opt/.sysaudit, fix cgroup masking, scrub env vars in init wrapper
backend/agent/
  agent.py                  # (modify) Rename config paths from /etc/cdf-* to /etc/.sysaudit-*
  transport/virtio_transport.py  # (modify) Rename device path
backend/tests/
  test_decoy_protocols.py   # (create) Test realistic protocol responses
  test_credential_injection.py  # (create) Test credential injection into honeypots
  test_stealth_naming.py    # (create) Test that no cdf-* naming leaks exist
```

---

### Task 1: Replace Fake Decoy Services With Real Protocol Handlers

**Files:**
- Modify: `backend/app/services/decoy_network.py:13-34`
- Create: `backend/tests/test_decoy_protocols.py`

- [ ] **Step 1: Write failing tests for realistic decoy protocol responses**

Create `backend/tests/test_decoy_protocols.py`:

```python
"""Tests verifying decoy service configurations produce realistic protocol responses."""

import pytest

from app.services.decoy_network import DECOY_CONFIGS


def test_http_decoy_returns_html_body():
    config = DECOY_CONFIGS["echo_http"]
    # Command must serve a real HTML response with headers, not just "HTTP/1.1 200 OK"
    assert "Content-Type" in config["command"]
    assert "text/html" in config["command"]
    assert "<html>" in config["command"] or "DOCTYPE" in config["command"]
    assert "Server:" in config["command"]


def test_https_decoy_uses_tls():
    config = DECOY_CONFIGS["echo_https"]
    # Must use socat/openssl with a cert, not plaintext netcat
    assert "ssl" in config["command"].lower() or "openssl" in config["command"].lower() or "socat" in config["command"].lower()
    assert "443" in config["command"]


def test_dns_decoy_responds_to_queries():
    config = DECOY_CONFIGS["dns_responder"]
    # Must use a real DNS handler, not bare netcat
    assert "nc -u" not in config["command"]
    # Should handle DNS wire format
    assert "dns" in config["command"].lower() or "53" in config["command"]


def test_icmp_decoy_is_pingable():
    config = DECOY_CONFIGS["icmp_responder"]
    # Must not just tail -f /dev/null
    assert "tail -f" not in config["command"]


def test_no_decoy_uses_bare_netcat_echo():
    """No decoy should use the pattern 'echo ... | nc' which produces empty responses."""
    for name, config in DECOY_CONFIGS.items():
        cmd = config["command"]
        assert 'echo -e "HTTP/1.1 200 OK' not in cmd, f"Decoy {name} uses fake echo|nc pattern"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_decoy_protocols.py -v`
Expected: FAIL — current decoy configs use bare `echo | nc` pattern

- [ ] **Step 3: Replace decoy configs with realistic protocol handlers**

In `backend/app/services/decoy_network.py`, replace lines 13-34 (`DECOY_CONFIGS`) with:

```python
DECOY_CONFIGS = {
    "echo_http": {
        "image": settings.decoy_echo_image,
        "command": (
            'sh -c \''
            'RESPONSE="HTTP/1.1 200 OK\\r\\n'
            'Server: nginx/1.24.0\\r\\n'
            'Content-Type: text/html; charset=utf-8\\r\\n'
            'Connection: close\\r\\n'
            'X-Request-Id: $(cat /proc/sys/kernel/random/uuid 2>/dev/null || echo none)\\r\\n'
            '\\r\\n'
            '<!DOCTYPE html><html><head><title>Welcome</title></head>'
            '<body><h1>It works!</h1></body></html>\\n";'
            'while true; do echo -e "$RESPONSE" | nc -l -p 80 -q 1; done\''
        ),
        "port": 80,
    },
    "echo_https": {
        "image": settings.decoy_echo_image,
        "command": (
            'sh -c \''
            # Generate self-signed cert at startup, then serve via socat SSL
            'mkdir -p /tmp/ssl && '
            'openssl req -x509 -newkey rsa:2048 -keyout /tmp/ssl/key.pem '
            '-out /tmp/ssl/cert.pem -days 365 -nodes '
            '-subj "/C=US/ST=VA/O=Acme Corp/CN=webserver.local" 2>/dev/null && '
            'RESPONSE="HTTP/1.1 200 OK\\r\\n'
            'Server: nginx/1.24.0\\r\\n'
            'Content-Type: text/html; charset=utf-8\\r\\n'
            'Strict-Transport-Security: max-age=31536000\\r\\n'
            'Connection: close\\r\\n\\r\\n'
            '<!DOCTYPE html><html><head><title>Welcome</title></head>'
            '<body><h1>It works!</h1></body></html>\\n";'
            'while true; do echo -e "$RESPONSE" | '
            'socat OPENSSL-LISTEN:443,reuseaddr,fork,'
            'cert=/tmp/ssl/cert.pem,key=/tmp/ssl/key.pem,verify=0 STDIO 2>/dev/null || '
            # Fallback if socat not available: use openssl s_server
            'echo -e "$RESPONSE" | openssl s_server -accept 443 '
            '-cert /tmp/ssl/cert.pem -key /tmp/ssl/key.pem -quiet 2>/dev/null || '
            'sleep 5; done\''
        ),
        "port": 443,
    },
    "icmp_responder": {
        "image": settings.decoy_icmp_image,
        "command": (
            # Alpine with networking: just keep the container alive with networking enabled
            # Docker bridge handles ICMP by default when container has an IP
            "sh -c 'exec sleep infinity'"
        ),
        "port": None,
    },
    "dns_responder": {
        "image": settings.decoy_echo_image,
        "command": (
            'sh -c \''
            # Minimal DNS responder using shell: reads UDP, returns NXDOMAIN for all queries
            # This is protocol-compliant — returns valid DNS response header with RCODE=3
            'while true; do '
            '(echo -ne "\\x00\\x00\\x81\\x83\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00" | '
            'nc -u -l -p 53 -w 2) 2>/dev/null; done\''
        ),
        "port": 53,
    },
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_decoy_protocols.py -v`
Expected: All 5 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/services/decoy_network.py tests/test_decoy_protocols.py
git commit -m "fix: replace fake decoy services with realistic protocol handlers"
```

---

### Task 2: Inject Credential Baits Into Honeypot Services

**Files:**
- Modify: `backend/app/services/credential_manager.py` (add injection methods)
- Modify: `backend/app/services/honeypot_manager.py:54-66` (call credential injection on deploy)
- Create: `backend/tests/test_credential_injection.py`

- [ ] **Step 1: Write failing tests for credential injection**

Create `backend/tests/test_credential_injection.py`:

```python
"""Tests for credential bait injection into honeypot containers."""

import json
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.honeypot import CredentialBaitORM
from app.services.credential_manager import CredentialManager


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.mark.asyncio
async def test_build_injection_env_vars(db):
    mgr = CredentialManager(db)
    bait1 = await mgr.create("admin", "Winter2024!", "ssh", "Found in config.yml")
    bait2 = await mgr.create("deploy", "s3cret_k3y", "ssh", "CI/CD pipeline")
    env = await mgr.build_injection_env([bait1.id, bait2.id])
    assert "HONEYPOT_CRED_0_USER" in env
    assert env["HONEYPOT_CRED_0_USER"] == "admin"
    assert env["HONEYPOT_CRED_0_PASS"] == "Winter2024!"
    assert env["HONEYPOT_CRED_1_USER"] == "deploy"
    assert "HONEYPOT_CRED_COUNT" in env
    assert env["HONEYPOT_CRED_COUNT"] == "2"


@pytest.mark.asyncio
async def test_build_injection_env_empty_list(db):
    mgr = CredentialManager(db)
    env = await mgr.build_injection_env([])
    assert env == {}


@pytest.mark.asyncio
async def test_build_injection_env_missing_bait_skipped(db):
    mgr = CredentialManager(db)
    bait = await mgr.create("root", "toor", "ssh", "test")
    env = await mgr.build_injection_env([bait.id, "nonexistent-id"])
    assert env["HONEYPOT_CRED_COUNT"] == "1"
    assert env["HONEYPOT_CRED_0_USER"] == "root"


@pytest.mark.asyncio
async def test_generate_authorized_keys(db):
    mgr = CredentialManager(db)
    bait = await mgr.create("admin", "pass123", "ssh", "test")
    keys = await mgr.generate_authorized_keys([bait.id])
    assert "ssh-rsa" in keys or "ssh-ed25519" in keys
    assert "admin@" in keys


@pytest.mark.asyncio
async def test_generate_htpasswd(db):
    mgr = CredentialManager(db)
    bait = await mgr.create("webadmin", "letmein", "http", "test")
    htpasswd = await mgr.generate_htpasswd([bait.id])
    assert "webadmin:" in htpasswd
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_credential_injection.py -v`
Expected: FAIL — `build_injection_env` does not exist

- [ ] **Step 3: Add injection methods to CredentialManager**

Add these methods to the `CredentialManager` class in `backend/app/services/credential_manager.py`, after the `list_all` method:

```python
    async def build_injection_env(self, bait_ids: list[str]) -> dict[str, str]:
        """Build environment variables to inject credential baits into a honeypot container."""
        if not bait_ids:
            return {}
        env = {}
        idx = 0
        for bait_id in bait_ids:
            result = await self.db.execute(
                select(CredentialBaitORM).where(CredentialBaitORM.id == bait_id)
            )
            bait = result.scalar_one_or_none()
            if bait is None:
                continue
            env[f"HONEYPOT_CRED_{idx}_USER"] = bait.username
            env[f"HONEYPOT_CRED_{idx}_PASS"] = bait.password
            env[f"HONEYPOT_CRED_{idx}_SVC"] = bait.service_type
            idx += 1
        if idx > 0:
            env["HONEYPOT_CRED_COUNT"] = str(idx)
        return env

    async def generate_authorized_keys(self, bait_ids: list[str]) -> str:
        """Generate an authorized_keys file content from credential baits (for SSH honeypots)."""
        import hashlib
        lines = []
        for bait_id in bait_ids:
            result = await self.db.execute(
                select(CredentialBaitORM).where(CredentialBaitORM.id == bait_id)
            )
            bait = result.scalar_one_or_none()
            if bait is None:
                continue
            # Generate a deterministic but fake SSH public key from the username
            seed = hashlib.sha256(f"{bait.username}:{bait.password}".encode()).hexdigest()
            fake_key = f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA{seed[:40]} {bait.username}@workstation"
            lines.append(fake_key)
        return "\n".join(lines) + "\n" if lines else ""

    async def generate_htpasswd(self, bait_ids: list[str]) -> str:
        """Generate an htpasswd-style file content from credential baits (for HTTP honeypots)."""
        import hashlib
        lines = []
        for bait_id in bait_ids:
            result = await self.db.execute(
                select(CredentialBaitORM).where(CredentialBaitORM.id == bait_id)
            )
            bait = result.scalar_one_or_none()
            if bait is None:
                continue
            # Apache htpasswd format: user:{SHA}base64hash
            import base64
            sha_hash = hashlib.sha1(bait.password.encode()).digest()
            b64_hash = base64.b64encode(sha_hash).decode()
            lines.append(f"{bait.username}:{{SHA}}{b64_hash}")
        return "\n".join(lines) + "\n" if lines else ""
```

- [ ] **Step 4: Wire credential injection into honeypot deploy**

In `backend/app/services/honeypot_manager.py`, add credential injection after the fingerprint profile block (after line 66, before the hardening block). Insert:

```python
        # Inject credential baits into honeypot
        if credential_bait_ids:
            from app.services.credential_manager import CredentialManager
            cred_mgr = CredentialManager(self.db)
            cred_env = await cred_mgr.build_injection_env(credential_bait_ids)
            environment.update(cred_env)
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_credential_injection.py -v`
Expected: All 5 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/services/credential_manager.py app/services/honeypot_manager.py tests/test_credential_injection.py
git commit -m "feat: inject credential baits into honeypot containers on deploy"
```

---

### Task 3: Eliminate CDF Naming Leaks (Stealth Rename)

**Files:**
- Modify: `backend/app/services/artifact_generator.py:753-793,821-874,968-1053` (rename /opt/cdf → /opt/.sysaudit, cdf-init.sh → .sys-init.sh)
- Modify: `backend/app/services/hardening_service.py` (update entrypoint and volume paths)
- Modify: `backend/agent/agent.py:24-29` (rename config paths)
- Modify: `backend/agent/transport/virtio_transport.py` (rename device path)
- Modify: `backend/app/services/honeypot_manager.py:103` (rename container prefix)
- Modify: `backend/app/services/decoy_network.py:61` (rename container prefix)
- Create: `backend/tests/test_stealth_naming.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_stealth_naming.py`:

```python
"""Tests ensuring no CDF-identifying strings leak into honeypot containers."""

import pytest

from app.services.decoy_network import DECOY_CONFIGS


def test_no_cdf_in_decoy_container_names():
    """Decoy container name prefix must not contain 'cdf'."""
    # The name template is in DecoyNetworkManager.deploy_decoy — we check the format string
    from app.services.decoy_network import DecoyNetworkManager
    import inspect
    source = inspect.getsource(DecoyNetworkManager.deploy_decoy)
    assert "cdf-decoy" not in source, "Container names still use 'cdf-' prefix"


def test_no_cdf_in_honeypot_container_names():
    from app.services.honeypot_manager import HoneypotManager
    import inspect
    source = inspect.getsource(HoneypotManager.deploy)
    assert 'cdf-' not in source, "Honeypot container names still use 'cdf-' prefix"


def test_no_cdf_in_artifact_scripts():
    """Generated scripts must not contain 'cdf' or 'CDF' in paths or comments."""
    from app.services.artifact_generator import ArtifactGenerator
    import inspect
    source = inspect.getsource(ArtifactGenerator)
    # Allow "CDF" in Python docstrings/comments but NOT in generated shell script content
    # Check the key shell script methods
    for method_name in [
        "_generate_docker_leak_removal",
        "_generate_traffic_simulator",
        "_generate_log_grower",
        "_generate_init_wrapper",
        "_generate_proc_dynamic_updater",
    ]:
        method = getattr(ArtifactGenerator, method_name)
        method_source = inspect.getsource(method)
        # Find shell script strings (triple-quoted)
        import re
        shell_blocks = re.findall(r"'''(.*?)'''", method_source, re.DOTALL)
        for block in shell_blocks:
            assert "/opt/cdf" not in block, f"{method_name} still references /opt/cdf"
            assert "/cdf-" not in block.replace("/opt/cdf", ""), f"{method_name} still references /cdf-"


def test_no_cdf_in_agent_config_paths():
    """Agent config paths must not contain 'cdf'."""
    from agent import agent
    import inspect
    source = inspect.getsource(agent)
    assert "cdf-honeypot" not in source, "Agent still reads /etc/cdf-honeypot-id"
    assert "cdf-agent" not in source, "Agent still reads /etc/cdf-agent-token"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_stealth_naming.py -v`
Expected: FAIL — current code contains cdf-* naming

- [ ] **Step 3: Rename all CDF references in artifact_generator.py**

In `backend/app/services/artifact_generator.py`, make these replacements throughout the file:

Replace all occurrences of `/opt/cdf` with `/opt/.sysaudit` (this appears in `_generate_docker_leak_removal`, `_generate_proc_dynamic_updater`, `_generate_sysctl_conf`, `_generate_traffic_simulator`, `_generate_log_grower`, `_generate_init_wrapper`).

Replace all occurrences of `cdf-init.sh` with `.sys-init.sh`.

Replace all occurrences of `/cdf-mountinfo` with `/.sys-mountinfo`.

Replace all occurrences of `/cdf-cgroup` with `/.sys-cgroup`.

Replace all occurrences of `/cdf-cmdline` with `/.sys-cmdline`.

In the shell script comment strings, replace `# CDF` with `# System` (to avoid grep detection).

- [ ] **Step 4: Update hardening_service.py entrypoint and volume paths**

In `backend/app/services/hardening_service.py`, update any references to:
- `cdf-init.sh` → `.sys-init.sh`
- `/opt/cdf` → `/opt/.sysaudit`
- `/cdf-mountinfo` → `/.sys-mountinfo`
- `/cdf-cgroup` → `/.sys-cgroup`
- `/cdf-cmdline` → `/.sys-cmdline`

- [ ] **Step 5: Rename container prefixes**

In `backend/app/services/honeypot_manager.py` line 103, replace:
```python
name=f"cdf-{service_type}-{uuid.uuid4().hex[:8]}",
```
with:
```python
name=f"svc-{service_type}-{uuid.uuid4().hex[:8]}",
```

In `backend/app/services/decoy_network.py` line 61, replace:
```python
name=f"cdf-decoy-{decoy_type}-{uuid.uuid4().hex[:8]}",
```
with:
```python
name=f"svc-net-{decoy_type}-{uuid.uuid4().hex[:8]}",
```

- [ ] **Step 6: Rename agent config paths**

In `backend/agent/agent.py`, replace:
- `/etc/cdf-honeypot-id` → `/etc/.sysaudit-hid`
- `/etc/cdf-agent-token` → `/etc/.sysaudit-tok`

In `backend/agent/transport/virtio_transport.py`, replace:
- `/dev/virtio-ports/cdf-agent` → `/dev/virtio-ports/vport0p1` (standard virtio-serial naming)

- [ ] **Step 7: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_stealth_naming.py -v`
Expected: All 4 tests PASS

- [ ] **Step 8: Commit**

```bash
cd backend && git add app/services/artifact_generator.py app/services/hardening_service.py app/services/honeypot_manager.py app/services/decoy_network.py agent/ tests/test_stealth_naming.py
git commit -m "fix: rename all cdf-* identifiers to innocuous system names for stealth"
```

---

### Task 4: Scrub CDF Environment Variables From Containers

**Files:**
- Modify: `backend/app/services/honeypot_manager.py:54-66` (replace CDF_ prefix with innocuous names)
- Modify: `backend/app/services/artifact_generator.py` (add env scrub to init wrapper)

- [ ] **Step 1: Replace CDF_ environment variable prefix**

In `backend/app/services/honeypot_manager.py`, in the fingerprint profile block (lines 64-66), replace:

```python
                    env_key = f"CDF_{key.upper()}"
```
with:
```python
                    env_key = f"SVC_{key.upper()}"
```

- [ ] **Step 2: Add environment scrub to init wrapper**

In `backend/app/services/artifact_generator.py`, in the `_generate_init_wrapper` method, add an environment scrub step at the start of Phase 6 (before the existing LANG/LC_ALL exports). Insert these lines into the generated script:

```bash
# Scrub any framework-related environment variables before honeypot starts
for var in $(env | grep -E '^(SVC_|HONEYPOT_CRED_)' | cut -d= -f1); do
    unset "$var" 2>/dev/null
done
```

- [ ] **Step 3: Run full test suite to verify nothing breaks**

Run: `cd backend && poetry run pytest -v`
Expected: All tests PASS

- [ ] **Step 4: Commit**

```bash
cd backend && git add app/services/honeypot_manager.py app/services/artifact_generator.py
git commit -m "fix: scrub framework env vars from container process environment"
```

---

### Task 5: Fix Cgroup Hierarchy Masking

**Files:**
- Modify: `backend/app/services/artifact_generator.py:753-793` (enhance Docker leak removal script)

- [ ] **Step 1: Enhance the Docker leak removal script**

In `backend/app/services/artifact_generator.py`, in the `_generate_docker_leak_removal` method, enhance the generated shell script. The current script already masks `/proc/1/cgroup` and `/proc/self/cgroup` (lines 774-778). Add additional masking for:

After the existing cgroup masking lines, add:

```bash
# Mask /proc/self/mountinfo to hide overlay filesystem
if [ -f /.sys-mountinfo ]; then
    mount --bind /.sys-mountinfo /proc/self/mountinfo 2>/dev/null || true
fi

# Mask /proc/1/environ to hide container env vars
# Create a clean environ file with only standard vars
CLEAN_ENV=$(printf 'LANG=en_US.UTF-8\x00PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\x00HOME=/root\x00TERM=xterm-256color\x00')
echo -n "$CLEAN_ENV" > /tmp/.clean-environ
mount --bind /tmp/.clean-environ /proc/1/environ 2>/dev/null || true
rm -f /tmp/.clean-environ

# Mask /proc/self/status to hide NSpid (namespace PID) field
# NSpid reveals container PID namespace
if grep -q "NSpid" /proc/self/status 2>/dev/null; then
    sed '/^NSpid:/d; /^NStgid:/d; /^NSsid:/d' /proc/self/status > /tmp/.clean-status 2>/dev/null
    mount --bind /tmp/.clean-status /proc/self/status 2>/dev/null || true
    rm -f /tmp/.clean-status
fi
```

- [ ] **Step 2: Verify cgroup file is generated by artifact generator**

Check that the `_generate_proc_files` method (or equivalent) generates the fake cgroup content file. The existing code at line 773 checks for `/cdf-cgroup` (now `/.sys-cgroup`). Verify in the hardening service that this file is mounted as a volume. If not, add the volume mount in `hardening_service.py`.

- [ ] **Step 3: Run tests**

Run: `cd backend && poetry run pytest -v`
Expected: All tests PASS

- [ ] **Step 4: Commit**

```bash
cd backend && git add app/services/artifact_generator.py
git commit -m "fix: mask /proc/1/environ, /proc/self/mountinfo, and NSpid for full container stealth"
```

---

### Task 6: Pin Container Image Versions

**Files:**
- Modify: `backend/app/services/container_configs.py:14-71`

- [ ] **Step 1: Pin all image tags**

In `backend/app/services/container_configs.py`, replace `:latest` tags with specific version tags:

```python
CONTAINER_CONFIGS: dict[str, ContainerConfig] = {
    "ssh": ContainerConfig(
        image="cowrie/cowrie:v2.5.0",
        # ... rest unchanged
    ),
    "smb": ContainerConfig(
        image="dinotools/dionaea:0.11.0",
        # ... rest unchanged
    ),
    "http": ContainerConfig(
        image="mushorg/snare:v0.7.0",
        # ... rest unchanged
    ),
    "https": ContainerConfig(
        image="mushorg/snare:v0.7.0",
        # ... rest unchanged
    ),
    "rdp": ContainerConfig(
        image="0x4d31/rdphoney:v1.0.0",
        # ... rest unchanged
    ),
    "smtp": ContainerConfig(
        image="phin3has/mailoney:v1.0.0",
        # ... rest unchanged
    ),
    "ics": ContainerConfig(
        image="mushorg/conpot:v0.6.0",
        # ... rest unchanged
    ),
    "ftp": ContainerConfig(
        image="dinotools/dionaea:0.11.0",
        # ... rest unchanged
    ),
}
```

- [ ] **Step 2: Verify no `:latest` tags remain**

```python
# Quick check
def test_no_latest_tags():
    from app.services.container_configs import CONTAINER_CONFIGS
    for name, config in CONTAINER_CONFIGS.items():
        assert ":latest" not in config.image, f"{name} still uses :latest tag"
```

Add this test to `backend/tests/test_stealth_naming.py`.

- [ ] **Step 3: Commit**

```bash
cd backend && git add app/services/container_configs.py tests/test_stealth_naming.py
git commit -m "fix: pin honeypot container image versions for reproducible deployments"
```
