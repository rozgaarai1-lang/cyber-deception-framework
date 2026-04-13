# VM-Based Honeypot System Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add VM-based honeypot deployment alongside existing containers, with a stealth monitoring agent inside each VM, so professional attackers cannot detect the honeypot.

**Architecture:** Hybrid deployment — HoneypotManager routes by `deployment_mode` to either Docker SDK (existing) or libvirt/QEMU (new). Pre-built QCOW2 golden images are cloned on deploy with cloud-init customization. A stealth agent inside each VM monitors attacker activity over virtio-serial and feeds events into the existing enrichment pipeline.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy async, libvirt-python, qemu-img, cloud-init (genisoimage/mkisofs), Jinja2 for templates, inotify_simple for agent monitors, PyInstaller for agent compilation.

---

### Task 1: Data Models — VMImageORM and HoneypotORM Changes

**Files:**
- Create: `backend/app/models/vm_image.py`
- Modify: `backend/app/models/honeypot.py`
- Modify: `backend/app/core/config.py`
- Test: `backend/tests/test_vm_models.py`

- [ ] **Step 1: Create VMImageORM and schemas**

Create `backend/app/models/vm_image.py`:

```python
"""VM image registry models and schemas."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase
from sqlalchemy import Column, DateTime, Integer, String

from app.models.database import Base


class VMImageORM(Base):
    __tablename__ = "vm_images"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    os_template = Column(String, nullable=False)
    image_path = Column(String, nullable=False)
    size_bytes = Column(Integer, nullable=False, default=0)
    checksum_sha256 = Column(String, nullable=False, default="")
    status = Column(String, nullable=False, default="ready")
    vcpus = Column(Integer, nullable=False, default=1)
    memory_mb = Column(Integer, nullable=False, default=1024)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class VMImageResponse(PydanticBase):
    id: str
    os_template: str
    image_path: str
    size_bytes: int
    checksum_sha256: str
    status: str
    vcpus: int
    memory_mb: int
    created_at: datetime

    model_config = {"from_attributes": True}


class VMImageCreate(PydanticBase):
    os_template: str
    image_path: str
    size_bytes: int = 0
    checksum_sha256: str = ""
    vcpus: int = 1
    memory_mb: int = 1024


class VMImageUpdate(PydanticBase):
    status: str | None = None
    vcpus: int | None = None
    memory_mb: int | None = None
    checksum_sha256: str | None = None
```

- [ ] **Step 2: Add deployment_mode and vm_domain_name to HoneypotORM**

In `backend/app/models/honeypot.py`, add after the `hardening_profile_id` column:

```python
    deployment_mode = Column(String, nullable=False, default="container")
    vm_domain_name = Column(String, nullable=True)
```

In `HoneypotCreate`, add after `hardening_profile_id`:

```python
    deployment_mode: str = "container"
```

In `HoneypotResponse`, add after `hardening_profile_id`:

```python
    deployment_mode: str = "container"
    vm_domain_name: str | None = None
```

- [ ] **Step 3: Add VM config settings**

In `backend/app/core/config.py`, add after the `artifacts_dir` setting:

```python
    # VM honeypot settings
    vm_image_dir: str = "data/vm-images"
    vm_instance_dir: str = "data/vm-instances"
    vm_default_vcpus: int = 1
    vm_default_memory_mb: int = 1024
    vm_agent_heartbeat_timeout: int = 120
    vm_graceful_shutdown_timeout: int = 30
    vm_agent_socket_dir: str = "/var/run/cdf"
```

- [ ] **Step 4: Write tests**

Create `backend/tests/test_vm_models.py`:

```python
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.vm_image import VMImageORM, VMImageResponse, VMImageCreate


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    import app.models.hardening
    import app.models.vm_image
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.mark.asyncio
async def test_vm_image_orm_crud(db):
    img = VMImageORM(
        id=str(uuid.uuid4()),
        os_template="ubuntu_22_04",
        image_path="data/vm-images/ubuntu-22.04-honeypot.qcow2",
        size_bytes=4_000_000_000,
        checksum_sha256="abc123",
        status="ready",
        vcpus=2,
        memory_mb=2048,
    )
    db.add(img)
    await db.commit()

    from sqlalchemy import select
    result = await db.execute(select(VMImageORM).where(VMImageORM.id == img.id))
    found = result.scalar_one()
    assert found.os_template == "ubuntu_22_04"
    assert found.vcpus == 2
    assert found.status == "ready"


@pytest.mark.asyncio
async def test_vm_image_response_schema(db):
    img = VMImageORM(
        id="img-1",
        os_template="centos_7",
        image_path="data/vm-images/centos-7-honeypot.qcow2",
        size_bytes=3_000_000_000,
        checksum_sha256="def456",
    )
    db.add(img)
    await db.commit()
    resp = VMImageResponse.model_validate(img)
    assert resp.os_template == "centos_7"
    assert resp.vcpus == 1
    assert resp.memory_mb == 1024


def test_vm_image_create_defaults():
    req = VMImageCreate(os_template="debian_12", image_path="test.qcow2")
    assert req.vcpus == 1
    assert req.memory_mb == 1024
    assert req.size_bytes == 0


@pytest.mark.asyncio
async def test_honeypot_orm_has_deployment_mode(db):
    from app.models.honeypot import HoneypotORM
    hp = HoneypotORM(
        id="hp-vm-1",
        segment_id="seg-1",
        service_type="ssh",
        status="running",
        host_port=10000,
        container_image="none",
        deployment_mode="vm",
        vm_domain_name="cdf-hp-vm-1",
    )
    db.add(hp)
    await db.commit()

    from sqlalchemy import select
    result = await db.execute(select(HoneypotORM).where(HoneypotORM.id == "hp-vm-1"))
    found = result.scalar_one()
    assert found.deployment_mode == "vm"
    assert found.vm_domain_name == "cdf-hp-vm-1"
```

- [ ] **Step 5: Run tests**

Run: `cd backend && poetry run pytest tests/test_vm_models.py -v`
Expected: 4 PASSED

- [ ] **Step 6: Commit**

```bash
git add backend/app/models/vm_image.py backend/app/models/honeypot.py backend/app/core/config.py backend/tests/test_vm_models.py
git commit -m "feat: add VM image model, deployment_mode to HoneypotORM, VM config settings"
```

---

### Task 2: Cloud-Init Generator

**Files:**
- Create: `backend/app/services/cloud_init.py`
- Create: `backend/cloud-init/user-data.yaml.j2`
- Create: `backend/cloud-init/meta-data.yaml.j2`
- Test: `backend/tests/test_cloud_init.py`

- [ ] **Step 1: Create Jinja2 templates**

Create `backend/cloud-init/user-data.yaml.j2`:

```yaml
#cloud-config
hostname: {{ hostname }}
timezone: {{ timezone }}
manage_etc_hosts: true

users:
{% for user in users %}
  - name: {{ user.name }}
    shell: /bin/bash
    groups: [sudo]
    lock_passwd: false
    ssh_authorized_keys:
      - {{ user.ssh_pubkey }}
{% endfor %}

runcmd:
  - systemctl restart systemd-journald-audit.service
  - echo "{{ agent_token }}" > /etc/cdf-agent-token
  - echo "{{ honeypot_id }}" > /etc/cdf-honeypot-id
```

Create `backend/cloud-init/meta-data.yaml.j2`:

```yaml
instance-id: {{ instance_id }}
local-hostname: {{ hostname }}
network-interfaces: |
  auto eth0
  iface eth0 inet dhcp
    hwaddress ether {{ mac_address }}
```

- [ ] **Step 2: Create cloud-init generator service**

Create `backend/app/services/cloud_init.py`:

```python
"""Generates cloud-init ISO for VM honeypot customization."""

from __future__ import annotations

import os
import secrets
import subprocess
import tempfile
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from app.core.config import settings

TEMPLATE_DIR = Path(__file__).parent.parent.parent / "cloud-init"


class CloudInitGenerator:
    """Generates cloud-init NoCloud ISO images for VM customization."""

    def __init__(self) -> None:
        self.env = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=False,
        )

    def generate_iso(
        self,
        honeypot_id: str,
        hostname: str,
        mac_address: str,
        timezone: str,
        users: list[dict],
        output_dir: str,
    ) -> Path:
        """Generate a cloud-init NoCloud ISO. Returns path to ISO file."""
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)

        agent_token = secrets.token_hex(32)
        instance_id = f"cdf-{honeypot_id}"

        # Render user-data
        user_data_tmpl = self.env.get_template("user-data.yaml.j2")
        user_data = user_data_tmpl.render(
            hostname=hostname,
            timezone=timezone,
            users=users,
            agent_token=agent_token,
            honeypot_id=honeypot_id,
        )

        # Render meta-data
        meta_data_tmpl = self.env.get_template("meta-data.yaml.j2")
        meta_data = meta_data_tmpl.render(
            instance_id=instance_id,
            hostname=hostname,
            mac_address=mac_address,
        )

        # Write to temp dir and create ISO
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "user-data").write_text(user_data, encoding="utf-8", newline="\n")
            (Path(tmpdir) / "meta-data").write_text(meta_data, encoding="utf-8", newline="\n")

            iso_path = output_path / f"{honeypot_id}-cloud-init.iso"

            # Try genisoimage first, then mkisofs
            for cmd in ["genisoimage", "mkisofs"]:
                try:
                    subprocess.run(
                        [
                            cmd,
                            "-output", str(iso_path),
                            "-volid", "cidata",
                            "-joliet",
                            "-rock",
                            str(tmpdir),
                        ],
                        check=True,
                        capture_output=True,
                    )
                    return iso_path
                except FileNotFoundError:
                    continue

            # Fallback: write raw files if no ISO tool available (dev mode)
            raw_dir = output_path / f"{honeypot_id}-cloud-init"
            raw_dir.mkdir(exist_ok=True)
            (raw_dir / "user-data").write_text(user_data, encoding="utf-8", newline="\n")
            (raw_dir / "meta-data").write_text(meta_data, encoding="utf-8", newline="\n")
            return raw_dir

    def generate_users(
        self, human_user_names: list[str], user_count: int
    ) -> list[dict]:
        """Generate user entries for cloud-init from template names."""
        users = []
        for name in human_user_names[:user_count]:
            # Generate a dummy SSH public key (honeypot — doesn't need real crypto)
            fake_key = f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA{secrets.token_hex(32)} {name}@internal"
            users.append({"name": name, "ssh_pubkey": fake_key})
        return users
```

- [ ] **Step 3: Write tests**

Create `backend/tests/test_cloud_init.py`:

```python
import pytest

from app.services.cloud_init import CloudInitGenerator, TEMPLATE_DIR


@pytest.fixture
def generator():
    return CloudInitGenerator()


@pytest.fixture
def users():
    return [
        {"name": "jsmith", "ssh_pubkey": "ssh-ed25519 AAAA... jsmith@internal"},
        {"name": "admin", "ssh_pubkey": "ssh-ed25519 BBBB... admin@internal"},
    ]


def test_generate_iso_creates_output(generator, users, tmp_path):
    result = generator.generate_iso(
        honeypot_id="hp-test-001",
        hostname="web-42",
        mac_address="D0:94:66:AA:BB:CC",
        timezone="America/New_York",
        users=users,
        output_dir=str(tmp_path),
    )
    assert result.exists()
    # Either an ISO file or a fallback directory (if no genisoimage)
    if result.suffix == ".iso":
        assert result.stat().st_size > 0
    else:
        assert (result / "user-data").exists()
        assert (result / "meta-data").exists()


def test_user_data_contains_hostname(generator, users, tmp_path):
    result = generator.generate_iso(
        honeypot_id="hp-test-002",
        hostname="db-07",
        mac_address="D0:94:66:11:22:33",
        timezone="UTC",
        users=users,
        output_dir=str(tmp_path),
    )
    # Read user-data from fallback dir or skip if ISO
    if result.is_dir():
        user_data = (result / "user-data").read_text()
        assert "db-07" in user_data
        assert "jsmith" in user_data
        assert "cdf-agent-token" in user_data


def test_meta_data_contains_mac(generator, users, tmp_path):
    result = generator.generate_iso(
        honeypot_id="hp-test-003",
        hostname="app-01",
        mac_address="3C:D9:2B:AA:BB:CC",
        timezone="UTC",
        users=users,
        output_dir=str(tmp_path),
    )
    if result.is_dir():
        meta_data = (result / "meta-data").read_text()
        assert "3C:D9:2B:AA:BB:CC" in meta_data
        assert "cdf-hp-test-003" in meta_data


def test_generate_users_from_names(generator):
    users = generator.generate_users(
        human_user_names=["alice", "bob", "charlie", "diana", "eve"],
        user_count=3,
    )
    assert len(users) == 3
    assert users[0]["name"] == "alice"
    assert users[1]["name"] == "bob"
    assert "ssh-ed25519" in users[0]["ssh_pubkey"]


def test_templates_exist():
    assert (TEMPLATE_DIR / "user-data.yaml.j2").exists()
    assert (TEMPLATE_DIR / "meta-data.yaml.j2").exists()
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_cloud_init.py -v`
Expected: 5 PASSED

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/cloud_init.py backend/cloud-init/ backend/tests/test_cloud_init.py
git commit -m "feat: add cloud-init generator with Jinja2 templates for VM customization"
```

---

### Task 3: VM Image Registry

**Files:**
- Create: `backend/app/services/vm_image_registry.py`
- Test: `backend/tests/test_vm_image_registry.py`

- [ ] **Step 1: Create VM image registry service**

Create `backend/app/services/vm_image_registry.py`:

```python
"""VM image registry — manages golden images, cloning, and cloud-init ISO generation."""

from __future__ import annotations

import hashlib
import logging
import random
import shutil
import subprocess
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.hardening import HardeningProfileORM, OUI_MAP
from app.models.vm_image import VMImageORM
from app.services.cloud_init import CloudInitGenerator
from app.services.os_templates import load_template

logger = logging.getLogger(__name__)


class VMImageRegistry:
    """Manages QCOW2 golden images and per-honeypot clones."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.cloud_init = CloudInitGenerator()

    async def get_image_for_template(self, os_template: str) -> VMImageORM | None:
        """Find a ready golden image matching the OS template."""
        result = await self.db.execute(
            select(VMImageORM).where(
                VMImageORM.os_template == os_template,
                VMImageORM.status == "ready",
            )
        )
        return result.scalar_one_or_none()

    async def register_image(
        self, os_template: str, image_path: str, vcpus: int = 1, memory_mb: int = 1024
    ) -> VMImageORM:
        """Register a new golden image in the registry."""
        path = Path(image_path)
        size_bytes = path.stat().st_size if path.exists() else 0

        checksum = ""
        if path.exists():
            sha = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    sha.update(chunk)
            checksum = sha.hexdigest()

        img = VMImageORM(
            os_template=os_template,
            image_path=image_path,
            size_bytes=size_bytes,
            checksum_sha256=checksum,
            vcpus=vcpus,
            memory_mb=memory_mb,
        )
        self.db.add(img)
        await self.db.commit()
        await self.db.refresh(img)
        return img

    def clone_image(self, base_image_path: str, honeypot_id: str) -> Path:
        """Create a copy-on-write clone of a golden image. Returns path to clone."""
        instance_dir = Path(settings.vm_instance_dir)
        instance_dir.mkdir(parents=True, exist_ok=True)
        clone_path = instance_dir / f"{honeypot_id}.qcow2"

        if shutil.which("qemu-img"):
            subprocess.run(
                [
                    "qemu-img", "create",
                    "-f", "qcow2",
                    "-b", str(Path(base_image_path).resolve()),
                    "-F", "qcow2",
                    str(clone_path),
                ],
                check=True,
                capture_output=True,
            )
        else:
            # Fallback for dev: just create an empty file as placeholder
            logger.warning("qemu-img not found — creating placeholder clone for dev")
            clone_path.write_bytes(b"QCOW2-PLACEHOLDER")

        return clone_path

    async def prepare_vm_disk(
        self,
        honeypot_id: str,
        hardening_profile_id: str,
    ) -> tuple[Path, Path, VMImageORM]:
        """Clone golden image and generate cloud-init ISO. Returns (disk_path, cloud_init_path, image_orm)."""
        # Load hardening profile
        result = await self.db.execute(
            select(HardeningProfileORM).where(HardeningProfileORM.id == hardening_profile_id)
        )
        profile = result.scalar_one_or_none()
        if not profile:
            raise ValueError(f"Hardening profile {hardening_profile_id} not found")

        # Find matching golden image
        image = await self.get_image_for_template(profile.os_template)
        if not image:
            raise ValueError(
                f"No ready VM image for template {profile.os_template}. "
                f"Register one via POST /api/vm-images"
            )

        # Clone base image
        disk_path = self.clone_image(image.image_path, honeypot_id)

        # Generate cloud-init
        template = load_template(profile.os_template)
        hostname = profile.hostname_pattern.replace(
            "{nn}", f"{random.randint(1, 99):02d}"
        )
        oui = OUI_MAP.get(profile.vendor_oui, "D0:94:66")
        mac_suffix = ":".join(f"{random.randint(0, 255):02X}" for _ in range(3))
        mac_address = f"{oui}:{mac_suffix}"

        users = self.cloud_init.generate_users(
            template.get("human_user_names", []),
            profile.user_count,
        )

        cloud_init_path = self.cloud_init.generate_iso(
            honeypot_id=honeypot_id,
            hostname=hostname,
            mac_address=mac_address,
            timezone=profile.timezone or "UTC",
            users=users,
            output_dir=settings.vm_instance_dir,
        )

        return disk_path, cloud_init_path, image

    def cleanup(self, honeypot_id: str) -> None:
        """Remove cloned disk and cloud-init artifacts for a honeypot."""
        instance_dir = Path(settings.vm_instance_dir)
        for pattern in [f"{honeypot_id}.qcow2", f"{honeypot_id}-cloud-init*"]:
            for f in instance_dir.glob(pattern):
                if f.is_dir():
                    shutil.rmtree(f)
                else:
                    f.unlink()
```

- [ ] **Step 2: Write tests**

Create `backend/tests/test_vm_image_registry.py`:

```python
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.hardening import HardeningProfileORM
from app.models.vm_image import VMImageORM
from app.services.vm_image_registry import VMImageRegistry


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    import app.models.hardening
    import app.models.vm_image
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def golden_image(db, tmp_path):
    img_path = tmp_path / "ubuntu-22.04-honeypot.qcow2"
    img_path.write_bytes(b"FAKE-QCOW2-IMAGE-CONTENT" * 100)
    img = VMImageORM(
        id=str(uuid.uuid4()),
        os_template="ubuntu_22_04",
        image_path=str(img_path),
        size_bytes=img_path.stat().st_size,
        checksum_sha256="abc123",
        status="ready",
    )
    db.add(img)
    await db.commit()
    return img


@pytest_asyncio.fixture
async def hardening_profile(db):
    p = HardeningProfileORM(
        id=str(uuid.uuid4()),
        name="Ubuntu Web",
        os_template="ubuntu_22_04",
        hostname_pattern="web-{nn}",
        vendor_oui="dell",
        user_count=5,
        uptime_days=14,
    )
    db.add(p)
    await db.commit()
    return p


@pytest.mark.asyncio
async def test_get_image_for_template(db, golden_image):
    registry = VMImageRegistry(db)
    img = await registry.get_image_for_template("ubuntu_22_04")
    assert img is not None
    assert img.os_template == "ubuntu_22_04"


@pytest.mark.asyncio
async def test_get_image_returns_none_for_missing(db):
    registry = VMImageRegistry(db)
    img = await registry.get_image_for_template("arch_linux")
    assert img is None


@pytest.mark.asyncio
async def test_register_image(db, tmp_path):
    img_path = tmp_path / "test.qcow2"
    img_path.write_bytes(b"TEST" * 50)
    registry = VMImageRegistry(db)
    img = await registry.register_image("debian_12", str(img_path), vcpus=2, memory_mb=2048)
    assert img.os_template == "debian_12"
    assert img.vcpus == 2
    assert img.size_bytes == 200
    assert len(img.checksum_sha256) == 64


@pytest.mark.asyncio
async def test_clone_image_dev_fallback(db, golden_image, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.vm_image_registry.settings.vm_instance_dir", str(tmp_path))
    registry = VMImageRegistry(db)
    # qemu-img likely not available on Windows dev — fallback creates placeholder
    clone_path = registry.clone_image(golden_image.image_path, "hp-test-001")
    assert clone_path.exists()


@pytest.mark.asyncio
async def test_prepare_vm_disk(db, golden_image, hardening_profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.vm_image_registry.settings.vm_instance_dir", str(tmp_path))
    registry = VMImageRegistry(db)
    disk_path, cloud_init_path, image = await registry.prepare_vm_disk(
        "hp-vm-test", hardening_profile.id
    )
    assert disk_path.exists()
    assert cloud_init_path.exists()
    assert image.os_template == "ubuntu_22_04"


@pytest.mark.asyncio
async def test_prepare_vm_disk_missing_profile(db, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.vm_image_registry.settings.vm_instance_dir", str(tmp_path))
    registry = VMImageRegistry(db)
    with pytest.raises(ValueError, match="Hardening profile"):
        await registry.prepare_vm_disk("hp-fail", "nonexistent")


@pytest.mark.asyncio
async def test_prepare_vm_disk_missing_image(db, hardening_profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.vm_image_registry.settings.vm_instance_dir", str(tmp_path))
    # No golden image registered for ubuntu_22_04
    from sqlalchemy import delete
    await db.execute(delete(VMImageORM))
    await db.commit()
    registry = VMImageRegistry(db)
    with pytest.raises(ValueError, match="No ready VM image"):
        await registry.prepare_vm_disk("hp-fail", hardening_profile.id)


@pytest.mark.asyncio
async def test_cleanup_removes_artifacts(db, golden_image, hardening_profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.vm_image_registry.settings.vm_instance_dir", str(tmp_path))
    registry = VMImageRegistry(db)
    await registry.prepare_vm_disk("hp-cleanup", hardening_profile.id)
    assert any(tmp_path.iterdir())
    registry.cleanup("hp-cleanup")
    remaining = [f for f in tmp_path.iterdir() if "hp-cleanup" in f.name]
    assert len(remaining) == 0
```

- [ ] **Step 3: Run tests**

Run: `cd backend && poetry run pytest tests/test_vm_image_registry.py -v`
Expected: 8 PASSED

- [ ] **Step 4: Commit**

```bash
git add backend/app/services/vm_image_registry.py backend/tests/test_vm_image_registry.py
git commit -m "feat: add VM image registry with clone-on-deploy and cloud-init generation"
```

---

### Task 4: VM Manager (Libvirt Integration)

**Files:**
- Create: `backend/app/services/vm_manager.py`
- Test: `backend/tests/test_vm_manager.py`

- [ ] **Step 1: Create VM manager service**

Create `backend/app/services/vm_manager.py`:

```python
"""VM lifecycle manager — deploys, stops, removes VM honeypots via libvirt."""

from __future__ import annotations

import json
import logging
import os
import platform
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.honeypot import HoneypotORM, SegmentORM
from app.services.vm_image_registry import VMImageRegistry

logger = logging.getLogger(__name__)

# libvirt is optional — only available on Linux
try:
    import libvirt
    LIBVIRT_AVAILABLE = True
except ImportError:
    libvirt = None
    LIBVIRT_AVAILABLE = False


def is_vm_capable() -> bool:
    """Check if this host can run VM honeypots."""
    if platform.system() != "Linux":
        return False
    if not LIBVIRT_AVAILABLE:
        return False
    if not os.path.exists("/dev/kvm"):
        return False
    if not shutil.which("virsh"):
        return False
    return True


def _build_domain_xml(
    name: str,
    vcpus: int,
    memory_mb: int,
    disk_path: str,
    cloud_init_path: str,
    mac_address: str,
    network_bridge: str,
    virtio_socket_path: str,
) -> str:
    """Generate libvirt domain XML for a VM honeypot."""
    memory_kb = memory_mb * 1024

    # Cloud-init can be ISO or directory — handle both
    cloud_init_disk = ""
    if cloud_init_path.endswith(".iso"):
        cloud_init_disk = f"""
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <source file='{cloud_init_path}'/>
      <target dev='sdb' bus='sata'/>
      <readonly/>
    </disk>"""

    return f"""<domain type='kvm'>
  <name>{name}</name>
  <memory unit='KiB'>{memory_kb}</memory>
  <vcpu>{vcpus}</vcpu>
  <os>
    <type arch='x86_64'>hvm</type>
    <boot dev='hd'/>
  </os>
  <features>
    <acpi/>
    <apic/>
  </features>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{disk_path}'/>
      <target dev='sda' bus='virtio'/>
    </disk>{cloud_init_disk}
    <interface type='bridge'>
      <mac address='{mac_address}'/>
      <source bridge='{network_bridge}'/>
      <model type='virtio'/>
    </interface>
    <channel type='unix'>
      <source mode='bind' path='{virtio_socket_path}'/>
      <target type='virtio' name='cdf-agent'/>
    </channel>
    <serial type='pty'>
      <target port='0'/>
    </serial>
    <console type='pty'>
      <target type='serial' port='0'/>
    </console>
    <graphics type='none'/>
  </devices>
</domain>"""


class VMManager:
    """Manages VM honeypot lifecycle via libvirt."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.registry = VMImageRegistry(db)

    def _get_connection(self):
        """Get libvirt connection."""
        if not LIBVIRT_AVAILABLE:
            raise RuntimeError("libvirt not available on this host")
        conn = libvirt.open("qemu:///system")
        if conn is None:
            raise RuntimeError("Failed to connect to libvirt")
        return conn

    async def deploy(
        self,
        segment_id: str,
        service_type: str,
        hardening_profile_id: str,
    ) -> HoneypotORM:
        """Deploy a VM honeypot."""
        if not is_vm_capable():
            raise RuntimeError(
                "VM deployment requires Linux host with KVM and libvirt. "
                "Use deployment_mode='container' on this host."
            )

        # Verify segment exists
        result = await self.db.execute(
            select(SegmentORM).where(SegmentORM.id == segment_id)
        )
        segment = result.scalar_one_or_none()
        if segment is None:
            raise ValueError(f"Segment {segment_id} not found")

        honeypot_id = str(uuid.uuid4())

        # Prepare disk and cloud-init
        disk_path, cloud_init_path, image = await self.registry.prepare_vm_disk(
            honeypot_id, hardening_profile_id
        )

        # Build domain XML
        domain_name = f"cdf-vm-{honeypot_id[:8]}"
        socket_dir = Path(settings.vm_agent_socket_dir)
        socket_dir.mkdir(parents=True, exist_ok=True)
        socket_path = str(socket_dir / f"vm-{honeypot_id}.sock")

        network_bridge = f"cdf-seg-{segment_id}"

        # Extract MAC from cloud-init meta-data
        mac_address = "D0:94:66:00:00:01"  # Default
        if cloud_init_path.is_dir():
            meta = (cloud_init_path / "meta-data").read_text()
            for line in meta.split("\n"):
                if "hwaddress" in line and "ether" in line:
                    mac_address = line.split("ether")[-1].strip()

        xml = _build_domain_xml(
            name=domain_name,
            vcpus=image.vcpus,
            memory_mb=image.memory_mb,
            disk_path=str(disk_path.resolve()),
            cloud_init_path=str(cloud_init_path.resolve()),
            mac_address=mac_address,
            network_bridge=network_bridge,
            virtio_socket_path=socket_path,
        )

        # Create and start VM
        conn = self._get_connection()
        try:
            dom = conn.createXML(xml, 0)
            if dom is None:
                raise RuntimeError(f"Failed to create VM domain {domain_name}")
        finally:
            conn.close()

        # Store in DB
        honeypot = HoneypotORM(
            id=honeypot_id,
            container_id=None,
            segment_id=segment_id,
            service_type=service_type,
            status="running",
            host_port=0,
            container_image=f"vm:{image.os_template}",
            hardening_profile_id=hardening_profile_id,
            deployment_mode="vm",
            vm_domain_name=domain_name,
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(honeypot)
        await self.db.commit()
        return honeypot

    async def stop(self, honeypot_id: str) -> HoneypotORM:
        """Gracefully stop a VM honeypot."""
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"Honeypot {honeypot_id} not found")
        if honeypot.deployment_mode != "vm":
            raise ValueError(f"Honeypot {honeypot_id} is not a VM")

        if honeypot.vm_domain_name:
            conn = self._get_connection()
            try:
                dom = conn.lookupByName(honeypot.vm_domain_name)
                dom.shutdown()
                # Wait for graceful shutdown
                import asyncio
                for _ in range(settings.vm_graceful_shutdown_timeout):
                    await asyncio.sleep(1)
                    if not dom.isActive():
                        break
                else:
                    dom.destroy()  # Force kill
            except libvirt.libvirtError:
                pass
            finally:
                conn.close()

        honeypot.status = "stopped"
        honeypot.stopped_at = datetime.now(timezone.utc)
        await self.db.commit()
        return honeypot

    async def remove(self, honeypot_id: str) -> None:
        """Remove a VM honeypot and clean up all artifacts."""
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"Honeypot {honeypot_id} not found")

        if honeypot.vm_domain_name and LIBVIRT_AVAILABLE:
            try:
                conn = self._get_connection()
                try:
                    dom = conn.lookupByName(honeypot.vm_domain_name)
                    if dom.isActive():
                        dom.destroy()
                    dom.undefine()
                except libvirt.libvirtError:
                    pass
                finally:
                    conn.close()
            except RuntimeError:
                pass

        # Clean up disk artifacts
        self.registry.cleanup(honeypot_id)

        # Remove socket
        sock = Path(settings.vm_agent_socket_dir) / f"vm-{honeypot_id}.sock"
        if sock.exists():
            sock.unlink()

        await self.db.delete(honeypot)
        await self.db.commit()

    async def get_status(self, honeypot_id: str) -> dict:
        """Get VM honeypot status."""
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"Honeypot {honeypot_id} not found")

        vm_status = "unknown"
        if honeypot.vm_domain_name and LIBVIRT_AVAILABLE:
            try:
                conn = self._get_connection()
                try:
                    dom = conn.lookupByName(honeypot.vm_domain_name)
                    vm_status = "running" if dom.isActive() else "stopped"
                except libvirt.libvirtError:
                    vm_status = "not_found"
                finally:
                    conn.close()
            except RuntimeError:
                vm_status = "libvirt_unavailable"

        return {
            "honeypot_id": honeypot.id,
            "db_status": honeypot.status,
            "vm_status": vm_status,
            "domain_name": honeypot.vm_domain_name,
        }
```

- [ ] **Step 2: Write tests (mocked libvirt)**

Create `backend/tests/test_vm_manager.py`:

```python
import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch, PropertyMock

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.hardening import HardeningProfileORM
from app.models.honeypot import HoneypotORM, SegmentORM
from app.models.vm_image import VMImageORM
from app.services.vm_manager import VMManager, _build_domain_xml, is_vm_capable


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    import app.models.hardening
    import app.models.vm_image
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def segment(db):
    seg = SegmentORM(id="seg-vm-001", name="VM Segment", network_id="net-1", subnet="10.0.5.0/24")
    db.add(seg)
    await db.commit()
    return seg


@pytest_asyncio.fixture
async def golden_image(db, tmp_path):
    img_path = tmp_path / "ubuntu-22.04-honeypot.qcow2"
    img_path.write_bytes(b"FAKE" * 100)
    img = VMImageORM(
        id=str(uuid.uuid4()), os_template="ubuntu_22_04",
        image_path=str(img_path), size_bytes=400, checksum_sha256="abc",
    )
    db.add(img)
    await db.commit()
    return img


@pytest_asyncio.fixture
async def profile(db):
    p = HardeningProfileORM(
        id=str(uuid.uuid4()), name="Ubuntu VM",
        os_template="ubuntu_22_04", hostname_pattern="vm-{nn}",
        vendor_oui="dell", user_count=5, uptime_days=30,
    )
    db.add(p)
    await db.commit()
    return p


def test_build_domain_xml():
    xml = _build_domain_xml(
        name="cdf-vm-test",
        vcpus=2,
        memory_mb=2048,
        disk_path="/data/vm-instances/test.qcow2",
        cloud_init_path="/data/vm-instances/test-cloud-init.iso",
        mac_address="D0:94:66:AA:BB:CC",
        network_bridge="cdf-seg-001",
        virtio_socket_path="/var/run/cdf/vm-test.sock",
    )
    assert "<name>cdf-vm-test</name>" in xml
    assert "<vcpu>2</vcpu>" in xml
    assert "2097152" in xml  # 2048 * 1024 KiB
    assert "D0:94:66:AA:BB:CC" in xml
    assert "cdf-seg-001" in xml
    assert "cdf-agent" in xml  # virtio-serial channel name
    assert "test-cloud-init.iso" in xml


def test_is_vm_capable_returns_false_on_windows():
    # Running on Windows — should be False
    import platform as p
    if p.system() != "Linux":
        assert is_vm_capable() is False


@pytest.mark.asyncio
async def test_deploy_fails_without_kvm(db, segment, golden_image, profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.vm_image_registry.settings.vm_instance_dir", str(tmp_path))
    monkeypatch.setattr("app.services.vm_manager.is_vm_capable", lambda: False)
    manager = VMManager(db)
    with pytest.raises(RuntimeError, match="VM deployment requires Linux"):
        await manager.deploy("seg-vm-001", "ssh", profile.id)


@pytest.mark.asyncio
async def test_deploy_fails_missing_segment(db, golden_image, profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.vm_image_registry.settings.vm_instance_dir", str(tmp_path))
    monkeypatch.setattr("app.services.vm_manager.is_vm_capable", lambda: True)
    manager = VMManager(db)
    with pytest.raises(ValueError, match="Segment"):
        await manager.deploy("nonexistent", "ssh", profile.id)


@pytest.mark.asyncio
async def test_remove_cleans_up(db, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.vm_image_registry.settings.vm_instance_dir", str(tmp_path))
    monkeypatch.setattr("app.services.vm_manager.settings.vm_agent_socket_dir", str(tmp_path))
    # Create a VM honeypot record
    hp = HoneypotORM(
        id="hp-vm-remove", segment_id="seg-1", service_type="ssh",
        status="stopped", host_port=0, container_image="vm:ubuntu_22_04",
        deployment_mode="vm", vm_domain_name=None,
    )
    db.add(hp)
    await db.commit()

    # Create fake artifacts
    (tmp_path / "hp-vm-remove.qcow2").write_bytes(b"disk")
    cidir = tmp_path / "hp-vm-remove-cloud-init"
    cidir.mkdir()
    (cidir / "user-data").write_text("test")

    manager = VMManager(db)
    await manager.remove("hp-vm-remove")

    # Verify cleanup
    assert not (tmp_path / "hp-vm-remove.qcow2").exists()
    assert not cidir.exists()

    from sqlalchemy import select
    result = await db.execute(select(HoneypotORM).where(HoneypotORM.id == "hp-vm-remove"))
    assert result.scalar_one_or_none() is None
```

- [ ] **Step 3: Run tests**

Run: `cd backend && poetry run pytest tests/test_vm_manager.py -v`
Expected: 5 PASSED

- [ ] **Step 4: Commit**

```bash
git add backend/app/services/vm_manager.py backend/tests/test_vm_manager.py
git commit -m "feat: add VM manager with libvirt integration, domain XML generation, lifecycle management"
```

---

### Task 5: VM Agent Listener

**Files:**
- Create: `backend/app/services/vm_agent_listener.py`
- Modify: `backend/app/main.py`
- Test: `backend/tests/test_vm_agent_listener.py`

- [ ] **Step 1: Create agent listener service**

Create `backend/app/services/vm_agent_listener.py`:

```python
"""Reads events from VM stealth agents via virtio-serial Unix sockets."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.response import EventORM

logger = logging.getLogger(__name__)


async def read_socket_events(sock_path: Path) -> list[dict]:
    """Read JSON events from a Unix domain socket (non-blocking)."""
    events = []
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(str(sock_path)),
            timeout=2.0,
        )
        data = await asyncio.wait_for(reader.read(65536), timeout=2.0)
        writer.close()
        await writer.wait_closed()

        for line in data.decode("utf-8").strip().split("\n"):
            if line:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    logger.warning("Invalid JSON from %s: %s", sock_path, line[:100])
    except (asyncio.TimeoutError, ConnectionRefusedError, FileNotFoundError, OSError):
        pass

    return events


async def process_vm_events(db: AsyncSession, events: list[dict]) -> int:
    """Feed VM agent events into the enrichment pipeline. Returns count processed."""
    count = 0
    for event in events:
        try:
            orm = EventORM(
                id=str(uuid.uuid4()),
                event_type=event.get("event_type", "unknown"),
                source=event.get("source", ""),
                severity=event.get("severity", "low"),
                payload=json.dumps(event.get("payload", {})),
                processed=False,
            )
            db.add(orm)
            count += 1
        except Exception:
            logger.exception("Failed to process VM event")

    if count:
        await db.commit()
    return count


async def listen_vm_agents(db_factory) -> None:
    """Background task: poll virtio-serial sockets and feed events to pipeline."""
    socket_dir = Path(settings.vm_agent_socket_dir)

    while True:
        try:
            if socket_dir.exists():
                for sock_path in socket_dir.glob("vm-*.sock"):
                    events = await read_socket_events(sock_path)
                    if events:
                        async with db_factory() as db:
                            count = await process_vm_events(db, events)
                            if count:
                                logger.info(
                                    "Processed %d events from %s",
                                    count, sock_path.name,
                                )
        except Exception:
            logger.exception("Error in VM agent listener")

        await asyncio.sleep(1)
```

- [ ] **Step 2: Add background task to main.py**

In `backend/app/main.py`, add the import near the top (with other service imports):

```python
from app.services.vm_agent_listener import listen_vm_agents
```

Add inside the `lifespan` function, after the existing task creations:

```python
    vm_listener_task = asyncio.create_task(listen_vm_agents(async_session_factory))
```

Add the cancel in the yield teardown:

```python
    vm_listener_task.cancel()
```

- [ ] **Step 3: Write tests**

Create `backend/tests/test_vm_agent_listener.py`:

```python
import json
import uuid

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.response import EventORM
from app.services.vm_agent_listener import process_vm_events


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    import app.models.hardening
    import app.models.vm_image
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.mark.asyncio
async def test_process_vm_events_creates_event_orm(db):
    events = [
        {
            "event_type": "login_attempt",
            "source": "10.0.5.23",
            "severity": "medium",
            "payload": {"username": "admin", "honeypot_id": "hp-vm-001"},
        },
        {
            "event_type": "command_executed",
            "source": "10.0.5.23",
            "severity": "high",
            "payload": {"command": "whoami", "honeypot_id": "hp-vm-001"},
        },
    ]

    count = await process_vm_events(db, events)
    assert count == 2

    result = await db.execute(select(EventORM))
    all_events = result.scalars().all()
    assert len(all_events) == 2
    assert all_events[0].event_type == "login_attempt"
    assert all_events[1].event_type == "command_executed"


@pytest.mark.asyncio
async def test_process_vm_events_empty_list(db):
    count = await process_vm_events(db, [])
    assert count == 0


@pytest.mark.asyncio
async def test_process_vm_events_handles_malformed(db):
    events = [
        {"event_type": "login_attempt", "source": "1.2.3.4", "severity": "low", "payload": {}},
        {},  # Missing fields — should still work with defaults
    ]
    count = await process_vm_events(db, events)
    assert count == 2
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_vm_agent_listener.py -v`
Expected: 3 PASSED

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/vm_agent_listener.py backend/app/main.py backend/tests/test_vm_agent_listener.py
git commit -m "feat: add VM agent listener with virtio-serial socket polling and pipeline integration"
```

---

### Task 6: VM Images API Router

**Files:**
- Create: `backend/app/routers/vm_images.py`
- Modify: `backend/app/main.py`
- Test: `backend/tests/test_vm_images_api.py`

- [ ] **Step 1: Create VM images router**

Create `backend/app/routers/vm_images.py`:

```python
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.vm_image import VMImageCreate, VMImageORM, VMImageResponse, VMImageUpdate
from app.services.vm_image_registry import VMImageRegistry

router = APIRouter(prefix="/vm-images", tags=["vm-images"])


@router.get("", response_model=list[VMImageResponse])
async def list_vm_images(
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    result = await db.execute(select(VMImageORM))
    return [VMImageResponse.model_validate(i) for i in result.scalars().all()]


@router.get("/{image_id}", response_model=VMImageResponse)
async def get_vm_image(
    image_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    result = await db.execute(select(VMImageORM).where(VMImageORM.id == image_id))
    img = result.scalar_one_or_none()
    if not img:
        raise HTTPException(status_code=404, detail="VM image not found")
    return VMImageResponse.model_validate(img)


@router.post("", response_model=VMImageResponse, status_code=201)
async def register_vm_image(
    request: VMImageCreate,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    registry = VMImageRegistry(db)
    img = await registry.register_image(
        os_template=request.os_template,
        image_path=request.image_path,
        vcpus=request.vcpus,
        memory_mb=request.memory_mb,
    )
    return VMImageResponse.model_validate(img)


@router.put("/{image_id}", response_model=VMImageResponse)
async def update_vm_image(
    image_id: str,
    request: VMImageUpdate,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(select(VMImageORM).where(VMImageORM.id == image_id))
    img = result.scalar_one_or_none()
    if not img:
        raise HTTPException(status_code=404, detail="VM image not found")
    if request.status is not None:
        img.status = request.status
    if request.vcpus is not None:
        img.vcpus = request.vcpus
    if request.memory_mb is not None:
        img.memory_mb = request.memory_mb
    if request.checksum_sha256 is not None:
        img.checksum_sha256 = request.checksum_sha256
    await db.commit()
    await db.refresh(img)
    return VMImageResponse.model_validate(img)


@router.delete("/{image_id}", status_code=204)
async def delete_vm_image(
    image_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(select(VMImageORM).where(VMImageORM.id == image_id))
    img = result.scalar_one_or_none()
    if not img:
        raise HTTPException(status_code=404, detail="VM image not found")
    await db.delete(img)
    await db.commit()
```

- [ ] **Step 2: Mount router in main.py**

In `backend/app/main.py`, add import:

```python
from app.routers import vm_images
```

Add after the hardening router mount:

```python
app.include_router(vm_images.router, prefix="/api")
```

- [ ] **Step 3: Write tests**

Create `backend/tests/test_vm_images_api.py`:

```python
import uuid

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.vm_image import VMImageORM


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    import app.models.hardening
    import app.models.vm_image
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def app(db):
    from app.main import app as real_app
    async def override_get_db():
        yield db
    real_app.dependency_overrides[get_db] = override_get_db
    from app.core.security import get_current_user, CurrentUser
    async def override_auth():
        return CurrentUser(id="test-admin", username="admin", role="commander")
    real_app.dependency_overrides[get_current_user] = override_auth
    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def sample_image(db):
    img = VMImageORM(
        id=str(uuid.uuid4()), os_template="ubuntu_22_04",
        image_path="data/vm-images/ubuntu-22.04-honeypot.qcow2",
        size_bytes=4_000_000_000, checksum_sha256="abc123",
    )
    db.add(img)
    await db.commit()
    return img


@pytest.mark.asyncio
async def test_list_images_empty(client):
    resp = await client.get("/api/vm-images")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_register_image(client):
    resp = await client.post("/api/vm-images", json={
        "os_template": "centos_7",
        "image_path": "data/vm-images/centos-7-honeypot.qcow2",
        "vcpus": 2,
        "memory_mb": 2048,
    })
    assert resp.status_code == 201
    data = resp.json()
    assert data["os_template"] == "centos_7"
    assert data["vcpus"] == 2


@pytest.mark.asyncio
async def test_get_image(client, sample_image):
    resp = await client.get(f"/api/vm-images/{sample_image.id}")
    assert resp.status_code == 200
    assert resp.json()["os_template"] == "ubuntu_22_04"


@pytest.mark.asyncio
async def test_get_image_not_found(client):
    resp = await client.get("/api/vm-images/nonexistent")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_update_image(client, sample_image):
    resp = await client.put(f"/api/vm-images/{sample_image.id}", json={
        "vcpus": 4,
        "memory_mb": 4096,
    })
    assert resp.status_code == 200
    assert resp.json()["vcpus"] == 4
    assert resp.json()["memory_mb"] == 4096


@pytest.mark.asyncio
async def test_delete_image(client, sample_image):
    resp = await client.delete(f"/api/vm-images/{sample_image.id}")
    assert resp.status_code == 204
    resp2 = await client.get(f"/api/vm-images/{sample_image.id}")
    assert resp2.status_code == 404
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_vm_images_api.py -v`
Expected: 6 PASSED

- [ ] **Step 5: Commit**

```bash
git add backend/app/routers/vm_images.py backend/app/main.py backend/tests/test_vm_images_api.py
git commit -m "feat: add VM images CRUD API with registry integration"
```

---

### Task 7: Honeypot Manager Routing — Wire deployment_mode

**Files:**
- Modify: `backend/app/services/honeypot_manager.py`
- Modify: `backend/app/routers/honeypots.py`
- Test: `backend/tests/test_honeypot_deploy_routing.py`

- [ ] **Step 1: Update honeypots router to pass deployment_mode**

In `backend/app/routers/honeypots.py`, modify the `deploy_honeypot` function to pass `deployment_mode` and `hardening_profile_id`:

Replace the deploy call:
```python
        honeypot = await hm.deploy(
            request.segment_id, request.service_type,
            fingerprint_profile_id=request.fingerprint_profile_id,
            credential_bait_ids=request.credential_bait_ids,
        )
```

With:
```python
        if request.deployment_mode == "vm":
            from app.services.vm_manager import VMManager
            vm = VMManager(db)
            try:
                honeypot = await vm.deploy(
                    request.segment_id, request.service_type,
                    hardening_profile_id=request.hardening_profile_id or "",
                )
            except RuntimeError as e:
                raise HTTPException(status_code=400, detail=str(e))
        else:
            honeypot = await hm.deploy(
                request.segment_id, request.service_type,
                fingerprint_profile_id=request.fingerprint_profile_id,
                credential_bait_ids=request.credential_bait_ids,
                hardening_profile_id=request.hardening_profile_id,
            )
```

Also update `stop_honeypot` and `remove_honeypot` to check `deployment_mode`:

In `stop_honeypot`, before the existing HoneypotManager call, add:
```python
    # Check if VM honeypot
    from sqlalchemy import select as sel
    from app.models.honeypot import HoneypotORM as HORM
    result = await db.execute(sel(HORM).where(HORM.id == honeypot_id))
    hp = result.scalar_one_or_none()
    if hp and hp.deployment_mode == "vm":
        from app.services.vm_manager import VMManager
        vm = VMManager(db)
        try:
            honeypot = await vm.stop(honeypot_id)
        except ValueError as e:
            raise HTTPException(status_code=404, detail=str(e))
        return HoneypotResponse.model_validate(honeypot)
```

Apply same pattern to `remove_honeypot`.

- [ ] **Step 2: Write routing test**

Create `backend/tests/test_honeypot_deploy_routing.py`:

```python
import uuid
from unittest.mock import patch, AsyncMock, MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.honeypot import HoneypotORM, SegmentORM


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    import app.models.hardening
    import app.models.vm_image
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def app(db):
    from app.main import app as real_app
    async def override_get_db():
        yield db
    real_app.dependency_overrides[get_db] = override_get_db
    from app.core.security import get_current_user, CurrentUser
    async def override_auth():
        return CurrentUser(id="test-admin", username="admin", role="commander")
    real_app.dependency_overrides[get_current_user] = override_auth
    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def segment(db):
    seg = SegmentORM(id="seg-route-001", name="Route Test", network_id="net-1", subnet="10.0.1.0/24")
    db.add(seg)
    await db.commit()
    return seg


@pytest.mark.asyncio
async def test_deploy_vm_returns_400_when_kvm_unavailable(client, segment):
    """VM deploy on non-KVM host should return 400."""
    resp = await client.post("/api/honeypots", json={
        "segment_id": "seg-route-001",
        "service_type": "ssh",
        "deployment_mode": "vm",
        "hardening_profile_id": "some-profile",
    })
    assert resp.status_code == 400
    assert "KVM" in resp.json()["detail"] or "VM deployment" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_deploy_container_still_works(client, segment):
    """Container deploy should work as before (mocked Docker)."""
    mock_docker = MagicMock()
    mock_container = MagicMock()
    mock_container.id = "container-123"
    mock_docker.containers.run.return_value = mock_container

    with patch("app.routers.honeypots.get_docker_client", return_value=mock_docker):
        resp = await client.post("/api/honeypots", json={
            "segment_id": "seg-route-001",
            "service_type": "ssh",
            "deployment_mode": "container",
        })
        assert resp.status_code == 201
        assert resp.json()["deployment_mode"] == "container"
```

- [ ] **Step 3: Run tests**

Run: `cd backend && poetry run pytest tests/test_honeypot_deploy_routing.py -v`
Expected: 2 PASSED

- [ ] **Step 4: Commit**

```bash
git add backend/app/routers/honeypots.py backend/app/services/honeypot_manager.py backend/tests/test_honeypot_deploy_routing.py
git commit -m "feat: route honeypot deploy by deployment_mode — container or VM"
```

---

### Task 8: Stealth Agent — Core and Monitors

**Files:**
- Create: `backend/agent/__init__.py`
- Create: `backend/agent/agent.py`
- Create: `backend/agent/stealth.py`
- Create: `backend/agent/monitors/__init__.py`
- Create: `backend/agent/monitors/auth_monitor.py`
- Create: `backend/agent/monitors/process_monitor.py`
- Create: `backend/agent/monitors/file_monitor.py`
- Create: `backend/agent/monitors/network_monitor.py`
- Create: `backend/agent/monitors/command_monitor.py`
- Create: `backend/agent/transport/__init__.py`
- Create: `backend/agent/transport/virtio_transport.py`
- Create: `backend/agent/transport/tcp_fallback.py`
- Test: `backend/tests/test_agent_monitors.py`

- [ ] **Step 1: Create agent package structure**

Create `backend/agent/__init__.py`:
```python
"""CDF Stealth Agent — monitors attacker activity inside VM honeypots."""
```

Create `backend/agent/monitors/__init__.py`:
```python
"""Agent monitor modules."""
```

Create `backend/agent/transport/__init__.py`:
```python
"""Agent transport modules."""
```

- [ ] **Step 2: Create stealth module**

Create `backend/agent/stealth.py`:

```python
"""Process stealth — hide the agent from casual inspection."""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys


def set_process_name(name: str) -> bool:
    """Set the process name visible in /proc/self/comm and ps output."""
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        # PR_SET_NAME = 15
        result = libc.prctl(15, name.encode("utf-8")[:15], 0, 0, 0)
        return result == 0
    except (OSError, TypeError):
        return False


def set_argv(name: str) -> None:
    """Overwrite sys.argv[0] so /proc/<pid>/cmdline shows the fake name."""
    try:
        sys.argv[0] = name
    except (IndexError, TypeError):
        pass
```

- [ ] **Step 3: Create transport modules**

Create `backend/agent/transport/virtio_transport.py`:

```python
"""Virtio-serial transport — writes events to /dev/virtio-ports/cdf-agent."""

from __future__ import annotations

import json
import os
from pathlib import Path


VIRTIO_PATH = "/dev/virtio-ports/cdf-agent"


class VirtioTransport:
    """Send events to the host via virtio-serial channel."""

    def __init__(self, path: str = VIRTIO_PATH) -> None:
        self.path = path

    def is_available(self) -> bool:
        return os.path.exists(self.path)

    def send(self, event: dict) -> bool:
        try:
            line = json.dumps(event) + "\n"
            with open(self.path, "a") as f:
                f.write(line)
            return True
        except OSError:
            return False
```

Create `backend/agent/transport/tcp_fallback.py`:

```python
"""TCP fallback transport — for dev/testing without virtio-serial."""

from __future__ import annotations

import json
import socket


class TCPTransport:
    """Send events over TCP to the backend."""

    def __init__(self, host: str = "10.0.0.1", port: int = 9999) -> None:
        self.host = host
        self.port = port

    def is_available(self) -> bool:
        try:
            sock = socket.create_connection((self.host, self.port), timeout=2)
            sock.close()
            return True
        except (socket.error, OSError):
            return False

    def send(self, event: dict) -> bool:
        try:
            line = json.dumps(event) + "\n"
            sock = socket.create_connection((self.host, self.port), timeout=5)
            sock.sendall(line.encode("utf-8"))
            sock.close()
            return True
        except (socket.error, OSError):
            return False
```

- [ ] **Step 4: Create monitor modules**

Create `backend/agent/monitors/auth_monitor.py`:

```python
"""Monitors /var/log/auth.log for SSH login attempts."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

# Patterns for auth.log parsing
PAT_ACCEPTED = re.compile(
    r"Accepted\s+(\w+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)"
)
PAT_FAILED = re.compile(
    r"Failed\s+(\w+)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)"
)
PAT_SESSION = re.compile(
    r"session opened for user (\S+)"
)


class AuthMonitor:
    """Watch auth.log and emit login events."""

    def __init__(self, log_path: str = "/var/log/auth.log") -> None:
        self.log_path = Path(log_path)
        self._last_pos = 0

    def check(self) -> list[dict]:
        """Read new lines since last check and return events."""
        events = []
        if not self.log_path.exists():
            return events

        with open(self.log_path, "r") as f:
            f.seek(self._last_pos)
            for line in f:
                event = self._parse_line(line.strip())
                if event:
                    events.append(event)
            self._last_pos = f.tell()

        return events

    def _parse_line(self, line: str) -> dict | None:
        m = PAT_ACCEPTED.search(line)
        if m:
            return {
                "event_type": "login_success",
                "source": m.group(3),
                "severity": "medium",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "payload": {
                    "method": m.group(1),
                    "username": m.group(2),
                    "port": int(m.group(4)),
                },
            }

        m = PAT_FAILED.search(line)
        if m:
            return {
                "event_type": "login_failure",
                "source": m.group(3),
                "severity": "medium",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "payload": {
                    "method": m.group(1),
                    "username": m.group(2),
                    "port": int(m.group(4)),
                },
            }

        return None
```

Create `backend/agent/monitors/process_monitor.py`:

```python
"""Scans /proc for new processes."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path


class ProcessMonitor:
    """Detect new process creation by scanning /proc."""

    def __init__(self) -> None:
        self._known_pids: set[int] = set()
        # Initialize with current PIDs
        self._scan_pids()

    def _scan_pids(self) -> set[int]:
        pids = set()
        proc = Path("/proc")
        if proc.exists():
            for entry in proc.iterdir():
                if entry.name.isdigit():
                    pids.add(int(entry.name))
        self._known_pids = pids
        return pids

    def check(self) -> list[dict]:
        """Return events for newly created processes."""
        current = set()
        proc = Path("/proc")
        if not proc.exists():
            return []

        for entry in proc.iterdir():
            if entry.name.isdigit():
                current.add(int(entry.name))

        new_pids = current - self._known_pids
        self._known_pids = current

        events = []
        for pid in new_pids:
            cmdline_path = proc / str(pid) / "cmdline"
            cmdline = ""
            try:
                cmdline = cmdline_path.read_text().replace("\x00", " ").strip()
            except (OSError, PermissionError):
                continue

            if not cmdline:
                continue

            # Get UID
            uid = -1
            try:
                status = (proc / str(pid) / "status").read_text()
                for line in status.split("\n"):
                    if line.startswith("Uid:"):
                        uid = int(line.split()[1])
                        break
            except (OSError, PermissionError, ValueError):
                pass

            events.append({
                "event_type": "process_created",
                "source": "",
                "severity": "low",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "payload": {
                    "pid": pid,
                    "cmdline": cmdline,
                    "uid": uid,
                },
            })

        return events
```

Create `backend/agent/monitors/file_monitor.py`:

```python
"""Monitors sensitive file paths for modifications."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path


WATCHED_PATHS = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/crontab",
    "/var/spool/cron/crontabs/root",
]

WATCHED_DIRS = [
    "/tmp",
    "/var/tmp",
]


class FileMonitor:
    """Detect file modifications and new files in watched directories."""

    def __init__(
        self,
        watched_paths: list[str] | None = None,
        watched_dirs: list[str] | None = None,
    ) -> None:
        self._paths = watched_paths or WATCHED_PATHS
        self._dirs = watched_dirs or WATCHED_DIRS
        self._mtimes: dict[str, float] = {}
        self._dir_contents: dict[str, set[str]] = {}
        self._init_state()

    def _init_state(self) -> None:
        for p in self._paths:
            try:
                self._mtimes[p] = os.path.getmtime(p)
            except OSError:
                pass
        for d in self._dirs:
            try:
                self._dir_contents[d] = set(os.listdir(d))
            except OSError:
                self._dir_contents[d] = set()

    def check(self) -> list[dict]:
        events = []
        now = datetime.now(timezone.utc).isoformat()

        # Check file modifications
        for p in self._paths:
            try:
                mtime = os.path.getmtime(p)
                if p in self._mtimes and mtime > self._mtimes[p]:
                    events.append({
                        "event_type": "file_modified",
                        "source": "",
                        "severity": "high",
                        "timestamp": now,
                        "payload": {"path": p},
                    })
                self._mtimes[p] = mtime
            except OSError:
                pass

        # Check new files in directories
        for d in self._dirs:
            try:
                current = set(os.listdir(d))
                new_files = current - self._dir_contents.get(d, set())
                for f in new_files:
                    events.append({
                        "event_type": "file_download",
                        "source": "",
                        "severity": "high",
                        "timestamp": now,
                        "payload": {"path": os.path.join(d, f)},
                    })
                self._dir_contents[d] = current
            except OSError:
                pass

        return events
```

Create `backend/agent/monitors/network_monitor.py`:

```python
"""Monitors /proc/net/tcp for new connections."""

from __future__ import annotations

import socket
from datetime import datetime, timezone
from pathlib import Path


class NetworkMonitor:
    """Detect new network connections by parsing /proc/net/tcp."""

    def __init__(self) -> None:
        self._known_connections: set[tuple] = set()

    def _parse_proc_net_tcp(self) -> set[tuple]:
        connections = set()
        for tcp_file in ["/proc/net/tcp", "/proc/net/tcp6"]:
            path = Path(tcp_file)
            if not path.exists():
                continue
            try:
                lines = path.read_text().strip().split("\n")[1:]  # Skip header
                for line in lines:
                    parts = line.split()
                    if len(parts) < 4:
                        continue
                    local = parts[1]
                    remote = parts[2]
                    state = parts[3]
                    if state == "01":  # ESTABLISHED
                        connections.add((local, remote))
            except (OSError, PermissionError):
                pass
        return connections

    @staticmethod
    def _hex_to_ip_port(hex_str: str) -> tuple[str, int]:
        ip_hex, port_hex = hex_str.split(":")
        port = int(port_hex, 16)
        ip_int = int(ip_hex, 16)
        ip = socket.inet_ntoa(ip_int.to_bytes(4, "little"))
        return ip, port

    def check(self) -> list[dict]:
        current = self._parse_proc_net_tcp()
        new_conns = current - self._known_connections
        self._known_connections = current

        events = []
        for local, remote in new_conns:
            try:
                remote_ip, remote_port = self._hex_to_ip_port(remote)
                local_ip, local_port = self._hex_to_ip_port(local)
            except (ValueError, OSError):
                continue

            events.append({
                "event_type": "connection_opened",
                "source": remote_ip,
                "severity": "low",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "payload": {
                    "remote_ip": remote_ip,
                    "remote_port": remote_port,
                    "local_ip": local_ip,
                    "local_port": local_port,
                },
            })

        return events
```

Create `backend/agent/monitors/command_monitor.py`:

```python
"""Monitors for new shell commands by watching bash/sh child processes."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path


class CommandMonitor:
    """Detect commands executed by tracking bash child processes."""

    def __init__(self) -> None:
        self._known_cmds: set[tuple[int, str]] = set()

    def check(self) -> list[dict]:
        events = []
        proc = Path("/proc")
        if not proc.exists():
            return events

        current_cmds: set[tuple[int, str]] = set()

        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)

            try:
                # Check if parent is a shell
                status = (entry / "status").read_text()
                ppid = None
                for line in status.split("\n"):
                    if line.startswith("PPid:"):
                        ppid = int(line.split()[1])
                        break

                if ppid is None:
                    continue

                # Check if parent is bash/sh
                parent_comm = ""
                try:
                    parent_comm = (proc / str(ppid) / "comm").read_text().strip()
                except (OSError, PermissionError):
                    continue

                if parent_comm not in ("bash", "sh", "zsh", "dash"):
                    continue

                # Get the command
                cmdline = (entry / "cmdline").read_text().replace("\x00", " ").strip()
                if not cmdline:
                    continue

                key = (pid, cmdline)
                current_cmds.add(key)

                if key not in self._known_cmds:
                    events.append({
                        "event_type": "command_executed",
                        "source": "",
                        "severity": "medium",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "payload": {
                            "pid": pid,
                            "ppid": ppid,
                            "command": cmdline,
                        },
                    })

            except (OSError, PermissionError, ValueError):
                continue

        self._known_cmds = current_cmds
        return events
```

- [ ] **Step 5: Create main agent loop**

Create `backend/agent/agent.py`:

```python
"""CDF Stealth Agent — main loop orchestrating all monitors and transport."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path

from agent.monitors.auth_monitor import AuthMonitor
from agent.monitors.process_monitor import ProcessMonitor
from agent.monitors.file_monitor import FileMonitor
from agent.monitors.network_monitor import NetworkMonitor
from agent.monitors.command_monitor import CommandMonitor
from agent.transport.virtio_transport import VirtioTransport
from agent.transport.tcp_fallback import TCPTransport
from agent.stealth import set_process_name, set_argv

logger = logging.getLogger("cdf-agent")

AGENT_NAME = "systemd-journald-audit"
POLL_INTERVAL = 2  # seconds


def get_config() -> dict:
    """Read agent config from well-known paths."""
    config = {"honeypot_id": "unknown", "token": ""}
    try:
        hp_id = Path("/etc/cdf-honeypot-id").read_text().strip()
        config["honeypot_id"] = hp_id
    except OSError:
        pass
    try:
        token = Path("/etc/cdf-agent-token").read_text().strip()
        config["token"] = token
    except OSError:
        pass
    return config


def create_transport():
    """Select the best available transport."""
    virtio = VirtioTransport()
    if virtio.is_available():
        logger.info("Using virtio-serial transport")
        return virtio

    tcp = TCPTransport()
    if tcp.is_available():
        logger.info("Using TCP fallback transport")
        return tcp

    logger.warning("No transport available — events will be logged only")
    return None


def run() -> None:
    """Main agent loop."""
    # Apply stealth
    set_process_name(AGENT_NAME)
    set_argv(f"/usr/lib/systemd/{AGENT_NAME}")

    config = get_config()
    honeypot_id = config["honeypot_id"]

    # Initialize transport
    transport = create_transport()

    # Initialize monitors
    monitors = [
        AuthMonitor(),
        ProcessMonitor(),
        FileMonitor(),
        NetworkMonitor(),
        CommandMonitor(),
    ]

    logger.info("Agent started for honeypot %s", honeypot_id)

    while True:
        for monitor in monitors:
            try:
                events = monitor.check()
                for event in events:
                    event.setdefault("payload", {})["honeypot_id"] = honeypot_id

                    if transport:
                        transport.send(event)
                    else:
                        logger.info("Event: %s", json.dumps(event))
            except Exception:
                logger.exception("Monitor %s error", type(monitor).__name__)

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    run()
```

- [ ] **Step 6: Write monitor tests**

Create `backend/tests/test_agent_monitors.py`:

```python
"""Tests for stealth agent monitors — run against fixture files, no real /proc needed."""

import os
import pytest
from pathlib import Path

from agent.monitors.auth_monitor import AuthMonitor
from agent.monitors.file_monitor import FileMonitor
from agent.transport.virtio_transport import VirtioTransport
from agent.transport.tcp_fallback import TCPTransport


def test_auth_monitor_parses_accepted(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Apr 13 10:30:00 web-01 sshd[1234]: Accepted publickey for admin from 10.0.5.23 port 52100 ssh2\n"
    )
    monitor = AuthMonitor(str(log))
    events = monitor.check()
    assert len(events) == 1
    assert events[0]["event_type"] == "login_success"
    assert events[0]["source"] == "10.0.5.23"
    assert events[0]["payload"]["username"] == "admin"


def test_auth_monitor_parses_failed(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Apr 13 10:31:00 web-01 sshd[1235]: Failed password for root from 192.168.1.100 port 44000 ssh2\n"
    )
    monitor = AuthMonitor(str(log))
    events = monitor.check()
    assert len(events) == 1
    assert events[0]["event_type"] == "login_failure"
    assert events[0]["payload"]["username"] == "root"


def test_auth_monitor_tracks_position(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Apr 13 10:30:00 web-01 sshd[1234]: Accepted publickey for admin from 10.0.5.23 port 52100 ssh2\n"
    )
    monitor = AuthMonitor(str(log))
    events1 = monitor.check()
    assert len(events1) == 1

    # Second check — no new lines
    events2 = monitor.check()
    assert len(events2) == 0

    # Append new line
    with open(log, "a") as f:
        f.write("Apr 13 10:32:00 web-01 sshd[1236]: Failed password for test from 1.2.3.4 port 55000 ssh2\n")
    events3 = monitor.check()
    assert len(events3) == 1
    assert events3[0]["event_type"] == "login_failure"


def test_auth_monitor_missing_file():
    monitor = AuthMonitor("/nonexistent/auth.log")
    events = monitor.check()
    assert events == []


def test_file_monitor_detects_modification(tmp_path):
    target = tmp_path / "passwd"
    target.write_text("root:x:0:0:root:/root:/bin/bash\n")

    monitor = FileMonitor(watched_paths=[str(target)], watched_dirs=[])
    events1 = monitor.check()
    assert len(events1) == 0  # No change yet

    # Modify file
    import time
    time.sleep(0.1)
    target.write_text("root:x:0:0:root:/root:/bin/bash\nhacker:x:1000:1000::/home/hacker:/bin/bash\n")

    events2 = monitor.check()
    assert len(events2) == 1
    assert events2[0]["event_type"] == "file_modified"


def test_file_monitor_detects_new_files(tmp_path):
    watch_dir = tmp_path / "tmp"
    watch_dir.mkdir()

    monitor = FileMonitor(watched_paths=[], watched_dirs=[str(watch_dir)])
    events1 = monitor.check()
    assert len(events1) == 0

    # Drop a file
    (watch_dir / "malware.bin").write_bytes(b"evil")
    events2 = monitor.check()
    assert len(events2) == 1
    assert events2[0]["event_type"] == "file_download"
    assert "malware.bin" in events2[0]["payload"]["path"]


def test_virtio_transport_not_available():
    t = VirtioTransport("/nonexistent/device")
    assert t.is_available() is False
    assert t.send({"test": True}) is False


def test_tcp_transport_not_available():
    t = TCPTransport(host="192.0.2.1", port=1)  # RFC 5737 — not routable
    assert t.is_available() is False
```

- [ ] **Step 7: Run tests**

Run: `cd backend && poetry run pytest tests/test_agent_monitors.py -v`
Expected: 9 PASSED

- [ ] **Step 8: Commit**

```bash
git add backend/agent/ backend/tests/test_agent_monitors.py
git commit -m "feat: add stealth agent with 5 monitors, virtio+TCP transport, and process hiding"
```

---

### Task 9: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add VM honeypot documentation**

Add after the "Container Anti-Fingerprinting" section in `CLAUDE.md`:

```markdown
- **VM-Based Honeypots (Hybrid)**:
  - `app/models/vm_image.py` — VMImageORM, schemas for golden image registry
  - `app/services/vm_manager.py` — VM lifecycle via libvirt (deploy, stop, remove, status)
  - `app/services/vm_image_registry.py` — golden image registration, COW cloning, cloud-init ISO generation
  - `app/services/cloud_init.py` — Jinja2-based cloud-init user-data/meta-data generation
  - `app/services/vm_agent_listener.py` — background task reading virtio-serial sockets from VM agents
  - `app/routers/vm_images.py` — VM image CRUD API
  - `cloud-init/` — Jinja2 templates for VM customization at boot
  - `agent/` — standalone stealth agent for VM honeypots
    - 5 monitors: auth (SSH logins), process (creation), file (modifications/downloads), network (/proc/net/tcp), command (shell children)
    - Transport: virtio-serial primary (invisible to network tools), TCP fallback for dev
    - Stealth: process name `systemd-journald-audit` via prctl, PyInstaller-compiled binary
  - Deployment mode: `deployment_mode: "container" | "vm"` per honeypot
  - Platform detection: auto-detects KVM/libvirt, falls back to container-only on Windows/Mac
  - VM events feed into same EventORM → Enrichment → Correlation → Alert pipeline
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with VM honeypot system documentation"
```

---

### Task 10: Full Test Suite Verification

**Files:** None (verification only)

- [ ] **Step 1: Run full unit test suite**

Run: `cd backend && poetry run pytest --ignore=tests/integration -q`
Expected: All tests pass (440+ existing + ~40 new)

- [ ] **Step 2: Run integration tests if Docker available**

Run: `cd backend && poetry run pytest tests/integration/ -v -s`
Expected: 32 container fingerprint tests pass (VM integration test skipped without KVM)

- [ ] **Step 3: Final commit if needed**

```bash
git add -A
git commit -m "test: verify full test suite passes with VM honeypot system"
```
