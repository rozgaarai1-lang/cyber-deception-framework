# Container Anti-Fingerprinting Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make honeypot containers indistinguishable from production servers via runtime Docker hardening — MAC spoofing, proc masking, filesystem realism, process stubs, and capability restriction.

**Architecture:** HardeningService generates DockerHardeningConfig from HardeningProfileORM + OS template JSON. ArtifactGenerator creates fake files (passwd, logs, bash_history, proc entries) under `data/hardening/{honeypot_id}/`. honeypot_manager.py applies the config as Docker run overrides (mac_address, volumes, entrypoint, cap_drop). All hardening is runtime injection — no custom images.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy async, Docker SDK, JSON OS templates

---

## File Structure

```
backend/app/
  models/hardening.py                  — HardeningProfileORM + schemas + DockerHardeningConfig
  services/artifact_generator.py       — generates fake filesystem, logs, proc entries, init wrapper
  services/hardening_service.py        — orchestrates profile → DockerHardeningConfig
  services/os_templates/
    __init__.py                        — template loader
    ubuntu_22_04.json
    centos_7.json
    debian_12.json
    windows_server_2019.json
  routers/hardening.py                 — CRUD API + template listing
  services/honeypot_manager.py         — (modify) apply hardening at deploy, cleanup on stop
  models/honeypot.py                   — (modify) add hardening_profile_id to ORM + schema
backend/tests/
  test_hardening_models.py
  test_artifact_generator.py
  test_hardening_service.py
  test_hardening_api.py
  test_honeypot_manager_hardening.py
```

---

### Task 1: Hardening Models

**Files:**
- Create: `backend/app/models/hardening.py`
- Test: `backend/tests/test_hardening_models.py`

- [ ] **Step 1: Create hardening models file**

Create `backend/app/models/hardening.py`:

```python
import json
import uuid
from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Column, DateTime, Integer, String

from app.models.database import Base


VALID_OS_TEMPLATES = {"ubuntu_22_04", "centos_7", "debian_12", "windows_server_2019"}
VALID_VENDOR_OUIS = {"dell", "hp", "intel", "lenovo", "cisco"}

OUI_MAP = {
    "dell": "D0:94:66",
    "hp": "3C:D9:2B",
    "intel": "A4:BF:01",
    "lenovo": "70:5A:0F",
    "cisco": "00:1A:A1",
}


class HardeningProfileORM(Base):
    __tablename__ = "hardening_profiles"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    os_template = Column(String, nullable=False)
    hostname_pattern = Column(String, nullable=False, default="prod-srv-{nn}")
    vendor_oui = Column(String, nullable=False, default="dell")
    user_count = Column(Integer, nullable=False, default=8)
    uptime_days = Column(Integer, nullable=False, default=30)
    timezone = Column(String, nullable=False, default="America/New_York")
    extra_config = Column(String, nullable=False, default="{}")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class HardeningProfileResponse(PydanticBase):
    id: str
    name: str
    os_template: str
    hostname_pattern: str
    vendor_oui: str
    user_count: int
    uptime_days: int
    timezone: str
    extra_config: dict
    created_at: datetime

    model_config = {"from_attributes": True}

    @field_validator("extra_config", mode="before")
    @classmethod
    def parse_extra_config(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class HardeningProfileCreate(PydanticBase):
    name: str
    os_template: str
    hostname_pattern: str = "prod-srv-{nn}"
    vendor_oui: str = "dell"
    user_count: int = 8
    uptime_days: int = 30
    timezone: str = "America/New_York"
    extra_config: dict = {}

    @field_validator("os_template")
    @classmethod
    def validate_os_template(cls, v: str) -> str:
        if v not in VALID_OS_TEMPLATES:
            raise ValueError(f"os_template must be one of {VALID_OS_TEMPLATES}")
        return v

    @field_validator("vendor_oui")
    @classmethod
    def validate_vendor_oui(cls, v: str) -> str:
        if v not in VALID_VENDOR_OUIS:
            raise ValueError(f"vendor_oui must be one of {VALID_VENDOR_OUIS}")
        return v

    @field_validator("user_count")
    @classmethod
    def validate_user_count(cls, v: int) -> int:
        if not 5 <= v <= 15:
            raise ValueError("user_count must be between 5 and 15")
        return v

    @field_validator("uptime_days")
    @classmethod
    def validate_uptime_days(cls, v: int) -> int:
        if not 7 <= v <= 90:
            raise ValueError("uptime_days must be between 7 and 90")
        return v


class HardeningProfileUpdate(PydanticBase):
    name: Optional[str] = None
    hostname_pattern: Optional[str] = None
    vendor_oui: Optional[str] = None
    user_count: Optional[int] = None
    uptime_days: Optional[int] = None
    timezone: Optional[str] = None
    extra_config: Optional[dict] = None

    @field_validator("vendor_oui")
    @classmethod
    def validate_vendor_oui(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v not in VALID_VENDOR_OUIS:
            raise ValueError(f"vendor_oui must be one of {VALID_VENDOR_OUIS}")
        return v


class DockerHardeningConfig(PydanticBase):
    """Transient config applied to docker.containers.run(). Not persisted."""
    mac_address: str
    volumes: dict[str, dict[str, str]]
    entrypoint: list[str]
    cap_add: list[str]
    cap_drop: list[str]
    environment: dict[str, str]
```

- [ ] **Step 2: Create tests**

Create `backend/tests/test_hardening_models.py`:

```python
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.hardening import (
    HardeningProfileORM,
    HardeningProfileCreate,
    HardeningProfileResponse,
    DockerHardeningConfig,
    VALID_OS_TEMPLATES,
    VALID_VENDOR_OUIS,
)


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    import app.models.hardening
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.mark.asyncio
async def test_hardening_profile_crud(db):
    profile = HardeningProfileORM(
        id=str(uuid.uuid4()),
        name="Ubuntu Web Server",
        os_template="ubuntu_22_04",
        hostname_pattern="web-{nn}",
        vendor_oui="dell",
        user_count=8,
        uptime_days=30,
    )
    db.add(profile)
    await db.commit()
    from sqlalchemy import select
    result = await db.execute(select(HardeningProfileORM))
    fetched = result.scalar_one()
    assert fetched.name == "Ubuntu Web Server"
    assert fetched.os_template == "ubuntu_22_04"


@pytest.mark.asyncio
async def test_hardening_profile_response_parses_json(db):
    profile = HardeningProfileORM(
        id=str(uuid.uuid4()),
        name="Test",
        os_template="centos_7",
        extra_config='{"custom_key": "value"}',
    )
    db.add(profile)
    await db.commit()
    resp = HardeningProfileResponse.model_validate(profile)
    assert resp.extra_config == {"custom_key": "value"}


def test_create_schema_validates_os_template():
    with pytest.raises(ValueError, match="os_template"):
        HardeningProfileCreate(name="x", os_template="invalid_os")


def test_create_schema_validates_vendor_oui():
    with pytest.raises(ValueError, match="vendor_oui"):
        HardeningProfileCreate(name="x", os_template="ubuntu_22_04", vendor_oui="invalid")


def test_create_schema_validates_user_count():
    with pytest.raises(ValueError, match="user_count"):
        HardeningProfileCreate(name="x", os_template="ubuntu_22_04", user_count=2)


def test_docker_hardening_config():
    config = DockerHardeningConfig(
        mac_address="D0:94:66:A3:1F:82",
        volumes={"/tmp/etc-passwd": {"bind": "/etc/passwd", "mode": "ro"}},
        entrypoint=["/bin/sh", "/cdf-init.sh"],
        cap_add=["NET_BIND_SERVICE"],
        cap_drop=["ALL"],
        environment={"LANG": "en_US.UTF-8"},
    )
    assert config.mac_address == "D0:94:66:A3:1F:82"
    assert config.cap_drop == ["ALL"]
```

- [ ] **Step 3: Run tests**

Run: `cd backend && poetry run pytest tests/test_hardening_models.py -v`
Expected: 6 PASSED

- [ ] **Step 4: Commit**

```bash
git add backend/app/models/hardening.py backend/tests/test_hardening_models.py
git commit -m "feat: add hardening profile model with validation and Docker config schema"
```

---

### Task 2: OS Templates

**Files:**
- Create: `backend/app/services/os_templates/__init__.py`
- Create: `backend/app/services/os_templates/ubuntu_22_04.json`
- Create: `backend/app/services/os_templates/centos_7.json`
- Create: `backend/app/services/os_templates/debian_12.json`
- Create: `backend/app/services/os_templates/windows_server_2019.json`

- [ ] **Step 1: Create template loader**

Create `backend/app/services/os_templates/__init__.py`:

```python
"""OS template loader for hardening profiles."""

import json
from pathlib import Path

_TEMPLATE_DIR = Path(__file__).parent


def load_template(os_template: str) -> dict:
    """Load an OS template by key. Raises FileNotFoundError if not found."""
    path = _TEMPLATE_DIR / f"{os_template}.json"
    if not path.exists():
        raise FileNotFoundError(f"OS template not found: {os_template}")
    return json.loads(path.read_text())


def list_templates() -> list[str]:
    """Return list of available template keys."""
    return [p.stem for p in _TEMPLATE_DIR.glob("*.json")]
```

- [ ] **Step 2: Create Ubuntu 22.04 template**

Create `backend/app/services/os_templates/ubuntu_22_04.json`:

```json
{
  "os_name": "Ubuntu 22.04.3 LTS",
  "os_id": "ubuntu",
  "os_codename": "jammy",
  "os_version": "22.04",
  "kernel_version": "5.15.0-91-generic",
  "pkg_manager": "apt",
  "init_system": "systemd",
  "default_shell": "/bin/bash",
  "system_users": [
    "root:x:0:0:root:/root:/bin/bash",
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin",
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin",
    "sync:x:4:65534:sync:/bin:/bin/sync",
    "games:x:5:60:games:/usr/games:/usr/sbin/nologin",
    "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin",
    "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin",
    "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin",
    "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin",
    "uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin",
    "proxy:x:13:13:proxy:/bin:/usr/sbin/nologin",
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
    "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin",
    "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin",
    "irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin",
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
    "_apt:x:100:65534::/nonexistent:/usr/sbin/nologin",
    "sshd:x:101:65534::/run/sshd:/usr/sbin/nologin",
    "systemd-network:x:102:103:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin",
    "systemd-resolve:x:103:104:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin"
  ],
  "system_groups": [
    "root:x:0:",
    "daemon:x:1:",
    "bin:x:2:",
    "sys:x:3:",
    "adm:x:4:",
    "tty:x:5:",
    "disk:x:6:",
    "lp:x:7:",
    "mail:x:8:",
    "news:x:9:",
    "uucp:x:10:",
    "man:x:12:",
    "proxy:x:13:",
    "kmem:x:15:",
    "dialout:x:20:",
    "fax:x:21:",
    "voice:x:22:",
    "cdrom:x:24:",
    "floppy:x:25:",
    "tape:x:26:",
    "sudo:x:27:",
    "audio:x:29:",
    "dip:x:30:",
    "www-data:x:33:",
    "backup:x:34:",
    "operator:x:37:",
    "list:x:38:",
    "irc:x:39:",
    "src:x:40:",
    "shadow:x:42:",
    "users:x:100:",
    "nogroup:x:65534:",
    "sshd:x:101:",
    "docker:x:998:",
    "staff:x:999:"
  ],
  "os_release_content": "PRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nVERSION=\"22.04.3 LTS (Jammy Jellyfish)\"\nVERSION_CODENAME=jammy\nID=ubuntu\nID_LIKE=debian\nHOME_URL=\"https://www.ubuntu.com/\"\nSUPPORT_URL=\"https://help.ubuntu.com/\"\nBUG_REPORT_URL=\"https://bugs.launchpad.net/ubuntu/\"\nPRIVACY_POLICY_URL=\"https://www.ubuntu.com/legal/terms-and-policies/privacy-policy\"",
  "cron_jobs": [
    "0 * * * * /usr/sbin/logrotate /etc/logrotate.conf",
    "30 2 * * * /usr/local/bin/backup.sh >> /var/log/backup.log 2>&1",
    "*/5 * * * * /usr/local/bin/healthcheck.sh > /dev/null 2>&1"
  ],
  "syslog_services": ["kernel", "CRON", "sshd", "systemd", "systemd-logind", "dbus-daemon"],
  "human_user_names": ["admin", "jsmith", "agarcia", "mchen", "devops", "deploy", "monitoring", "backup_svc", "webadmin", "dbadmin", "netops", "sre-bot", "ci-runner", "audit", "helpdesk"],
  "bash_history_admin": [
    "sudo apt update",
    "sudo apt upgrade -y",
    "systemctl status nginx",
    "journalctl -u nginx --since '1 hour ago'",
    "df -h",
    "free -m",
    "top -bn1 | head -20",
    "vim /etc/nginx/sites-available/default",
    "sudo systemctl reload nginx",
    "cat /var/log/auth.log | tail -50",
    "sudo ufw status",
    "ss -tlnp",
    "sudo fail2ban-client status sshd",
    "uptime",
    "who",
    "last -20",
    "sudo journalctl --since yesterday | grep error",
    "crontab -l",
    "sudo certbot renew --dry-run",
    "sudo apt autoremove -y"
  ],
  "bash_history_dev": [
    "git pull origin main",
    "git log --oneline -10",
    "make build",
    "docker compose up -d",
    "curl -s localhost:8080/health",
    "vim src/config.py",
    "pytest -v",
    "git diff HEAD~1",
    "pip install -r requirements.txt",
    "python manage.py migrate",
    "tail -f /var/log/app/error.log",
    "ssh prod-db-01 'pg_dump mydb > /tmp/snapshot.sql'"
  ],
  "stub_processes": ["cron", "rsyslogd", "dbus-daemon"],
  "proc_cgroup_content": "12:blkio:/system.slice/ssh.service\n11:memory:/system.slice/ssh.service\n10:devices:/system.slice/ssh.service\n9:pids:/system.slice/ssh.service\n8:cpu,cpuacct:/system.slice/ssh.service\n7:freezer:/\n6:net_cls,net_prio:/\n5:perf_event:/\n4:cpuset:/\n3:hugetlb:/\n2:rdma:/\n1:name=systemd:/system.slice/ssh.service\n0::/system.slice/ssh.service"
}
```

- [ ] **Step 3: Create CentOS 7 template**

Create `backend/app/services/os_templates/centos_7.json`:

```json
{
  "os_name": "CentOS Linux 7 (Core)",
  "os_id": "centos",
  "os_codename": "Core",
  "os_version": "7",
  "kernel_version": "3.10.0-1160.105.1.el7.x86_64",
  "pkg_manager": "yum",
  "init_system": "systemd",
  "default_shell": "/bin/bash",
  "system_users": [
    "root:x:0:0:root:/root:/bin/bash",
    "bin:x:1:1:bin:/bin:/sbin/nologin",
    "daemon:x:2:2:daemon:/sbin:/sbin/nologin",
    "adm:x:3:4:adm:/var/adm:/sbin/nologin",
    "lp:x:4:7:lp:/var/spool/lpd:/sbin/nologin",
    "sync:x:5:0:sync:/sbin:/bin/sync",
    "shutdown:x:6:0:shutdown:/sbin:/sbin/shutdown",
    "halt:x:7:0:halt:/sbin:/sbin/halt",
    "mail:x:8:12:mail:/var/spool/mail:/sbin/nologin",
    "operator:x:11:0:operator:/root:/sbin/nologin",
    "games:x:12:100:games:/usr/games:/sbin/nologin",
    "ftp:x:14:50:FTP User:/var/ftp:/sbin/nologin",
    "nobody:x:99:99:Nobody:/:/sbin/nologin",
    "sshd:x:74:74:Privilege-separated SSH:/var/empty/sshd:/sbin/nologin",
    "postfix:x:89:89::/var/spool/postfix:/sbin/nologin",
    "chrony:x:998:996::/var/lib/chrony:/sbin/nologin",
    "dbus:x:81:81:System message bus:/:/sbin/nologin",
    "polkitd:x:999:998:User for polkitd:/:/sbin/nologin"
  ],
  "system_groups": [
    "root:x:0:",
    "bin:x:1:",
    "daemon:x:2:",
    "sys:x:3:",
    "adm:x:4:",
    "tty:x:5:",
    "disk:x:6:",
    "lp:x:7:",
    "mem:x:8:",
    "kmem:x:9:",
    "wheel:x:10:",
    "mail:x:12:",
    "man:x:15:",
    "users:x:100:",
    "nobody:x:99:",
    "sshd:x:74:",
    "docker:x:998:"
  ],
  "os_release_content": "NAME=\"CentOS Linux\"\nVERSION=\"7 (Core)\"\nID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"7\"\nPRETTY_NAME=\"CentOS Linux 7 (Core)\"\nANSI_COLOR=\"0;31\"\nCPE_NAME=\"cpe:/o:centos:centos:7\"\nHOME_URL=\"https://www.centos.org/\"\nBUG_REPORT_URL=\"https://bugs.centos.org/\"",
  "cron_jobs": [
    "0 * * * * /usr/sbin/logrotate /etc/logrotate.conf",
    "30 3 * * * /opt/scripts/backup.sh >> /var/log/backup.log 2>&1",
    "*/10 * * * * /opt/scripts/monitor.sh > /dev/null 2>&1"
  ],
  "syslog_services": ["kernel", "crond", "sshd", "systemd", "polkitd", "dbus"],
  "human_user_names": ["admin", "jsmith", "agarcia", "mchen", "devops", "deploy", "monitoring", "backup_svc", "webadmin", "dbadmin", "netops", "sre-bot", "ci-runner", "audit", "helpdesk"],
  "bash_history_admin": [
    "sudo yum update -y",
    "sudo yum install epel-release -y",
    "systemctl status httpd",
    "journalctl -u httpd --since '2 hours ago'",
    "df -h",
    "free -m",
    "cat /var/log/messages | tail -100",
    "sudo firewall-cmd --list-all",
    "sudo firewall-cmd --add-port=8080/tcp --permanent",
    "sudo firewall-cmd --reload",
    "ss -tlnp",
    "uptime",
    "who",
    "last -20",
    "sudo yum clean all",
    "rpm -qa | grep httpd",
    "cat /etc/centos-release",
    "getenforce",
    "sestatus"
  ],
  "bash_history_dev": [
    "git pull origin main",
    "mvn clean package",
    "java -jar target/app.jar &",
    "curl -s localhost:8080/actuator/health",
    "vim src/main/resources/application.yml",
    "tail -f /var/log/app/application.log",
    "docker ps",
    "mysql -u root -p < schema.sql"
  ],
  "stub_processes": ["crond", "rsyslogd", "dbus-daemon"],
  "proc_cgroup_content": "11:blkio:/system.slice/sshd.service\n10:memory:/system.slice/sshd.service\n9:devices:/system.slice/sshd.service\n8:pids:/system.slice/sshd.service\n7:cpu,cpuacct:/system.slice/sshd.service\n6:freezer:/\n5:net_cls,net_prio:/\n4:perf_event:/\n3:cpuset:/\n2:hugetlb:/\n1:name=systemd:/system.slice/sshd.service"
}
```

- [ ] **Step 4: Create Debian 12 template**

Create `backend/app/services/os_templates/debian_12.json`:

```json
{
  "os_name": "Debian GNU/Linux 12 (bookworm)",
  "os_id": "debian",
  "os_codename": "bookworm",
  "os_version": "12",
  "kernel_version": "6.1.0-18-amd64",
  "pkg_manager": "apt",
  "init_system": "systemd",
  "default_shell": "/bin/bash",
  "system_users": [
    "root:x:0:0:root:/root:/bin/bash",
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin",
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin",
    "sync:x:4:65534:sync:/bin:/bin/sync",
    "games:x:5:60:games:/usr/games:/usr/sbin/nologin",
    "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin",
    "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin",
    "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin",
    "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin",
    "uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin",
    "proxy:x:13:13:proxy:/bin:/usr/sbin/nologin",
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
    "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin",
    "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin",
    "irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin",
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
    "_apt:x:100:65534::/nonexistent:/usr/sbin/nologin",
    "sshd:x:101:65534::/run/sshd:/usr/sbin/nologin"
  ],
  "system_groups": [
    "root:x:0:",
    "daemon:x:1:",
    "bin:x:2:",
    "sys:x:3:",
    "adm:x:4:",
    "tty:x:5:",
    "disk:x:6:",
    "lp:x:7:",
    "mail:x:8:",
    "news:x:9:",
    "uucp:x:10:",
    "man:x:12:",
    "proxy:x:13:",
    "kmem:x:15:",
    "dialout:x:20:",
    "cdrom:x:24:",
    "floppy:x:25:",
    "tape:x:26:",
    "sudo:x:27:",
    "audio:x:29:",
    "dip:x:30:",
    "www-data:x:33:",
    "backup:x:34:",
    "operator:x:37:",
    "list:x:38:",
    "irc:x:39:",
    "src:x:40:",
    "shadow:x:42:",
    "users:x:100:",
    "nogroup:x:65534:",
    "sshd:x:101:",
    "docker:x:998:"
  ],
  "os_release_content": "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\nVERSION_CODENAME=bookworm\nID=debian\nHOME_URL=\"https://www.debian.org/\"\nSUPPORT_URL=\"https://www.debian.org/support\"\nBUG_REPORT_URL=\"https://bugs.debian.org/\"",
  "cron_jobs": [
    "0 * * * * /usr/sbin/logrotate /etc/logrotate.conf",
    "30 2 * * * /usr/local/bin/backup.sh >> /var/log/backup.log 2>&1",
    "*/5 * * * * /usr/local/bin/healthcheck.sh > /dev/null 2>&1"
  ],
  "syslog_services": ["kernel", "CRON", "sshd", "systemd", "systemd-logind", "dbus-daemon"],
  "human_user_names": ["admin", "jsmith", "agarcia", "mchen", "devops", "deploy", "monitoring", "backup_svc", "webadmin", "dbadmin", "netops", "sre-bot", "ci-runner", "audit", "helpdesk"],
  "bash_history_admin": [
    "sudo apt update",
    "sudo apt upgrade -y",
    "systemctl status apache2",
    "journalctl -u apache2 --since '1 hour ago'",
    "df -h",
    "free -m",
    "vim /etc/apache2/sites-available/000-default.conf",
    "sudo systemctl reload apache2",
    "cat /var/log/auth.log | tail -50",
    "sudo iptables -L -n",
    "ss -tlnp",
    "uptime",
    "who",
    "last -20",
    "sudo apt autoremove -y",
    "dpkg -l | grep apache",
    "cat /etc/debian_version"
  ],
  "bash_history_dev": [
    "git pull origin main",
    "make build",
    "npm run dev",
    "curl -s localhost:3000/api/health",
    "vim config/settings.json",
    "pytest -v",
    "tail -f /var/log/app/error.log",
    "psql -U app_user -d appdb -c 'SELECT count(*) FROM users;'"
  ],
  "stub_processes": ["cron", "rsyslogd", "dbus-daemon"],
  "proc_cgroup_content": "0::/system.slice/ssh.service"
}
```

- [ ] **Step 5: Create Windows Server 2019 template**

Create `backend/app/services/os_templates/windows_server_2019.json`:

```json
{
  "os_name": "Windows Server 2019 Datacenter",
  "os_id": "windows_server",
  "os_codename": "1809",
  "os_version": "10.0.17763",
  "kernel_version": "10.0.17763.5329",
  "pkg_manager": "none",
  "init_system": "windows",
  "default_shell": "/bin/bash",
  "system_users": [
    "root:x:0:0:root:/root:/bin/bash",
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
    "sshd:x:101:65534::/run/sshd:/usr/sbin/nologin"
  ],
  "system_groups": [
    "root:x:0:",
    "daemon:x:1:",
    "nogroup:x:65534:",
    "sshd:x:101:"
  ],
  "os_release_content": "PRETTY_NAME=\"Windows Server 2019 Datacenter\"\nNAME=\"Windows Server\"\nVERSION_ID=\"2019\"\nVERSION=\"10.0.17763\"\nID=windows_server",
  "cron_jobs": [
    "0 2 * * * /opt/scripts/windows-update-check.sh >> /var/log/updates.log 2>&1",
    "*/15 * * * * /opt/scripts/perfmon-collect.sh > /dev/null 2>&1"
  ],
  "syslog_services": ["kernel", "sshd", "cron"],
  "human_user_names": ["Administrator", "svc_sql", "svc_iis", "backup_admin", "domain_admin", "helpdesk", "audit_svc", "monitoring", "deploy_svc", "DBA_team", "netadmin", "sec_ops", "app_pool", "print_svc", "exchange_svc"],
  "bash_history_admin": [
    "systeminfo",
    "net user",
    "net localgroup administrators",
    "ipconfig /all",
    "netstat -an",
    "Get-Service | Where-Object {$_.Status -eq 'Running'}",
    "Get-EventLog -LogName Security -Newest 20",
    "schtasks /query",
    "wmic qfe list brief",
    "dir C:\\inetpub\\wwwroot"
  ],
  "bash_history_dev": [
    "dotnet build",
    "dotnet run",
    "git pull origin main",
    "msbuild /p:Configuration=Release",
    "iisreset /restart"
  ],
  "stub_processes": ["cron"],
  "proc_cgroup_content": "0::/system.slice/ssh.service"
}
```

- [ ] **Step 6: Run template loader test**

Create a quick test at the end of `backend/tests/test_hardening_models.py` (append):

```python
def test_load_template():
    from app.services.os_templates import load_template, list_templates
    templates = list_templates()
    assert "ubuntu_22_04" in templates
    assert "centos_7" in templates
    assert "debian_12" in templates
    assert "windows_server_2019" in templates

    t = load_template("ubuntu_22_04")
    assert t["os_id"] == "ubuntu"
    assert t["kernel_version"] == "5.15.0-91-generic"
    assert len(t["system_users"]) > 10


def test_load_template_not_found():
    from app.services.os_templates import load_template
    import pytest
    with pytest.raises(FileNotFoundError):
        load_template("nonexistent_os")
```

Run: `cd backend && poetry run pytest tests/test_hardening_models.py -v`
Expected: 8 PASSED

- [ ] **Step 7: Commit**

```bash
git add backend/app/services/os_templates/ backend/tests/test_hardening_models.py
git commit -m "feat: add OS identity templates for Ubuntu, CentOS, Debian, Windows Server"
```

---

### Task 3: Artifact Generator

**Files:**
- Create: `backend/app/services/artifact_generator.py`
- Test: `backend/tests/test_artifact_generator.py`

- [ ] **Step 1: Create artifact generator**

Create `backend/app/services/artifact_generator.py`:

```python
"""Generates realistic filesystem artifacts for container anti-fingerprinting."""

from __future__ import annotations

import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path


class ArtifactGenerator:
    """Creates fake files that make a container look like a real server."""

    def generate(self, honeypot_id: str, profile: dict, template: dict, base_dir: str) -> Path:
        """Generate all artifacts under base_dir/honeypot_id/. Returns the base path."""
        root = Path(base_dir) / honeypot_id
        root.mkdir(parents=True, exist_ok=True)

        hostname = self._generate_hostname(profile["hostname_pattern"])
        human_users = self._pick_human_users(template["human_user_names"], profile["user_count"])
        now = datetime.now(timezone.utc)
        boot_time = now - timedelta(days=profile["uptime_days"])

        self._generate_etc(root, template, hostname, human_users)
        self._generate_proc(root, template, profile["uptime_days"])
        self._generate_logs(root, template, boot_time, now, hostname)
        self._generate_bash_histories(root, template, human_users)
        self._generate_cron(root, template)
        self._generate_home_dirs(root, human_users, template["default_shell"])
        self._generate_init_wrapper(root, template)

        return root

    def _generate_hostname(self, pattern: str) -> str:
        nn = f"{random.randint(1, 99):02d}"
        return pattern.replace("{nn}", nn)

    def _pick_human_users(self, names: list[str], count: int) -> list[str]:
        return names[:min(count, len(names))]

    def _generate_etc(self, root: Path, template: dict, hostname: str, human_users: list[str]) -> None:
        etc = root / "etc"
        etc.mkdir(parents=True, exist_ok=True)

        # passwd: system users + human users
        passwd_lines = list(template["system_users"])
        base_uid = 1000
        for i, user in enumerate(human_users):
            uid = base_uid + i
            passwd_lines.append(f"{user}:x:{uid}:{uid}:{user.title()}:/home/{user}:{template['default_shell']}")
        (etc / "passwd").write_text("\n".join(passwd_lines) + "\n")

        # shadow: locked entries for all
        shadow_lines = []
        for line in passwd_lines:
            uname = line.split(":")[0]
            shadow_lines.append(f"{uname}:!:19700:0:99999:7:::")
        (etc / "shadow").write_text("\n".join(shadow_lines) + "\n")

        # group: system groups + human user groups + add humans to sudo/wheel
        group_lines = list(template["system_groups"])
        for i, user in enumerate(human_users):
            gid = 1000 + i
            group_lines.append(f"{user}:x:{gid}:")
        # Add first 3 human users to sudo/wheel
        sudo_group = "wheel" if template["os_id"] == "centos" else "sudo"
        for j, line in enumerate(group_lines):
            if line.startswith(f"{sudo_group}:"):
                members = ",".join(human_users[:3])
                group_lines[j] = line.rstrip(":") + members if line.endswith(":") else line + "," + members
                break
        (etc / "group").write_text("\n".join(group_lines) + "\n")

        # hostname
        (etc / "hostname").write_text(hostname + "\n")

        # hosts
        fake_hosts = [f"10.0.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(3)]
        hosts_content = (
            f"127.0.0.1\tlocalhost\n"
            f"::1\t\tlocalhost ip6-localhost ip6-loopback\n"
            f"127.0.1.1\t{hostname}\n"
            f"{fake_hosts[0]}\tdb-primary.internal\n"
            f"{fake_hosts[1]}\tredis-01.internal\n"
            f"{fake_hosts[2]}\tmonitoring.internal\n"
        )
        (etc / "hosts").write_text(hosts_content)

        # os-release
        (etc / "os-release").write_text(template["os_release_content"] + "\n")

        # machine-id
        machine_id = uuid.uuid4().hex
        (etc / "machine-id").write_text(machine_id + "\n")

        # resolv.conf
        dns1 = f"10.0.{random.randint(0,3)}.{random.randint(1,5)}"
        dns2 = f"10.0.{random.randint(0,3)}.{random.randint(1,5)}"
        (etc / "resolv.conf").write_text(
            f"nameserver {dns1}\nnameserver {dns2}\nsearch internal.corp\n"
        )

        # nsswitch.conf
        (etc / "nsswitch.conf").write_text(
            "passwd:         files systemd\n"
            "group:          files systemd\n"
            "shadow:         files\n"
            "hosts:          files dns\n"
            "networks:       files\n"
            "protocols:      db files\n"
            "services:       db files\n"
        )

    def _generate_proc(self, root: Path, template: dict, uptime_days: int) -> None:
        proc = root / "proc"
        proc.mkdir(parents=True, exist_ok=True)

        # /proc/version
        kernel = template["kernel_version"]
        (proc / "version").write_text(
            f"Linux version {kernel} (gcc version 12.3.0 (Ubuntu 12.3.0-1ubuntu1~22.04)) "
            f"#1 SMP PREEMPT_DYNAMIC Tue Oct 10 14:10:20 UTC 2023\n"
        )

        # /proc/uptime
        uptime_secs = uptime_days * 86400 + random.randint(0, 86400)
        idle_secs = int(uptime_secs * random.uniform(0.85, 0.95))
        (proc / "uptime").write_text(f"{uptime_secs:.2f} {idle_secs:.2f}\n")

        # /proc/1/cgroup (in a subdirectory)
        proc1 = proc / "1"
        proc1.mkdir(parents=True, exist_ok=True)
        (proc1 / "cgroup").write_text(template["proc_cgroup_content"] + "\n")

        # /proc/1/environ
        (proc1 / "environ").write_text(
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\x00"
            "HOME=/root\x00"
            "LANG=en_US.UTF-8\x00"
            "TERM=linux\x00"
        )

        # /proc/self/cgroup (symlink content — just a file)
        proc_self = proc / "self"
        proc_self.mkdir(parents=True, exist_ok=True)
        (proc_self / "cgroup").write_text(template["proc_cgroup_content"] + "\n")

    def _generate_logs(self, root: Path, template: dict, boot_time: datetime, now: datetime, hostname: str) -> None:
        var_log = root / "var" / "log"
        var_log.mkdir(parents=True, exist_ok=True)

        services = template["syslog_services"]
        log_name = "messages" if template["os_id"] == "centos" else "syslog"

        # Generate syslog/messages
        entries = []
        total_entries = random.randint(200, 500)
        time_span = (now - boot_time).total_seconds()

        for i in range(total_entries):
            offset = time_span * (i / total_entries) + random.uniform(-300, 300)
            ts = boot_time + timedelta(seconds=max(0, offset))
            service = random.choice(services)
            pid = random.randint(100, 9999)
            msg = self._random_syslog_message(service)
            entry = ts.strftime("%b %d %H:%M:%S") + f" {hostname} {service}[{pid}]: {msg}"
            entries.append(entry)

        entries.sort()
        (var_log / log_name).write_text("\n".join(entries) + "\n")

        # Generate auth.log
        auth_entries = []
        auth_count = random.randint(50, 100)
        fake_ips = [f"10.0.{random.randint(1,10)}.{random.randint(1,254)}" for _ in range(5)]

        for i in range(auth_count):
            offset = time_span * (i / auth_count) + random.uniform(-600, 600)
            ts = boot_time + timedelta(seconds=max(0, offset))
            ip = random.choice(fake_ips)
            user = random.choice(["root", "admin", "jsmith"])
            msg = f"Accepted publickey for {user} from {ip} port {random.randint(40000,65000)} ssh2"
            entry = ts.strftime("%b %d %H:%M:%S") + f" {hostname} sshd[{random.randint(1000,9999)}]: {msg}"
            auth_entries.append(entry)

        auth_entries.sort()
        (var_log / "auth.log").write_text("\n".join(auth_entries) + "\n")

        # kern.log — boot messages
        kern_entries = []
        for i in range(30):
            ts = boot_time + timedelta(seconds=i * random.uniform(0.1, 2.0))
            msg = random.choice([
                "Linux version " + template["kernel_version"],
                "Command line: BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro quiet",
                "ACPI: Core revision 20210730",
                "SCSI subsystem initialized",
                "PCI: Using configuration type 1 for base access",
                "clocksource: tsc: mask: 0xffffffffffffffff",
                "NET: Registered PF_INET protocol family",
                "EXT4-fs (sda1): mounted filesystem with ordered data mode",
                "systemd[1]: Detected architecture x86-64.",
                "systemd[1]: Set hostname to <" + hostname + ">.",
            ])
            entry = ts.strftime("%b %d %H:%M:%S") + f" {hostname} kernel: [{i * 0.5:.6f}] {msg}"
            kern_entries.append(entry)
        (var_log / "kern.log").write_text("\n".join(kern_entries) + "\n")

    def _random_syslog_message(self, service: str) -> str:
        messages = {
            "kernel": [
                "audit: type=1400 audit(1702000000.000:100): avc:  denied  { read }",
                "[UFW BLOCK] IN=eth0 OUT= MAC=00:00:00:00:00:00 SRC=192.168.1.1",
                "TCP: out of memory -- consider tuning tcp_mem",
            ],
            "CRON": ["(root) CMD (   cd / && run-parts --report /etc/cron.hourly)"],
            "crond": ["(root) CMD (/usr/lib64/sa/sa1 1 1)"],
            "sshd": [
                "Server listening on 0.0.0.0 port 22.",
                "Connection closed by authenticating user admin",
                "Received disconnect from 10.0.1.5 port 52100:11: disconnected by user",
            ],
            "systemd": [
                "Started Session 42 of user admin.",
                "Starting Daily apt download activities...",
                "Finished Daily apt download activities.",
                "Starting Cleanup of Temporary Directories...",
            ],
            "systemd-logind": [
                "New session 42 of user admin.",
                "Removed session 41.",
            ],
            "dbus-daemon": [
                "[system] Activating via systemd: service name='org.freedesktop.timedate1'",
                "[system] Successfully activated service 'org.freedesktop.timedate1'",
            ],
            "polkitd": ["Registered Authentication Agent for unix-process"],
        }
        return random.choice(messages.get(service, ["Started service."]))

    def _generate_bash_histories(self, root: Path, template: dict, human_users: list[str]) -> None:
        # root bash_history
        root_hist = root / "root"
        root_hist.mkdir(parents=True, exist_ok=True)
        admin_cmds = list(template.get("bash_history_admin", []))
        count = random.randint(50, 200)
        history = []
        for _ in range(count):
            history.append(random.choice(admin_cmds))
        (root_hist / ".bash_history").write_text("\n".join(history) + "\n")

        # per-user bash_history
        dev_cmds = list(template.get("bash_history_dev", []))
        for user in human_users:
            user_home = root / "home" / user
            user_home.mkdir(parents=True, exist_ok=True)
            user_count = random.randint(20, 50)
            cmds = dev_cmds if user in ("jsmith", "mchen", "devops") else admin_cmds
            user_hist = [random.choice(cmds) for _ in range(user_count)]
            (user_home / ".bash_history").write_text("\n".join(user_hist) + "\n")

    def _generate_cron(self, root: Path, template: dict) -> None:
        cron_dir = root / "var" / "spool" / "cron" / "crontabs"
        cron_dir.mkdir(parents=True, exist_ok=True)
        (cron_dir / "root").write_text("\n".join(template["cron_jobs"]) + "\n")

    def _generate_home_dirs(self, root: Path, human_users: list[str], default_shell: str) -> None:
        for user in human_users:
            home = root / "home" / user
            home.mkdir(parents=True, exist_ok=True)
            ssh_dir = home / ".ssh"
            ssh_dir.mkdir(exist_ok=True)
            (ssh_dir / "authorized_keys").write_text("")
            (home / ".bashrc").write_text(
                f"# ~/.bashrc: executed by bash for non-login shells.\n"
                f"export PATH=$HOME/bin:$PATH\n"
                f"alias ll='ls -alF'\nalias la='ls -A'\n"
            )
            (home / ".profile").write_text(
                f'# ~/.profile: executed by the command interpreter for login shells.\n'
                f'if [ -n "$BASH_VERSION" ]; then\n'
                f'    if [ -f "$HOME/.bashrc" ]; then\n'
                f'        . "$HOME/.bashrc"\n'
                f'    fi\n'
                f'fi\n'
            )

    def _generate_init_wrapper(self, root: Path, template: dict) -> None:
        stubs = template.get("stub_processes", ["cron", "rsyslogd"])
        stub_lines = []
        for proc_name in stubs:
            stub_lines.append(f'(while true; do sleep 3600; done) &')
            stub_lines.append(f'echo "$!" > /var/run/{proc_name}.pid')

        script = (
            "#!/bin/sh\n"
            "# CDF hardening init wrapper — starts stub processes, then execs honeypot\n"
            + "\n".join(stub_lines) + "\n"
            "\n"
            "export LANG=en_US.UTF-8\n"
            "export LC_ALL=en_US.UTF-8\n"
            "export TERM=xterm-256color\n"
            "\n"
            'exec "$@"\n'
        )
        (root / "cdf-init.sh").write_text(script)
```

- [ ] **Step 2: Create tests**

Create `backend/tests/test_artifact_generator.py`:

```python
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
```

- [ ] **Step 3: Run tests**

Run: `cd backend && poetry run pytest tests/test_artifact_generator.py -v`
Expected: 10 PASSED

- [ ] **Step 4: Commit**

```bash
git add backend/app/services/artifact_generator.py backend/tests/test_artifact_generator.py
git commit -m "feat: add artifact generator for realistic container filesystem"
```

---

### Task 4: Hardening Service

**Files:**
- Create: `backend/app/services/hardening_service.py`
- Test: `backend/tests/test_hardening_service.py`

- [ ] **Step 1: Create hardening service**

Create `backend/app/services/hardening_service.py`:

```python
"""Orchestrates container anti-fingerprinting hardening."""

from __future__ import annotations

import logging
import platform
import random
import shutil
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.hardening import DockerHardeningConfig, HardeningProfileORM, OUI_MAP
from app.services.artifact_generator import ArtifactGenerator
from app.services.os_templates import load_template

logger = logging.getLogger(__name__)

HARDENING_BASE_DIR = "data/hardening"

# Caps needed per service type (beyond NET_BIND_SERVICE)
SERVICE_EXTRA_CAPS: dict[str, list[str]] = {
    "ics": ["NET_RAW"],
}


def is_linux_host() -> bool:
    return platform.system() == "Linux"


class HardeningService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.generator = ArtifactGenerator()

    async def prepare(
        self,
        honeypot_id: str,
        hardening_profile_id: str,
        service_type: str = "ssh",
    ) -> DockerHardeningConfig:
        result = await self.db.execute(
            select(HardeningProfileORM).where(HardeningProfileORM.id == hardening_profile_id)
        )
        profile_orm = result.scalar_one_or_none()
        if not profile_orm:
            raise ValueError(f"Hardening profile {hardening_profile_id} not found")

        template = load_template(profile_orm.os_template)

        profile_dict = {
            "hostname_pattern": profile_orm.hostname_pattern,
            "vendor_oui": profile_orm.vendor_oui,
            "user_count": profile_orm.user_count,
            "uptime_days": profile_orm.uptime_days,
            "timezone": profile_orm.timezone,
        }

        # Generate artifacts on disk
        artifact_root = self.generator.generate(
            honeypot_id, profile_dict, template, HARDENING_BASE_DIR
        )

        # Build MAC address
        oui = OUI_MAP.get(profile_orm.vendor_oui, "D0:94:66")
        mac_suffix = ":".join(f"{random.randint(0, 255):02X}" for _ in range(3))
        mac_address = f"{oui}:{mac_suffix}"

        # Build volume mounts (host_path -> {bind: container_path, mode: ro})
        volumes: dict[str, dict[str, str]] = {}
        mount_map = {
            "etc/passwd": "/etc/passwd",
            "etc/shadow": "/etc/shadow",
            "etc/group": "/etc/group",
            "etc/hostname": "/etc/hostname",
            "etc/hosts": "/etc/hosts",
            "etc/os-release": "/etc/os-release",
            "etc/machine-id": "/etc/machine-id",
            "etc/resolv.conf": "/etc/resolv.conf",
            "etc/nsswitch.conf": "/etc/nsswitch.conf",
            "var/log/syslog": "/var/log/syslog",
            "var/log/auth.log": "/var/log/auth.log",
            "var/log/kern.log": "/var/log/kern.log",
            "var/spool/cron/crontabs/root": "/var/spool/cron/crontabs/root",
            "cdf-init.sh": "/cdf-init.sh",
        }

        # CentOS uses /var/log/messages instead of syslog
        if template["os_id"] == "centos":
            del mount_map["var/log/syslog"]
            mount_map["var/log/messages"] = "/var/log/messages"

        # Proc mounts — Linux only
        proc_mounts = {
            "proc/version": "/proc/version",
            "proc/uptime": "/proc/uptime",
            "proc/1/cgroup": "/proc/1/cgroup",
            "proc/1/environ": "/proc/1/environ",
            "proc/self/cgroup": "/proc/self/cgroup",
        }

        if is_linux_host():
            mount_map.update(proc_mounts)
        else:
            logger.warning(
                "Proc-level hardening unavailable on non-Linux host (%s). "
                "Container may be fingerprinted via /proc inspection.",
                platform.system(),
            )

        for artifact_rel, container_path in mount_map.items():
            host_path = str((artifact_root / artifact_rel).resolve())
            volumes[host_path] = {"bind": container_path, "mode": "ro"}

        # Home dirs + root bash_history — mount entire dirs
        for user_dir in (artifact_root / "home").iterdir():
            host_path = str(user_dir.resolve())
            volumes[host_path] = {"bind": f"/home/{user_dir.name}", "mode": "ro"}

        root_home = artifact_root / "root"
        if root_home.exists():
            volumes[str((root_home / ".bash_history").resolve())] = {
                "bind": "/root/.bash_history",
                "mode": "ro",
            }

        # Capabilities
        cap_drop = ["ALL"]
        cap_add = ["NET_BIND_SERVICE"]
        extra = SERVICE_EXTRA_CAPS.get(service_type, [])
        cap_add.extend(extra)

        # Entrypoint
        entrypoint = ["/bin/sh", "/cdf-init.sh"]

        # Environment
        environment = {
            "LANG": "en_US.UTF-8",
            "LC_ALL": "en_US.UTF-8",
            "TERM": "xterm-256color",
        }

        return DockerHardeningConfig(
            mac_address=mac_address,
            volumes=volumes,
            entrypoint=entrypoint,
            cap_add=cap_add,
            cap_drop=cap_drop,
            environment=environment,
        )

    def cleanup(self, honeypot_id: str) -> None:
        path = Path(HARDENING_BASE_DIR) / honeypot_id
        if path.exists():
            shutil.rmtree(path)
```

- [ ] **Step 2: Create tests**

Create `backend/tests/test_hardening_service.py`:

```python
import re
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from unittest.mock import patch

from app.models.database import Base
from app.models.hardening import HardeningProfileORM
from app.services.hardening_service import HardeningService, HARDENING_BASE_DIR


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    import app.models.hardening
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def profile(db):
    p = HardeningProfileORM(
        id=str(uuid.uuid4()),
        name="Test Ubuntu",
        os_template="ubuntu_22_04",
        hostname_pattern="test-{nn}",
        vendor_oui="dell",
        user_count=5,
        uptime_days=14,
    )
    db.add(p)
    await db.commit()
    return p


@pytest.mark.asyncio
async def test_prepare_returns_valid_config(db, profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))
    svc = HardeningService(db)
    config = await svc.prepare("hp-test-001", profile.id, "ssh")

    # MAC address format: XX:XX:XX:XX:XX:XX
    assert re.match(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$", config.mac_address)
    # Dell OUI prefix
    assert config.mac_address.startswith("D0:94:66:")

    assert len(config.volumes) > 10
    assert config.entrypoint == ["/bin/sh", "/cdf-init.sh"]
    assert "ALL" in config.cap_drop
    assert "NET_BIND_SERVICE" in config.cap_add
    assert config.environment["LANG"] == "en_US.UTF-8"


@pytest.mark.asyncio
async def test_prepare_ics_gets_net_raw(db, profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))
    svc = HardeningService(db)
    config = await svc.prepare("hp-test-002", profile.id, "ics")
    assert "NET_RAW" in config.cap_add


@pytest.mark.asyncio
async def test_prepare_hp_oui(db, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))
    p = HardeningProfileORM(
        id=str(uuid.uuid4()),
        name="HP Server",
        os_template="centos_7",
        vendor_oui="hp",
        user_count=5,
        uptime_days=7,
    )
    db.add(p)
    await db.commit()

    svc = HardeningService(db)
    config = await svc.prepare("hp-test-003", p.id, "ssh")
    assert config.mac_address.startswith("3C:D9:2B:")


@pytest.mark.asyncio
async def test_prepare_non_linux_skips_proc(db, profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))
    monkeypatch.setattr("app.services.hardening_service.is_linux_host", lambda: False)
    svc = HardeningService(db)
    config = await svc.prepare("hp-test-004", profile.id, "ssh")

    container_paths = [v["bind"] for v in config.volumes.values()]
    assert "/proc/1/cgroup" not in container_paths
    assert "/proc/version" not in container_paths
    # Non-proc mounts should still be present
    assert "/etc/passwd" in container_paths
    assert "/etc/os-release" in container_paths


@pytest.mark.asyncio
async def test_prepare_profile_not_found(db, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))
    svc = HardeningService(db)
    with pytest.raises(ValueError, match="not found"):
        await svc.prepare("hp-test-005", "nonexistent", "ssh")


@pytest.mark.asyncio
async def test_cleanup_removes_directory(db, profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))
    svc = HardeningService(db)
    await svc.prepare("hp-test-006", profile.id, "ssh")
    assert (tmp_path / "hp-test-006").exists()
    svc.cleanup("hp-test-006")
    assert not (tmp_path / "hp-test-006").exists()


@pytest.mark.asyncio
async def test_cleanup_nonexistent_is_noop(db):
    svc = HardeningService(db)
    svc.cleanup("nonexistent-id")  # Should not raise
```

- [ ] **Step 3: Run tests**

Run: `cd backend && poetry run pytest tests/test_hardening_service.py -v`
Expected: 7 PASSED

- [ ] **Step 4: Commit**

```bash
git add backend/app/services/hardening_service.py backend/tests/test_hardening_service.py
git commit -m "feat: add hardening service with MAC spoofing, proc masking, platform detection"
```

---

### Task 5: Hardening API Router

**Files:**
- Create: `backend/app/routers/hardening.py`
- Modify: `backend/app/main.py`
- Test: `backend/tests/test_hardening_api.py`

- [ ] **Step 1: Create hardening router**

Create `backend/app/routers/hardening.py`:

```python
import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.hardening import (
    HardeningProfileCreate,
    HardeningProfileORM,
    HardeningProfileResponse,
    HardeningProfileUpdate,
)
from app.services.os_templates import list_templates

router = APIRouter(prefix="/hardening-profiles", tags=["hardening"])


@router.get("", response_model=list[HardeningProfileResponse])
async def list_hardening_profiles(
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    result = await db.execute(select(HardeningProfileORM))
    return [HardeningProfileResponse.model_validate(p) for p in result.scalars().all()]


@router.get("/templates", response_model=list[str])
async def list_os_templates(
    _: CurrentUser = Depends(require_role("viewer")),
):
    return list_templates()


@router.get("/{profile_id}", response_model=HardeningProfileResponse)
async def get_hardening_profile(
    profile_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    result = await db.execute(
        select(HardeningProfileORM).where(HardeningProfileORM.id == profile_id)
    )
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Hardening profile not found")
    return HardeningProfileResponse.model_validate(profile)


@router.post("", response_model=HardeningProfileResponse, status_code=201)
async def create_hardening_profile(
    request: HardeningProfileCreate,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    profile = HardeningProfileORM(
        name=request.name,
        os_template=request.os_template,
        hostname_pattern=request.hostname_pattern,
        vendor_oui=request.vendor_oui,
        user_count=request.user_count,
        uptime_days=request.uptime_days,
        timezone=request.timezone,
        extra_config=json.dumps(request.extra_config),
    )
    db.add(profile)
    await db.commit()
    await db.refresh(profile)
    return HardeningProfileResponse.model_validate(profile)


@router.put("/{profile_id}", response_model=HardeningProfileResponse)
async def update_hardening_profile(
    profile_id: str,
    request: HardeningProfileUpdate,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(
        select(HardeningProfileORM).where(HardeningProfileORM.id == profile_id)
    )
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Hardening profile not found")
    if request.name is not None:
        profile.name = request.name
    if request.hostname_pattern is not None:
        profile.hostname_pattern = request.hostname_pattern
    if request.vendor_oui is not None:
        profile.vendor_oui = request.vendor_oui
    if request.user_count is not None:
        profile.user_count = request.user_count
    if request.uptime_days is not None:
        profile.uptime_days = request.uptime_days
    if request.timezone is not None:
        profile.timezone = request.timezone
    if request.extra_config is not None:
        profile.extra_config = json.dumps(request.extra_config)
    await db.commit()
    await db.refresh(profile)
    return HardeningProfileResponse.model_validate(profile)


@router.delete("/{profile_id}", status_code=204)
async def delete_hardening_profile(
    profile_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(
        select(HardeningProfileORM).where(HardeningProfileORM.id == profile_id)
    )
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Hardening profile not found")
    await db.delete(profile)
    await db.commit()
```

- [ ] **Step 2: Mount router in main.py**

Add to `backend/app/main.py` imports (alongside other router imports):
```python
from app.routers import hardening
```

Add after the forensics router mount:
```python
app.include_router(hardening.router, prefix="/api")
```

- [ ] **Step 3: Create tests**

Create `backend/tests/test_hardening_api.py`:

```python
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.hardening import HardeningProfileORM


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    import app.models.hardening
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
async def sample_profile(db):
    profile = HardeningProfileORM(
        id=str(uuid.uuid4()),
        name="Ubuntu Web",
        os_template="ubuntu_22_04",
        hostname_pattern="web-{nn}",
        vendor_oui="dell",
        user_count=8,
        uptime_days=30,
    )
    db.add(profile)
    await db.commit()
    return profile


@pytest.mark.asyncio
async def test_list_profiles_empty(client):
    resp = await client.get("/api/hardening-profiles")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_create_profile(client):
    resp = await client.post("/api/hardening-profiles", json={
        "name": "CentOS DB",
        "os_template": "centos_7",
        "hostname_pattern": "db-{nn}",
        "vendor_oui": "hp",
        "user_count": 6,
        "uptime_days": 45,
    })
    assert resp.status_code == 201
    data = resp.json()
    assert data["name"] == "CentOS DB"
    assert data["os_template"] == "centos_7"
    assert data["vendor_oui"] == "hp"


@pytest.mark.asyncio
async def test_create_profile_invalid_template(client):
    resp = await client.post("/api/hardening-profiles", json={
        "name": "Bad",
        "os_template": "arch_linux",
    })
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_get_profile(client, sample_profile):
    resp = await client.get(f"/api/hardening-profiles/{sample_profile.id}")
    assert resp.status_code == 200
    assert resp.json()["name"] == "Ubuntu Web"


@pytest.mark.asyncio
async def test_get_profile_not_found(client):
    resp = await client.get("/api/hardening-profiles/nonexistent")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_update_profile(client, sample_profile):
    resp = await client.put(f"/api/hardening-profiles/{sample_profile.id}", json={
        "name": "Ubuntu Web Updated",
        "uptime_days": 60,
    })
    assert resp.status_code == 200
    assert resp.json()["name"] == "Ubuntu Web Updated"
    assert resp.json()["uptime_days"] == 60


@pytest.mark.asyncio
async def test_delete_profile(client, sample_profile):
    resp = await client.delete(f"/api/hardening-profiles/{sample_profile.id}")
    assert resp.status_code == 204

    resp2 = await client.get(f"/api/hardening-profiles/{sample_profile.id}")
    assert resp2.status_code == 404


@pytest.mark.asyncio
async def test_list_os_templates(client):
    resp = await client.get("/api/hardening-profiles/templates")
    assert resp.status_code == 200
    templates = resp.json()
    assert "ubuntu_22_04" in templates
    assert "centos_7" in templates
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_hardening_api.py -v`
Expected: 8 PASSED

- [ ] **Step 5: Commit**

```bash
git add backend/app/routers/hardening.py backend/app/main.py backend/tests/test_hardening_api.py
git commit -m "feat: add hardening profile CRUD API with OS template listing"
```

---

### Task 6: Honeypot Manager Integration

**Files:**
- Modify: `backend/app/services/honeypot_manager.py`
- Modify: `backend/app/models/honeypot.py`
- Test: `backend/tests/test_honeypot_manager_hardening.py`

- [ ] **Step 1: Add hardening_profile_id to HoneypotORM and HoneypotCreate**

In `backend/app/models/honeypot.py`, add to `HoneypotORM` after the `fingerprint_profile_id` column:

```python
    hardening_profile_id = Column(String, nullable=True)
```

In `HoneypotCreate`, add after `credential_bait_ids`:

```python
    hardening_profile_id: str | None = None
```

In `HoneypotResponse`, add after `fingerprint_profile_id`:

```python
    hardening_profile_id: str | None = None
```

- [ ] **Step 2: Modify honeypot_manager.py deploy to apply hardening**

In `backend/app/services/honeypot_manager.py`:

Add import at top:
```python
from app.services.hardening_service import HardeningService
```

Modify the `deploy` method signature to accept `hardening_profile_id`:
```python
    async def deploy(self, segment_id: str, service_type: str,
                     fingerprint_profile_id: str | None = None,
                     credential_bait_ids: list[str] | None = None,
                     hardening_profile_id: str | None = None) -> HoneypotORM:
```

After the fingerprint profile block (after line 65) and before the `container = await asyncio.to_thread(` call, add:

```python
        # Apply anti-fingerprinting hardening
        hardening_config = None
        extra_volumes = {}
        extra_kwargs = {}
        if hardening_profile_id:
            hardening_svc = HardeningService(self.db)
            hardening_config = await hardening_svc.prepare(
                honeypot_id=str(uuid.uuid4()),  # Pre-generate ID for artifact dir
                hardening_profile_id=hardening_profile_id,
                service_type=service_type,
            )
            extra_volumes = hardening_config.volumes
            extra_kwargs = {
                "mac_address": hardening_config.mac_address,
                "cap_add": hardening_config.cap_add,
                "cap_drop": hardening_config.cap_drop,
                "entrypoint": hardening_config.entrypoint,
            }
            environment.update(hardening_config.environment)
```

Modify the `containers.run` call to include the extra config:

```python
        all_volumes = dict(config.volumes)
        all_volumes.update(extra_volumes)

        container = await asyncio.to_thread(
            partial(
                self.client.containers.run,
                image=config.image,
                detach=True,
                name=f"cdf-{service_type}-{uuid.uuid4().hex[:8]}",
                environment=environment,
                ports={f"{config.internal_port}/tcp": host_port},
                network=f"cdf-seg-{segment_id}",
                volumes=all_volumes if all_volumes else None,
                **extra_kwargs,
            )
        )
```

Add `hardening_profile_id` to the HoneypotORM creation:

```python
            hardening_profile_id=hardening_profile_id,
```

- [ ] **Step 3: Modify stop method to cleanup hardening artifacts**

In the `stop` method, after setting `honeypot.status = "stopped"`, add:

```python
        if honeypot.hardening_profile_id:
            HardeningService(self.db).cleanup(honeypot.id)
```

- [ ] **Step 4: Create integration test**

Create `backend/tests/test_honeypot_manager_hardening.py`:

```python
import asyncio
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.hardening import HardeningProfileORM
from app.models.honeypot import HoneypotORM, SegmentORM
from app.services.honeypot_manager import HoneypotManager


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    import app.models.hardening
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def segment(db):
    seg = SegmentORM(
        id="seg-hard-001",
        name="Hardened Segment",
        network_id="net-abc",
        subnet="172.20.1.0/24",
    )
    db.add(seg)
    await db.commit()
    return seg


@pytest_asyncio.fixture
async def hardening_profile(db):
    p = HardeningProfileORM(
        id=str(uuid.uuid4()),
        name="Ubuntu Test",
        os_template="ubuntu_22_04",
        hostname_pattern="test-{nn}",
        vendor_oui="dell",
        user_count=5,
        uptime_days=14,
    )
    db.add(p)
    await db.commit()
    return p


@pytest.mark.asyncio
async def test_deploy_with_hardening(db, segment, hardening_profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))

    mock_docker = MagicMock()
    mock_container = MagicMock()
    mock_container.id = "container-hardened"
    mock_docker.containers.run.return_value = mock_container

    manager = HoneypotManager(mock_docker, db)
    honeypot = await manager.deploy(
        segment_id="seg-hard-001",
        service_type="ssh",
        hardening_profile_id=hardening_profile.id,
    )

    assert honeypot.hardening_profile_id == hardening_profile.id
    assert honeypot.status == "running"

    # Verify Docker was called with hardening params
    call_kwargs = mock_docker.containers.run.call_args
    assert call_kwargs is not None
    _, kwargs = call_kwargs
    assert "mac_address" in kwargs
    assert kwargs["mac_address"].startswith("D0:94:66:")
    assert "cap_drop" in kwargs
    assert "ALL" in kwargs["cap_drop"]
    assert "entrypoint" in kwargs
    assert kwargs["entrypoint"] == ["/bin/sh", "/cdf-init.sh"]
    assert "volumes" in kwargs
    assert kwargs["volumes"] is not None


@pytest.mark.asyncio
async def test_deploy_without_hardening(db, segment, tmp_path, monkeypatch):
    mock_docker = MagicMock()
    mock_container = MagicMock()
    mock_container.id = "container-plain"
    mock_docker.containers.run.return_value = mock_container

    manager = HoneypotManager(mock_docker, db)
    honeypot = await manager.deploy(
        segment_id="seg-hard-001",
        service_type="ssh",
    )

    assert honeypot.hardening_profile_id is None
    call_kwargs = mock_docker.containers.run.call_args
    _, kwargs = call_kwargs
    assert "mac_address" not in kwargs
    assert "cap_drop" not in kwargs
```

- [ ] **Step 5: Run tests**

Run: `cd backend && poetry run pytest tests/test_honeypot_manager_hardening.py -v`
Expected: 2 PASSED

- [ ] **Step 6: Commit**

```bash
git add backend/app/services/honeypot_manager.py backend/app/models/honeypot.py backend/tests/test_honeypot_manager_hardening.py
git commit -m "feat: integrate hardening into honeypot deploy with MAC spoofing and artifact cleanup"
```

---

### Task 7: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add hardening documentation**

Add after the "Attack Replay & Forensics" section in CLAUDE.md:

```markdown
- **Container Anti-Fingerprinting**:
  - `app/models/hardening.py` — HardeningProfileORM, DockerHardeningConfig, validation schemas
  - `app/services/artifact_generator.py` — generates realistic /etc, /proc, /var/log, bash_history, cron, init wrapper
  - `app/services/hardening_service.py` — orchestrates profile → Docker config (MAC spoofing, volume mounts, cap_drop)
  - `app/services/os_templates/` — JSON OS identity templates (Ubuntu 22.04, CentOS 7, Debian 12, Windows Server 2019)
  - `app/routers/hardening.py` — hardening profile CRUD API + template listing
  - Honeypot manager applies hardening at deploy (mac_address, volumes, entrypoint, capabilities)
  - Artifacts stored at `data/hardening/{honeypot_id}/`, cleaned up on stop
  - Linux hosts: full hardening including /proc mounts. Non-Linux: proc mounts skipped with warning
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with container anti-fingerprinting documentation"
```
