# Automated Containment Actions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement real containment actions — segment isolation via iptables, managed firewall rules, and DNS sinkholing — replacing the existing stubs with working implementations that include TTL-based auto-release and audit trail integration.

**Architecture:** All containment actions flow through a `ContainmentManager` that coordinates `IptablesManager` (shell out to iptables via asyncio.subprocess) for packet-level rules, persists records to DB for tracking/rollback, and configures a standalone async UDP DNS sinkhole for domain-level redirection. Every action creates `ContainmentRecordORM` entries with TTL-based expiration.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy async, asyncio.subprocess (iptables), asyncio UDP (DNS), struct (DNS parsing)

---

## File Map

### New files to create:
- `backend/app/models/containment.py` — ContainmentRecordORM, FirewallRuleORM, SinkholeEntryORM + pydantic schemas
- `backend/app/services/iptables_manager.py` — CDF-CONTAINMENT chain management
- `backend/app/services/containment_manager.py` — orchestrates isolation, firewall, sinkhole with TTL
- `backend/app/services/dns_sinkhole.py` — standalone async UDP DNS responder
- `backend/app/services/actions/firewall_rule.py` — new firewall rule action
- `backend/app/services/actions/dns_sinkhole_action.py` — new DNS sinkhole action
- `backend/app/routers/containment.py` — containment API endpoints
- `backend/tests/test_iptables_manager.py`
- `backend/tests/test_containment_manager.py`
- `backend/tests/test_dns_sinkhole.py`
- `backend/tests/test_containment_api.py`

### Files to modify:
- `backend/app/core/config.py` — add containment settings
- `backend/app/services/actions/isolate_segment.py` — replace stub with real implementation
- `backend/app/services/actions/__init__.py` — register new actions
- `backend/app/main.py` — mount containment router, add expiration background task

---

### Task 1: Config Update and Containment Models

**Files:**
- Modify: `backend/app/core/config.py`
- Create: `backend/app/models/containment.py`

- [ ] **Step 1: Add containment settings to config**

Add to the `Settings` class in `backend/app/core/config.py`, before the `class Config:` line:

```python
    # Containment settings
    sinkhole_listen_ip: str = "0.0.0.0"
    sinkhole_listen_port: int = 5353
    sinkhole_upstream_dns: str = "8.8.8.8"
    containment_default_ttl: int = 3600
```

- [ ] **Step 2: Create containment models**

Create `backend/app/models/containment.py`:

```python
import json
import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Boolean, Column, DateTime, Integer, String

from app.models.database import Base


class ContainmentRecordORM(Base):
    __tablename__ = "containment_records"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    containment_type = Column(String, nullable=False)
    target = Column(String, nullable=False)
    status = Column(String, nullable=False, default="active")
    created_by = Column(String, nullable=False)
    ttl_seconds = Column(Integer, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    released_at = Column(DateTime, nullable=True)
    release_reason = Column(String, nullable=True)
    details = Column(String, nullable=False, default="{}")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class FirewallRuleORM(Base):
    __tablename__ = "firewall_rules"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    containment_id = Column(String, nullable=False)
    chain = Column(String, nullable=False, default="CDF-CONTAINMENT")
    rule_spec = Column(String, nullable=False)
    direction = Column(String, nullable=False)
    active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class SinkholeEntryORM(Base):
    __tablename__ = "sinkhole_entries"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    containment_id = Column(String, nullable=False)
    segment_id = Column(String, nullable=False)
    domain_pattern = Column(String, nullable=False)
    sinkhole_ip = Column(String, nullable=False)
    active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


# --- Pydantic Schemas ---

class ContainmentResponse(PydanticBase):
    id: str
    containment_type: str
    target: str
    status: str
    created_by: str
    ttl_seconds: int
    expires_at: datetime
    released_at: datetime | None
    release_reason: str | None
    details: dict
    created_at: datetime

    model_config = {"from_attributes": True}

    @field_validator("details", mode="before")
    @classmethod
    def parse_details(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class FirewallRuleResponse(PydanticBase):
    id: str
    containment_id: str
    chain: str
    rule_spec: str
    direction: str
    active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class SinkholeEntryResponse(PydanticBase):
    id: str
    containment_id: str
    segment_id: str
    domain_pattern: str
    sinkhole_ip: str
    active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class ContainmentDetailResponse(PydanticBase):
    containment: ContainmentResponse
    firewall_rules: list[FirewallRuleResponse]
    sinkhole_entries: list[SinkholeEntryResponse]


class ReleaseRequest(PydanticBase):
    reason: str = "manual"
```

- [ ] **Step 3: Commit**

```bash
git add backend/app/core/config.py backend/app/models/containment.py
git commit -m "feat(backend): add containment data models and config settings"
```

---

### Task 2: IptablesManager

**Files:**
- Create: `backend/app/services/iptables_manager.py`
- Create: `backend/tests/test_iptables_manager.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_iptables_manager.py`:

```python
import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.services.iptables_manager import IptablesManager


@pytest.fixture
def ipt():
    return IptablesManager()


def _mock_subprocess(returncode=0, stdout=b"", stderr=b""):
    proc = AsyncMock()
    proc.returncode = returncode
    proc.communicate = AsyncMock(return_value=(stdout, stderr))
    return proc


@pytest.mark.asyncio
async def test_ensure_chain_exists(ipt):
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess(returncode=0)
        await ipt.ensure_chain_exists()
        # Should call iptables at least twice (create chain + check/insert jump)
        assert mock_exec.call_count >= 2


@pytest.mark.asyncio
async def test_add_rule(ipt):
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess()
        await ipt.add_rule("-s 172.20.1.0/24 -j DROP")
        args = mock_exec.call_args[0]
        assert "iptables" in args[0]
        assert "-A" in args
        assert "CDF-CONTAINMENT" in args
        assert "-s" in args


@pytest.mark.asyncio
async def test_remove_rule(ipt):
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess()
        await ipt.remove_rule("-s 172.20.1.0/24 -j DROP")
        args = mock_exec.call_args[0]
        assert "-D" in args
        assert "CDF-CONTAINMENT" in args


@pytest.mark.asyncio
async def test_flush_chain(ipt):
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess()
        await ipt.flush_chain()
        args = mock_exec.call_args[0]
        assert "-F" in args
        assert "CDF-CONTAINMENT" in args


@pytest.mark.asyncio
async def test_list_rules(ipt):
    output = b"Chain CDF-CONTAINMENT (1 references)\nnum  target  prot  opt  source    destination\n1    DROP    all   --  172.20.1.0/24  0.0.0.0/0\n2    DROP    all   --  0.0.0.0/0  172.20.1.0/24\n"
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess(stdout=output)
        rules = await ipt.list_rules()
        assert len(rules) == 2


@pytest.mark.asyncio
async def test_add_rule_nat_table(ipt):
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess()
        await ipt.add_rule("-s 172.20.1.0/24 -p udp --dport 53 -j DNAT --to-destination 10.0.0.1:5353", table="nat", chain="PREROUTING")
        args = mock_exec.call_args[0]
        assert "-t" in args
        assert "nat" in args


@pytest.mark.asyncio
async def test_failed_command_raises(ipt):
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess(returncode=1, stderr=b"iptables: error")
        with pytest.raises(RuntimeError, match="iptables"):
            await ipt.add_rule("-s 10.0.0.0/8 -j DROP")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_iptables_manager.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement IptablesManager**

Create `backend/app/services/iptables_manager.py`:

```python
import asyncio
import shlex


class IptablesManager:
    """Manages the CDF-CONTAINMENT iptables chain via asyncio.subprocess."""

    CHAIN = "CDF-CONTAINMENT"

    async def _run(self, *args: str, ignore_errors: bool = False) -> tuple[int, str, str]:
        """Execute an iptables command."""
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        if proc.returncode != 0 and not ignore_errors:
            raise RuntimeError(f"iptables command failed: {' '.join(args)} — {stderr.decode().strip()}")
        return proc.returncode, stdout.decode(), stderr.decode()

    async def ensure_chain_exists(self) -> None:
        """Create CDF-CONTAINMENT chain if it doesn't exist, insert jump from FORWARD."""
        # Create chain (ignore error if it already exists)
        await self._run("iptables", "-N", self.CHAIN, ignore_errors=True)

        # Check if FORWARD jump exists
        rc, _, _ = await self._run(
            "iptables", "-C", "FORWARD", "-j", self.CHAIN, ignore_errors=True
        )
        if rc != 0:
            # Insert jump rule
            await self._run("iptables", "-I", "FORWARD", "-j", self.CHAIN)

    async def add_rule(self, rule_spec: str, table: str | None = None, chain: str | None = None) -> None:
        """Add a rule. Defaults to filter table, CDF-CONTAINMENT chain."""
        target_chain = chain or self.CHAIN
        parts = shlex.split(rule_spec)
        cmd = ["iptables"]
        if table:
            cmd.extend(["-t", table])
        cmd.extend(["-A", target_chain])
        cmd.extend(parts)
        await self._run(*cmd)

    async def remove_rule(self, rule_spec: str, table: str | None = None, chain: str | None = None) -> None:
        """Remove a specific rule."""
        target_chain = chain or self.CHAIN
        parts = shlex.split(rule_spec)
        cmd = ["iptables"]
        if table:
            cmd.extend(["-t", table])
        cmd.extend(["-D", target_chain])
        cmd.extend(parts)
        await self._run(*cmd, ignore_errors=True)

    async def flush_chain(self) -> None:
        """Remove all rules from CDF-CONTAINMENT."""
        await self._run("iptables", "-F", self.CHAIN)

    async def list_rules(self) -> list[str]:
        """List all rules in the chain. Returns rule lines (excluding header)."""
        _, stdout, _ = await self._run(
            "iptables", "-L", self.CHAIN, "-n", "--line-numbers", ignore_errors=True
        )
        lines = stdout.strip().split("\n")
        # Skip header lines (chain name + column headers)
        rules = []
        for line in lines[2:]:
            if line.strip():
                rules.append(line.strip())
        return rules
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_iptables_manager.py -v`
Expected: All 7 PASS

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/iptables_manager.py backend/tests/test_iptables_manager.py
git commit -m "feat(backend): add IptablesManager for CDF-CONTAINMENT chain"
```

---

### Task 3: DNS Sinkhole

**Files:**
- Create: `backend/app/services/dns_sinkhole.py`
- Create: `backend/tests/test_dns_sinkhole.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_dns_sinkhole.py`:

```python
import asyncio
import struct
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.services.dns_sinkhole import DNSSinkhole


@pytest.fixture
def sinkhole():
    return DNSSinkhole(listen_ip="127.0.0.1", listen_port=15353, upstream_dns="8.8.8.8")


def _build_dns_query(domain: str, txn_id: int = 0x1234) -> bytes:
    """Build a minimal DNS query for an A record."""
    header = struct.pack("!HHHHHH", txn_id, 0x0100, 1, 0, 0, 0)
    question = b""
    for label in domain.split("."):
        question += struct.pack("!B", len(label)) + label.encode()
    question += b"\x00"  # root label
    question += struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


def test_matches_domain_exact(sinkhole):
    assert sinkhole._matches_domain("evil.com", "evil.com") is True
    assert sinkhole._matches_domain("good.com", "evil.com") is False


def test_matches_domain_wildcard_all(sinkhole):
    assert sinkhole._matches_domain("anything.com", "*") is True
    assert sinkhole._matches_domain("other.org", "*") is True


def test_matches_domain_wildcard_subdomain(sinkhole):
    assert sinkhole._matches_domain("sub.evil.com", "*.evil.com") is True
    assert sinkhole._matches_domain("deep.sub.evil.com", "*.evil.com") is True
    assert sinkhole._matches_domain("evil.com", "*.evil.com") is False
    assert sinkhole._matches_domain("notevil.com", "*.evil.com") is False


def test_add_remove_sinkhole(sinkhole):
    sinkhole.add_sinkhole("evil.com", "127.0.0.1")
    assert "evil.com" in sinkhole.sinkhole_map
    sinkhole.remove_sinkhole("evil.com")
    assert "evil.com" not in sinkhole.sinkhole_map


def test_parse_domain_from_query(sinkhole):
    query = _build_dns_query("www.evil.com")
    domain = sinkhole._parse_query_domain(query)
    assert domain == "www.evil.com"


def test_build_sinkhole_response(sinkhole):
    query = _build_dns_query("evil.com", txn_id=0xABCD)
    sinkhole.add_sinkhole("evil.com", "10.0.0.99")
    response = sinkhole._build_response(query, "10.0.0.99")
    # Response should start with same transaction ID
    assert response[:2] == struct.pack("!H", 0xABCD)
    # Should contain the sinkhole IP in the answer
    assert struct.pack("!4B", 10, 0, 0, 99) in response
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_dns_sinkhole.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement DNSSinkhole**

Create `backend/app/services/dns_sinkhole.py`:

```python
import asyncio
import socket
import struct


class DNSSinkhole:
    """Async UDP DNS responder that sinkhole matched domains."""

    def __init__(self, listen_ip: str, listen_port: int, upstream_dns: str) -> None:
        self.listen_ip = listen_ip
        self.listen_port = listen_port
        self.upstream_dns = upstream_dns
        self.sinkhole_map: dict[str, str] = {}
        self._transport = None
        self._protocol = None

    def add_sinkhole(self, domain_pattern: str, sinkhole_ip: str) -> None:
        self.sinkhole_map[domain_pattern] = sinkhole_ip

    def remove_sinkhole(self, domain_pattern: str) -> None:
        self.sinkhole_map.pop(domain_pattern, None)

    def _matches_domain(self, query_domain: str, pattern: str) -> bool:
        """Match domain against pattern."""
        if pattern == "*":
            return True
        if pattern.startswith("*."):
            suffix = pattern[2:]
            # Must be a subdomain, not the domain itself
            return query_domain.endswith("." + suffix) and len(query_domain) > len(suffix) + 1
        return query_domain == pattern

    def _get_sinkhole_ip(self, domain: str) -> str | None:
        """Find matching sinkhole IP for a domain."""
        for pattern, ip in self.sinkhole_map.items():
            if self._matches_domain(domain, pattern):
                return ip
        return None

    def _parse_query_domain(self, data: bytes) -> str:
        """Extract the queried domain name from a DNS packet."""
        # Skip 12-byte header
        offset = 12
        labels = []
        while offset < len(data):
            length = data[offset]
            if length == 0:
                break
            offset += 1
            labels.append(data[offset:offset + length].decode("ascii"))
            offset += length
        return ".".join(labels)

    def _build_response(self, query: bytes, sinkhole_ip: str) -> bytes:
        """Build a DNS A-record response pointing to the sinkhole IP."""
        txn_id = query[:2]
        # Flags: response, authoritative, no error
        flags = struct.pack("!H", 0x8580)
        # Counts: 1 question, 1 answer, 0 authority, 0 additional
        counts = struct.pack("!HHH", 1, 0, 0)

        # Extract the question section from the query
        offset = 12
        while offset < len(query) and query[offset] != 0:
            offset += query[offset] + 1
        offset += 1  # skip null terminator
        offset += 4  # skip QTYPE + QCLASS
        question = query[12:offset]

        # Build answer: pointer to question name + A record
        answer = b"\xc0\x0c"  # pointer to offset 12 (question name)
        answer += struct.pack("!HH", 1, 1)  # TYPE=A, CLASS=IN
        answer += struct.pack("!I", 60)  # TTL = 60 seconds
        answer += struct.pack("!H", 4)  # RDLENGTH = 4 bytes
        ip_parts = [int(p) for p in sinkhole_ip.split(".")]
        answer += struct.pack("!4B", *ip_parts)

        # Rebuild counts with 1 answer
        counts = struct.pack("!HHH", 1, 0, 0)
        header = txn_id + flags + struct.pack("!H", 1) + counts
        return header + question + answer

    async def handle_query(self, data: bytes, addr: tuple, send_func) -> None:
        """Process a DNS query. Sinkhole or forward."""
        domain = self._parse_query_domain(data)
        sinkhole_ip = self._get_sinkhole_ip(domain)

        if sinkhole_ip:
            response = self._build_response(data, sinkhole_ip)
            send_func(response, addr)
        else:
            # Forward to upstream
            try:
                loop = asyncio.get_event_loop()
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(5)
                await loop.run_in_executor(None, sock.sendto, data, (self.upstream_dns, 53))
                response = await loop.run_in_executor(None, lambda: sock.recv(4096))
                sock.close()
                send_func(response, addr)
            except Exception:
                pass  # Drop on upstream failure

    async def start(self) -> None:
        """Start the UDP DNS sinkhole server."""
        loop = asyncio.get_event_loop()

        class SinkholeProtocol(asyncio.DatagramProtocol):
            def __init__(self, sinkhole_instance):
                self.sinkhole = sinkhole_instance

            def datagram_received(self, data, addr):
                asyncio.ensure_future(
                    self.sinkhole.handle_query(
                        data, addr, self.transport.sendto
                    )
                )

            def connection_made(self, transport):
                self.transport = transport

        self._transport, self._protocol = await loop.create_datagram_endpoint(
            lambda: SinkholeProtocol(self),
            local_addr=(self.listen_ip, self.listen_port),
        )

    async def stop(self) -> None:
        if self._transport:
            self._transport.close()
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_dns_sinkhole.py -v`
Expected: All 6 PASS

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/dns_sinkhole.py backend/tests/test_dns_sinkhole.py
git commit -m "feat(backend): add async DNS sinkhole with domain pattern matching"
```

---

### Task 4: ContainmentManager

**Files:**
- Create: `backend/app/services/containment_manager.py`
- Create: `backend/tests/test_containment_manager.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_containment_manager.py`:

```python
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.containment import ContainmentRecordORM, FirewallRuleORM, SinkholeEntryORM
from app.models.database import Base
from app.services.audit_logger import AuditLogger
from app.services.containment_manager import ContainmentManager


@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def mock_iptables():
    ipt = AsyncMock()
    ipt.add_rule = AsyncMock()
    ipt.remove_rule = AsyncMock()
    ipt.flush_chain = AsyncMock()
    ipt.ensure_chain_exists = AsyncMock()
    return ipt


@pytest.fixture
def mock_sinkhole():
    sh = MagicMock()
    sh.add_sinkhole = MagicMock()
    sh.remove_sinkhole = MagicMock()
    return sh


@pytest.fixture
def audit_file(tmp_path: Path) -> Path:
    return tmp_path / "audit.jsonl"


@pytest_asyncio.fixture
async def manager(db_session, mock_iptables, mock_sinkhole, audit_file):
    logger = AuditLogger(db_session, audit_file)
    return ContainmentManager(db_session, mock_iptables, logger, mock_sinkhole)


@pytest.mark.asyncio
async def test_isolate_segment(manager, mock_iptables, db_session):
    record = await manager.isolate_segment("seg-001", "172.20.1.0/24", ttl=3600, created_by="pb-test")
    assert record.containment_type == "segment_isolation"
    assert record.status == "active"
    assert record.target == "seg-001"
    # Should add 2 DROP rules (inbound + outbound)
    assert mock_iptables.add_rule.call_count == 2
    # Should create 2 firewall rule records
    result = await db_session.execute(select(FirewallRuleORM).where(FirewallRuleORM.containment_id == record.id))
    rules = result.scalars().all()
    assert len(rules) == 2


@pytest.mark.asyncio
async def test_add_firewall_rule(manager, mock_iptables, db_session):
    record = await manager.add_firewall_rule("-s 10.0.0.5 -j DROP", "both", "10.0.0.5", ttl=1800, created_by="pb-test")
    assert record.containment_type == "firewall_rule"
    mock_iptables.add_rule.assert_called_once()
    result = await db_session.execute(select(FirewallRuleORM).where(FirewallRuleORM.containment_id == record.id))
    assert len(result.scalars().all()) == 1


@pytest.mark.asyncio
async def test_sinkhole_segment(manager, mock_iptables, mock_sinkhole, db_session):
    record = await manager.sinkhole_segment("seg-001", "172.20.1.0/24", ["*.evil.com", "bad.org"], "127.0.0.1", ttl=3600, created_by="pb-test")
    assert record.containment_type == "dns_sinkhole"
    # Should add DNAT rule
    mock_iptables.add_rule.assert_called_once()
    # Should configure sinkhole with 2 domains
    assert mock_sinkhole.add_sinkhole.call_count == 2
    # Should create sinkhole entry records
    result = await db_session.execute(select(SinkholeEntryORM).where(SinkholeEntryORM.containment_id == record.id))
    assert len(result.scalars().all()) == 2


@pytest.mark.asyncio
async def test_release(manager, mock_iptables, db_session):
    record = await manager.isolate_segment("seg-001", "172.20.1.0/24", ttl=3600, created_by="pb-test")
    released = await manager.release(record.id, reason="manual")
    assert released.status == "released"
    assert released.release_reason == "manual"
    assert released.released_at is not None
    # Should remove iptables rules
    assert mock_iptables.remove_rule.call_count == 2
    # Firewall rules should be inactive
    result = await db_session.execute(select(FirewallRuleORM).where(FirewallRuleORM.containment_id == record.id))
    for rule in result.scalars().all():
        assert rule.active is False


@pytest.mark.asyncio
async def test_release_sinkhole(manager, mock_iptables, mock_sinkhole, db_session):
    record = await manager.sinkhole_segment("seg-001", "172.20.1.0/24", ["*.evil.com"], "127.0.0.1", ttl=3600, created_by="pb-test")
    await manager.release(record.id)
    mock_sinkhole.remove_sinkhole.assert_called_once_with("*.evil.com")


@pytest.mark.asyncio
async def test_check_expirations(manager, mock_iptables, db_session):
    record = await manager.isolate_segment("seg-001", "172.20.1.0/24", ttl=3600, created_by="pb-test")
    # Set expiration to the past
    record.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
    await db_session.commit()
    await manager.check_expirations()
    result = await db_session.execute(select(ContainmentRecordORM).where(ContainmentRecordORM.id == record.id))
    updated = result.scalar_one()
    assert updated.status == "released"
    assert updated.release_reason == "expired"


@pytest.mark.asyncio
async def test_flush_all(manager, mock_iptables, db_session):
    await manager.isolate_segment("seg-001", "172.20.1.0/24", ttl=3600, created_by="pb-test")
    await manager.isolate_segment("seg-002", "172.20.2.0/24", ttl=3600, created_by="pb-test")
    count = await manager.flush_all()
    assert count == 2
    mock_iptables.flush_chain.assert_called_once()
    result = await db_session.execute(select(ContainmentRecordORM).where(ContainmentRecordORM.status == "active"))
    assert len(result.scalars().all()) == 0


@pytest.mark.asyncio
async def test_audit_trail_created(manager, audit_file):
    await manager.isolate_segment("seg-001", "172.20.1.0/24", ttl=3600, created_by="pb-test")
    lines = audit_file.read_text().strip().split("\n")
    assert len(lines) >= 1
    entry = json.loads(lines[0])
    assert entry["action_type"] == "isolate_segment"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_containment_manager.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement ContainmentManager**

Create `backend/app/services/containment_manager.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.containment import ContainmentRecordORM, FirewallRuleORM, SinkholeEntryORM
from app.services.audit_logger import AuditLogger
from app.services.iptables_manager import IptablesManager


class ContainmentManager:
    """Orchestrates containment actions with TTL-based lifecycle."""

    def __init__(
        self,
        db_session: AsyncSession,
        iptables_manager: IptablesManager,
        audit_logger: AuditLogger,
        dns_sinkhole=None,
    ) -> None:
        self.db = db_session
        self.ipt = iptables_manager
        self.audit = audit_logger
        self.sinkhole = dns_sinkhole

    async def _create_record(self, containment_type: str, target: str, ttl: int, created_by: str, details: dict) -> ContainmentRecordORM:
        now = datetime.now(timezone.utc)
        record = ContainmentRecordORM(
            id=str(uuid.uuid4()),
            containment_type=containment_type,
            target=target,
            status="active",
            created_by=created_by,
            ttl_seconds=ttl,
            expires_at=now + timedelta(seconds=ttl),
            details=json.dumps(details),
            created_at=now,
        )
        self.db.add(record)
        await self.db.commit()
        return record

    async def _create_fw_rule(self, containment_id: str, rule_spec: str, direction: str) -> FirewallRuleORM:
        rule = FirewallRuleORM(
            id=str(uuid.uuid4()),
            containment_id=containment_id,
            chain="CDF-CONTAINMENT",
            rule_spec=rule_spec,
            direction=direction,
            active=True,
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(rule)
        return rule

    async def isolate_segment(self, segment_id: str, subnet: str, ttl: int, created_by: str) -> ContainmentRecordORM:
        outbound_spec = f"-s {subnet} -j DROP"
        inbound_spec = f"-d {subnet} -j DROP"

        await self.ipt.add_rule(outbound_spec)
        await self.ipt.add_rule(inbound_spec)

        record = await self._create_record(
            "segment_isolation", segment_id, ttl, created_by,
            {"subnet": subnet, "rules": [outbound_spec, inbound_spec]},
        )

        await self._create_fw_rule(record.id, outbound_spec, "outbound")
        await self._create_fw_rule(record.id, inbound_spec, "inbound")
        await self.db.commit()

        await self.audit.log(
            playbook_id=created_by, action_type="isolate_segment",
            escalation_level="high", decision="auto_executed",
            target=segment_id, details={"subnet": subnet, "containment_id": record.id},
        )
        return record

    async def add_firewall_rule(self, rule_spec: str, direction: str, target: str, ttl: int, created_by: str) -> ContainmentRecordORM:
        await self.ipt.add_rule(rule_spec)

        record = await self._create_record(
            "firewall_rule", target, ttl, created_by,
            {"rule_spec": rule_spec, "direction": direction},
        )

        await self._create_fw_rule(record.id, rule_spec, direction)
        await self.db.commit()

        await self.audit.log(
            playbook_id=created_by, action_type="firewall_rule",
            escalation_level="medium", decision="auto_executed",
            target=target, details={"rule_spec": rule_spec, "containment_id": record.id},
        )
        return record

    async def sinkhole_segment(self, segment_id: str, subnet: str, domains: list[str], sinkhole_ip: str, ttl: int, created_by: str) -> ContainmentRecordORM:
        # Add DNAT rule for DNS redirect
        dnat_spec = f"-s {subnet} -p udp --dport 53 -j DNAT --to-destination {settings.sinkhole_listen_ip}:{settings.sinkhole_listen_port}"
        await self.ipt.add_rule(dnat_spec, table="nat", chain="PREROUTING")

        record = await self._create_record(
            "dns_sinkhole", segment_id, ttl, created_by,
            {"subnet": subnet, "domains": domains, "sinkhole_ip": sinkhole_ip, "dnat_spec": dnat_spec},
        )

        await self._create_fw_rule(record.id, dnat_spec, "outbound")

        for domain in domains:
            entry = SinkholeEntryORM(
                id=str(uuid.uuid4()),
                containment_id=record.id,
                segment_id=segment_id,
                domain_pattern=domain,
                sinkhole_ip=sinkhole_ip,
                active=True,
                created_at=datetime.now(timezone.utc),
            )
            self.db.add(entry)
            if self.sinkhole:
                self.sinkhole.add_sinkhole(domain, sinkhole_ip)

        await self.db.commit()

        await self.audit.log(
            playbook_id=created_by, action_type="dns_sinkhole",
            escalation_level="high", decision="auto_executed",
            target=segment_id, details={"domains": domains, "sinkhole_ip": sinkhole_ip, "containment_id": record.id},
        )
        return record

    async def release(self, containment_id: str, reason: str = "manual") -> ContainmentRecordORM:
        result = await self.db.execute(
            select(ContainmentRecordORM).where(ContainmentRecordORM.id == containment_id)
        )
        record = result.scalar_one()

        # Remove firewall rules
        fw_result = await self.db.execute(
            select(FirewallRuleORM).where(
                FirewallRuleORM.containment_id == containment_id,
                FirewallRuleORM.active == True,
            )
        )
        for rule in fw_result.scalars().all():
            details = json.loads(record.details) if isinstance(record.details, str) else record.details
            if record.containment_type == "dns_sinkhole":
                await self.ipt.remove_rule(rule.rule_spec, table="nat", chain="PREROUTING")
            else:
                await self.ipt.remove_rule(rule.rule_spec)
            rule.active = False

        # Remove sinkhole entries
        sh_result = await self.db.execute(
            select(SinkholeEntryORM).where(
                SinkholeEntryORM.containment_id == containment_id,
                SinkholeEntryORM.active == True,
            )
        )
        for entry in sh_result.scalars().all():
            if self.sinkhole:
                self.sinkhole.remove_sinkhole(entry.domain_pattern)
            entry.active = False

        record.status = "released"
        record.release_reason = reason
        record.released_at = datetime.now(timezone.utc)
        await self.db.commit()

        await self.audit.log(
            playbook_id=record.created_by, action_type=f"release_{record.containment_type}",
            escalation_level="low", decision="auto_executed",
            target=record.target, details={"containment_id": containment_id, "reason": reason},
        )
        return record

    async def check_expirations(self) -> None:
        now = datetime.now(timezone.utc)
        result = await self.db.execute(
            select(ContainmentRecordORM).where(
                ContainmentRecordORM.status == "active",
                ContainmentRecordORM.expires_at < now,
            )
        )
        for record in result.scalars().all():
            await self.release(record.id, reason="expired")

    async def flush_all(self) -> int:
        result = await self.db.execute(
            select(ContainmentRecordORM).where(ContainmentRecordORM.status == "active")
        )
        records = result.scalars().all()
        count = len(records)

        await self.ipt.flush_chain()

        for record in records:
            # Mark rules inactive
            fw_result = await self.db.execute(
                select(FirewallRuleORM).where(FirewallRuleORM.containment_id == record.id)
            )
            for rule in fw_result.scalars().all():
                rule.active = False

            sh_result = await self.db.execute(
                select(SinkholeEntryORM).where(SinkholeEntryORM.containment_id == record.id)
            )
            for entry in sh_result.scalars().all():
                if self.sinkhole:
                    self.sinkhole.remove_sinkhole(entry.domain_pattern)
                entry.active = False

            record.status = "released"
            record.release_reason = "flush"
            record.released_at = datetime.now(timezone.utc)

        await self.db.commit()

        await self.audit.log(
            playbook_id="system", action_type="flush_all",
            escalation_level="critical", decision="auto_executed",
            target="all", details={"released_count": count},
        )
        return count

    async def list_active(self) -> list[ContainmentRecordORM]:
        result = await self.db.execute(
            select(ContainmentRecordORM).where(ContainmentRecordORM.status == "active")
        )
        return list(result.scalars().all())

    async def get_detail(self, containment_id: str) -> dict:
        result = await self.db.execute(
            select(ContainmentRecordORM).where(ContainmentRecordORM.id == containment_id)
        )
        record = result.scalar_one_or_none()
        if not record:
            return None

        fw_result = await self.db.execute(
            select(FirewallRuleORM).where(FirewallRuleORM.containment_id == containment_id)
        )
        sh_result = await self.db.execute(
            select(SinkholeEntryORM).where(SinkholeEntryORM.containment_id == containment_id)
        )
        return {
            "containment": record,
            "firewall_rules": list(fw_result.scalars().all()),
            "sinkhole_entries": list(sh_result.scalars().all()),
        }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_containment_manager.py -v`
Expected: All 9 PASS

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/containment_manager.py backend/tests/test_containment_manager.py
git commit -m "feat(backend): add ContainmentManager with isolation, firewall, and sinkhole"
```

---

### Task 5: Update Actions — Replace Stubs, Add New Actions

**Files:**
- Modify: `backend/app/services/actions/isolate_segment.py`
- Create: `backend/app/services/actions/firewall_rule.py`
- Create: `backend/app/services/actions/dns_sinkhole_action.py`
- Modify: `backend/app/services/actions/__init__.py`

- [ ] **Step 1: Replace isolate_segment stub**

Replace `backend/app/services/actions/isolate_segment.py`:

```python
from app.core.config import settings
from app.services.action_registry import Action, register_action


@register_action
class IsolateSegmentAction(Action):
    action_type = "isolate_segment"

    async def validate(self, params: dict, context: dict) -> bool:
        return "segment_id" in params

    async def execute(self, params: dict, context: dict) -> dict:
        manager = context.get("containment_manager")
        if not manager:
            return {"status": "stub", "message": f"Would isolate segment {params['segment_id']}", "segment_id": params["segment_id"]}
        record = await manager.isolate_segment(
            segment_id=params["segment_id"],
            subnet=params.get("subnet", ""),
            ttl=params.get("ttl", settings.containment_default_ttl),
            created_by=context.get("playbook_id", "manual"),
        )
        return {"status": "isolated", "containment_id": record.id, "segment_id": params["segment_id"]}

    async def rollback(self, params: dict, context: dict) -> None:
        manager = context.get("containment_manager")
        containment_id = context.get("last_result", {}).get("containment_id")
        if manager and containment_id:
            await manager.release(containment_id, reason="rollback")
```

- [ ] **Step 2: Create firewall_rule action**

Create `backend/app/services/actions/firewall_rule.py`:

```python
from app.core.config import settings
from app.services.action_registry import Action, register_action


@register_action
class FirewallRuleAction(Action):
    action_type = "firewall_rule"

    async def validate(self, params: dict, context: dict) -> bool:
        return "rule_spec" in params

    async def execute(self, params: dict, context: dict) -> dict:
        manager = context.get("containment_manager")
        if not manager:
            return {"status": "stub", "message": f"Would add rule: {params['rule_spec']}"}
        record = await manager.add_firewall_rule(
            rule_spec=params["rule_spec"],
            direction=params.get("direction", "both"),
            target=params.get("target", "unknown"),
            ttl=params.get("ttl", settings.containment_default_ttl),
            created_by=context.get("playbook_id", "manual"),
        )
        return {"status": "applied", "containment_id": record.id}

    async def rollback(self, params: dict, context: dict) -> None:
        manager = context.get("containment_manager")
        containment_id = context.get("last_result", {}).get("containment_id")
        if manager and containment_id:
            await manager.release(containment_id, reason="rollback")
```

- [ ] **Step 3: Create dns_sinkhole action**

Create `backend/app/services/actions/dns_sinkhole_action.py`:

```python
from app.core.config import settings
from app.services.action_registry import Action, register_action


@register_action
class DNSSinkholeAction(Action):
    action_type = "dns_sinkhole"

    async def validate(self, params: dict, context: dict) -> bool:
        return "segment_id" in params

    async def execute(self, params: dict, context: dict) -> dict:
        manager = context.get("containment_manager")
        if not manager:
            return {"status": "stub", "message": f"Would sinkhole DNS for {params['segment_id']}"}
        record = await manager.sinkhole_segment(
            segment_id=params["segment_id"],
            subnet=params.get("subnet", ""),
            domains=params.get("domains", ["*"]),
            sinkhole_ip=params.get("sinkhole_ip", "127.0.0.1"),
            ttl=params.get("ttl", settings.containment_default_ttl),
            created_by=context.get("playbook_id", "manual"),
        )
        return {"status": "sinkholed", "containment_id": record.id}

    async def rollback(self, params: dict, context: dict) -> None:
        manager = context.get("containment_manager")
        containment_id = context.get("last_result", {}).get("containment_id")
        if manager and containment_id:
            await manager.release(containment_id, reason="rollback")
```

- [ ] **Step 4: Update actions __init__.py**

Replace `backend/app/services/actions/__init__.py`:

```python
"""Playbook action implementations. Importing this package registers all actions."""

from app.services.actions.log_only import LogOnlyAction
from app.services.actions.deploy_honeypot import DeployHoneypotAction
from app.services.actions.isolate_segment import IsolateSegmentAction
from app.services.actions.notify_soc import NotifySOCAction
from app.services.actions.firewall_rule import FirewallRuleAction
from app.services.actions.dns_sinkhole_action import DNSSinkholeAction

__all__ = [
    "LogOnlyAction",
    "DeployHoneypotAction",
    "IsolateSegmentAction",
    "NotifySOCAction",
    "FirewallRuleAction",
    "DNSSinkholeAction",
]
```

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/actions/
git commit -m "feat(backend): replace action stubs with real containment implementations"
```

---

### Task 6: Containment API Router

**Files:**
- Create: `backend/app/routers/containment.py`
- Modify: `backend/app/main.py`

- [ ] **Step 1: Implement containment router**

Create `backend/app/routers/containment.py`:

```python
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.containment import (
    ContainmentDetailResponse,
    ContainmentRecordORM,
    ContainmentResponse,
    FirewallRuleORM,
    FirewallRuleResponse,
    ReleaseRequest,
    SinkholeEntryORM,
    SinkholeEntryResponse,
)
from app.models.database import get_db
from app.services.audit_logger import AuditLogger
from app.services.containment_manager import ContainmentManager
from app.services.iptables_manager import IptablesManager

router = APIRouter(prefix="/containment", tags=["containment"])


def _get_manager(db: AsyncSession) -> ContainmentManager:
    ipt = IptablesManager()
    logger = AuditLogger(db, Path(settings.audit_log_file))
    return ContainmentManager(db, ipt, logger)


@router.get("", response_model=list[ContainmentResponse])
async def list_containments(
    status: str | None = None,
    containment_type: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(ContainmentRecordORM).order_by(ContainmentRecordORM.created_at.desc())
    if status:
        query = query.where(ContainmentRecordORM.status == status)
    if containment_type:
        query = query.where(ContainmentRecordORM.containment_type == containment_type)
    result = await db.execute(query)
    return [ContainmentResponse.model_validate(r) for r in result.scalars().all()]


@router.get("/{containment_id}", response_model=ContainmentDetailResponse)
async def get_containment(containment_id: str, db: AsyncSession = Depends(get_db)):
    manager = _get_manager(db)
    detail = await manager.get_detail(containment_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Containment not found")
    return ContainmentDetailResponse(
        containment=ContainmentResponse.model_validate(detail["containment"]),
        firewall_rules=[FirewallRuleResponse.model_validate(r) for r in detail["firewall_rules"]],
        sinkhole_entries=[SinkholeEntryResponse.model_validate(e) for e in detail["sinkhole_entries"]],
    )


@router.post("/{containment_id}/release", response_model=ContainmentResponse)
async def release_containment(
    containment_id: str,
    request: ReleaseRequest,
    db: AsyncSession = Depends(get_db),
):
    manager = _get_manager(db)
    try:
        record = await manager.release(containment_id, reason=request.reason)
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))
    return ContainmentResponse.model_validate(record)


@router.post("/flush", status_code=200)
async def flush_all(db: AsyncSession = Depends(get_db)):
    manager = _get_manager(db)
    count = await manager.flush_all()
    return {"flushed": count, "status": "all containments released"}
```

- [ ] **Step 2: Update main.py — add containment router and expiration task**

Add import to `backend/app/main.py`:

```python
from app.routers import containment
```

Add router registration:

```python
app.include_router(containment.router, prefix="/api")
```

Add containment expiration background task. In the lifespan, add:

```python
async def _check_containment_expirations():
    from app.services.containment_manager import ContainmentManager
    from app.services.iptables_manager import IptablesManager
    while True:
        try:
            async with async_session_factory() as db:
                ipt = IptablesManager()
                logger = AuditLogger(db, Path(settings.audit_log_file))
                cm = ContainmentManager(db, ipt, logger)
                await cm.check_expirations()
        except Exception:
            pass
        await asyncio.sleep(30)
```

And in the lifespan context manager, add:

```python
containment_task = asyncio.create_task(_check_containment_expirations())
```

And cancel it on shutdown:

```python
containment_task.cancel()
```

- [ ] **Step 3: Commit**

```bash
git add backend/app/routers/containment.py backend/app/main.py
git commit -m "feat(backend): add containment API router and expiration background task"
```

---

### Task 7: API Integration Tests

**Files:**
- Create: `backend/tests/test_containment_api.py`

- [ ] **Step 1: Create integration tests**

Create `backend/tests/test_containment_api.py`:

```python
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.services.containment_manager import ContainmentManager
from app.services.iptables_manager import IptablesManager


@pytest_asyncio.fixture
async def db_session(tmp_path):
    db_path = tmp_path / "test.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    # Import all models to register with Base
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def mock_iptables():
    ipt = AsyncMock(spec=IptablesManager)
    ipt.add_rule = AsyncMock()
    ipt.remove_rule = AsyncMock()
    ipt.flush_chain = AsyncMock()
    ipt.ensure_chain_exists = AsyncMock()
    return ipt


@pytest.fixture
def app(db_session, mock_iptables, tmp_path):
    from app.main import app as real_app

    async def override_get_db():
        yield db_session

    real_app.dependency_overrides[get_db] = override_get_db

    # Patch IptablesManager in the containment router
    with patch("app.routers.containment.IptablesManager", return_value=mock_iptables):
        yield real_app

    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def seeded_containment(db_session, mock_iptables, tmp_path):
    """Create a containment record directly for testing."""
    from app.services.audit_logger import AuditLogger
    audit_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(db_session, audit_file)
    manager = ContainmentManager(db_session, mock_iptables, logger)
    record = await manager.isolate_segment("seg-001", "172.20.1.0/24", ttl=3600, created_by="test")
    return record


@pytest.mark.asyncio
async def test_list_containments_empty(client):
    response = await client.get("/api/containment")
    assert response.status_code == 200
    assert response.json() == []


@pytest.mark.asyncio
async def test_list_active_containments(client, seeded_containment):
    response = await client.get("/api/containment?status=active")
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    assert data[0]["containment_type"] == "segment_isolation"
    assert data[0]["status"] == "active"


@pytest.mark.asyncio
async def test_get_containment_detail(client, seeded_containment):
    cid = seeded_containment.id
    response = await client.get(f"/api/containment/{cid}")
    assert response.status_code == 200
    data = response.json()
    assert data["containment"]["id"] == cid
    assert len(data["firewall_rules"]) == 2


@pytest.mark.asyncio
async def test_get_nonexistent_containment(client):
    response = await client.get("/api/containment/nonexistent")
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_release_containment(client, seeded_containment, mock_iptables):
    cid = seeded_containment.id
    response = await client.post(f"/api/containment/{cid}/release", json={"reason": "test release"})
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "released"
    assert data["release_reason"] == "test release"
    mock_iptables.remove_rule.assert_called()


@pytest.mark.asyncio
async def test_flush_all(client, seeded_containment, mock_iptables):
    response = await client.post("/api/containment/flush")
    assert response.status_code == 200
    data = response.json()
    assert data["flushed"] == 1
    mock_iptables.flush_chain.assert_called_once()
```

- [ ] **Step 2: Run full backend test suite**

Run: `cd backend && poetry run pytest tests/ -v`
Expected: All tests PASS

- [ ] **Step 3: Commit**

```bash
git add backend/tests/test_containment_api.py
git commit -m "feat(backend): add containment API integration tests"
```

---

### Task 8: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add containment section to CLAUDE.md**

Add to the backend's Response Engine section in CLAUDE.md:

```markdown
- **Containment System**:
  - `app/services/iptables_manager.py` — CDF-CONTAINMENT iptables chain management
  - `app/services/containment_manager.py` — orchestrates isolation, firewall rules, DNS sinkhole with TTL
  - `app/services/dns_sinkhole.py` — standalone async UDP DNS responder
  - `app/services/actions/firewall_rule.py` — managed firewall rule action
  - `app/services/actions/dns_sinkhole_action.py` — DNS sinkhole action
  - `app/routers/containment.py` — containment lifecycle API (list, release, flush)
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with containment system documentation"
```
