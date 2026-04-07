# Automated Containment Actions — Design Spec

## Overview

Real implementations of containment actions for the Cyber Deception Framework response engine. Replaces stubs with working segment isolation, firewall rule management, and DNS sinkholing. All actions use iptables via a managed `CDF-CONTAINMENT` chain, include TTL-based auto-release, and maintain full audit trail. Sub-project 2 of 4.

## Architecture

```
Playbook Engine → Action Execute
                      ↓
            ContainmentManager
            /        |        \
    IptablesManager  DB Records  DNSSinkhole
       (shell out     (tracking    (standalone
        to iptables)   + TTL)      UDP server)
```

All containment actions flow through `ContainmentManager`, which coordinates `IptablesManager` for packet-level rules, persists records for tracking/rollback, and configures the DNS sinkhole for domain-level redirection.

## Directory Structure

```
backend/
├── app/
│   ├── models/
│   │   └── containment.py          # ContainmentRecordORM, FirewallRuleORM, SinkholeEntryORM + schemas
│   ├── routers/
│   │   └── containment.py          # List active, release, flush endpoints
│   ├── services/
│   │   ├── iptables_manager.py     # CDF-CONTAINMENT chain via asyncio.subprocess
│   │   ├── containment_manager.py  # Orchestrates isolation, firewall, sinkhole with TTL
│   │   ├── dns_sinkhole.py         # Standalone async UDP DNS responder
│   │   └── actions/
│   │       ├── isolate_segment.py  # Replace stub with real iptables isolation
│   │       ├── firewall_rule.py    # New action: managed firewall rules
│   │       └── dns_sinkhole.py     # New action: configure sinkhole for segment
│   └── core/
│       └── config.py               # Add containment settings
└── tests/
    ├── test_iptables_manager.py
    ├── test_containment_manager.py
    ├── test_dns_sinkhole.py
    └── test_containment_api.py
```

## Data Models

### ContainmentRecordORM

Tracks every active containment action with TTL.

```python
class ContainmentRecordORM(Base):
    __tablename__ = "containment_records"

    id = Column(String, primary_key=True)        # UUID
    containment_type = Column(String)             # "segment_isolation", "firewall_rule", "dns_sinkhole"
    target = Column(String)                       # segment_id or IP/subnet
    status = Column(String, default="active")     # "active", "released", "expired"
    created_by = Column(String)                   # playbook_id or "manual"
    ttl_seconds = Column(Integer)
    expires_at = Column(DateTime)
    released_at = Column(DateTime, nullable=True)
    release_reason = Column(String, nullable=True) # "manual", "expired", "rollback"
    details = Column(String, default="{}")         # JSON — full context for rollback
    created_at = Column(DateTime)
```

### FirewallRuleORM

Individual iptables rules tracked in the CDF-CONTAINMENT chain.

```python
class FirewallRuleORM(Base):
    __tablename__ = "firewall_rules"

    id = Column(String, primary_key=True)        # UUID
    containment_id = Column(String)               # FK to containment_records
    chain = Column(String, default="CDF-CONTAINMENT")
    rule_spec = Column(String)                    # e.g., "-s 172.20.1.0/24 -j DROP"
    direction = Column(String)                    # "inbound", "outbound", "both"
    active = Column(Boolean, default=True)
    created_at = Column(DateTime)
```

### SinkholeEntryORM

Domains being sinkholed per segment.

```python
class SinkholeEntryORM(Base):
    __tablename__ = "sinkhole_entries"

    id = Column(String, primary_key=True)        # UUID
    containment_id = Column(String)               # FK to containment_records
    segment_id = Column(String)
    domain_pattern = Column(String)               # "*" for all, "*.evil.com" for wildcard
    sinkhole_ip = Column(String)
    active = Column(Boolean, default=True)
    created_at = Column(DateTime)
```

### Pydantic Schemas

```python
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

class ContainmentDetailResponse(PydanticBase):
    containment: ContainmentResponse
    firewall_rules: list[FirewallRuleResponse]
    sinkhole_entries: list[SinkholeEntryResponse]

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

class ReleaseRequest(PydanticBase):
    reason: str = "manual"
```

## IptablesManager

Manages the `CDF-CONTAINMENT` iptables chain via `asyncio.create_subprocess_exec`.

```python
class IptablesManager:
    CHAIN = "CDF-CONTAINMENT"

    async def ensure_chain_exists(self) -> None:
        """Create CDF-CONTAINMENT chain if not present, insert jump from FORWARD."""
        # iptables -N CDF-CONTAINMENT (ignore error if exists)
        # iptables -C FORWARD -j CDF-CONTAINMENT (check if jump exists)
        # iptables -I FORWARD -j CDF-CONTAINMENT (insert if not)

    async def add_rule(self, rule_spec: str) -> None:
        """iptables -A CDF-CONTAINMENT {rule_spec}"""

    async def remove_rule(self, rule_spec: str) -> None:
        """iptables -D CDF-CONTAINMENT {rule_spec}"""

    async def flush_chain(self) -> None:
        """iptables -F CDF-CONTAINMENT"""

    async def list_rules(self) -> list[str]:
        """iptables -L CDF-CONTAINMENT -n --line-numbers, parse output"""

    async def _run(self, *args: str) -> tuple[int, str, str]:
        """Execute iptables command, return (returncode, stdout, stderr)"""
```

### Segment Isolation Rules

For subnet `172.20.1.0/24`:
- Outbound block: `-s 172.20.1.0/24 -j DROP`
- Inbound block: `-d 172.20.1.0/24 -j DROP`

### DNS Redirect Rule

For subnet `172.20.1.0/24` to sinkhole at `10.0.0.1:5353`:
- `-s 172.20.1.0/24 -p udp --dport 53 -j DNAT --to-destination 10.0.0.1:5353` (in nat table PREROUTING chain)

Note: DNS DNAT rules go in the `nat` table's `PREROUTING` chain, not the filter table. IptablesManager handles this by accepting an optional `table` parameter for nat-table operations.

## ContainmentManager

Orchestrates all containment actions.

```python
class ContainmentManager:
    def __init__(self, db_session, iptables_manager, audit_logger) -> None: ...

    async def isolate_segment(self, segment_id: str, subnet: str, ttl: int, created_by: str) -> ContainmentRecordORM:
        """1. Add DROP rules for segment subnet (inbound + outbound)
        2. Create ContainmentRecord with type='segment_isolation'
        3. Create FirewallRule records for each iptables rule
        4. Log to audit chain"""

    async def add_firewall_rule(self, rule_spec: str, direction: str, target: str, ttl: int, created_by: str) -> ContainmentRecordORM:
        """1. Add iptables rule
        2. Create ContainmentRecord with type='firewall_rule'
        3. Create FirewallRule record
        4. Log to audit chain"""

    async def sinkhole_segment(self, segment_id: str, subnet: str, domains: list[str], sinkhole_ip: str, ttl: int, created_by: str) -> ContainmentRecordORM:
        """1. Add DNAT rule redirecting DNS from segment to sinkhole port
        2. Configure DNSSinkhole with domain patterns
        3. Create ContainmentRecord with type='dns_sinkhole'
        4. Create FirewallRule + SinkholeEntry records
        5. Log to audit chain"""

    async def release(self, containment_id: str, reason: str = "manual") -> ContainmentRecordORM:
        """1. Look up containment record + associated firewall rules + sinkhole entries
        2. Remove each iptables rule via IptablesManager
        3. Remove sinkhole entries from DNSSinkhole
        4. Mark all as inactive/released
        5. Log to audit chain"""

    async def check_expirations(self) -> None:
        """Background task: find active containments past expires_at, call release('expired')."""

    async def flush_all(self) -> int:
        """Emergency: flush CDF-CONTAINMENT chain, release all active records, return count."""

    async def list_active(self) -> list[ContainmentRecordORM]: ...
    async def get_detail(self, containment_id: str) -> dict: ...
```

## DNS Sinkhole

Standalone async UDP DNS responder. Runs as a separate process.

```python
class DNSSinkhole:
    def __init__(self, listen_ip: str, listen_port: int, upstream_dns: str) -> None:
        self.listen_ip = listen_ip
        self.listen_port = listen_port
        self.upstream_dns = upstream_dns
        self.sinkhole_map: dict[str, str] = {}  # domain_pattern → sinkhole_ip

    async def start(self) -> None:
        """Bind UDP socket, start receive loop."""

    async def stop(self) -> None:
        """Close socket."""

    def add_sinkhole(self, domain_pattern: str, sinkhole_ip: str) -> None:
        """Add domain → sinkhole mapping."""

    def remove_sinkhole(self, domain_pattern: str) -> None:
        """Remove a sinkhole mapping."""

    def _matches_domain(self, query_domain: str, pattern: str) -> bool:
        """Match domain against pattern. '*' matches all. '*.evil.com' matches subdomains."""

    async def handle_query(self, data: bytes, addr: tuple) -> bytes:
        """Parse DNS query (stdlib struct for header + question).
        If domain matches a pattern → respond with sinkhole IP (A record).
        Otherwise → forward to upstream_dns, relay response."""
```

DNS parsing: parse the 12-byte header, extract the question name (label format), check against `sinkhole_map`. For sinkholed domains, construct a minimal A-record response. For non-matching queries, forward via UDP to `upstream_dns:53` and relay the response.

### Config Additions

```python
# Containment settings
sinkhole_listen_ip: str = "0.0.0.0"
sinkhole_listen_port: int = 5353
sinkhole_upstream_dns: str = "8.8.8.8"
containment_default_ttl: int = 3600  # 1 hour
```

## Updated Action Implementations

### isolate_segment (replace stub)

```python
@register_action
class IsolateSegmentAction(Action):
    action_type = "isolate_segment"

    async def execute(self, params, context) -> dict:
        manager = context.get("containment_manager")
        if not manager:
            return {"status": "stub", "message": f"Would isolate {params['segment_id']}"}
        record = await manager.isolate_segment(
            segment_id=params["segment_id"],
            subnet=params.get("subnet", ""),  # Looked up from DB if not provided
            ttl=params.get("ttl", settings.containment_default_ttl),
            created_by=context.get("playbook_id", "manual"),
        )
        return {"status": "isolated", "containment_id": record.id}

    async def rollback(self, params, context) -> None:
        manager = context.get("containment_manager")
        containment_id = context.get("last_result", {}).get("containment_id")
        if manager and containment_id:
            await manager.release(containment_id, reason="rollback")
```

### firewall_rule (new)

```python
@register_action
class FirewallRuleAction(Action):
    action_type = "firewall_rule"

    async def execute(self, params, context) -> dict:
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
```

### dns_sinkhole (new)

```python
@register_action
class DNSSinkholeAction(Action):
    action_type = "dns_sinkhole"

    async def execute(self, params, context) -> dict:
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
```

## API Endpoints

### Containment (`/api/containment`)

| Method | Path | Description |
|---|---|---|
| `GET /api/containment` | List containments (query: `?status=active&type=segment_isolation`) |
| `GET /api/containment/{id}` | Get containment detail + associated rules + sinkhole entries |
| `POST /api/containment/{id}/release` | Release a containment (body: `{reason}`) |
| `POST /api/containment/flush` | Emergency: flush all containments, release everything |

No manual creation endpoints — containments are created only through playbook actions, ensuring audit trail coverage.

## Background Task

`check_expirations()` runs every 30 seconds (alongside event poller and approval timeout checker). Finds active containments past `expires_at`, calls `release("expired")`, logs each release to the audit chain.

## Testing

### test_iptables_manager.py (mock subprocess)
- `ensure_chain_exists()` runs correct iptables commands
- `add_rule()` runs `iptables -A CDF-CONTAINMENT {spec}`
- `remove_rule()` runs `iptables -D CDF-CONTAINMENT {spec}`
- `flush_chain()` runs `iptables -F CDF-CONTAINMENT`
- `list_rules()` parses iptables output correctly
- Failed command raises appropriate error

### test_containment_manager.py (mock IptablesManager)
- `isolate_segment()` adds 2 DROP rules, creates records
- `add_firewall_rule()` adds 1 rule, creates records
- `sinkhole_segment()` adds DNAT rule, creates records + sinkhole entries
- `release()` removes rules, updates status
- `check_expirations()` auto-releases expired containments
- `flush_all()` clears chain, releases all records
- All operations create audit log entries

### test_dns_sinkhole.py (unit test)
- Sinkhole responds with configured IP for matched domain
- Wildcard `*` matches all queries
- `*.evil.com` matches subdomains but not other domains
- Non-matching queries forwarded to upstream (mock UDP)
- Add/remove sinkhole entries dynamically

### test_containment_api.py (integration, mock iptables)
- `GET /api/containment` lists active containments
- `GET /api/containment/{id}` shows detail with rules
- `POST /api/containment/{id}/release` releases and removes rules
- `POST /api/containment/flush` releases everything
- Released containments show in audit trail
