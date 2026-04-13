# VM-Based Honeypot System — Design Spec

**Date:** 2026-04-13
**Status:** Approved
**Scope:** Hybrid container+VM honeypot deployment with stealth agent and libvirt integration

---

## 1. Problem Statement

Container-based honeypots pass automated detection tools (32/32 fingerprint checks) but fail against professional attackers who inspect process tables, kernel versions, /proc behavior, network state, and filesystem timestamps. The fundamental issue is that containers share the host kernel and have inherent tells that cannot be masked without privileged mode.

VM-based honeypots run real kernels, real process tables, and real filesystems — eliminating every container detection vector.

## 2. Architecture Overview

The system adds a VM honeypot layer alongside the existing container layer. The choice is per-honeypot at deploy time via `deployment_mode: "container" | "vm"`.

**Container path** (existing): Docker SDK -> hardened container with artifact mounts. Fast (2s boot), lightweight (~50MB), fools automated tools and junior analysts.

**VM path** (new): libvirt -> cloned QCOW2 image -> cloud-init customization -> stealth agent. Slower (30-60s boot), heavier (512MB-2GB RAM), fools professional pentesters and red teams.

Both paths feed into the same enrichment pipeline:

```
                    +-------------------+
                    |  HoneypotManager  |
                    |  deploy_mode      |
                    +----+--------+-----+
                         |        |
                    container    vm
                         |        |
                    +----v--+  +--v-----------+
                    |Docker |  | libvirt/QEMU |
                    |SDK    |  | + cloud-init |
                    +----+--+  +--+-----------+
                         |        |
                    +----v--+  +--v-----------+
                    |Log    |  | Stealth Agent|
                    |Parser |  | via virtio   |
                    +----+--+  +--+-----------+
                         |        |
                    +----v--------v----+
                    |  EventORM        |
                    |  Enrichment      |
                    |  Pipeline        |
                    +------------------+
```

## 3. VM Image Management

### 3.1 Golden Images

4 pre-built QCOW2 images stored in `data/vm-images/`:

| Image | OS | Size | Real Services |
|-------|----|------|---------------|
| `ubuntu-22.04-honeypot.qcow2` | Ubuntu 22.04 LTS | ~4GB | sshd, cron, rsyslog, systemd, nginx stub |
| `centos-7-honeypot.qcow2` | CentOS 7 | ~3GB | sshd, crond, rsyslog, systemd, httpd stub |
| `debian-12-honeypot.qcow2` | Debian 12 | ~3.5GB | sshd, cron, rsyslog, systemd |
| `win2019-honeypot.qcow2` | Windows Server 2019 | ~8GB | RDP, WinRM, IIS stub |

Each golden image contains:
- Real package installation history with timestamps staggered over months
- 5-10 human user accounts with SSH keys, bash histories, home directories
- 30 days of realistic synthetic logs in /var/log
- CDF stealth agent pre-installed as `systemd-journald-audit`
- Cloud-init enabled for per-deploy customization

Golden images are built offline (manual install or Packer). This design covers everything from "image exists on disk" onward. Image building is documented but not automated in this iteration.

### 3.2 Clone-on-Deploy

When a VM honeypot is deployed:
1. Copy-on-write clone: `qemu-img create -f qcow2 -b <base>.qcow2 -F qcow2 hp-{id}.qcow2`
2. Generate cloud-init ISO with hostname, MAC, IP, users from hardening profile
3. Boot VM with cloned disk + cloud-init ISO attached

Clone is instant and uses ~0 additional disk until the attacker writes to the filesystem.

### 3.3 Image Registry

```python
class VMImageORM(Base):
    __tablename__ = "vm_images"
    id = Column(String, primary_key=True)
    os_template = Column(String, nullable=False)       # "ubuntu_22_04"
    image_path = Column(String, nullable=False)         # relative path to qcow2
    size_bytes = Column(Integer, nullable=False)
    checksum_sha256 = Column(String, nullable=False)
    status = Column(String, default="ready")            # ready | building | corrupt
    vcpus = Column(Integer, default=1)
    memory_mb = Column(Integer, default=1024)
    created_at = Column(DateTime)
```

## 4. Stealth Agent

A compiled Python daemon running inside each VM that collects attacker activity and sends it to the backend over a hidden channel.

### 4.1 Identity

- Service: `systemd-journald-audit.service`
- Binary: `/usr/lib/systemd/systemd-journald-audit` (PyInstaller-compiled, no .py files)
- Config: `/etc/systemd/journald-audit.conf`
- Process name set via `prctl(PR_SET_NAME)` to `systemd-journald-audit`

### 4.2 Monitors

| Source | Method | Events Generated |
|--------|--------|-----------------|
| SSH sessions | inotify on `/var/log/auth.log` | login_attempt, login_success, login_failure |
| Commands typed | Watch `/proc/<pid>/cmdline` for new bash children | command_executed |
| File downloads | inotify on `/tmp`, `/home/*/`, `/var/tmp` | file_download |
| Process creation | Scan `/proc` every 2s for new PIDs | process_created |
| Network connections | Parse `/proc/net/tcp` + `/proc/net/tcp6` | connection_opened |
| Privilege escalation | Watch for uid=0 processes from non-root parents | privilege_escalation |
| File modifications | inotify on `/etc/passwd`, `/etc/shadow`, crontabs | file_modified |

### 4.3 Communication Channel

**Primary: virtio-serial** (invisible to network tools)
- Host side: libvirt exposes Unix socket at `/var/run/cdf/vm-{id}.sock`
- Guest side: Agent writes JSON events to `/dev/virtio-ports/cdf-agent`
- No network traffic, no listening ports, invisible to `ss`/`netstat`

**Fallback: TCP on dedicated VLAN** (for dev/testing without virtio)
- Agent connects to backend on a randomized high port
- Used when virtio-serial is unavailable

### 4.4 Event Format

Same structure as container log parsers for pipeline compatibility:
```json
{
    "event_type": "login_attempt",
    "source": "10.0.5.23",
    "severity": "medium",
    "timestamp": "2026-04-13T15:30:00Z",
    "payload": {
        "honeypot_id": "hp-vm-001",
        "username": "admin",
        "password": "P@ssw0rd",
        "session_id": "sess-abc123",
        "success": false
    }
}
```

## 5. VM Lifecycle Manager

### 5.1 Deploy Flow

```
1. VMManager.deploy(segment_id, service_type, hardening_profile_id)
2. Look up VMImageORM for matching os_template
3. Clone base image -> data/vm-instances/hp-{id}.qcow2 (copy-on-write)
4. Generate cloud-init ISO:
   - hostname from hardening_profile.hostname_pattern
   - MAC from hardening_profile.vendor_oui
   - human users from os_template + profile.user_count
   - timezone from profile
   - agent config (honeypot_id, auth token)
5. Define libvirt domain XML:
   - vCPUs: from VMImageORM.vcpus (default 1)
   - RAM: from VMImageORM.memory_mb (default 1024)
   - Disk: cloned qcow2 + cloud-init ISO
   - Network: bridge to cdf-seg-{segment_id}
   - virtio-serial channel for agent
   - MAC address from hardening profile OUI
6. virsh create -> VM boots
7. Wait for agent heartbeat on virtio-serial (timeout 120s)
8. Store HoneypotORM with deployment_mode="vm"
```

### 5.2 Stop Flow

```
1. VMManager.stop(honeypot_id)
2. virsh shutdown (graceful, 30s timeout)
3. virsh destroy if still running after timeout
4. Keep disk image for forensic analysis
```

### 5.3 Remove Flow

```
1. VMManager.remove(honeypot_id)
2. virsh undefine --remove-all-storage
3. Delete cloned qcow2 + cloud-init ISO
```

### 5.4 Agent Listener

Background task reads from each VM's virtio-serial socket:

```python
async def _listen_vm_agents():
    while True:
        for sock_path in Path("/var/run/cdf/").glob("vm-*.sock"):
            honeypot_id = sock_path.stem.replace("vm-", "")
            events = await read_virtio_events(sock_path)
            for event in events:
                orm = EventORM(...)
                db.add(orm)
                enriched = await pipeline.enrich(event)
                match = await correlation.evaluate(enriched)
                alert = await alert_mgr.process(enriched, match)
        await asyncio.sleep(1)
```

### 5.5 Platform Detection

```python
def get_deployment_backend() -> str:
    if shutil.which("virsh") and os.path.exists("/dev/kvm"):
        return "libvirt"     # Full VM support
    elif shutil.which("docker"):
        return "container"   # Fallback
    else:
        raise RuntimeError("No deployment backend available")
```

When `deployment_mode="vm"` is requested but only containers are available: raise `ValueError("VM deployment requires Linux host with KVM. Use deployment_mode='container' on this host.")`.

## 6. Data Model Changes

### 6.1 HoneypotORM (2 new columns)

```python
deployment_mode = Column(String, nullable=False, default="container")  # "container" | "vm"
vm_domain_name = Column(String, nullable=True)  # libvirt domain name, null for containers
```

### 6.2 HoneypotCreate Schema Update

```python
class HoneypotCreate(PydanticBase):
    segment_id: str
    service_type: str
    deployment_mode: str = "container"          # NEW
    fingerprint_profile_id: str | None = None
    credential_bait_ids: list[str] | None = None
    hardening_profile_id: str | None = None
```

### 6.3 Config Additions

```python
# VM settings
vm_image_dir: str = "data/vm-images"
vm_instance_dir: str = "data/vm-instances"
vm_default_vcpus: int = 1
vm_default_memory_mb: int = 1024
vm_agent_heartbeat_timeout: int = 120
vm_graceful_shutdown_timeout: int = 30
vm_agent_socket_dir: str = "/var/run/cdf"
```

### 6.4 Unchanged

EventORM, enrichment pipeline, correlation engine, alert manager, SIEM dispatch, authentication, frontend. VM events enter through the same EventORM as container events.

## 7. File Structure

```
backend/
  app/
    models/
      honeypot.py              # MODIFY: add deployment_mode, vm_domain_name
      vm_image.py              # NEW: VMImageORM, schemas
    services/
      vm_manager.py            # NEW: deploy, stop, remove, status via libvirt
      vm_image_registry.py     # NEW: image registration, clone, cloud-init ISO
      vm_agent_listener.py     # NEW: reads virtio-serial sockets, feeds pipeline
      cloud_init.py            # NEW: generates user-data + meta-data YAML
      honeypot_manager.py      # MODIFY: route deploy by deployment_mode
    routers/
      honeypots.py             # MODIFY: accept deployment_mode in create
      vm_images.py             # NEW: image CRUD + status API
    core/
      config.py                # MODIFY: add VM settings
  agent/                        # NEW: standalone stealth agent
    monitors/
      auth_monitor.py          # inotify on auth.log
      process_monitor.py       # /proc scanner
      file_monitor.py          # inotify on sensitive paths
      network_monitor.py       # /proc/net/tcp parser
      command_monitor.py       # bash child process tracker
    transport/
      virtio_transport.py      # /dev/virtio-ports/cdf-agent
      tcp_fallback.py          # TCP fallback for dev
    stealth.py                 # PR_SET_NAME, process hiding
    agent.py                   # main loop
    build.py                   # PyInstaller build script
  cloud-init/                   # NEW: cloud-init Jinja2 templates
    user-data.yaml.j2
    meta-data.yaml.j2
  tests/
    test_vm_manager.py
    test_vm_image_registry.py
    test_cloud_init.py
    test_vm_agent_listener.py
    integration/
      test_vm_honeypot.py      # end-to-end VM deploy test
```

## 8. Testing Strategy

- **Unit tests:** VMManager, VMImageRegistry, CloudInit, AgentListener — all with mocked libvirt bindings (no real VMs needed)
- **Agent tests:** Each monitor tested independently against fixture files
- **Integration tests:** On Linux CI with KVM — deploy real VM, verify agent heartbeat, inject SSH login, verify event reaches pipeline
- **Dev environment:** Windows/Mac falls back to container path. VM code is testable via mocked libvirt.

## 9. What This Defeats

After VM honeypots are deployed, a professional attacker would see:
- Real kernel matching /etc/os-release (not WSL2 or Docker host kernel)
- Real process table with 50+ unique processes (systemd, sshd, cron, etc.)
- Real /proc/uptime incrementing naturally
- Real /proc/meminfo, /proc/stat with actual values
- Real strace results (sshd doing accept(), select() — not nanosleep())
- Real filesystem timestamps staggered over months
- Real package manager history (apt-get install dates spread over time)
- No /.dockerenv, no overlay mounts, no container cgroups
- No sleep-stub processes, no shell-script systemctl
- Network connections matching logged activity

The only remaining detection vector is the stealth agent itself — findable by an attacker who specifically looks for unknown systemd services and inspects their binaries. By then, the honeypot has already captured their tools, techniques, and procedures.
