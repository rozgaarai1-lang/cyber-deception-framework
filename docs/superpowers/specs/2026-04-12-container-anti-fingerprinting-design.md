# Container Anti-Fingerprinting — Design Spec

**Sub-project**: Container Anti-Fingerprinting (1 of 4 in APT Hardening)
**Date**: 2026-04-12
**Status**: Approved

## Overview

Runtime Docker hardening that makes honeypot containers indistinguishable from production servers to professional APT actors. Works by injecting mount overrides, MAC spoofing, entrypoint wrappers, and synthetic filesystem artifacts at deploy time — no custom container image builds required. Integrates with the existing fingerprint profile system and works across all 8 honeypot service types.

Platform support: full hardening on Linux hosts, graceful degradation on Windows/WSL2 (proc mount vectors skipped with warning log).

## Hardening Vectors

### 1. Docker MAC Address Spoofing
Replace the telltale `02:42:*` Docker MAC prefix with realistic vendor OUIs.

- OUI database: Dell (`D0:94:66`), HP (`3C:D9:2B`), Intel (`A4:BF:01`), Lenovo (`70:5A:0F`), Cisco (`00:1A:A1`)
- OUI selected based on `vendor_oui` field in hardening profile
- Random last 3 octets generated per deployment for uniqueness
- Applied via `mac_address` parameter on `docker.containers.run()`

### 2. /proc and cgroup Masking
Mount read-only fake files over Docker-telltale proc entries.

| Container Path | Fake Content |
|---|---|
| `/proc/1/cgroup` | systemd slice entries (no docker/containerd references) |
| `/proc/self/cgroup` | Same systemd entries |
| `/proc/1/environ` | Realistic environment (PATH, HOME, LANG — no Docker env vars) |
| `/proc/version` | Kernel version matching profile (e.g., `Linux version 5.15.0-91-generic`) |
| `/proc/uptime` | Synthetic uptime (days-to-weeks based on profile `uptime_days`) |

Platform note: These bind mounts require Linux Docker. On Windows/WSL2, this vector is skipped and a warning is logged.

### 3. Filesystem Realism
Mount read-only overlay files for identity-critical paths.

**OS Identity:**
- `/etc/os-release` — matches target OS (Ubuntu, CentOS, Debian, Windows Server)
- `/etc/lsb-release` — for Debian/Ubuntu profiles
- `/etc/hostname` — generated from profile hostname pattern (e.g., `prod-web-{nn}`)
- `/etc/hosts` — includes hostname, localhost, 2-3 fake internal hosts
- `/etc/machine-id` — stable UUID per deployment
- `/var/lib/dbus/machine-id` — same UUID

**Users and Accounts:**
- `/etc/passwd` — 5-15 realistic users: root, system service accounts (sshd, www-data, mysql), named human users (admin, jsmith, devops)
- `/etc/shadow` — locked password hashes for all users
- `/etc/group` — matching groups (sudo, docker, wheel, dev)
- `/home/` — directories for human users with `.bashrc`, `.profile`, `.ssh/authorized_keys` (empty)

**Activity History:**
- `/root/.bash_history` — 50-200 lines of realistic sysadmin commands (apt update, systemctl, journalctl, vim config edits, cron checks). Commands reference the profile's OS package manager and init system.
- `/home/{user}/.bash_history` — 20-50 lines per user, role-appropriate (dev users: git, make, docker; admin: ssh, iptables, mount)
- `/var/log/syslog` (or `/var/log/messages` for CentOS) — 200-500 backdated entries spanning profile uptime period. Mix of kernel, cron, sshd, systemd messages.
- `/var/log/auth.log` — backdated successful SSH logins from fake internal IPs, sudo commands
- `/var/log/kern.log` — boot messages, device initialization
- `/var/spool/cron/crontabs/root` — 2-3 realistic cron jobs (logrotate, backup script, monitoring heartbeat)

**Network Configuration:**
- `/etc/resolv.conf` — 2 realistic internal DNS servers (e.g., `nameserver 10.0.0.2`, `nameserver 10.0.0.3`)
- `/etc/nsswitch.conf` — standard `files dns` configuration

### 4. Process Environment
Init wrapper script starts lightweight stub processes before the honeypot process, making `ps aux` show a believable process tree.

Stub processes (sleep loops with realistic names):
- `crond` / `cron` — depending on OS template
- `rsyslogd`
- `sshd` (if not the honeypot service itself)
- `dbus-daemon`

The init wrapper:
1. Starts stub processes in background
2. Sets realistic environment variables (LANG, LC_ALL, TERM)
3. Execs the original honeypot entrypoint

### 5. Timing Artifacts
- `/proc/uptime` — shows `{uptime_days * 86400 + random_offset} {idle_time}`, updated on deploy
- All synthetic log entries backdated consistently from `deploy_time - uptime_days` to `deploy_time`
- Log entry spacing: randomized intervals (30s-15min) to avoid uniform distribution tells
- Timestamps use the profile's timezone setting

### 6. Capability Restriction
Drop all Linux capabilities except those required by the specific honeypot service type. Reduces attack surface and makes the container behave more like a real server process.

Default caps: `NET_BIND_SERVICE` (for ports < 1024). Additional per service type:
- SSH (cowrie): none additional
- SMB (dionaea): none additional  
- HTTP/HTTPS (snare): none additional
- ICS (conpot): `NET_RAW` (Modbus needs raw sockets)

## Data Models

### HardeningProfileORM

| Field | Type | Description |
|-------|------|-------------|
| id | UUID (PK) | |
| name | String | Display name (e.g., "Ubuntu 22.04 Web Server") |
| os_template | String | Template key: ubuntu_22_04, centos_7, debian_12, windows_server_2019 |
| hostname_pattern | String | Pattern with `{nn}` placeholder (e.g., "prod-web-{nn}") |
| vendor_oui | String | MAC OUI key: dell, hp, intel, lenovo, cisco |
| user_count | Integer | Number of fake human users to generate (5-15) |
| uptime_days | Integer | Simulated uptime in days (7-90) |
| timezone | String | Timezone for log timestamps (e.g., "America/New_York") |
| extra_config | JSON String | Override any template defaults |
| created_at | DateTime | |

### HardeningProfileResponse (Pydantic)
All fields from ORM, `from_attributes=True`, JSON validator for `extra_config`.

### HardeningProfileCreate (Pydantic)
name, os_template (validated against known templates), hostname_pattern, vendor_oui (validated against OUI_MAP), user_count (5-15), uptime_days (7-90), timezone, extra_config (optional dict).

### DockerHardeningConfig (Pydantic, NOT ORM)
Transient config object returned by HardeningService.prepare():

| Field | Type | Description |
|-------|------|-------------|
| mac_address | String | Full MAC address (e.g., "D0:94:66:A3:1F:82") |
| volumes | dict[str, str] | Host path -> container path:ro mappings |
| entrypoint | list[str] | Init wrapper command |
| cap_add | list[str] | Capabilities to add |
| cap_drop | list[str] | Capabilities to drop |
| environment | dict[str, str] | Additional env vars |

## OS Templates

JSON files in `app/services/os_templates/` defining OS-specific defaults:

```json
{
  "os_name": "Ubuntu 22.04.3 LTS",
  "os_id": "ubuntu",
  "os_version": "22.04",
  "kernel_version": "5.15.0-91-generic",
  "pkg_manager": "apt",
  "init_system": "systemd",
  "default_shell": "/bin/bash",
  "system_users": ["root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats", "nobody", "sshd"],
  "cron_jobs": [
    "0 * * * * /usr/sbin/logrotate /etc/logrotate.conf",
    "30 2 * * * /usr/local/bin/backup.sh >> /var/log/backup.log 2>&1",
    "*/5 * * * * /usr/local/bin/healthcheck.sh > /dev/null 2>&1"
  ],
  "log_format": "syslog",
  "syslog_services": ["kernel", "cron", "sshd", "systemd", "systemd-logind", "dbus-daemon", "snapd"],
  "human_user_names": ["admin", "jsmith", "agarcia", "mchen", "devops", "deploy", "monitoring", "backup_svc", "webadmin", "dbadmin", "netops", "sre-bot", "ci-runner", "audit", "helpdesk"],
  "bash_history_commands": {
    "admin": ["sudo apt update", "sudo apt upgrade -y", "systemctl status nginx", "journalctl -u nginx --since '1 hour ago'", "df -h", "free -m", "top -bn1 | head -20", "vim /etc/nginx/sites-available/default", "sudo systemctl reload nginx", "cat /var/log/auth.log | tail -50"],
    "dev": ["git pull origin main", "make build", "docker compose up -d", "curl -s localhost:8080/health", "vim src/config.py", "pytest -v", "ssh prod-db-01 'pg_dump mydb > /tmp/snapshot.sql'"]
  }
}
```

## HardeningService

`HardeningService(db_session)` in `app/services/hardening_service.py`:

### prepare(honeypot_id, hardening_profile_id, fingerprint_config=None) -> DockerHardeningConfig

1. Load HardeningProfileORM from DB
2. Load OS template JSON from `os_templates/{profile.os_template}.json`
3. Generate MAC address: `OUI_MAP[profile.vendor_oui]` + 3 random octets
4. Call `ArtifactGenerator.generate(honeypot_id, profile, template)` to create all fake files under `data/hardening/{honeypot_id}/`
5. Build volumes dict mapping each generated file to its container target path (all `:ro`)
6. Generate init wrapper script at `data/hardening/{honeypot_id}/cdf-init.sh`
7. Build cap_drop/cap_add based on service type
8. Detect platform: if Windows, exclude proc mount volumes and log warning
9. Return DockerHardeningConfig

### cleanup(honeypot_id)
Delete `data/hardening/{honeypot_id}/` directory. Called when honeypot is stopped.

## ArtifactGenerator

`ArtifactGenerator` in `app/services/artifact_generator.py`:

### generate(honeypot_id, profile, template) -> Path
Creates `data/hardening/{honeypot_id}/` and populates:

- `etc/passwd` — system_users from template + generated human users (profile.user_count)
- `etc/shadow` — locked hashes (`!` prefix) for all users
- `etc/group` — standard groups, human users added to sudo/wheel
- `etc/hostname` — profile.hostname_pattern with `{nn}` replaced by random 2-digit number
- `etc/hosts` — 127.0.0.1/::1 localhost, hostname, 2-3 fake internal hosts
- `etc/os-release` — from template os_name, os_id, os_version
- `etc/machine-id` — UUID hex (no dashes)
- `etc/resolv.conf` — 2 nameservers from 10.0.0.0/8 range
- `proc/1/cgroup` — systemd slice entries
- `proc/version` — `Linux version {kernel_version} (gcc version 12.3.0) #1 SMP PREEMPT_DYNAMIC`
- `proc/uptime` — `{uptime_seconds} {idle_seconds}`
- `proc/1/environ` — null-separated KEY=VALUE pairs (PATH, HOME, LANG, TERM)
- `var/log/syslog` — 200-500 synthetic entries
- `var/log/auth.log` — 50-100 synthetic SSH/sudo entries
- `root/.bash_history` — admin commands from template
- `home/{user}/.bash_history` — per-user commands from template
- `var/spool/cron/crontabs/root` — cron jobs from template
- `cdf-init.sh` — init wrapper script

Returns the base path.

### Init Wrapper Script (cdf-init.sh)
```bash
#!/bin/sh
# Start stub background processes
(while true; do sleep 3600; done) &
echo $! > /var/run/crond.pid

(while true; do sleep 3600; done) &
echo $! > /var/run/rsyslogd.pid

# Set realistic environment
export LANG=en_US.UTF-8
export LC_ALL=en_US.UTF-8
export TERM=xterm-256color

# Execute original honeypot entrypoint
exec "$@"
```

## API Endpoints

### Hardening Profiles Router (`/api/hardening-profiles`)

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | /hardening-profiles | viewer | List all profiles |
| GET | /hardening-profiles/{id} | viewer | Get profile |
| POST | /hardening-profiles | commander | Create profile |
| PUT | /hardening-profiles/{id} | commander | Update profile |
| DELETE | /hardening-profiles/{id} | commander | Delete profile |
| GET | /hardening-profiles/templates | viewer | List available OS templates |

## Honeypot Manager Integration

Modify `honeypot_manager.py` deploy method:

1. Accept optional `hardening_profile_id` parameter
2. If provided, call `HardeningService.prepare()` to get DockerHardeningConfig
3. Merge into docker.containers.run() call:
   - `mac_address=config.mac_address`
   - `volumes=` merge config.volumes with existing volumes
   - `entrypoint=config.entrypoint` (wraps original)
   - `cap_add=config.cap_add`, `cap_drop=config.cap_drop`
   - `environment=` merge config.environment with existing env

Modify stop method:
1. After stopping container, call `HardeningService.cleanup(honeypot_id)`

Modify `HoneypotCreate` schema:
- Add `hardening_profile_id: str | None = None`

Modify `HoneypotORM`:
- Add `hardening_profile_id` column (String, nullable)

## Platform Detection

```python
import platform

def is_linux_host() -> bool:
    return platform.system() == "Linux"
```

When `is_linux_host()` is False:
- Skip proc mount volumes (vectors 2 and parts of 5)
- Log warning: "Proc-level hardening unavailable on non-Linux host. Container may be fingerprinted via /proc inspection."
- All other vectors (MAC, filesystem, process stubs, capability restriction) still apply

## File Structure

```
backend/app/
  models/hardening.py                  — HardeningProfileORM + schemas + DockerHardeningConfig
  services/hardening_service.py        — HardeningService (prepare + cleanup)
  services/artifact_generator.py       — ArtifactGenerator (all fake file generation)
  services/os_templates/
    ubuntu_22_04.json
    centos_7.json
    debian_12.json
    windows_server_2019.json
  routers/hardening.py                 — CRUD API
  services/honeypot_manager.py         — (modify) apply hardening at deploy, cleanup on stop
  models/honeypot.py                   — (modify) add hardening_profile_id to HoneypotORM + HoneypotCreate
backend/tests/
  test_hardening_models.py
  test_artifact_generator.py
  test_hardening_service.py
  test_hardening_api.py
  test_honeypot_manager_hardening.py
```

## Testing Strategy

- Unit tests for ArtifactGenerator: verify all files created with correct content, user counts match, log timestamps are backdated correctly
- Unit tests for HardeningService: verify DockerHardeningConfig has correct MAC format, volumes mapped, platform detection works
- Integration tests for API: CRUD operations, template listing, validation errors
- Integration test for honeypot_manager: deploy with hardening, verify docker.containers.run() receives hardened config, cleanup on stop
- Verify proc mounts are skipped on non-Linux with warning logged
