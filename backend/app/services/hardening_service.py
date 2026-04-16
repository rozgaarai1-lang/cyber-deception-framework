"""Orchestrates container anti-fingerprinting hardening.

Level 2: Generates artifacts, builds Docker config with MAC spoofing,
volume mounts (read-only identity files, writable logs/tmp), process
capabilities for iptables/sysctl, and init wrapper orchestration.
"""

from __future__ import annotations

import logging
import platform
import random
import shutil
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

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

        # Build volume mounts
        volumes: dict[str, dict[str, str]] = {}

        # --- Read-only identity files (attacker must not alter these) ---
        ro_mounts = {
            "etc/passwd": "/etc/passwd",
            "etc/shadow": "/etc/shadow",
            "etc/group": "/etc/group",
            "etc/hostname": "/etc/hostname",
            "etc/hosts": "/etc/hosts",
            "etc/os-release": "/etc/os-release",
            "etc/machine-id": "/etc/machine-id",
            "etc/resolv.conf": "/etc/resolv.conf",
            "etc/nsswitch.conf": "/etc/nsswitch.conf",
            ".sys-init.sh": "/.sys-init.sh",
        }

        # Sysctl conf
        if (artifact_root / "etc" / "sysctl.conf").exists():
            ro_mounts["etc/sysctl.conf"] = "/etc/sysctl.conf"

        # CentOS uses /var/log/messages instead of syslog
        if template["os_id"] == "centos":
            ro_mounts["var/log/messages"] = "/var/log/messages"
        else:
            ro_mounts["var/log/syslog"] = "/var/log/syslog"

        # --- Writable mounts (attackers expect to write to these) ---
        rw_mounts = {
            "var/log/auth.log": "/var/log/auth.log",
            "var/log/kern.log": "/var/log/kern.log",
            "var/spool/cron/crontabs/root": "/var/spool/cron/crontabs/root",
        }

        # Login records (wtmp, btmp, lastlog) — writable so sshd can update
        for f in ["var/log/wtmp", "var/log/btmp", "var/log/lastlog"]:
            if (artifact_root / f).exists():
                rw_mounts[f] = f"/{f}"

        # --- Level 2: New artifact mounts ---

        # Package database
        if (artifact_root / "var" / "lib" / "dpkg" / "status").exists():
            ro_mounts["var/lib/dpkg/status"] = "/var/lib/dpkg/status"
            ro_mounts["var/lib/dpkg/available"] = "/var/lib/dpkg/available"
        if (artifact_root / "var" / "lib" / "rpm" / "Packages").exists():
            ro_mounts["var/lib/rpm/Packages"] = "/var/lib/rpm/Packages"

        # Fake systemctl/journalctl wrappers
        if (artifact_root / "usr" / "local" / "bin" / "systemctl").exists():
            ro_mounts["usr/local/bin/systemctl"] = "/usr/local/bin/systemctl"
        if (artifact_root / "usr" / "local" / "bin" / "journalctl").exists():
            ro_mounts["usr/local/bin/journalctl"] = "/usr/local/bin/journalctl"

        # Scripts directory (proc updater, leak removal, sysctl apply)
        if (artifact_root / "opt" / "cdf").exists():
            ro_mounts["opt/cdf"] = "/opt/.sysaudit"

        # Proc mounts — Linux only
        proc_mounts = {
            "proc/version": "/proc/version",
            "proc/uptime": "/proc/uptime",
            "proc/1/cgroup": "/proc/1/cgroup",
            "proc/1/environ": "/proc/1/environ",
            "proc/1/cmdline": "/proc/1/cmdline",
            "proc/self/cgroup": "/proc/self/cgroup",
        }

        # Mountinfo for Docker leak masking
        if (artifact_root / "proc" / "1" / "mountinfo").exists():
            proc_mounts["proc/1/mountinfo"] = "/.sys-mountinfo"
            # Also provide cgroup and cmdline as bind-mount sources
            proc_mounts["proc/1/cgroup"] = "/.sys-cgroup"
            proc_mounts["proc/1/cmdline"] = "/.sys-cmdline"

        if is_linux_host():
            ro_mounts.update(proc_mounts)
        else:
            logger.warning(
                "Proc-level hardening unavailable on non-Linux host (%s). "
                "Container may be fingerprinted via /proc inspection.",
                platform.system(),
            )

        # Apply all read-only mounts
        for artifact_rel, container_path in ro_mounts.items():
            host_path = str((artifact_root / artifact_rel).resolve())
            if (artifact_root / artifact_rel).exists():
                volumes[host_path] = {"bind": container_path, "mode": "ro"}

        # Apply all writable mounts
        for artifact_rel, container_path in rw_mounts.items():
            host_path = str((artifact_root / artifact_rel).resolve())
            if (artifact_root / artifact_rel).exists():
                volumes[host_path] = {"bind": container_path, "mode": "rw"}

        # Home dirs + root bash_history
        for user_dir in (artifact_root / "home").iterdir():
            host_path = str(user_dir.resolve())
            volumes[host_path] = {"bind": f"/home/{user_dir.name}", "mode": "ro"}

        root_home = artifact_root / "root"
        if root_home.exists():
            volumes[str((root_home / ".bash_history").resolve())] = {
                "bind": "/root/.bash_history",
                "mode": "ro",
            }

        # Capabilities — Level 2 needs more caps for leak removal
        cap_drop = ["ALL"]
        cap_add = [
            "NET_BIND_SERVICE",
            "NET_ADMIN",      # iptables for metadata blocking
            "NET_RAW",        # Required for iptables
            "SYS_ADMIN",      # mount --bind for proc masking
            "SYS_PTRACE",     # /proc access for leak removal
        ]
        extra = SERVICE_EXTRA_CAPS.get(service_type, [])
        for cap in extra:
            if cap not in cap_add:
                cap_add.append(cap)

        # Entrypoint
        entrypoint = ["/bin/sh", "/.sys-init.sh"]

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
