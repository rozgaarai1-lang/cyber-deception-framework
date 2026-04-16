"""VM lifecycle manager — libvirt integration for KVM-based honeypots."""

from __future__ import annotations

import platform
import secrets
import shutil
import textwrap
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.honeypot import HoneypotORM, SegmentORM
from app.services.container_configs import VALID_SERVICE_TYPES
from app.services.vm_image_registry import VMImageRegistry

# Optional libvirt import — not available on Windows or non-KVM hosts
try:
    import libvirt  # type: ignore[import-untyped]

    LIBVIRT_AVAILABLE = True
except ImportError:
    libvirt = None  # type: ignore[assignment]
    LIBVIRT_AVAILABLE = False


# ======================================================================
# Capability check
# ======================================================================


def is_vm_capable() -> bool:
    """Return True when the host can run KVM virtual machines.

    Checks:
    1. Platform is Linux
    2. libvirt Python bindings are importable
    3. /dev/kvm character device exists
    4. ``virsh`` is on PATH
    """
    if platform.system() != "Linux":
        return False
    if not LIBVIRT_AVAILABLE:
        return False
    if not Path("/dev/kvm").exists():
        return False
    if shutil.which("virsh") is None:
        return False
    return True


# ======================================================================
# Domain XML builder
# ======================================================================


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
    """Generate libvirt domain XML for a KVM honeypot VM.

    Features:
    - KVM accelerated, x86_64 arch
    - Virtio disk (qcow2 backing)
    - Bridge network interface with specified MAC
    - Virtio-serial channel for guest agent communication
    - Cloud-init CDROM for first-boot provisioning
    """
    memory_kib = memory_mb * 1024
    xml = textwrap.dedent(f"""\
        <domain type='kvm'>
          <name>{name}</name>
          <memory unit='KiB'>{memory_kib}</memory>
          <vcpu placement='static'>{vcpus}</vcpu>
          <os>
            <type arch='x86_64' machine='pc-q35-8.2'>hvm</type>
            <boot dev='hd'/>
            <smbios mode='sysinfo'/>
          </os>
          <features>
            <acpi/>
            <apic/>
          </features>
          <devices>
            <disk type='file' device='disk'>
              <driver name='qemu' type='qcow2' cache='writeback' discard='unmap'/>
              <source file='{disk_path}'/>
              <target dev='vda' bus='virtio'/>
            </disk>
            <disk type='file' device='cdrom'>
              <driver name='qemu' type='raw'/>
              <source file='{cloud_init_path}'/>
              <target dev='sda' bus='sata'/>
              <readonly/>
            </disk>
            <interface type='bridge'>
              <mac address='{mac_address}'/>
              <source bridge='{network_bridge}'/>
              <model type='virtio'/>
            </interface>
            <channel type='unix'>
              <source mode='bind' path='{virtio_socket_path}'/>
              <target type='virtio' name='org.qemu.guest_agent.0'/>
            </channel>
            <serial type='pty'>
              <target port='0'/>
            </serial>
            <console type='pty'>
              <target type='serial' port='0'/>
            </console>
          </devices>
          <sysinfo type='smbios'>
            <bios>
              <entry name='vendor'>Dell Inc.</entry>
              <entry name='version'>2.17.0</entry>
              <entry name='date'>01/15/2024</entry>
            </bios>
            <system>
              <entry name='manufacturer'>Dell Inc.</entry>
              <entry name='product'>PowerEdge R640</entry>
              <entry name='version'>Not Specified</entry>
              <entry name='serial'>{uuid.uuid4().hex[:12].upper()}</entry>
              <entry name='uuid'>{uuid.uuid4()}</entry>
            </system>
          </sysinfo>
        </domain>
    """)
    return xml


# ======================================================================
# VM Manager
# ======================================================================


class VMManager:
    """Manages KVM honeypot VM lifecycle via libvirt."""

    def __init__(self, db: AsyncSession) -> None:
        self._db = db
        self._registry = VMImageRegistry(db)

    # ------------------------------------------------------------------
    # Deploy
    # ------------------------------------------------------------------

    async def deploy(
        self,
        segment_id: str,
        service_type: str,
        hardening_profile_id: str,
    ) -> HoneypotORM:
        """Deploy a new VM-based honeypot.

        Steps:
        1. Verify KVM capability
        2. Validate segment exists and service type is known
        3. Prepare disk + cloud-init via VMImageRegistry
        4. Build domain XML and create/start the VM via libvirt
        5. Persist HoneypotORM with deployment_mode="vm"
        """
        if not is_vm_capable():
            raise RuntimeError(
                "VM deployment requires Linux with KVM, libvirt, and virsh"
            )

        if service_type not in VALID_SERVICE_TYPES:
            raise ValueError(f"Unknown service type: {service_type}")

        # Verify segment
        result = await self._db.execute(
            select(SegmentORM).where(SegmentORM.id == segment_id)
        )
        segment = result.scalar_one_or_none()
        if segment is None:
            raise ValueError(f"Segment {segment_id} not found")

        honeypot_id = str(uuid.uuid4())

        # Prepare disk
        disk_path, cloud_init_path, image = await self._registry.prepare_vm_disk(
            honeypot_id, hardening_profile_id
        )

        # Generate domain identity
        domain_name = f"cdf-{honeypot_id[:12]}"
        mac_address = _random_mac()
        network_bridge = segment.network_id or "virbr0"

        # Virtio socket for guest agent
        socket_dir = Path(settings.vm_agent_socket_dir)
        socket_dir.mkdir(parents=True, exist_ok=True)
        virtio_socket_path = str(socket_dir / f"{honeypot_id}.sock")

        # Build and launch domain
        xml = _build_domain_xml(
            name=domain_name,
            vcpus=image.vcpus,
            memory_mb=image.memory_mb,
            disk_path=str(disk_path),
            cloud_init_path=str(cloud_init_path),
            mac_address=mac_address,
            network_bridge=network_bridge,
            virtio_socket_path=virtio_socket_path,
        )

        conn = libvirt.open("qemu:///system")
        try:
            dom = conn.defineXML(xml)
            dom.create()  # start the domain
        finally:
            conn.close()

        # Persist record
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
        )
        self._db.add(honeypot)
        await self._db.commit()
        await self._db.refresh(honeypot)
        return honeypot

    # ------------------------------------------------------------------
    # Stop
    # ------------------------------------------------------------------

    async def stop(self, honeypot_id: str) -> HoneypotORM:
        """Gracefully shut down a VM honeypot.

        Attempts ACPI shutdown first; force-destroys after timeout.
        """
        result = await self._db.execute(
            select(HoneypotORM).where(
                HoneypotORM.id == honeypot_id,
                HoneypotORM.deployment_mode == "vm",
            )
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"VM honeypot {honeypot_id} not found")

        if honeypot.status not in ("running", "pending"):
            return honeypot

        conn = libvirt.open("qemu:///system")
        try:
            dom = conn.lookupByName(honeypot.vm_domain_name)

            # Attempt graceful ACPI shutdown
            try:
                dom.shutdown()
            except libvirt.libvirtError:
                pass

            # Wait for shutdown with timeout
            import asyncio

            timeout = settings.vm_graceful_shutdown_timeout
            for _ in range(timeout):
                if not dom.isActive():
                    break
                await asyncio.sleep(1)
            else:
                # Force destroy
                try:
                    dom.destroy()
                except libvirt.libvirtError:
                    pass
        finally:
            conn.close()

        honeypot.status = "stopped"
        honeypot.stopped_at = datetime.now(timezone.utc)
        await self._db.commit()
        await self._db.refresh(honeypot)
        return honeypot

    # ------------------------------------------------------------------
    # Remove
    # ------------------------------------------------------------------

    async def remove(self, honeypot_id: str) -> None:
        """Destroy, undefine, clean up artifacts, and delete DB record."""
        result = await self._db.execute(
            select(HoneypotORM).where(
                HoneypotORM.id == honeypot_id,
                HoneypotORM.deployment_mode == "vm",
            )
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"VM honeypot {honeypot_id} not found")

        # Destroy + undefine domain if libvirt is available
        if LIBVIRT_AVAILABLE and honeypot.vm_domain_name:
            conn = libvirt.open("qemu:///system")
            try:
                try:
                    dom = conn.lookupByName(honeypot.vm_domain_name)
                    if dom.isActive():
                        dom.destroy()
                    dom.undefine()
                except libvirt.libvirtError:
                    pass  # domain may already be gone
            finally:
                conn.close()

        # Remove agent socket
        socket_path = Path(settings.vm_agent_socket_dir) / f"{honeypot_id}.sock"
        if socket_path.exists():
            socket_path.unlink()

        # Clean disk artifacts
        await self._registry.cleanup(honeypot_id)

        # Delete DB record
        await self._db.delete(honeypot)
        await self._db.commit()

    # ------------------------------------------------------------------
    # Status
    # ------------------------------------------------------------------

    async def get_status(self, honeypot_id: str) -> dict:
        """Return combined DB + VM runtime status."""
        result = await self._db.execute(
            select(HoneypotORM).where(
                HoneypotORM.id == honeypot_id,
                HoneypotORM.deployment_mode == "vm",
            )
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"VM honeypot {honeypot_id} not found")

        vm_status = "unknown"
        if LIBVIRT_AVAILABLE and honeypot.vm_domain_name:
            try:
                conn = libvirt.open("qemu:///system")
                try:
                    dom = conn.lookupByName(honeypot.vm_domain_name)
                    state, _ = dom.state()
                    _state_map = {
                        1: "running",
                        3: "paused",
                        5: "shut_off",
                        6: "crashed",
                    }
                    vm_status = _state_map.get(state, f"libvirt_state_{state}")
                except Exception:
                    vm_status = "not_found"
                finally:
                    conn.close()
            except Exception:
                vm_status = "libvirt_unavailable"
        elif not LIBVIRT_AVAILABLE:
            vm_status = "libvirt_unavailable"

        return {
            "honeypot_id": honeypot.id,
            "db_status": honeypot.status,
            "vm_status": vm_status,
            "domain_name": honeypot.vm_domain_name,
        }


# ======================================================================
# Module-level helpers
# ======================================================================


def _random_mac() -> str:
    """Generate a locally-administered unicast MAC address."""
    # Set bit 1 of first octet (locally administered) and clear bit 0 (unicast)
    first_octet = (secrets.randbelow(256) | 0x02) & 0xFE
    rest = [secrets.randbelow(256) for _ in range(5)]
    return ":".join(f"{b:02x}" for b in [first_octet, *rest])
