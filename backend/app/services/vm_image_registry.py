"""VM image registry — golden image management, clone-on-deploy, cloud-init wiring."""

from __future__ import annotations

import hashlib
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


class VMImageRegistry:
    """Manages golden VM images, cloning, and cloud-init disk preparation."""

    def __init__(self, db: AsyncSession) -> None:
        self._db = db
        self._cloud_init = CloudInitGenerator()

    # ------------------------------------------------------------------
    # Query
    # ------------------------------------------------------------------

    async def get_image_for_template(self, os_template: str) -> VMImageORM | None:
        """Return a ready golden image for the given OS template, or None."""
        result = await self._db.execute(
            select(VMImageORM).where(
                VMImageORM.os_template == os_template,
                VMImageORM.status == "ready",
            )
        )
        return result.scalar_one_or_none()

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    async def register_image(
        self,
        os_template: str,
        image_path: str,
        vcpus: int = 1,
        memory_mb: int = 1024,
    ) -> VMImageORM:
        """Register a new golden image.  Computes SHA-256 and size if the file exists."""
        p = Path(image_path)
        size_bytes = 0
        checksum = ""

        if p.is_file():
            size_bytes = p.stat().st_size
            checksum = _sha256_file(p)

        image = VMImageORM(
            os_template=os_template,
            image_path=str(p),
            size_bytes=size_bytes,
            checksum_sha256=checksum,
            status="ready",
            vcpus=vcpus,
            memory_mb=memory_mb,
        )
        self._db.add(image)
        await self._db.commit()
        await self._db.refresh(image)
        return image

    # ------------------------------------------------------------------
    # Cloning
    # ------------------------------------------------------------------

    async def clone_image(self, base_image_path: str, honeypot_id: str) -> Path:
        """Create a COW clone of the golden image via qemu-img.

        Falls back to a placeholder file when qemu-img is not installed
        (dev environment).
        """
        instance_dir = Path(settings.vm_instance_dir) / honeypot_id
        instance_dir.mkdir(parents=True, exist_ok=True)
        clone_path = instance_dir / "disk.qcow2"

        qemu_img = shutil.which("qemu-img")
        if qemu_img is not None:
            subprocess.run(
                [
                    qemu_img,
                    "create",
                    "-f", "qcow2",
                    "-b", str(base_image_path),
                    "-F", "qcow2",
                    str(clone_path),
                ],
                check=True,
                capture_output=True,
            )
        else:
            # Dev fallback — write a small placeholder so tests can verify
            clone_path.write_text(
                f"PLACEHOLDER clone backed by {base_image_path}",
                encoding="utf-8",
            )

        return clone_path

    # ------------------------------------------------------------------
    # Full disk preparation
    # ------------------------------------------------------------------

    async def prepare_vm_disk(
        self,
        honeypot_id: str,
        hardening_profile_id: str,
    ) -> tuple[Path, Path, VMImageORM]:
        """Clone golden image + generate cloud-init ISO for a honeypot.

        Returns (disk_path, cloud_init_path, image_orm).
        Raises ValueError when the profile or a matching image is missing.
        """
        # Load hardening profile
        result = await self._db.execute(
            select(HardeningProfileORM).where(
                HardeningProfileORM.id == hardening_profile_id
            )
        )
        profile = result.scalar_one_or_none()
        if profile is None:
            raise ValueError(f"Hardening profile not found: {hardening_profile_id}")

        # Find golden image
        image = await self.get_image_for_template(profile.os_template)
        if image is None:
            raise ValueError(
                f"No ready golden image for template: {profile.os_template}"
            )

        # Clone disk
        disk_path = await self.clone_image(image.image_path, honeypot_id)

        # Build cloud-init
        template_data = load_template(profile.os_template)
        human_names = template_data.get("human_user_names", [])
        users = self._cloud_init.generate_users(
            human_user_names=human_names[: profile.user_count],
            user_count=profile.user_count,
        )

        hostname = profile.hostname_pattern.replace("{nn}", f"{hash(honeypot_id) % 100:02d}")
        oui_prefix = OUI_MAP.get(profile.vendor_oui, "D0:94:66")
        mac_address = f"{oui_prefix}:{_random_mac_suffix()}"

        instance_dir = Path(settings.vm_instance_dir) / honeypot_id
        cloud_init_path = self._cloud_init.generate_iso(
            honeypot_id=honeypot_id,
            hostname=hostname,
            mac_address=mac_address,
            timezone=profile.timezone,
            users=users,
            output_dir=str(instance_dir),
        )

        return disk_path, cloud_init_path, image

    # ------------------------------------------------------------------
    # Cleanup
    # ------------------------------------------------------------------

    async def cleanup(self, honeypot_id: str) -> None:
        """Remove cloned disk and cloud-init artifacts for a honeypot."""
        instance_dir = Path(settings.vm_instance_dir) / honeypot_id
        if instance_dir.exists():
            shutil.rmtree(instance_dir)


# ======================================================================
# Module-level helpers
# ======================================================================


def _sha256_file(path: Path, chunk_size: int = 1 << 16) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _random_mac_suffix() -> str:
    """Return 3 random hex octets like 'A3:1F:82'."""
    import secrets
    return ":".join(f"{secrets.randbelow(256):02X}" for _ in range(3))
