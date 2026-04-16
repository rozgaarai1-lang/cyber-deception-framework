import base64
import hashlib
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.honeypot import CredentialBaitORM


class CredentialManager:
    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    async def create(
        self,
        username: str,
        password: str,
        service_type: str,
        source_description: str,
    ) -> CredentialBaitORM:
        bait = CredentialBaitORM(
            id=str(uuid.uuid4()),
            username=username,
            password=password,
            service_type=service_type,
            source_description=source_description,
            times_used=0,
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(bait)
        await self.db.commit()
        return bait

    async def check(
        self,
        username: str,
        password: str,
        source_ip: str | None = None,
    ) -> CredentialBaitORM | None:
        result = await self.db.execute(
            select(CredentialBaitORM).where(
                CredentialBaitORM.username == username,
                CredentialBaitORM.password == password,
            )
        )
        bait = result.scalar_one_or_none()
        if bait is None:
            return None
        bait.times_used += 1
        bait.last_used_at = datetime.now(timezone.utc)
        if source_ip:
            bait.last_used_by_ip = source_ip
        await self.db.commit()
        return bait

    async def list_for_service(self, service_type: str) -> list[CredentialBaitORM]:
        result = await self.db.execute(
            select(CredentialBaitORM).where(
                CredentialBaitORM.service_type == service_type
            )
        )
        return list(result.scalars().all())

    async def list_all(self) -> list[CredentialBaitORM]:
        result = await self.db.execute(select(CredentialBaitORM))
        return list(result.scalars().all())

    async def build_injection_env(self, bait_ids: list[str]) -> dict[str, str]:
        """Build environment variables for injecting credential baits into a honeypot container."""
        if not bait_ids:
            return {}

        env: dict[str, str] = {}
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
        """Generate an authorized_keys file for SSH credential baits using deterministic fake keys."""
        lines: list[str] = []
        for bait_id in bait_ids:
            result = await self.db.execute(
                select(CredentialBaitORM).where(CredentialBaitORM.id == bait_id)
            )
            bait = result.scalar_one_or_none()
            if bait is None:
                continue
            if bait.service_type != "ssh":
                continue
            key_material = f"{bait.username}:{bait.password}"
            hash_hex = hashlib.sha256(key_material.encode()).hexdigest()
            lines.append(f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA{hash_hex[:40]} {bait.username}@workstation")
        return "\n".join(lines)

    async def generate_htpasswd(self, bait_ids: list[str]) -> str:
        """Generate an Apache htpasswd file for HTTP credential baits."""
        lines: list[str] = []
        for bait_id in bait_ids:
            result = await self.db.execute(
                select(CredentialBaitORM).where(CredentialBaitORM.id == bait_id)
            )
            bait = result.scalar_one_or_none()
            if bait is None:
                continue
            if bait.service_type != "http":
                continue
            sha1_hash = hashlib.sha1(bait.password.encode()).digest()
            b64_hash = base64.b64encode(sha1_hash).decode()
            lines.append(f"{bait.username}:{{SHA}}{b64_hash}")
        return "\n".join(lines)
