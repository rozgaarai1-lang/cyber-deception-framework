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
