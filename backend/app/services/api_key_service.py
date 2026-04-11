import hashlib
import secrets
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import APIKeyORM


class APIKeyService:
    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    def _generate_key(self) -> str:
        return "cdf_" + secrets.token_hex(32)

    def _hash_key(self, key: str) -> str:
        return hashlib.sha256(key.encode()).hexdigest()

    async def create(self, name: str, role: str, created_by: str) -> tuple[APIKeyORM, str]:
        plaintext = self._generate_key()
        key_orm = APIKeyORM(
            id=str(uuid.uuid4()),
            name=name,
            key_hash=self._hash_key(plaintext),
            key_prefix=plaintext[:8],
            role=role,
            is_active=True,
            created_by=created_by,
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(key_orm)
        await self.db.commit()
        return key_orm, plaintext

    async def validate(self, key: str) -> APIKeyORM | None:
        key_hash = self._hash_key(key)
        result = await self.db.execute(
            select(APIKeyORM).where(APIKeyORM.key_hash == key_hash)
        )
        key_orm = result.scalar_one_or_none()
        if key_orm is None or not key_orm.is_active:
            return None
        key_orm.last_used_at = datetime.now(timezone.utc)
        await self.db.commit()
        return key_orm

    async def list_all(self) -> list[APIKeyORM]:
        result = await self.db.execute(select(APIKeyORM))
        return list(result.scalars().all())

    async def list_by_creator(self, user_id: str) -> list[APIKeyORM]:
        result = await self.db.execute(
            select(APIKeyORM).where(APIKeyORM.created_by == user_id)
        )
        return list(result.scalars().all())

    async def revoke(self, key_id: str) -> None:
        result = await self.db.execute(
            select(APIKeyORM).where(APIKeyORM.id == key_id)
        )
        key_orm = result.scalar_one_or_none()
        if key_orm:
            await self.db.delete(key_orm)
            await self.db.commit()
