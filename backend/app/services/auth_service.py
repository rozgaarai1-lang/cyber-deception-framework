import uuid
import logging
from datetime import datetime, timedelta, timezone

import bcrypt
from jose import JWTError, jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.auth import UserORM

logger = logging.getLogger(__name__)


_refresh_token_blacklist: set[str] = set()


class AuthService:
    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    def blacklist_refresh_token(self, token: str) -> None:
        _refresh_token_blacklist.add(token)

    def is_token_blacklisted(self, token: str) -> bool:
        return token in _refresh_token_blacklist

    def hash_password(self, password: str) -> str:
        return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

    def verify_password(self, plain: str, hashed: str) -> bool:
        return bcrypt.checkpw(plain.encode(), hashed.encode())

    def create_access_token(self, user_id: str, role: str, tenant_id: str | None = None) -> str:
        expire = datetime.now(timezone.utc) + timedelta(minutes=settings.jwt_access_token_expire_minutes)
        payload = {"sub": user_id, "role": role, "type": "access", "exp": expire}
        if tenant_id:
            payload["tenant_id"] = tenant_id
        return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)

    def create_refresh_token(self, user_id: str) -> str:
        expire = datetime.now(timezone.utc) + timedelta(days=settings.jwt_refresh_token_expire_days)
        payload = {"sub": user_id, "type": "refresh", "exp": expire}
        return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)

    def decode_token(self, token: str) -> dict | None:
        try:
            return jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
        except JWTError:
            return None

    async def register(self, username: str, email: str, password: str, role: str) -> UserORM:
        existing = await self.db.execute(
            select(UserORM).where((UserORM.username == username) | (UserORM.email == email))
        )
        if existing.scalar_one_or_none():
            raise ValueError("User with username or email already exists")
        user = UserORM(
            id=str(uuid.uuid4()), username=username, email=email,
            hashed_password=self.hash_password(password),
            role=role, is_active=True, created_at=datetime.now(timezone.utc),
        )
        self.db.add(user)
        await self.db.commit()
        return user

    async def authenticate(self, username: str, password: str) -> UserORM | None:
        result = await self.db.execute(select(UserORM).where(UserORM.username == username))
        user = result.scalar_one_or_none()
        if user is None or not user.is_active:
            return None
        if not self.verify_password(password, user.hashed_password):
            return None
        user.last_login_at = datetime.now(timezone.utc)
        await self.db.commit()
        return user

    async def get_user_by_id(self, user_id: str) -> UserORM | None:
        result = await self.db.execute(select(UserORM).where(UserORM.id == user_id))
        return result.scalar_one_or_none()

    async def seed_default_admin(self) -> None:
        from app.models.tenant import TenantORM
        result = await self.db.execute(select(TenantORM).limit(1))
        if result.scalar_one_or_none() is None:
            tenant = TenantORM(
                id=str(uuid.uuid4()), name=settings.default_tenant_name,
                slug=settings.default_tenant_slug, enabled=True,
                created_at=datetime.now(timezone.utc),
            )
            self.db.add(tenant)
            await self.db.commit()
            logger.info(f"Default tenant '{settings.default_tenant_slug}' created")

        result = await self.db.execute(select(UserORM).limit(1))
        if result.scalar_one_or_none() is not None:
            return
        admin = UserORM(
            id=str(uuid.uuid4()), username=settings.default_admin_username,
            email="admin@cdf.local",
            hashed_password=self.hash_password(settings.default_admin_password),
            role="superadmin", is_active=True, tenant_id=None,
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(admin)
        await self.db.commit()
        logger.warning("Default superadmin account created — change password immediately")
