import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase
from sqlalchemy import Boolean, Column, DateTime, String

from app.models.database import Base


class TenantORM(Base):
    __tablename__ = "tenants"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, unique=True, nullable=False)
    slug = Column(String, unique=True, nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class TenantResponse(PydanticBase):
    id: str
    name: str
    slug: str
    enabled: bool
    created_at: datetime
    model_config = {"from_attributes": True}


class TenantCreate(PydanticBase):
    name: str
    slug: str


class TenantUpdate(PydanticBase):
    name: str | None = None
    enabled: bool | None = None


class SeedAdminRequest(PydanticBase):
    username: str
    email: str
    password: str
