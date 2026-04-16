import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Boolean, Column, DateTime, String

from app.models.database import Base

VALID_ROLES = {"viewer", "analyst", "responder", "commander", "superadmin"}
ROLE_HIERARCHY = {"viewer": 0, "analyst": 1, "responder": 2, "commander": 3, "superadmin": 4}


# --- SQLAlchemy ORM Models ---

class UserORM(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(String, unique=True, nullable=False)
    email = Column(String, unique=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(String, nullable=False, default="viewer")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_login_at = Column(DateTime, nullable=True)
    tenant_id = Column(String, nullable=True)


class APIKeyORM(Base):
    __tablename__ = "api_keys"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    key_hash = Column(String, nullable=False)
    key_prefix = Column(String, nullable=False)
    role = Column(String, nullable=False, default="viewer")
    is_active = Column(Boolean, nullable=False, default=True)
    created_by = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_used_at = Column(DateTime, nullable=True)
    tenant_id = Column(String, nullable=True)


# --- Pydantic Schemas ---

class UserResponse(PydanticBase):
    id: str
    username: str
    email: str
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None
    tenant_id: str | None = None

    model_config = {"from_attributes": True}


class LoginRequest(PydanticBase):
    username: str
    password: str


class TokenResponse(PydanticBase):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    role: str


class RefreshRequest(PydanticBase):
    refresh_token: str


class RegisterRequest(PydanticBase):
    username: str
    email: str
    password: str
    role: str = "viewer"

    @field_validator("password")
    @classmethod
    def validate_password_complexity(cls, v: str) -> str:
        if len(v) < 12:
            raise ValueError("Password must be at least 12 characters")
        if not any(c.isupper() for c in v):
            raise ValueError("Password must contain at least one uppercase letter")
        if not any(c.islower() for c in v):
            raise ValueError("Password must contain at least one lowercase letter")
        if not any(c.isdigit() for c in v):
            raise ValueError("Password must contain at least one digit")
        if not any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in v):
            raise ValueError("Password must contain at least one special character")
        return v

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        if v not in VALID_ROLES:
            raise ValueError(f"role must be one of {VALID_ROLES}")
        return v


class ChangePasswordRequest(PydanticBase):
    current_password: str
    new_password: str


class ChangeRoleRequest(PydanticBase):
    role: str

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        if v not in VALID_ROLES:
            raise ValueError(f"role must be one of {VALID_ROLES}")
        return v


class SetActiveRequest(PydanticBase):
    is_active: bool


class APIKeyCreate(PydanticBase):
    name: str
    role: str = "viewer"

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        if v not in VALID_ROLES:
            raise ValueError(f"role must be one of {VALID_ROLES}")
        return v


class APIKeyCreateResponse(PydanticBase):
    id: str
    name: str
    key: str
    key_prefix: str
    role: str
    created_at: datetime


class APIKeyResponse(PydanticBase):
    id: str
    name: str
    key_prefix: str
    role: str
    is_active: bool
    created_by: str
    created_at: datetime
    last_used_at: datetime | None

    model_config = {"from_attributes": True}
