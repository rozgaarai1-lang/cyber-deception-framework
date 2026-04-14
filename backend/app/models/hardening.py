import json
import uuid
from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Column, DateTime, Integer, String

from app.models.database import Base


VALID_OS_TEMPLATES = {"ubuntu_22_04", "centos_7", "debian_12", "windows_server_2019"}
VALID_VENDOR_OUIS = {"dell", "hp", "intel", "lenovo", "cisco"}

OUI_MAP = {
    "dell": "D0:94:66",
    "hp": "3C:D9:2B",
    "intel": "A4:BF:01",
    "lenovo": "70:5A:0F",
    "cisco": "00:1A:A1",
}


class HardeningProfileORM(Base):
    __tablename__ = "hardening_profiles"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    os_template = Column(String, nullable=False)
    hostname_pattern = Column(String, nullable=False, default="prod-srv-{nn}")
    vendor_oui = Column(String, nullable=False, default="dell")
    user_count = Column(Integer, nullable=False, default=8)
    uptime_days = Column(Integer, nullable=False, default=30)
    timezone = Column(String, nullable=False, default="America/New_York")
    extra_config = Column(String, nullable=False, default="{}")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id = Column(String, nullable=True)


class HardeningProfileResponse(PydanticBase):
    id: str
    name: str
    os_template: str
    hostname_pattern: str
    vendor_oui: str
    user_count: int
    uptime_days: int
    timezone: str
    extra_config: dict
    created_at: datetime

    model_config = {"from_attributes": True}

    @field_validator("extra_config", mode="before")
    @classmethod
    def parse_extra_config(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class HardeningProfileCreate(PydanticBase):
    name: str
    os_template: str
    hostname_pattern: str = "prod-srv-{nn}"
    vendor_oui: str = "dell"
    user_count: int = 8
    uptime_days: int = 30
    timezone: str = "America/New_York"
    extra_config: dict = {}

    @field_validator("os_template")
    @classmethod
    def validate_os_template(cls, v: str) -> str:
        if v not in VALID_OS_TEMPLATES:
            raise ValueError(f"os_template must be one of {VALID_OS_TEMPLATES}")
        return v

    @field_validator("vendor_oui")
    @classmethod
    def validate_vendor_oui(cls, v: str) -> str:
        if v not in VALID_VENDOR_OUIS:
            raise ValueError(f"vendor_oui must be one of {VALID_VENDOR_OUIS}")
        return v

    @field_validator("user_count")
    @classmethod
    def validate_user_count(cls, v: int) -> int:
        if not 5 <= v <= 15:
            raise ValueError("user_count must be between 5 and 15")
        return v

    @field_validator("uptime_days")
    @classmethod
    def validate_uptime_days(cls, v: int) -> int:
        if not 7 <= v <= 90:
            raise ValueError("uptime_days must be between 7 and 90")
        return v


class HardeningProfileUpdate(PydanticBase):
    name: Optional[str] = None
    hostname_pattern: Optional[str] = None
    vendor_oui: Optional[str] = None
    user_count: Optional[int] = None
    uptime_days: Optional[int] = None
    timezone: Optional[str] = None
    extra_config: Optional[dict] = None

    @field_validator("vendor_oui")
    @classmethod
    def validate_vendor_oui(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v not in VALID_VENDOR_OUIS:
            raise ValueError(f"vendor_oui must be one of {VALID_VENDOR_OUIS}")
        return v


class DockerHardeningConfig(PydanticBase):
    """Transient config applied to docker.containers.run(). Not persisted."""
    mac_address: str
    volumes: dict[str, dict[str, str]]
    entrypoint: list[str]
    cap_add: list[str]
    cap_drop: list[str]
    environment: dict[str, str]
