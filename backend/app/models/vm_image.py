import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase
from sqlalchemy import Column, DateTime, Integer, String

from app.models.database import Base


class VMImageORM(Base):
    __tablename__ = "vm_images"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    os_template = Column(String, nullable=False)
    image_path = Column(String, nullable=False)
    size_bytes = Column(Integer, nullable=False, default=0)
    checksum_sha256 = Column(String, nullable=False, default="")
    status = Column(String, nullable=False, default="ready")
    vcpus = Column(Integer, nullable=False, default=1)
    memory_mb = Column(Integer, nullable=False, default=1024)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id = Column(String, nullable=True)


class VMImageResponse(PydanticBase):
    id: str
    os_template: str
    image_path: str
    size_bytes: int
    checksum_sha256: str
    status: str
    vcpus: int
    memory_mb: int
    created_at: datetime

    model_config = {"from_attributes": True}


class VMImageCreate(PydanticBase):
    os_template: str
    image_path: str
    size_bytes: int = 0
    checksum_sha256: str = ""
    status: str = "ready"
    vcpus: int = 1
    memory_mb: int = 1024


class VMImageUpdate(PydanticBase):
    os_template: str | None = None
    image_path: str | None = None
    size_bytes: int | None = None
    checksum_sha256: str | None = None
    status: str | None = None
    vcpus: int | None = None
    memory_mb: int | None = None
