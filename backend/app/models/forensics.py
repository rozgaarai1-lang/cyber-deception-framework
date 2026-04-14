import json
import uuid
from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Column, DateTime, Integer, String

from app.models.database import Base


# --- ORM Models ---

class ForensicArtifactORM(Base):
    __tablename__ = "forensic_artifacts"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    attacker_id = Column(String, nullable=True)
    honeypot_id = Column(String, nullable=False)
    session_id = Column(String, nullable=True)
    sha256 = Column(String, nullable=False, unique=True)
    md5 = Column(String, nullable=False)
    file_name = Column(String, nullable=False)
    file_size = Column(Integer, nullable=False)
    file_type = Column(String, nullable=False)
    storage_path = Column(String, nullable=False)
    captured_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    vt_result = Column(String, nullable=True)
    tenant_id = Column(String, nullable=True)


# --- Pydantic Schemas ---

class ForensicArtifactResponse(PydanticBase):
    id: str
    attacker_id: Optional[str]
    honeypot_id: str
    session_id: Optional[str]
    sha256: str
    md5: str
    file_name: str
    file_size: int
    file_type: str
    storage_path: str
    captured_at: datetime
    vt_result: Optional[dict] = None

    model_config = {"from_attributes": True}

    @field_validator("vt_result", mode="before")
    @classmethod
    def parse_vt_result(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class SessionTimelineEntry(PydanticBase):
    timestamp: datetime
    entry_type: str
    data: dict
