import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase
from sqlalchemy import Column, DateTime, Float, Integer, String

from app.models.database import Base


# --- SQLAlchemy ORM Models ---

class SegmentORM(Base):
    __tablename__ = "segments"

    id = Column(String, primary_key=True)
    name = Column(String, nullable=False)
    network_id = Column(String, nullable=True)
    subnet = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class HoneypotORM(Base):
    __tablename__ = "honeypots"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    container_id = Column(String, nullable=True)
    segment_id = Column(String, nullable=False)
    service_type = Column(String, nullable=False)
    status = Column(String, nullable=False, default="pending")
    host_port = Column(Integer, nullable=False)
    container_image = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    stopped_at = Column(DateTime, nullable=True)


class DeploymentSuggestionORM(Base):
    __tablename__ = "deployment_suggestions"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    segment_id = Column(String, nullable=False)
    service_type = Column(String, nullable=False)
    priority_score = Column(Float, nullable=False)
    rationale = Column(String, nullable=False)
    status = Column(String, nullable=False, default="pending")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    reviewed_at = Column(DateTime, nullable=True)


# --- Pydantic Schemas (API request/response) ---

class SegmentCreate(PydanticBase):
    id: str
    name: str
    subnet: str


class SegmentResponse(PydanticBase):
    id: str
    name: str
    network_id: str | None
    subnet: str
    honeypot_count: int = 0
    created_at: datetime

    model_config = {"from_attributes": True}


class HoneypotCreate(PydanticBase):
    segment_id: str
    service_type: str


class HoneypotResponse(PydanticBase):
    id: str
    container_id: str | None
    segment_id: str
    service_type: str
    status: str
    host_port: int
    container_image: str
    created_at: datetime
    stopped_at: datetime | None

    model_config = {"from_attributes": True}


class SuggestionResponse(PydanticBase):
    id: str
    segment_id: str
    service_type: str
    priority_score: float
    rationale: str
    status: str
    created_at: datetime
    reviewed_at: datetime | None

    model_config = {"from_attributes": True}
