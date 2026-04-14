import json
import uuid
from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Column, DateTime, Integer, String

from app.models.database import Base

VALID_SIM_MODES = {"single_event", "batch_replay"}
VALID_SIM_STATUSES = {"pending", "running", "completed", "failed"}
VALID_RESULT_TYPES = {"action", "alert", "incident", "enrichment"}


def _parse_json(v):
    if isinstance(v, str):
        return json.loads(v)
    return v


class SimulationRunORM(Base):
    __tablename__ = "simulation_runs"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    mode = Column(String, nullable=False)
    status = Column(String, nullable=False, default="pending")
    config = Column(String, nullable=False, default="{}")
    total_events = Column(Integer, nullable=False, default=0)
    created_by = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    completed_at = Column(DateTime, nullable=True)
    summary = Column(String, nullable=False, default="{}")
    tenant_id = Column(String, nullable=True)


class SimulationResultORM(Base):
    __tablename__ = "simulation_results"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    run_id = Column(String, nullable=False)
    result_type = Column(String, nullable=False)
    data = Column(String, nullable=False, default="{}")
    event_id = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class SimulationRunResponse(PydanticBase):
    id: str
    name: str
    mode: str
    status: str
    config: dict
    total_events: int
    created_by: str
    created_at: datetime
    completed_at: Optional[datetime]
    summary: dict
    model_config = {"from_attributes": True}

    @field_validator("config", mode="before")
    @classmethod
    def parse_config(cls, v):
        return _parse_json(v)

    @field_validator("summary", mode="before")
    @classmethod
    def parse_summary(cls, v):
        return _parse_json(v)


class SimulationResultResponse(PydanticBase):
    id: str
    run_id: str
    result_type: str
    data: dict
    event_id: Optional[str]
    created_at: datetime
    model_config = {"from_attributes": True}

    @field_validator("data", mode="before")
    @classmethod
    def parse_data(cls, v):
        return _parse_json(v)


class SimulationCreateSingleEvent(PydanticBase):
    name: str
    mode: str
    event: dict
    config: dict = {}

    @field_validator("mode")
    @classmethod
    def validate_mode(cls, v: str) -> str:
        if v != "single_event":
            raise ValueError("mode must be 'single_event'")
        return v


class SimulationCreateBatchReplay(PydanticBase):
    name: str
    mode: str
    config: dict = {}

    @field_validator("mode")
    @classmethod
    def validate_mode(cls, v: str) -> str:
        if v != "batch_replay":
            raise ValueError("mode must be 'batch_replay'")
        return v
