import json
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Column, DateTime, Integer, String

from app.models.database import Base


# --- Enums ---

class CampaignStatus(str, Enum):
    pending = "pending"
    active = "active"
    paused = "paused"
    completed = "completed"
    failed = "failed"


# --- ORM Model ---

class DeceptionCampaignORM(Base):
    __tablename__ = "deception_campaigns"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String, nullable=False)
    status = Column(String, nullable=False, default="pending")
    trigger_type = Column(String, nullable=False)
    trigger_rule = Column(String, nullable=True)
    incident_id = Column(String, nullable=True)
    attacker_id = Column(String, nullable=True)
    target_segments = Column(String, nullable=False, default="[]")
    campaign_config = Column(String, nullable=False, default="{}")
    deployed_resources = Column(
        String, nullable=False,
        default='{"honeypots":[],"credentials":[],"decoys":[]}',
    )
    breadcrumb_chain = Column(String, nullable=False, default="[]")
    ttl_seconds = Column(Integer, nullable=False, default=7200)
    cooldown_seconds = Column(Integer, nullable=False, default=1800)
    expires_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    completed_at = Column(DateTime, nullable=True)
    tenant_id = Column(String, nullable=True)


# --- Pydantic Response Schema ---

class CampaignResponse(PydanticBase):
    id: str
    title: str
    status: str
    trigger_type: str
    trigger_rule: Optional[str]
    incident_id: Optional[str]
    attacker_id: Optional[str]
    target_segments: list
    campaign_config: dict
    deployed_resources: dict
    breadcrumb_chain: list
    ttl_seconds: int
    cooldown_seconds: int
    expires_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime
    completed_at: Optional[datetime]
    model_config = {"from_attributes": True}

    @field_validator("target_segments", mode="before")
    @classmethod
    def parse_target_segments(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v

    @field_validator("campaign_config", mode="before")
    @classmethod
    def parse_campaign_config(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v

    @field_validator("deployed_resources", mode="before")
    @classmethod
    def parse_deployed_resources(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v

    @field_validator("breadcrumb_chain", mode="before")
    @classmethod
    def parse_breadcrumb_chain(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


# --- Pydantic Request Schemas ---

class CampaignCreate(PydanticBase):
    analyst_id: str
    attacker_id: str
    template_id: str
    target_segments: list[str]
    title: Optional[str] = None


class CampaignPauseRequest(PydanticBase):
    analyst_id: str


class CampaignTeardownRequest(PydanticBase):
    analyst_id: str
    reason: str = "manual"
