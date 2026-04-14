import json
import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Boolean, Column, DateTime, Integer, String

from app.models.database import Base


class ContainmentRecordORM(Base):
    __tablename__ = "containment_records"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    containment_type = Column(String, nullable=False)
    target = Column(String, nullable=False)
    status = Column(String, nullable=False, default="active")
    created_by = Column(String, nullable=False)
    ttl_seconds = Column(Integer, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    released_at = Column(DateTime, nullable=True)
    release_reason = Column(String, nullable=True)
    details = Column(String, nullable=False, default="{}")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id = Column(String, nullable=True)


class FirewallRuleORM(Base):
    __tablename__ = "firewall_rules"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    containment_id = Column(String, nullable=False)
    chain = Column(String, nullable=False, default="CDF-CONTAINMENT")
    rule_spec = Column(String, nullable=False)
    direction = Column(String, nullable=False)
    active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id = Column(String, nullable=True)


class SinkholeEntryORM(Base):
    __tablename__ = "sinkhole_entries"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    containment_id = Column(String, nullable=False)
    segment_id = Column(String, nullable=False)
    domain_pattern = Column(String, nullable=False)
    sinkhole_ip = Column(String, nullable=False)
    active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id = Column(String, nullable=True)


class ContainmentResponse(PydanticBase):
    id: str
    containment_type: str
    target: str
    status: str
    created_by: str
    ttl_seconds: int
    expires_at: datetime
    released_at: datetime | None
    release_reason: str | None
    details: dict
    created_at: datetime
    model_config = {"from_attributes": True}

    @field_validator("details", mode="before")
    @classmethod
    def parse_details(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class FirewallRuleResponse(PydanticBase):
    id: str
    containment_id: str
    chain: str
    rule_spec: str
    direction: str
    active: bool
    created_at: datetime
    model_config = {"from_attributes": True}


class SinkholeEntryResponse(PydanticBase):
    id: str
    containment_id: str
    segment_id: str
    domain_pattern: str
    sinkhole_ip: str
    active: bool
    created_at: datetime
    model_config = {"from_attributes": True}


class ContainmentDetailResponse(PydanticBase):
    containment: ContainmentResponse
    firewall_rules: list[FirewallRuleResponse]
    sinkhole_entries: list[SinkholeEntryResponse]


class ReleaseRequest(PydanticBase):
    reason: str = "manual"
