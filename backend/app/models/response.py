import json
import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String

from app.models.database import Base

VALID_SEVERITIES = {"low", "medium", "high", "critical"}
VALID_ESCALATION_LEVELS = {"low", "medium", "high", "critical"}
VALID_APPROVAL_STATUSES = {"pending", "approved", "rejected", "timed_out", "escalated"}
VALID_DECISIONS = {"auto_executed", "approved", "rejected", "timed_out", "escalated", "overridden"}


class EventORM(Base):
    __tablename__ = "events"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    event_type = Column(String, nullable=False)
    source = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    payload = Column(String, nullable=False, default="{}")
    processed = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id = Column(String, nullable=True)


class ApprovalRequestORM(Base):
    __tablename__ = "approval_requests"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    playbook_id = Column(String, nullable=False)
    action_type = Column(String, nullable=False)
    escalation_level = Column(String, nullable=False)
    target = Column(String, nullable=False)
    context = Column(String, nullable=False, default="{}")
    status = Column(String, nullable=False, default="pending")
    required_approvals = Column(Integer, nullable=False, default=1)
    current_approvals = Column(Integer, nullable=False, default=0)
    approved_by = Column(String, nullable=False, default="[]")
    timeout_seconds = Column(Integer, nullable=False)
    timeout_action = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    expires_at = Column(DateTime, nullable=False)
    resolved_at = Column(DateTime, nullable=True)
    tenant_id = Column(String, nullable=True)


class AuditLogORM(Base):
    __tablename__ = "audit_log"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    playbook_id = Column(String, nullable=False)
    action_type = Column(String, nullable=False)
    escalation_level = Column(String, nullable=False)
    decision = Column(String, nullable=False)
    approved_by = Column(String, nullable=True)
    target = Column(String, nullable=False)
    details = Column(String, nullable=False, default="{}")
    previous_hash = Column(String, nullable=False)
    entry_hash = Column(String, nullable=False)
    tenant_id = Column(String, nullable=True)


class EventCreate(PydanticBase):
    event_type: str
    source: str
    severity: str
    payload: dict

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, v: str) -> str:
        if v not in VALID_SEVERITIES:
            raise ValueError(f"severity must be one of {VALID_SEVERITIES}")
        return v


class EventResponse(PydanticBase):
    id: str
    event_type: str
    source: str
    severity: str
    payload: dict
    processed: bool
    created_at: datetime
    model_config = {"from_attributes": True}

    @field_validator("payload", mode="before")
    @classmethod
    def parse_payload(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class ApprovalResponse(PydanticBase):
    id: str
    playbook_id: str
    action_type: str
    escalation_level: str
    target: str
    context: dict
    status: str
    required_approvals: int
    current_approvals: int
    approved_by: list[str]
    timeout_seconds: int
    timeout_action: str
    created_at: datetime
    expires_at: datetime
    resolved_at: datetime | None
    model_config = {"from_attributes": True}

    @field_validator("context", mode="before")
    @classmethod
    def parse_context(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v

    @field_validator("approved_by", mode="before")
    @classmethod
    def parse_approved_by(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class ApproveRequest(PydanticBase):
    approver_id: str


class RejectRequest(PydanticBase):
    approver_id: str
    reason: str


class OverrideRequest(PydanticBase):
    commander_id: str
    decision: str
    reason: str

    @field_validator("decision")
    @classmethod
    def validate_decision(cls, v: str) -> str:
        if v not in {"approve", "reject"}:
            raise ValueError("decision must be 'approve' or 'reject'")
        return v


class AuditEntryResponse(PydanticBase):
    id: str
    timestamp: datetime
    playbook_id: str
    action_type: str
    escalation_level: str
    decision: str
    approved_by: str | None
    target: str
    details: dict
    entry_hash: str
    model_config = {"from_attributes": True}

    @field_validator("details", mode="before")
    @classmethod
    def parse_details(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class ChainVerificationResponse(PydanticBase):
    total_entries: int
    valid_entries: int
    chain_intact: bool
    first_break_index: int | None
    db_file_consistent: bool
