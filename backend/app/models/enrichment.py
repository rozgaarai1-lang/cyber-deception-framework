import json
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String

from app.models.database import Base


# --- Enums ---

class AlertStatus(str, Enum):
    open = "open"
    acknowledged = "acknowledged"
    resolved = "resolved"
    suppressed = "suppressed"


class IncidentStatus(str, Enum):
    open = "open"
    investigating = "investigating"
    contained = "contained"
    resolved = "resolved"
    closed = "closed"


class InteractionDepth(str, Enum):
    shallow = "shallow"
    medium = "medium"
    deep = "deep"


VALID_CONNECTOR_TYPES = {"splunk_hec", "elastic", "syslog", "webhook"}
VALID_SEVERITIES = {"low", "medium", "high", "critical"}


# --- ORM Models ---

class AttackerProfileORM(Base):
    __tablename__ = "attacker_profiles"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    ip_address = Column(String, nullable=False, unique=True)
    first_seen = Column(DateTime, nullable=False)
    last_seen = Column(DateTime, nullable=False)
    total_events = Column(Integer, nullable=False, default=0)
    threat_score = Column(Float, nullable=False, default=0.0)
    geo_country = Column(String, nullable=True)
    geo_city = Column(String, nullable=True)
    geo_asn = Column(String, nullable=True)
    ttps = Column(String, nullable=False, default="[]")
    known_threat_intel = Column(String, nullable=False, default="{}")
    is_known_malicious = Column(Boolean, nullable=False, default=False)
    false_positive = Column(Boolean, nullable=False, default=False)
    notes = Column(String, nullable=True)
    tenant_id = Column(String, nullable=True)


class AttackerSessionORM(Base):
    __tablename__ = "attacker_sessions"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    attacker_id = Column(String, nullable=False)
    honeypot_id = Column(String, nullable=False)
    event_ids = Column(String, nullable=False, default="[]")
    started_at = Column(DateTime, nullable=False)
    ended_at = Column(DateTime, nullable=True)
    techniques_observed = Column(String, nullable=False, default="[]")
    interaction_depth = Column(String, nullable=False, default="shallow")
    deception_awareness_score = Column(Float, nullable=False, default=0.0)
    tenant_id = Column(String, nullable=True)


class AlertORM(Base):
    __tablename__ = "alerts"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    status = Column(String, nullable=False, default="open")
    source_event_ids = Column(String, nullable=False, default="[]")
    attacker_id = Column(String, nullable=True)
    incident_id = Column(String, nullable=True)
    enrichment_data = Column(String, nullable=False, default="{}")
    correlation_rule = Column(String, nullable=True)
    dedup_hash = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    acknowledged_by = Column(String, nullable=True)
    resolved_by = Column(String, nullable=True)
    suppressed_until = Column(DateTime, nullable=True)
    tenant_id = Column(String, nullable=True)


class IncidentORM(Base):
    __tablename__ = "incidents"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    status = Column(String, nullable=False, default="open")
    alert_ids = Column(String, nullable=False, default="[]")
    attacker_ids = Column(String, nullable=False, default="[]")
    escalation_level = Column(String, nullable=False, default="low")
    auto_escalated = Column(Boolean, nullable=False, default=False)
    assigned_to = Column(String, nullable=True)
    resolution_notes = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id = Column(String, nullable=True)


class SIEMConnectorConfigORM(Base):
    __tablename__ = "siem_connector_configs"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    connector_type = Column(String, nullable=False)
    config = Column(String, nullable=False, default="{}")
    enabled = Column(Boolean, nullable=False, default=True)
    health_status = Column(String, nullable=False, default="unknown")
    error_count = Column(Integer, nullable=False, default=0)
    last_success_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id = Column(String, nullable=True)


# --- Pydantic Response Schemas ---

class AttackerProfileResponse(PydanticBase):
    id: str
    ip_address: str
    first_seen: datetime
    last_seen: datetime
    total_events: int
    threat_score: float
    geo_country: Optional[str]
    geo_city: Optional[str]
    geo_asn: Optional[str]
    ttps: list
    known_threat_intel: dict
    is_known_malicious: bool
    false_positive: bool
    notes: Optional[str]
    model_config = {"from_attributes": True}

    @field_validator("ttps", mode="before")
    @classmethod
    def parse_ttps(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v

    @field_validator("known_threat_intel", mode="before")
    @classmethod
    def parse_known_threat_intel(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class AttackerSessionResponse(PydanticBase):
    id: str
    attacker_id: str
    honeypot_id: str
    event_ids: list
    started_at: datetime
    ended_at: Optional[datetime]
    techniques_observed: list
    interaction_depth: str
    deception_awareness_score: float
    model_config = {"from_attributes": True}

    @field_validator("event_ids", mode="before")
    @classmethod
    def parse_event_ids(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v

    @field_validator("techniques_observed", mode="before")
    @classmethod
    def parse_techniques_observed(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class AlertResponse(PydanticBase):
    id: str
    title: str
    severity: str
    status: str
    source_event_ids: list
    attacker_id: Optional[str]
    incident_id: Optional[str]
    enrichment_data: dict
    correlation_rule: Optional[str]
    dedup_hash: Optional[str]
    created_at: datetime
    updated_at: datetime
    acknowledged_by: Optional[str]
    resolved_by: Optional[str]
    suppressed_until: Optional[datetime]
    model_config = {"from_attributes": True}

    @field_validator("source_event_ids", mode="before")
    @classmethod
    def parse_source_event_ids(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v

    @field_validator("enrichment_data", mode="before")
    @classmethod
    def parse_enrichment_data(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class IncidentResponse(PydanticBase):
    id: str
    title: str
    severity: str
    status: str
    alert_ids: list
    attacker_ids: list
    escalation_level: str
    auto_escalated: bool
    assigned_to: Optional[str]
    resolution_notes: Optional[str]
    created_at: datetime
    updated_at: datetime
    model_config = {"from_attributes": True}

    @field_validator("alert_ids", mode="before")
    @classmethod
    def parse_alert_ids(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v

    @field_validator("attacker_ids", mode="before")
    @classmethod
    def parse_attacker_ids(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class SIEMConnectorResponse(PydanticBase):
    id: str
    name: str
    connector_type: str
    config: dict
    enabled: bool
    health_status: str
    error_count: int
    last_success_at: Optional[datetime]
    created_at: datetime
    model_config = {"from_attributes": True}

    @field_validator("config", mode="before")
    @classmethod
    def parse_config(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


# --- Pydantic Request Schemas ---

class AcknowledgeRequest(PydanticBase):
    analyst_id: str


class ResolveAlertRequest(PydanticBase):
    analyst_id: str
    notes: Optional[str] = None


class SuppressRequest(PydanticBase):
    duration_minutes: int


class ResolveIncidentRequest(PydanticBase):
    analyst_id: str
    resolution_notes: Optional[str] = None


class EscalateIncidentRequest(PydanticBase):
    analyst_id: str
    new_severity: str

    @field_validator("new_severity")
    @classmethod
    def validate_severity(cls, v: str) -> str:
        if v not in VALID_SEVERITIES:
            raise ValueError(f"new_severity must be one of {VALID_SEVERITIES}")
        return v


class AttackerNoteRequest(PydanticBase):
    analyst_id: str
    note: str


class SIEMConnectorCreate(PydanticBase):
    name: str
    connector_type: str
    config: dict
    enabled: bool = True

    @field_validator("connector_type")
    @classmethod
    def validate_connector_type(cls, v: str) -> str:
        if v not in VALID_CONNECTOR_TYPES:
            raise ValueError(f"connector_type must be one of {VALID_CONNECTOR_TYPES}")
        return v


class SIEMConnectorUpdate(PydanticBase):
    name: Optional[str] = None
    connector_type: Optional[str] = None
    config: Optional[dict] = None
    enabled: Optional[bool] = None

    @field_validator("connector_type")
    @classmethod
    def validate_connector_type(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v not in VALID_CONNECTOR_TYPES:
            raise ValueError(f"connector_type must be one of {VALID_CONNECTOR_TYPES}")
        return v
