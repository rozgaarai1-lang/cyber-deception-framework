import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String

from app.models.database import Base


# --- SQLAlchemy ORM Models ---

class SegmentORM(Base):
    __tablename__ = "segments"

    id = Column(String, primary_key=True)
    name = Column(String, nullable=False)
    network_id = Column(String, nullable=True)
    subnet = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id = Column(String, nullable=True)


class HoneypotORM(Base):
    __tablename__ = "honeypots"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    container_id = Column(String, nullable=True)
    segment_id = Column(String, nullable=False)
    service_type = Column(String, nullable=False)
    status = Column(String, nullable=False, default="pending")
    host_port = Column(Integer, nullable=False)
    container_image = Column(String, nullable=False)
    fingerprint_profile_id = Column(String, nullable=True)
    credential_bait_ids = Column(String, nullable=True, default="[]")
    hardening_profile_id = Column(String, nullable=True)
    deployment_mode = Column(String, nullable=False, default="container")
    vm_domain_name = Column(String, nullable=True)
    last_log_offset = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    stopped_at = Column(DateTime, nullable=True)
    tenant_id = Column(String, nullable=True)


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
    tenant_id = Column(String, nullable=True)


class FingerprintProfileORM(Base):
    __tablename__ = "fingerprint_profiles"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    service_type = Column(String, nullable=False)
    config = Column(String, nullable=False, default="{}")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id = Column(String, nullable=True)


class CredentialBaitORM(Base):
    __tablename__ = "credential_baits"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(String, nullable=False)
    password = Column(String, nullable=False)
    service_type = Column(String, nullable=False)
    source_description = Column(String, nullable=False)
    times_used = Column(Integer, nullable=False, default=0)
    last_used_at = Column(DateTime, nullable=True)
    last_used_by_ip = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id = Column(String, nullable=True)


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
    fingerprint_profile_id: str | None = None
    credential_bait_ids: list[str] | None = None
    hardening_profile_id: str | None = None
    deployment_mode: str = "container"


class HoneypotResponse(PydanticBase):
    id: str
    container_id: str | None
    segment_id: str
    service_type: str
    status: str
    host_port: int
    container_image: str
    fingerprint_profile_id: str | None = None
    credential_bait_ids: list[str] | None = None
    hardening_profile_id: str | None = None
    deployment_mode: str = "container"
    vm_domain_name: str | None = None
    created_at: datetime
    stopped_at: datetime | None

    model_config = {"from_attributes": True}

    @field_validator("credential_bait_ids", mode="before")
    @classmethod
    def parse_credential_ids(cls, v):
        if isinstance(v, str):
            import json
            return json.loads(v)
        return v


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


class FingerprintProfileResponse(PydanticBase):
    id: str
    name: str
    service_type: str
    config: dict
    created_at: datetime

    model_config = {"from_attributes": True}

    @field_validator("config", mode="before")
    @classmethod
    def parse_config(cls, v):
        if isinstance(v, str):
            import json
            return json.loads(v)
        return v


class FingerprintProfileCreate(PydanticBase):
    name: str
    service_type: str
    config: dict


class FingerprintProfileUpdate(PydanticBase):
    name: str | None = None
    config: dict | None = None


class CredentialBaitResponse(PydanticBase):
    id: str
    username: str
    password: str
    service_type: str
    source_description: str
    times_used: int
    last_used_at: datetime | None
    last_used_by_ip: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class CredentialBaitCreate(PydanticBase):
    username: str
    password: str
    service_type: str
    source_description: str


class CredentialCheckRequest(PydanticBase):
    username: str
    password: str


class DecoyServiceORM(Base):
    __tablename__ = "decoy_services"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    segment_id = Column(String, nullable=False)
    ip_address = Column(String, nullable=False)
    decoy_type = Column(String, nullable=False)
    container_id = Column(String, nullable=True)
    status = Column(String, nullable=False, default="pending")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id = Column(String, nullable=True)


class DecoyServiceResponse(PydanticBase):
    id: str
    segment_id: str
    ip_address: str
    decoy_type: str
    container_id: str | None
    status: str
    created_at: datetime

    model_config = {"from_attributes": True}


class DecoyServiceCreate(PydanticBase):
    segment_id: str
    ip_address: str
    decoy_type: str


class HoneypotLogEntryORM(Base):
    __tablename__ = "honeypot_log_entries"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    honeypot_id = Column(String, nullable=False)
    service_type = Column(String, nullable=False)
    timestamp = Column(DateTime, nullable=False)
    source_ip = Column(String, nullable=False)
    event_type = Column(String, nullable=False)
    session_id = Column(String, nullable=True)
    details = Column(String, nullable=False, default="{}")
    event_generated = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    tenant_id = Column(String, nullable=True)


class HoneypotLogEntryResponse(PydanticBase):
    id: str
    honeypot_id: str
    service_type: str
    timestamp: datetime
    source_ip: str
    event_type: str
    session_id: str | None
    details: dict
    event_generated: bool
    created_at: datetime
    model_config = {"from_attributes": True}

    @field_validator("details", mode="before")
    @classmethod
    def parse_details(cls, v):
        if isinstance(v, str):
            import json
            return json.loads(v)
        return v


class LogStatsResponse(PydanticBase):
    total_entries: int
    unique_ips: int
    event_type_counts: dict[str, int]
    earliest: datetime | None
    latest: datetime | None
