"""Scoped database session that enforces tenant isolation automatically."""

from __future__ import annotations

from sqlalchemy import or_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql import Select

from app.models.honeypot import (
    SegmentORM, HoneypotORM, CredentialBaitORM, DecoyServiceORM,
    DeploymentSuggestionORM, FingerprintProfileORM, HoneypotLogEntryORM,
)
from app.models.response import EventORM, ApprovalRequestORM, AuditLogORM
from app.models.containment import ContainmentRecordORM, FirewallRuleORM, SinkholeEntryORM
from app.models.enrichment import (
    AttackerProfileORM, AttackerSessionORM, AlertORM, IncidentORM, SIEMConnectorConfigORM,
)
from app.models.campaign import DeceptionCampaignORM
from app.models.forensics import ForensicArtifactORM
from app.models.hardening import HardeningProfileORM
from app.models.simulation import SimulationRunORM
from app.models.vm_image import VMImageORM


TENANT_SCOPED_MODELS = {
    SegmentORM, HoneypotORM, CredentialBaitORM, DecoyServiceORM,
    DeploymentSuggestionORM, HoneypotLogEntryORM,
    EventORM, ApprovalRequestORM, AuditLogORM,
    ContainmentRecordORM, FirewallRuleORM, SinkholeEntryORM,
    AttackerProfileORM, AttackerSessionORM, AlertORM, IncidentORM, SIEMConnectorConfigORM,
    DeceptionCampaignORM, ForensicArtifactORM,
}

TENANT_TIERED_MODELS = {
    FingerprintProfileORM, HardeningProfileORM, SimulationRunORM, VMImageORM,
}

ALL_TENANT_MODELS = TENANT_SCOPED_MODELS | TENANT_TIERED_MODELS


def _get_model_from_statement(stmt) -> type | None:
    """Extract the primary ORM model class from a SQLAlchemy select statement."""
    if not isinstance(stmt, Select):
        return None
    # Try column entities first (most common: select(Model))
    try:
        for entity in stmt.column_descriptions:
            ent = entity.get("entity")
            if ent and hasattr(ent, "__tablename__"):
                return ent
    except Exception:
        pass
    # Fallback: check froms
    for frm in stmt.froms:
        entity = getattr(frm, "entity_namespace", None)
        if entity and hasattr(entity, "__tablename__"):
            return entity
    return None


class TenantDB:
    """Wraps AsyncSession with automatic tenant scoping."""

    def __init__(self, session: AsyncSession, tenant_id: str | None, scoped: bool = True):
        self._session = session
        self.tenant_id = tenant_id
        self.scoped = scoped

    def add(self, instance, _warn=True):
        model_cls = type(instance)
        if self.scoped and self.tenant_id and model_cls in ALL_TENANT_MODELS:
            if not getattr(instance, "tenant_id", None):
                instance.tenant_id = self.tenant_id
        self._session.add(instance, _warn=_warn)

    async def execute(self, stmt, *args, **kwargs):
        if self.scoped and self.tenant_id and isinstance(stmt, Select):
            model = _get_model_from_statement(stmt)
            if model and model in TENANT_SCOPED_MODELS:
                stmt = stmt.where(model.tenant_id == self.tenant_id)
            elif model and model in TENANT_TIERED_MODELS:
                stmt = stmt.where(
                    or_(model.tenant_id == self.tenant_id, model.tenant_id == None)  # noqa: E711
                )
        return await self._session.execute(stmt, *args, **kwargs)

    async def commit(self):
        await self._session.commit()

    async def flush(self, objects=None):
        await self._session.flush(objects)

    async def refresh(self, instance, attribute_names=None, with_for_update=None):
        await self._session.refresh(instance, attribute_names, with_for_update)

    async def delete(self, instance):
        await self._session.delete(instance)

    async def get(self, entity, ident, **kwargs):
        return await self._session.get(entity, ident, **kwargs)

    def __getattr__(self, name):
        return getattr(self._session, name)


# --- FastAPI dependency ---

from fastapi import Depends
from app.models.database import get_db
from app.core.security import CurrentUser, get_current_user


async def get_tenant_db(
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> TenantDB:
    if user.tenant_id is None:
        return TenantDB(db, tenant_id=None, scoped=False)
    return TenantDB(db, tenant_id=user.tenant_id, scoped=True)
