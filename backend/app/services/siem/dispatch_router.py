"""Dispatch router — fans out alerts to all enabled SIEM connectors."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.enrichment import AlertORM, IncidentORM, SIEMConnectorConfigORM
from app.services.siem.connectors import CONNECTOR_CLASSES


class DispatchRouter:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def dispatch(
        self, alert: AlertORM, incident: IncidentORM | None = None
    ) -> list[dict[str, Any]]:
        stmt = select(SIEMConnectorConfigORM).where(
            SIEMConnectorConfigORM.enabled == True,  # noqa: E712
            SIEMConnectorConfigORM.health_status != "unhealthy",
        )
        result = await self.db.execute(stmt)
        configs = result.scalars().all()

        results: list[dict[str, Any]] = []
        for cfg in configs:
            connector_cls = CONNECTOR_CLASSES.get(cfg.connector_type)
            if connector_cls is None:
                results.append({
                    "connector_name": cfg.name,
                    "connector_type": cfg.connector_type,
                    "success": False,
                    "error": f"Unknown connector type: {cfg.connector_type}",
                })
                continue

            config_dict = json.loads(cfg.config) if isinstance(cfg.config, str) else cfg.config
            connector = connector_cls(config_dict)

            payload = connector.serialize(alert, incident)
            dispatch_result = await connector.dispatch(payload)

            if dispatch_result.success:
                cfg.error_count = 0
                cfg.health_status = "healthy"
                cfg.last_dispatch_at = datetime.now(timezone.utc)
            else:
                cfg.error_count = (cfg.error_count or 0) + 1
                if cfg.error_count >= settings.siem_unhealthy_threshold:
                    cfg.health_status = "unhealthy"

            results.append({
                "connector_name": cfg.name,
                "connector_type": cfg.connector_type,
                "success": dispatch_result.success,
                "error": dispatch_result.error,
            })

        await self.db.commit()
        return results
