import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.enrichment import (
    AlertORM,
    SIEMConnectorConfigORM,
    SIEMConnectorCreate,
    SIEMConnectorResponse,
    SIEMConnectorUpdate,
)
from app.services.siem.connectors import CONNECTOR_CLASSES

router = APIRouter(prefix="/siem", tags=["siem"])


@router.get("/connectors", response_model=list[SIEMConnectorResponse])
async def list_connectors(db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    result = await db.execute(
        select(SIEMConnectorConfigORM).order_by(SIEMConnectorConfigORM.created_at.desc())
    )
    return [SIEMConnectorResponse.model_validate(c) for c in result.scalars().all()]


@router.post("/connectors", response_model=SIEMConnectorResponse, status_code=201)
async def create_connector(body: SIEMConnectorCreate, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("commander"))):
    connector = SIEMConnectorConfigORM(
        id=str(uuid.uuid4()),
        name=body.name,
        connector_type=body.connector_type,
        config=json.dumps(body.config),
        enabled=body.enabled,
        health_status="unknown",
        error_count=0,
        created_at=datetime.now(timezone.utc),
    )
    db.add(connector)
    await db.commit()
    return SIEMConnectorResponse.model_validate(connector)


@router.put("/connectors/{connector_id}", response_model=SIEMConnectorResponse)
async def update_connector(
    connector_id: str, body: SIEMConnectorUpdate, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(
        select(SIEMConnectorConfigORM).where(SIEMConnectorConfigORM.id == connector_id)
    )
    connector = result.scalar_one_or_none()
    if not connector:
        raise HTTPException(status_code=404, detail="Connector not found")
    if body.name is not None:
        connector.name = body.name
    if body.connector_type is not None:
        connector.connector_type = body.connector_type
    if body.config is not None:
        connector.config = json.dumps(body.config)
    if body.enabled is not None:
        connector.enabled = body.enabled
    await db.commit()
    return SIEMConnectorResponse.model_validate(connector)


@router.delete("/connectors/{connector_id}", status_code=204)
async def delete_connector(connector_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("commander"))):
    result = await db.execute(
        select(SIEMConnectorConfigORM).where(SIEMConnectorConfigORM.id == connector_id)
    )
    connector = result.scalar_one_or_none()
    if not connector:
        raise HTTPException(status_code=404, detail="Connector not found")
    await db.delete(connector)
    await db.commit()


@router.get("/connectors/{connector_id}/health")
async def check_connector_health(connector_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("commander"))):
    result = await db.execute(
        select(SIEMConnectorConfigORM).where(SIEMConnectorConfigORM.id == connector_id)
    )
    connector = result.scalar_one_or_none()
    if not connector:
        raise HTTPException(status_code=404, detail="Connector not found")

    connector_cls = CONNECTOR_CLASSES.get(connector.connector_type)
    if not connector_cls:
        raise HTTPException(status_code=400, detail=f"Unknown connector type: {connector.connector_type}")

    config_dict = json.loads(connector.config) if isinstance(connector.config, str) else connector.config
    instance = connector_cls(config_dict)
    health_status = await instance.health_check()

    connector.health_status = health_status
    await db.commit()

    return {"connector_id": connector_id, "health_status": health_status}


@router.post("/connectors/{connector_id}/test")
async def test_connector(connector_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("commander"))):
    result = await db.execute(
        select(SIEMConnectorConfigORM).where(SIEMConnectorConfigORM.id == connector_id)
    )
    connector = result.scalar_one_or_none()
    if not connector:
        raise HTTPException(status_code=404, detail="Connector not found")

    connector_cls = CONNECTOR_CLASSES.get(connector.connector_type)
    if not connector_cls:
        raise HTTPException(status_code=400, detail=f"Unknown connector type: {connector.connector_type}")

    # Create a test alert
    test_alert = AlertORM(
        id=f"test-{uuid.uuid4()}",
        title="SIEM Connector Test",
        severity="low",
        status="open",
        source_event_ids="[]",
        enrichment_data="{}",
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )

    config_dict = json.loads(connector.config) if isinstance(connector.config, str) else connector.config
    instance = connector_cls(config_dict)
    payload = instance.serialize(test_alert)
    dispatch_result = await instance.dispatch(payload)

    return {"success": dispatch_result.success, "error": dispatch_result.error or None}
