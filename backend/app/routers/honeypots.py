import docker
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.honeypot import (
    HoneypotCreate,
    HoneypotLogEntryORM,
    HoneypotLogEntryResponse,
    HoneypotORM,
    HoneypotResponse,
    LogStatsResponse,
)
from app.services.container_configs import VALID_SERVICE_TYPES
from app.services.honeypot_manager import HoneypotManager

router = APIRouter(prefix="/honeypots", tags=["honeypots"])


def get_docker_client() -> docker.DockerClient:
    return docker.from_env()


@router.post("", response_model=HoneypotResponse, status_code=201)
async def deploy_honeypot(
    request: HoneypotCreate,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
    _: CurrentUser = Depends(require_role("responder")),
):
    if request.service_type not in VALID_SERVICE_TYPES:
        raise HTTPException(status_code=422, detail=f"Invalid service type: {request.service_type}")

    if request.deployment_mode == "vm":
        from app.services.vm_manager import VMManager
        vm = VMManager(db)
        try:
            honeypot = await vm.deploy(
                request.segment_id, request.service_type,
                hardening_profile_id=request.hardening_profile_id or "",
            )
        except RuntimeError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=404, detail=str(e))
        return HoneypotResponse.model_validate(honeypot)
    else:
        hm = HoneypotManager(docker_client, db)
        try:
            honeypot = await hm.deploy(
                request.segment_id, request.service_type,
                fingerprint_profile_id=request.fingerprint_profile_id,
                credential_bait_ids=request.credential_bait_ids,
                hardening_profile_id=request.hardening_profile_id,
            )
        except ValueError as e:
            raise HTTPException(status_code=404, detail=str(e))
        return HoneypotResponse.model_validate(honeypot)


@router.get("", response_model=list[HoneypotResponse])
async def list_honeypots(db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    result = await db.execute(select(HoneypotORM))
    return [HoneypotResponse.model_validate(h) for h in result.scalars().all()]


@router.get("/{honeypot_id}", response_model=HoneypotResponse)
async def get_honeypot(honeypot_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    result = await db.execute(
        select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
    )
    hp = result.scalar_one_or_none()
    if not hp:
        raise HTTPException(status_code=404, detail="Honeypot not found")
    return HoneypotResponse.model_validate(hp)


@router.get("/{honeypot_id}/logs")
async def get_honeypot_logs(
    honeypot_id: str,
    tail: int = 100,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
    _: CurrentUser = Depends(require_role("viewer")),
):
    hm = HoneypotManager(docker_client, db)
    try:
        logs = await hm.get_logs(honeypot_id, tail=tail)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return {"honeypot_id": honeypot_id, "logs": logs}


@router.post("/{honeypot_id}/stop", response_model=HoneypotResponse)
async def stop_honeypot(
    honeypot_id: str,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
    _: CurrentUser = Depends(require_role("responder")),
):
    # Check deployment mode
    result_check = await db.execute(select(HoneypotORM).where(HoneypotORM.id == honeypot_id))
    hp_check = result_check.scalar_one_or_none()
    if hp_check and hp_check.deployment_mode == "vm":
        from app.services.vm_manager import VMManager
        vm = VMManager(db)
        try:
            honeypot = await vm.stop(honeypot_id)
        except ValueError as e:
            raise HTTPException(status_code=404, detail=str(e))
        return HoneypotResponse.model_validate(honeypot)

    hm = HoneypotManager(docker_client, db)
    try:
        honeypot = await hm.stop(honeypot_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return HoneypotResponse.model_validate(honeypot)


@router.delete("/{honeypot_id}", status_code=204)
async def remove_honeypot(
    honeypot_id: str,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
    _: CurrentUser = Depends(require_role("responder")),
):
    # Check deployment mode
    result_check = await db.execute(select(HoneypotORM).where(HoneypotORM.id == honeypot_id))
    hp_check = result_check.scalar_one_or_none()
    if hp_check and hp_check.deployment_mode == "vm":
        from app.services.vm_manager import VMManager
        vm = VMManager(db)
        try:
            await vm.remove(honeypot_id)
        except ValueError as e:
            raise HTTPException(status_code=404, detail=str(e))
        return

    hm = HoneypotManager(docker_client, db)
    try:
        await hm.remove(honeypot_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/{honeypot_id}/logs/parsed", response_model=list[HoneypotLogEntryResponse])
async def get_parsed_logs(
    honeypot_id: str,
    event_type: str | None = Query(None),
    source_ip: str | None = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    stmt = select(HoneypotLogEntryORM).where(
        HoneypotLogEntryORM.honeypot_id == honeypot_id
    )
    if event_type:
        stmt = stmt.where(HoneypotLogEntryORM.event_type == event_type)
    if source_ip:
        stmt = stmt.where(HoneypotLogEntryORM.source_ip == source_ip)
    stmt = stmt.order_by(HoneypotLogEntryORM.timestamp.desc()).limit(limit)
    result = await db.execute(stmt)
    return [HoneypotLogEntryResponse.model_validate(e) for e in result.scalars().all()]


@router.get("/{honeypot_id}/logs/parsed/stats", response_model=LogStatsResponse)
async def get_parsed_log_stats(
    honeypot_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    base = select(HoneypotLogEntryORM).where(
        HoneypotLogEntryORM.honeypot_id == honeypot_id
    )

    # total entries
    count_result = await db.execute(
        select(func.count(HoneypotLogEntryORM.id)).where(
            HoneypotLogEntryORM.honeypot_id == honeypot_id
        )
    )
    total_entries = count_result.scalar() or 0

    # unique IPs
    ip_result = await db.execute(
        select(func.count(func.distinct(HoneypotLogEntryORM.source_ip))).where(
            HoneypotLogEntryORM.honeypot_id == honeypot_id
        )
    )
    unique_ips = ip_result.scalar() or 0

    # event type counts
    type_result = await db.execute(
        select(
            HoneypotLogEntryORM.event_type,
            func.count(HoneypotLogEntryORM.id),
        )
        .where(HoneypotLogEntryORM.honeypot_id == honeypot_id)
        .group_by(HoneypotLogEntryORM.event_type)
    )
    event_type_counts = {row[0]: row[1] for row in type_result.all()}

    # earliest / latest
    time_result = await db.execute(
        select(
            func.min(HoneypotLogEntryORM.timestamp),
            func.max(HoneypotLogEntryORM.timestamp),
        ).where(HoneypotLogEntryORM.honeypot_id == honeypot_id)
    )
    row = time_result.one()
    earliest = row[0]
    latest = row[1]

    return LogStatsResponse(
        total_entries=total_entries,
        unique_ips=unique_ips,
        event_type_counts=event_type_counts,
        earliest=earliest,
        latest=latest,
    )
