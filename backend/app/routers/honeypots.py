import docker
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.honeypot import HoneypotCreate, HoneypotORM, HoneypotResponse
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

    hm = HoneypotManager(docker_client, db)
    try:
        honeypot = await hm.deploy(
            request.segment_id, request.service_type,
            fingerprint_profile_id=request.fingerprint_profile_id,
            credential_bait_ids=request.credential_bait_ids,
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
    hm = HoneypotManager(docker_client, db)
    try:
        await hm.remove(honeypot_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
