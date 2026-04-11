import docker
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.honeypot import DecoyServiceCreate, DecoyServiceORM, DecoyServiceResponse
from app.services.decoy_network import DecoyNetworkManager

router = APIRouter(prefix="/decoys", tags=["decoys"])


def get_docker_client() -> docker.DockerClient:
    return docker.from_env()


@router.get("", response_model=list[DecoyServiceResponse])
async def list_decoys(
    segment_id: str | None = None, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer")),
):
    query = select(DecoyServiceORM)
    if segment_id:
        query = query.where(DecoyServiceORM.segment_id == segment_id)
    result = await db.execute(query)
    return [DecoyServiceResponse.model_validate(d) for d in result.scalars().all()]


@router.post("", response_model=DecoyServiceResponse, status_code=201)
async def deploy_decoy(
    req: DecoyServiceCreate,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
    _: CurrentUser = Depends(require_role("responder")),
):
    mgr = DecoyNetworkManager(docker_client, db)
    try:
        decoy = await mgr.deploy_decoy(req.segment_id, req.ip_address, req.decoy_type)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return DecoyServiceResponse.model_validate(decoy)


@router.delete("/{decoy_id}", status_code=204)
async def remove_decoy(
    decoy_id: str,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
    _: CurrentUser = Depends(require_role("responder")),
):
    mgr = DecoyNetworkManager(docker_client, db)
    try:
        await mgr.remove(decoy_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return Response(status_code=204)
