import docker
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.honeypot import (
    HoneypotORM,
    HoneypotResponse,
    SegmentCreate,
    SegmentORM,
    SegmentResponse,
)
from app.services.network_manager import NetworkManager

router = APIRouter(prefix="/segments", tags=["segments"])


def get_docker_client() -> docker.DockerClient:
    return docker.from_env()


@router.post("", response_model=SegmentResponse, status_code=201)
async def create_segment(
    segment: SegmentCreate,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
    _: CurrentUser = Depends(require_role("responder")),
):
    existing = await db.execute(select(SegmentORM).where(SegmentORM.id == segment.id))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail=f"Segment {segment.id} already exists")

    nm = NetworkManager(docker_client)
    network_id = await nm.create_segment_network(segment.id, segment.subnet)

    orm = SegmentORM(
        id=segment.id,
        name=segment.name,
        network_id=network_id,
        subnet=segment.subnet,
    )
    db.add(orm)
    await db.commit()
    return SegmentResponse.model_validate(orm)


@router.get("", response_model=list[SegmentResponse])
async def list_segments(db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    result = await db.execute(select(SegmentORM))
    segments = result.scalars().all()

    responses = []
    for seg in segments:
        count_result = await db.execute(
            select(func.count()).select_from(HoneypotORM).where(
                HoneypotORM.segment_id == seg.id,
                HoneypotORM.status.in_(["pending", "running"]),
            )
        )
        count = count_result.scalar()
        resp = SegmentResponse.model_validate(seg)
        resp.honeypot_count = count
        responses.append(resp)
    return responses


@router.get("/{segment_id}", response_model=dict)
async def get_segment(segment_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    result = await db.execute(select(SegmentORM).where(SegmentORM.id == segment_id))
    seg = result.scalar_one_or_none()
    if not seg:
        raise HTTPException(status_code=404, detail="Segment not found")

    hp_result = await db.execute(
        select(HoneypotORM).where(HoneypotORM.segment_id == segment_id)
    )
    honeypots = hp_result.scalars().all()

    return {
        "segment": SegmentResponse.model_validate(seg).model_dump(),
        "honeypots": [HoneypotResponse.model_validate(h).model_dump() for h in honeypots],
    }


@router.delete("/{segment_id}", status_code=204)
async def delete_segment(
    segment_id: str,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
    _: CurrentUser = Depends(require_role("responder")),
):
    result = await db.execute(select(SegmentORM).where(SegmentORM.id == segment_id))
    seg = result.scalar_one_or_none()
    if not seg:
        raise HTTPException(status_code=404, detail="Segment not found")

    from app.services.honeypot_manager import HoneypotManager
    hm = HoneypotManager(docker_client, db)
    hp_result = await db.execute(
        select(HoneypotORM).where(HoneypotORM.segment_id == segment_id)
    )
    for hp in hp_result.scalars().all():
        await hm.remove(hp.id)

    nm = NetworkManager(docker_client)
    await nm.remove_segment_network(segment_id)

    await db.delete(seg)
    await db.commit()
