from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.vm_image import (
    VMImageCreate,
    VMImageORM,
    VMImageResponse,
    VMImageUpdate,
)
from app.services.vm_image_registry import VMImageRegistry

router = APIRouter(prefix="/vm-images", tags=["vm-images"])


@router.get("", response_model=list[VMImageResponse])
async def list_images(
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    result = await db.execute(select(VMImageORM))
    return [VMImageResponse.model_validate(img) for img in result.scalars().all()]


@router.get("/{image_id}", response_model=VMImageResponse)
async def get_image(
    image_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    result = await db.execute(
        select(VMImageORM).where(VMImageORM.id == image_id)
    )
    image = result.scalar_one_or_none()
    if not image:
        raise HTTPException(status_code=404, detail="VM image not found")
    return VMImageResponse.model_validate(image)


@router.post("", response_model=VMImageResponse, status_code=201)
async def register_image(
    request: VMImageCreate,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    registry = VMImageRegistry(db)
    image = await registry.register_image(
        os_template=request.os_template,
        image_path=request.image_path,
        vcpus=request.vcpus,
        memory_mb=request.memory_mb,
    )
    return VMImageResponse.model_validate(image)


@router.put("/{image_id}", response_model=VMImageResponse)
async def update_image(
    image_id: str,
    request: VMImageUpdate,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(
        select(VMImageORM).where(VMImageORM.id == image_id)
    )
    image = result.scalar_one_or_none()
    if not image:
        raise HTTPException(status_code=404, detail="VM image not found")
    if request.os_template is not None:
        image.os_template = request.os_template
    if request.image_path is not None:
        image.image_path = request.image_path
    if request.size_bytes is not None:
        image.size_bytes = request.size_bytes
    if request.checksum_sha256 is not None:
        image.checksum_sha256 = request.checksum_sha256
    if request.status is not None:
        image.status = request.status
    if request.vcpus is not None:
        image.vcpus = request.vcpus
    if request.memory_mb is not None:
        image.memory_mb = request.memory_mb
    await db.commit()
    await db.refresh(image)
    return VMImageResponse.model_validate(image)


@router.delete("/{image_id}", status_code=204)
async def delete_image(
    image_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(
        select(VMImageORM).where(VMImageORM.id == image_id)
    )
    image = result.scalar_one_or_none()
    if not image:
        raise HTTPException(status_code=404, detail="VM image not found")
    await db.delete(image)
    await db.commit()
