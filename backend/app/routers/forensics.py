import io
import json
import re

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.forensics import ForensicArtifactORM, ForensicArtifactResponse, SessionTimelineEntry
from app.services.forensic_service import ForensicService

router = APIRouter(prefix="/forensics", tags=["forensics"])

SHA256_PATTERN = r"^[a-f0-9]{64}$"


def _sanitize_filename(name: str) -> str:
    """Strip path separators, control chars, and quotes from a filename."""
    name = re.sub(r'[/\\:*?"<>|\x00-\x1f]', "_", name)
    return name or "artifact"


@router.get("/timeline/{attacker_id}", response_model=list[SessionTimelineEntry])
async def get_timeline(
    attacker_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    svc = ForensicService(db)
    return await svc.get_timeline(attacker_id)


@router.get("/timeline/{attacker_id}/{session_id}", response_model=list[SessionTimelineEntry])
async def get_session_timeline(
    attacker_id: str,
    session_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    svc = ForensicService(db)
    return await svc.get_timeline(attacker_id, session_id=session_id)


@router.get("/artifacts", response_model=list[ForensicArtifactResponse])
async def list_artifacts(
    attacker_id: str | None = Query(None),
    honeypot_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    svc = ForensicService(db)
    artifacts = await svc.list_artifacts(attacker_id=attacker_id, honeypot_id=honeypot_id)
    return [ForensicArtifactResponse.model_validate(a) for a in artifacts]


@router.get("/artifacts/{sha256}", response_model=ForensicArtifactResponse)
async def get_artifact(
    sha256: str = Path(pattern=SHA256_PATTERN),
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("analyst")),
):
    result = await db.execute(
        select(ForensicArtifactORM).where(ForensicArtifactORM.sha256 == sha256)
    )
    artifact = result.scalar_one_or_none()
    if not artifact:
        raise HTTPException(status_code=404, detail="Artifact not found")
    return ForensicArtifactResponse.model_validate(artifact)


@router.get("/artifacts/{sha256}/download")
async def download_artifact(
    sha256: str = Path(pattern=SHA256_PATTERN),
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("analyst")),
):
    result = await db.execute(
        select(ForensicArtifactORM).where(ForensicArtifactORM.sha256 == sha256)
    )
    artifact = result.scalar_one_or_none()
    if not artifact:
        raise HTTPException(status_code=404, detail="Artifact not found")

    svc = ForensicService(db)
    content = await svc.get_artifact_content(sha256)
    if content is None:
        raise HTTPException(status_code=404, detail="Artifact file not found on disk")

    return StreamingResponse(
        io.BytesIO(content),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{_sanitize_filename(artifact.file_name)}"'},
    )


@router.post("/artifacts/{sha256}/analyze", response_model=ForensicArtifactResponse)
async def analyze_artifact(
    sha256: str = Path(pattern=SHA256_PATTERN),
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("responder")),
):
    result = await db.execute(
        select(ForensicArtifactORM).where(ForensicArtifactORM.sha256 == sha256)
    )
    artifact = result.scalar_one_or_none()
    if not artifact:
        raise HTTPException(status_code=404, detail="Artifact not found")

    from app.services.enrichment.threat_feeds.virustotal import VirusTotalFeed
    vt = VirusTotalFeed()
    try:
        vt_result = await vt.lookup_hash(sha256)
        artifact.vt_result = json.dumps(vt_result) if vt_result else None
    except Exception:
        artifact.vt_result = json.dumps({"error": "VirusTotal lookup failed"})
    await db.commit()
    return ForensicArtifactResponse.model_validate(artifact)
