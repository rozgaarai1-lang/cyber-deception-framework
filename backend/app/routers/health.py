import logging
from datetime import datetime, timezone

from fastapi import APIRouter
from sqlalchemy import text

from app.models.database import async_session_factory
from app.core.config import settings

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get("/health")
async def health_check():
    checks = {}
    overall = "ok"

    # Database
    try:
        async with async_session_factory() as db:
            await db.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception as e:
        checks["database"] = f"error: {str(e)[:100]}"
        overall = "degraded"

    # ML service
    try:
        import httpx
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get(f"{settings.ml_service_url}/health")
            checks["ml_service"] = "ok" if resp.status_code == 200 else "unavailable"
    except Exception:
        checks["ml_service"] = "unavailable"

    # Docker
    try:
        import docker
        client = docker.from_env()
        client.ping()
        checks["docker"] = "ok"
    except Exception:
        checks["docker"] = "unavailable"

    return {
        "status": overall,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "checks": checks,
        "version": "0.1.0",
    }
