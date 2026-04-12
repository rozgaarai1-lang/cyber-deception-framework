import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.forensics import (
    ForensicArtifactORM,
    ForensicArtifactResponse,
    SessionTimelineEntry,
)


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.mark.asyncio
async def test_create_forensic_artifact(db):
    artifact = ForensicArtifactORM(
        id=str(uuid.uuid4()),
        honeypot_id="hp-1",
        sha256="a" * 64,
        md5="b" * 32,
        file_name="malware.exe",
        file_size=1024,
        file_type="PE32",
        storage_path="/data/artifacts/aa/malware.exe",
        captured_at=datetime.now(timezone.utc),
    )
    db.add(artifact)
    await db.commit()
    result = await db.execute(select(ForensicArtifactORM).where(ForensicArtifactORM.id == artifact.id))
    row = result.scalar_one()
    assert row.file_name == "malware.exe"
    assert row.file_size == 1024


@pytest.mark.asyncio
async def test_artifact_response_parses_vt_json(db):
    artifact = ForensicArtifactORM(
        id=str(uuid.uuid4()),
        honeypot_id="hp-1",
        sha256="c" * 64,
        md5="d" * 32,
        file_name="script.sh",
        file_size=256,
        file_type="script",
        storage_path="/data/artifacts/cc/script.sh",
        captured_at=datetime.now(timezone.utc),
        vt_result='{"malicious": true, "score": 0.9}',
    )
    resp = ForensicArtifactResponse.model_validate(artifact)
    assert resp.vt_result == {"malicious": True, "score": 0.9}


@pytest.mark.asyncio
async def test_artifact_response_null_vt():
    artifact = ForensicArtifactORM(
        id=str(uuid.uuid4()),
        honeypot_id="hp-1",
        sha256="e" * 64,
        md5="f" * 32,
        file_name="data.bin",
        file_size=512,
        file_type="unknown",
        storage_path="/data/artifacts/ee/data.bin",
        captured_at=datetime.now(timezone.utc),
    )
    resp = ForensicArtifactResponse.model_validate(artifact)
    assert resp.vt_result is None


def test_session_timeline_entry():
    entry = SessionTimelineEntry(
        timestamp=datetime.now(timezone.utc),
        entry_type="session_start",
        data={"honeypot_id": "hp-1", "techniques": ["T1059"]},
    )
    assert entry.entry_type == "session_start"
    assert entry.data["honeypot_id"] == "hp-1"
