import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import AttackerProfileORM, AttackerSessionORM
from app.models.forensics import ForensicArtifactORM
from app.models.honeypot import HoneypotLogEntryORM
from app.services.forensic_service import ForensicService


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


@pytest.fixture
def svc(db):
    return ForensicService(db)


@pytest.mark.asyncio
async def test_capture_artifact_pe(db, svc, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.forensic_service.settings.artifacts_dir", str(tmp_path))
    content = b"MZ" + b"\x00" * 100
    art = await svc.capture_artifact("hp-1", "atk-1", "sess-1", content, "malware.exe")
    assert art.file_type == "PE32"
    assert art.file_size == 102
    assert art.sha256 is not None
    assert art.md5 is not None


@pytest.mark.asyncio
async def test_capture_artifact_elf(db, svc, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.forensic_service.settings.artifacts_dir", str(tmp_path))
    content = b"\x7fELF" + b"\x00" * 50
    art = await svc.capture_artifact("hp-1", None, None, content, "binary")
    assert art.file_type == "ELF"


@pytest.mark.asyncio
async def test_capture_artifact_script(db, svc, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.forensic_service.settings.artifacts_dir", str(tmp_path))
    content = b"#!/bin/bash\necho hello"
    art = await svc.capture_artifact("hp-1", None, None, content, "payload.sh")
    assert art.file_type == "script"


@pytest.mark.asyncio
async def test_capture_artifact_dedup(db, svc, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.forensic_service.settings.artifacts_dir", str(tmp_path))
    content = b"MZ" + b"\x00" * 100
    art1 = await svc.capture_artifact("hp-1", "atk-1", None, content, "malware.exe")
    art2 = await svc.capture_artifact("hp-2", "atk-2", None, content, "malware_copy.exe")
    assert art1.id == art2.id


@pytest.mark.asyncio
async def test_list_artifacts_filter(db, svc, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.forensic_service.settings.artifacts_dir", str(tmp_path))
    await svc.capture_artifact("hp-1", "atk-1", None, b"MZaaa", "a.exe")
    await svc.capture_artifact("hp-2", "atk-2", None, b"MZbbb", "b.exe")

    all_arts = await svc.list_artifacts()
    assert len(all_arts) == 2

    filtered = await svc.list_artifacts(attacker_id="atk-1")
    assert len(filtered) == 1
    assert filtered[0].file_name == "a.exe"


@pytest.mark.asyncio
async def test_get_artifact_content(db, svc, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.forensic_service.settings.artifacts_dir", str(tmp_path))
    content = b"MZ" + b"\x00" * 50
    art = await svc.capture_artifact("hp-1", None, None, content, "test.exe")
    data = await svc.get_artifact_content(art.sha256)
    assert data == content

    missing = await svc.get_artifact_content("0" * 64)
    assert missing is None


@pytest.mark.asyncio
async def test_get_timeline(db, svc, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.forensic_service.settings.artifacts_dir", str(tmp_path))

    now = datetime.now(timezone.utc)
    attacker_id = str(uuid.uuid4())

    # Create attacker profile
    profile = AttackerProfileORM(
        id=attacker_id,
        ip_address="10.0.0.5",
        first_seen=now,
        last_seen=now,
        total_events=3,
        threat_score=0.7,
    )
    db.add(profile)

    # Create session
    sess = AttackerSessionORM(
        id=str(uuid.uuid4()),
        attacker_id=attacker_id,
        honeypot_id="hp-1",
        started_at=now,
        ended_at=now,
        techniques_observed='["T1059"]',
    )
    db.add(sess)

    # Create log entry
    log = HoneypotLogEntryORM(
        id=str(uuid.uuid4()),
        honeypot_id="hp-1",
        service_type="cowrie",
        timestamp=now,
        source_ip="10.0.0.5",
        event_type="login_attempt",
        details='{"username": "root"}',
    )
    db.add(log)
    await db.commit()

    # Capture an artifact
    await svc.capture_artifact("hp-1", attacker_id, sess.id, b"MZtest", "payload.exe")

    timeline = await svc.get_timeline(attacker_id)
    entry_types = [e.entry_type for e in timeline]
    assert "session_start" in entry_types
    assert "session_end" in entry_types
    assert "log_entry" in entry_types
    assert "artifact" in entry_types
    assert "enrichment" in entry_types
    # Verify sorted
    for i in range(len(timeline) - 1):
        assert timeline[i].timestamp <= timeline[i + 1].timestamp
