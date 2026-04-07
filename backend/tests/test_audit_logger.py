import json
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.services.audit_logger import AuditLogger


@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def audit_file(tmp_path: Path) -> Path:
    return tmp_path / "audit_chain.jsonl"


@pytest_asyncio.fixture
async def logger(db_session, audit_file):
    return AuditLogger(db_session, audit_file)


@pytest.mark.asyncio
async def test_write_entry_creates_genesis(logger, audit_file):
    await logger.log(
        playbook_id="pb-1",
        action_type="log_only",
        escalation_level="low",
        decision="auto_executed",
        target="seg-001",
        details={"message": "test"},
    )
    entries = await logger.get_all()
    assert len(entries) == 1
    assert entries[0].previous_hash == "0" * 64
    assert len(entries[0].entry_hash) == 64
    lines = audit_file.read_text().strip().split("\n")
    assert len(lines) == 1


@pytest.mark.asyncio
async def test_chain_links_correctly(logger, audit_file):
    await logger.log("pb-1", "log_only", "low", "auto_executed", "seg-001", {})
    await logger.log("pb-1", "notify_soc", "medium", "auto_executed", "seg-001", {})
    entries = await logger.get_all()
    assert entries[1].previous_hash == entries[0].entry_hash


@pytest.mark.asyncio
async def test_verify_intact_chain(logger, audit_file):
    for i in range(5):
        await logger.log("pb-1", "log_only", "low", "auto_executed", f"target-{i}", {})
    result = await logger.verify(audit_file)
    assert result["chain_intact"] is True
    assert result["total_entries"] == 5
    assert result["valid_entries"] == 5
    assert result["first_break_index"] is None


@pytest.mark.asyncio
async def test_verify_detects_file_tamper(logger, audit_file):
    await logger.log("pb-1", "log_only", "low", "auto_executed", "seg-001", {})
    await logger.log("pb-1", "log_only", "low", "auto_executed", "seg-002", {})
    lines = audit_file.read_text().strip().split("\n")
    entry = json.loads(lines[0])
    entry["target"] = "TAMPERED"
    lines[0] = json.dumps(entry)
    audit_file.write_text("\n".join(lines) + "\n")
    result = await logger.verify(audit_file)
    assert result["chain_intact"] is False
    assert result["first_break_index"] == 0


@pytest.mark.asyncio
async def test_db_and_file_stay_in_sync(logger, audit_file):
    await logger.log("pb-1", "log_only", "low", "auto_executed", "seg-001", {"x": 1})
    db_entries = await logger.get_all()
    file_lines = audit_file.read_text().strip().split("\n")
    file_entry = json.loads(file_lines[0])
    assert db_entries[0].entry_hash == file_entry["entry_hash"]
    assert db_entries[0].target == file_entry["target"]
