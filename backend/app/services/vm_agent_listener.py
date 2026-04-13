"""VM agent listener — reads events from virtio-serial sockets and feeds them into the enrichment pipeline."""

import asyncio
import json
import logging
import uuid
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.response import EventORM

logger = logging.getLogger(__name__)


async def read_socket_events(sock_path: Path) -> list[dict]:
    """Read JSON-line events from a Unix socket. Returns empty list on any error."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(str(sock_path)),
            timeout=2.0,
        )
        data = await asyncio.wait_for(reader.read(65536), timeout=2.0)
        writer.close()
        await writer.wait_closed()
        events: list[dict] = []
        for line in data.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                logger.warning("Skipping malformed JSON line from %s", sock_path)
        return events
    except Exception:
        return []


async def process_vm_events(db: AsyncSession, events: list[dict]) -> int:
    """Persist a list of raw event dicts as EventORM rows. Returns count created."""
    if not events:
        return 0
    for ev in events:
        orm = EventORM(
            id=str(uuid.uuid4()),
            event_type=ev.get("event_type", "unknown"),
            source=ev.get("source", "unknown"),
            severity=ev.get("severity", "low"),
            payload=json.dumps(ev.get("payload", {})),
            processed=False,
        )
        db.add(orm)
    await db.commit()
    return len(events)


async def listen_vm_agents(db_factory) -> None:
    """Background task: poll vm-*.sock in socket_dir, ingest events."""
    socket_dir = Path(settings.vm_agent_socket_dir)
    while True:
        try:
            for sock_path in socket_dir.glob("vm-*.sock"):
                events = await read_socket_events(sock_path)
                if events:
                    async with db_factory() as db:
                        count = await process_vm_events(db, events)
                        if count:
                            logger.info("Ingested %d events from %s", count, sock_path.name)
        except Exception:
            logger.exception("Error in VM agent listener loop")
        await asyncio.sleep(1)
