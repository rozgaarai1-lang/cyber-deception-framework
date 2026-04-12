"""Log collector service — pulls container logs, parses them, and bridges to EventORM."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

import docker
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.honeypot import HoneypotLogEntryORM, HoneypotORM
from app.models.response import EventORM
from app.services.log_parsers import PARSER_REGISTRY, ParsedLogEntry

# Maps parsed event_type -> (EventORM event_type, severity).
# ssh_login_attempt is nested: outcome depends on details["success"].
EVENT_TYPE_MAPPING: dict[str, dict | tuple[str, str]] = {
    "ssh_login_attempt": {
        "failed": ("ssh_brute_force", "medium"),
        "success": ("ssh_login", "high"),
    },
    "ssh_command": ("honeypot_interaction", "medium"),
    "file_download": ("malware_upload", "high"),
    "smb_connection": ("honeypot_interaction", "low"),
    "ftp_connection": ("honeypot_interaction", "low"),
    "malware_upload": ("malware_upload", "critical"),
    "exploit_attempt": ("smb_exploit", "high"),
    "http_request": ("honeypot_interaction", "low"),
    "credential_submission": ("credential_theft", "high"),
    "generic_interaction": ("honeypot_interaction", "low"),
    "session_open": ("honeypot_interaction", "low"),
    "session_close": ("honeypot_interaction", "low"),
}


def _map_to_event(entry: ParsedLogEntry) -> tuple[str, str]:
    """Return (event_type, severity) for a parsed log entry."""
    mapping = EVENT_TYPE_MAPPING.get(entry.event_type, ("honeypot_interaction", "low"))
    if isinstance(mapping, dict):
        # Nested mapping (e.g. ssh_login_attempt)
        success = entry.details.get("success", False)
        key = "success" if success else "failed"
        return mapping.get(key, ("honeypot_interaction", "low"))
    return mapping


class LogCollector:
    """Collects logs from honeypot containers, parses, and persists them."""

    def __init__(self, db: AsyncSession, docker_client: docker.DockerClient):
        self.db = db
        self.docker_client = docker_client

    async def collect_for_honeypot(self, honeypot_id: str) -> int:
        """Collect and parse logs for a single honeypot. Returns count of new entries."""
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
        )
        honeypot = result.scalar_one_or_none()
        if not honeypot:
            return 0

        # Get container logs
        try:
            container = self.docker_client.containers.get(honeypot.container_id)
            raw_logs: bytes = container.logs(tail=200)
        except Exception:
            return 0

        if isinstance(raw_logs, bytes):
            raw_logs_str = raw_logs.decode("utf-8", errors="replace")
        else:
            raw_logs_str = raw_logs

        lines = [l for l in raw_logs_str.strip().split("\n") if l.strip()]

        # Skip already-collected lines using offset
        offset = honeypot.last_log_offset or 0
        new_lines = lines[offset:]
        if not new_lines:
            return 0

        parser = PARSER_REGISTRY.get(honeypot.service_type)
        if not parser:
            return 0

        count = 0
        for line in new_lines:
            entries = parser.parse(line, honeypot.service_type)
            for entry in entries:
                # Create log entry
                log_entry = HoneypotLogEntryORM(
                    id=str(uuid.uuid4()),
                    honeypot_id=honeypot_id,
                    service_type=entry.service_type,
                    timestamp=entry.timestamp,
                    source_ip=entry.source_ip,
                    event_type=entry.event_type,
                    session_id=entry.session_id,
                    details=json.dumps(entry.details),
                    event_generated=True,
                )
                self.db.add(log_entry)

                from app.core.event_bus import event_bus
                try:
                    await event_bus.publish(f"honeypot:{honeypot_id}", {"source_ip": entry.source_ip, "event_type": entry.event_type, "service_type": entry.service_type})
                except Exception:
                    pass

                # Create corresponding EventORM
                event_type, severity = _map_to_event(entry)
                event = EventORM(
                    id=str(uuid.uuid4()),
                    event_type=event_type,
                    source=f"honeypot:{honeypot_id}",
                    severity=severity,
                    payload=json.dumps({
                        "honeypot_id": honeypot_id,
                        "service_type": entry.service_type,
                        "source_ip": entry.source_ip,
                        "session_id": entry.session_id,
                        **entry.details,
                    }),
                )
                self.db.add(event)

                # Capture forensic artifact metadata for file events
                if entry.event_type in ("file_download", "malware_upload"):
                    file_sha256 = entry.details.get("sha256", "")
                    if file_sha256:
                        from app.models.enrichment import AttackerProfileORM
                        from app.models.forensics import ForensicArtifactORM
                        # Dedup: skip if artifact with this SHA256 already exists
                        existing = await self.db.execute(
                            select(ForensicArtifactORM).where(ForensicArtifactORM.sha256 == file_sha256)
                        )
                        if not existing.scalar_one_or_none():
                            attacker_result = await self.db.execute(
                                select(AttackerProfileORM).where(
                                    AttackerProfileORM.ip_address == entry.source_ip
                                )
                            )
                            attacker = attacker_result.scalar_one_or_none()
                            import hashlib
                            artifact = ForensicArtifactORM(
                                id=str(uuid.uuid4()),
                                attacker_id=attacker.id if attacker else None,
                                honeypot_id=honeypot_id,
                                session_id=entry.session_id,
                                sha256=file_sha256,
                                md5=entry.details.get("md5", hashlib.md5(b"").hexdigest()),
                                file_name=entry.details.get("filename", entry.details.get("url", "unknown")),
                                file_size=0,
                                file_type="unknown",
                                storage_path="",
                                captured_at=entry.timestamp,
                            )
                            self.db.add(artifact)

                count += 1

        # Update offset
        honeypot.last_log_offset = offset + len(new_lines)
        await self.db.commit()
        return count

    async def collect_all(self) -> int:
        """Collect logs from all running honeypots. Returns total new entries."""
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.status == "running")
        )
        honeypots = result.scalars().all()
        total = 0
        for hp in honeypots:
            total += await self.collect_for_honeypot(hp.id)
        return total
