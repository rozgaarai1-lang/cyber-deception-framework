"""Forensic artifact capture and session timeline assembly."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.enrichment import AttackerProfileORM, AttackerSessionORM
from app.models.forensics import ForensicArtifactORM, SessionTimelineEntry
from app.models.honeypot import HoneypotLogEntryORM


class ForensicService:
    def __init__(self, db: AsyncSession):
        self.db = db

    # ------------------------------------------------------------------
    # Artifact capture
    # ------------------------------------------------------------------

    async def capture_artifact(
        self,
        honeypot_id: str,
        attacker_id: str | None,
        session_id: str | None,
        file_bytes: bytes,
        file_name: str,
    ) -> ForensicArtifactORM:
        sha256 = hashlib.sha256(file_bytes).hexdigest()
        md5 = hashlib.md5(file_bytes).hexdigest()

        # Dedup: return existing if same SHA256
        result = await self.db.execute(
            select(ForensicArtifactORM).where(ForensicArtifactORM.sha256 == sha256)
        )
        existing = result.scalar_one_or_none()
        if existing:
            return existing

        # Detect file type from magic bytes
        file_type = "unknown"
        if file_bytes[:2] == b"MZ":
            file_type = "PE32"
        elif file_bytes[:4] == b"\x7fELF":
            file_type = "ELF"
        elif file_bytes[:2] == b"#!":
            file_type = "script"

        # Store file on disk
        store_dir = Path(settings.artifacts_dir) / sha256[:2]
        store_dir.mkdir(parents=True, exist_ok=True)
        storage_path = f"{sha256[:2]}/{sha256}"
        if file_bytes:
            full_path = store_dir / sha256
            with open(full_path, "wb") as f:
                f.write(file_bytes)

        artifact = ForensicArtifactORM(
            id=str(uuid.uuid4()),
            attacker_id=attacker_id,
            honeypot_id=honeypot_id,
            session_id=session_id,
            sha256=sha256,
            md5=md5,
            file_name=file_name,
            file_size=len(file_bytes),
            file_type=file_type,
            storage_path=storage_path,
            captured_at=datetime.now(timezone.utc),
        )
        self.db.add(artifact)
        await self.db.commit()
        return artifact

    # ------------------------------------------------------------------
    # Timeline assembly
    # ------------------------------------------------------------------

    async def get_timeline(
        self,
        attacker_id: str,
        session_id: str | None = None,
    ) -> list[SessionTimelineEntry]:
        entries: list[SessionTimelineEntry] = []

        # Fetch attacker profile
        result = await self.db.execute(
            select(AttackerProfileORM).where(AttackerProfileORM.id == attacker_id)
        )
        profile = result.scalar_one_or_none()

        # Fetch sessions
        sess_query = select(AttackerSessionORM).where(
            AttackerSessionORM.attacker_id == attacker_id
        )
        if session_id:
            sess_query = sess_query.where(AttackerSessionORM.id == session_id)
        result = await self.db.execute(sess_query)
        sessions = list(result.scalars().all())

        for sess in sessions:
            entries.append(SessionTimelineEntry(
                timestamp=sess.started_at,
                entry_type="session_start",
                data={
                    "session_id": sess.id,
                    "honeypot_id": sess.honeypot_id,
                    "interaction_depth": sess.interaction_depth,
                },
            ))
            if sess.ended_at:
                techniques = json.loads(sess.techniques_observed) if isinstance(sess.techniques_observed, str) else sess.techniques_observed
                entries.append(SessionTimelineEntry(
                    timestamp=sess.ended_at,
                    entry_type="session_end",
                    data={
                        "session_id": sess.id,
                        "honeypot_id": sess.honeypot_id,
                        "techniques_observed": techniques,
                    },
                ))

        # Honeypot log entries matching attacker IP
        if profile:
            log_query = select(HoneypotLogEntryORM).where(
                HoneypotLogEntryORM.source_ip == profile.ip_address
            )
            result = await self.db.execute(log_query)
            for log_entry in result.scalars().all():
                details = json.loads(log_entry.details) if isinstance(log_entry.details, str) else log_entry.details
                entries.append(SessionTimelineEntry(
                    timestamp=log_entry.timestamp,
                    entry_type="log_entry",
                    data={
                        "honeypot_id": log_entry.honeypot_id,
                        "event_type": log_entry.event_type,
                        "details": details,
                    },
                ))

        # Forensic artifacts
        art_query = select(ForensicArtifactORM).where(
            ForensicArtifactORM.attacker_id == attacker_id
        )
        result = await self.db.execute(art_query)
        for art in result.scalars().all():
            entries.append(SessionTimelineEntry(
                timestamp=art.captured_at,
                entry_type="artifact",
                data={
                    "sha256": art.sha256,
                    "file_name": art.file_name,
                    "file_type": art.file_type,
                    "file_size": art.file_size,
                },
            ))

        # Enrichment entry with profile data
        if profile:
            ttps = json.loads(profile.ttps) if isinstance(profile.ttps, str) else profile.ttps
            entries.append(SessionTimelineEntry(
                timestamp=profile.first_seen,
                entry_type="enrichment",
                data={
                    "ip_address": profile.ip_address,
                    "threat_score": profile.threat_score,
                    "ttps": ttps,
                    "is_known_malicious": profile.is_known_malicious,
                },
            ))

        # Normalize all timestamps to UTC-aware for consistent sorting/comparison
        for entry in entries:
            if entry.timestamp.tzinfo is None:
                entry.timestamp = entry.timestamp.replace(tzinfo=timezone.utc)

        entries.sort(key=lambda e: e.timestamp)
        return entries

    # ------------------------------------------------------------------
    # Artifact queries
    # ------------------------------------------------------------------

    async def list_artifacts(
        self,
        attacker_id: str | None = None,
        honeypot_id: str | None = None,
    ) -> list[ForensicArtifactORM]:
        query = select(ForensicArtifactORM)
        if attacker_id:
            query = query.where(ForensicArtifactORM.attacker_id == attacker_id)
        if honeypot_id:
            query = query.where(ForensicArtifactORM.honeypot_id == honeypot_id)
        result = await self.db.execute(query)
        return list(result.scalars().all())

    async def get_artifact_content(self, sha256: str) -> bytes | None:
        result = await self.db.execute(
            select(ForensicArtifactORM).where(ForensicArtifactORM.sha256 == sha256)
        )
        artifact = result.scalar_one_or_none()
        if not artifact:
            return None
        base = Path(settings.artifacts_dir).resolve()
        path = (base / artifact.storage_path).resolve()
        if not str(path).startswith(str(base)):
            return None
        if not path.exists():
            return None
        return path.read_bytes()
