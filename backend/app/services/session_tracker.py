"""Tracks and updates attacker session interaction depth dynamically."""

import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enrichment import AttackerSessionORM

# Depth thresholds based on cumulative activity
DEPTH_THRESHOLDS = {
    "probe": {"min_events": 0, "min_duration_seconds": 0},
    "shallow": {"min_events": 3, "min_duration_seconds": 30},
    "deep": {"min_events": 10, "min_duration_seconds": 300},
    "persistent": {"min_events": 25, "min_duration_seconds": 3600},
}


def compute_depth(event_count: int, duration_seconds: float) -> str:
    """Compute interaction depth from event count and session duration."""
    if event_count >= 25 and duration_seconds >= 3600:
        return "persistent"
    if event_count >= 10 and duration_seconds >= 300:
        return "deep"
    if event_count >= 3 and duration_seconds >= 30:
        return "shallow"
    return "probe"


class SessionTracker:
    """Updates session interaction depth based on accumulated activity."""

    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    async def update_session_depth(self, session_id: str, new_event_id: str) -> str:
        """Add event to session and recompute interaction depth."""
        result = await self.db.execute(
            select(AttackerSessionORM).where(AttackerSessionORM.id == session_id)
        )
        session = result.scalar_one_or_none()
        if session is None:
            return "probe"

        # Add event to session
        event_ids = json.loads(session.event_ids)
        if new_event_id not in event_ids:
            event_ids.append(new_event_id)
            session.event_ids = json.dumps(event_ids)

        # Compute duration
        now = datetime.now(timezone.utc)
        duration = (now - session.started_at).total_seconds() if session.started_at else 0

        # Update depth
        new_depth = compute_depth(len(event_ids), duration)
        session.interaction_depth = new_depth
        session.ended_at = now

        await self.db.commit()
        return new_depth

    async def get_active_session(self, attacker_id: str, honeypot_id: str) -> AttackerSessionORM | None:
        """Find the most recent active session for this attacker+honeypot pair."""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
        result = await self.db.execute(
            select(AttackerSessionORM).where(
                AttackerSessionORM.attacker_id == attacker_id,
                AttackerSessionORM.honeypot_id == honeypot_id,
                AttackerSessionORM.started_at >= cutoff,
            ).order_by(AttackerSessionORM.started_at.desc()).limit(1)
        )
        return result.scalar_one_or_none()
