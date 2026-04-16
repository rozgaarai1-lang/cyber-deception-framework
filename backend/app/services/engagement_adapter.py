"""Adapts honeypot engagement posture based on attacker threat intelligence."""

import json
import logging
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enrichment import AttackerProfileORM

logger = logging.getLogger(__name__)

# Engagement profiles keyed by threat tier
ENGAGEMENT_PROFILES = {
    "low": {
        "response_delay_ms": 0,
        "interaction_richness": "minimal",
        "breadcrumb_density": "none",
        "session_timeout": 300,
        "decoy_depth": 1,
    },
    "medium": {
        "response_delay_ms": 50,
        "interaction_richness": "standard",
        "breadcrumb_density": "sparse",
        "session_timeout": 900,
        "decoy_depth": 2,
    },
    "high": {
        "response_delay_ms": 200,
        "interaction_richness": "rich",
        "breadcrumb_density": "dense",
        "session_timeout": 3600,
        "decoy_depth": 3,
    },
    "apt": {
        "response_delay_ms": 500,
        "interaction_richness": "maximum",
        "breadcrumb_density": "targeted",
        "session_timeout": 86400,
        "decoy_depth": 4,
    },
}


def threat_tier(score: float) -> str:
    """Classify threat score into engagement tier."""
    if score >= 0.8:
        return "apt"
    if score >= 0.6:
        return "high"
    if score >= 0.3:
        return "medium"
    return "low"


def get_engagement_profile(score: float) -> dict:
    """Get engagement profile for a given threat score."""
    tier = threat_tier(score)
    return {"tier": tier, **ENGAGEMENT_PROFILES[tier]}


class EngagementAdapter:
    """Evaluates attacker threat score and recommends engagement adjustments."""

    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    async def evaluate(self, attacker_id: str) -> dict:
        """Get engagement recommendation for an attacker."""
        result = await self.db.execute(
            select(AttackerProfileORM).where(AttackerProfileORM.id == attacker_id)
        )
        profile = result.scalar_one_or_none()
        if profile is None:
            return get_engagement_profile(0.0)

        recommendation = get_engagement_profile(profile.threat_score)
        recommendation["attacker_id"] = attacker_id
        recommendation["threat_score"] = profile.threat_score
        recommendation["is_known_malicious"] = profile.is_known_malicious
        recommendation["ttps_count"] = len(json.loads(profile.ttps))
        return recommendation

    async def should_deploy_additional_honeypots(self, attacker_id: str) -> bool:
        """Whether this attacker warrants additional honeypot deployment."""
        result = await self.db.execute(
            select(AttackerProfileORM).where(AttackerProfileORM.id == attacker_id)
        )
        profile = result.scalar_one_or_none()
        if profile is None:
            return False
        return profile.threat_score >= 0.6 or profile.is_known_malicious

    async def should_extend_breadcrumbs(self, attacker_id: str) -> bool:
        """Whether this attacker warrants extended breadcrumb trails."""
        result = await self.db.execute(
            select(AttackerProfileORM).where(AttackerProfileORM.id == attacker_id)
        )
        profile = result.scalar_one_or_none()
        if profile is None:
            return False
        return profile.threat_score >= 0.4
