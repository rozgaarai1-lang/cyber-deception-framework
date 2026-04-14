"""Campaign orchestrator — deploys, extends, and tears down deception campaigns."""

import json
import logging
import secrets
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.campaign import CampaignStatus, DeceptionCampaignORM
from app.models.enrichment import AttackerProfileORM, IncidentORM

logger = logging.getLogger(__name__)

MAX_HONEYPOTS_PER_SEGMENT = 2


class CampaignOrchestrator:
    def __init__(self, db_session: AsyncSession, honeypot_manager, credential_manager):
        self.db = db_session
        self.honeypot_manager = honeypot_manager
        self.credential_manager = credential_manager

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    async def has_active_campaign(self, attacker_id: str) -> bool:
        result = await self.db.execute(
            select(DeceptionCampaignORM).where(
                DeceptionCampaignORM.attacker_id == attacker_id,
                DeceptionCampaignORM.status.in_([
                    CampaignStatus.pending.value,
                    CampaignStatus.active.value,
                ]),
            )
        )
        return result.scalar_one_or_none() is not None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def launch(
        self,
        attacker_id: str,
        incident_id: str,
        template: dict,
        target_segments: list[str],
        trigger_type: str,
        title: str | None = None,
    ) -> DeceptionCampaignORM:
        campaign = DeceptionCampaignORM(
            title=title or f"Campaign — {template['name']}",
            status=CampaignStatus.pending.value,
            trigger_type=trigger_type,
            trigger_rule=json.dumps(template.get("trigger_rules", [])),
            incident_id=incident_id,
            attacker_id=attacker_id,
            target_segments=json.dumps(target_segments),
            campaign_config=json.dumps(template),
            deployed_resources=json.dumps({"honeypots": [], "credentials": [], "decoys": []}),
            breadcrumb_chain=json.dumps([]),
            ttl_seconds=template.get("ttl_seconds", 7200),
            cooldown_seconds=template.get("cooldown_seconds", 1800),
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=template.get("ttl_seconds", 7200)),
        )
        self.db.add(campaign)
        await self.db.flush()

        await self._deploy_phase_one(campaign, template, target_segments)

        campaign.status = CampaignStatus.active.value
        campaign.updated_at = datetime.now(timezone.utc)
        await self.db.commit()
        return campaign

    async def teardown(self, campaign_id: str) -> DeceptionCampaignORM:
        result = await self.db.execute(
            select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign_id)
        )
        campaign = result.scalar_one_or_none()
        if campaign is None:
            raise ValueError(f"Campaign {campaign_id} not found")

        resources = json.loads(campaign.deployed_resources)
        for hp_id in resources.get("honeypots", []):
            try:
                await self.honeypot_manager.stop(hp_id)
            except Exception:
                logger.warning("Failed to stop honeypot %s during teardown", hp_id)

        campaign.status = CampaignStatus.completed.value
        campaign.completed_at = datetime.now(timezone.utc)
        campaign.updated_at = datetime.now(timezone.utc)
        await self.db.commit()
        return campaign

    async def pause(self, campaign_id: str) -> DeceptionCampaignORM:
        result = await self.db.execute(
            select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign_id)
        )
        campaign = result.scalar_one_or_none()
        if campaign is None:
            raise ValueError(f"Campaign {campaign_id} not found")
        campaign.status = CampaignStatus.paused.value
        campaign.updated_at = datetime.now(timezone.utc)
        await self.db.commit()
        return campaign

    async def resume(self, campaign_id: str) -> DeceptionCampaignORM:
        result = await self.db.execute(
            select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign_id)
        )
        campaign = result.scalar_one_or_none()
        if campaign is None:
            raise ValueError(f"Campaign {campaign_id} not found")
        campaign.status = CampaignStatus.active.value
        campaign.updated_at = datetime.now(timezone.utc)
        await self.db.commit()
        return campaign

    # ------------------------------------------------------------------
    # Expiration management
    # ------------------------------------------------------------------

    async def check_expirations(self) -> None:
        now = datetime.now(timezone.utc)
        result = await self.db.execute(
            select(DeceptionCampaignORM).where(
                DeceptionCampaignORM.status == CampaignStatus.active.value,
            )
        )
        campaigns = result.scalars().all()

        for campaign in campaigns:
            if campaign.expires_at is None or campaign.expires_at > now:
                continue

            # Check if attacker is still active and incident still open
            attacker_active = await self._is_attacker_active(campaign.attacker_id)
            incident_open = await self._is_incident_open(campaign.incident_id)

            if attacker_active and incident_open:
                campaign.expires_at = now + timedelta(seconds=campaign.ttl_seconds)
                campaign.updated_at = now
                logger.info("Extended TTL for campaign %s", campaign.id)
            else:
                cooldown_deadline = campaign.expires_at + timedelta(seconds=campaign.cooldown_seconds)
                if now > cooldown_deadline:
                    await self.teardown(campaign.id)
                    logger.info("Tore down expired campaign %s", campaign.id)

        await self.db.commit()

    # ------------------------------------------------------------------
    # Breadcrumb extension
    # ------------------------------------------------------------------

    async def extend_breadcrumbs(self, campaign: DeceptionCampaignORM, session) -> None:
        config = json.loads(campaign.campaign_config)
        chain = json.loads(campaign.breadcrumb_chain)
        max_depth = config.get("depth", 3)

        if len(chain) >= max_depth:
            return

        segments = json.loads(campaign.target_segments)
        honeypot_types = config.get("honeypot_types", ["cowrie"])
        service_type = honeypot_types[len(chain) % len(honeypot_types)] if honeypot_types else "cowrie"
        target_seg = segments[len(chain) % len(segments)] if segments else None
        if target_seg is None:
            return

        hp = await self.honeypot_manager.deploy(segment_id=target_seg, service_type=service_type)
        resources = json.loads(campaign.deployed_resources)
        resources["honeypots"].append(hp.id)

        username = f"svc_{secrets.token_hex(4)}"
        password = secrets.token_hex(12)
        cred = await self.credential_manager.create(
            username=username,
            password=password,
            service_type=service_type,
            source_description=f"campaign:{campaign.id}:breadcrumb",
        )
        resources["credentials"].append(cred.id)

        chain.append({
            "depth": len(chain) + 1,
            "honeypot_id": hp.id,
            "credential_id": cred.id,
            "segment_id": target_seg,
        })

        campaign.deployed_resources = json.dumps(resources)
        campaign.breadcrumb_chain = json.dumps(chain)
        campaign.updated_at = datetime.now(timezone.utc)
        await self.db.commit()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _deploy_phase_one(
        self,
        campaign: DeceptionCampaignORM,
        template: dict,
        target_segments: list[str],
    ) -> None:
        resources = json.loads(campaign.deployed_resources)
        chain: list[dict] = []
        honeypot_types = template.get("honeypot_types", ["cowrie"])

        # Optionally ask ML for recommended types (fail gracefully)
        ml_types = await self._get_ml_recommendation(target_segments)
        if ml_types:
            honeypot_types = ml_types

        deployed_per_segment: dict[str, int] = {}

        for i, seg_id in enumerate(target_segments):
            if deployed_per_segment.get(seg_id, 0) >= MAX_HONEYPOTS_PER_SEGMENT:
                continue

            service_type = honeypot_types[i % len(honeypot_types)] if honeypot_types else "cowrie"
            hp = await self.honeypot_manager.deploy(segment_id=seg_id, service_type=service_type)
            resources["honeypots"].append(hp.id)
            deployed_per_segment[seg_id] = deployed_per_segment.get(seg_id, 0) + 1

            # Create a credential breadcrumb pointing to this honeypot
            username = f"svc_{secrets.token_hex(4)}"
            password = secrets.token_hex(12)
            cred = await self.credential_manager.create(
                username=username,
                password=password,
                service_type=service_type,
                source_description=f"campaign:{campaign.id}:phase1",
            )
            resources["credentials"].append(cred.id)

            chain.append({
                "depth": len(chain) + 1,
                "honeypot_id": hp.id,
                "credential_id": cred.id,
                "segment_id": seg_id,
            })

        campaign.deployed_resources = json.dumps(resources)
        campaign.breadcrumb_chain = json.dumps(chain)

    async def _get_ml_recommendation(self, segments: list[str]) -> list[str] | None:
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                resp = await client.post(
                    f"{settings.ml_service_url}/predict/recommend",
                    json={"segment_ids": segments},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    return data.get("honeypot_types")
        except Exception:
            logger.debug("ML recommendation unavailable, using template defaults")
        return None

    async def _is_attacker_active(self, attacker_id: str | None) -> bool:
        if not attacker_id:
            return False
        result = await self.db.execute(
            select(AttackerProfileORM).where(AttackerProfileORM.id == attacker_id)
        )
        profile = result.scalar_one_or_none()
        if profile is None:
            return False
        window = timedelta(seconds=settings.campaign_attacker_active_window)
        return profile.last_seen >= datetime.now(timezone.utc) - window

    async def _is_incident_open(self, incident_id: str | None) -> bool:
        if not incident_id:
            return False
        result = await self.db.execute(
            select(IncidentORM).where(IncidentORM.id == incident_id)
        )
        incident = result.scalar_one_or_none()
        if incident is None:
            return False
        return incident.status in ("open", "investigating", "contained")
