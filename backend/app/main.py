import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI

from app.core.config import settings
from app.models.database import async_session_factory, init_db
from app.routers import health, honeypots, segments, suggestions
from app.routers import approvals, audit, events
from app.routers import playbooks_api
from app.routers import containment
from app.routers import alerts, incidents, attackers, siem
from app.routers import fingerprints
from app.routers import credentials
from app.routers import decoys
from app.routers import auth as auth_router
from app.routers import users
from app.routers import api_keys
from app.routers import simulations
from app.routers import forensics
from app.routers import hardening
from app.routers import vm_images
from app.routers import ws
from app.routers import campaigns
from app.routers import tenants
from app.services.audit_logger import AuditLogger
from app.services.escalation import EscalationManager
from app.services.playbook_engine import PlaybookEngine
from app.services.vm_agent_listener import listen_vm_agents

import logging
logger = logging.getLogger(__name__)


async def _poll_events():
    from sqlalchemy import select
    from app.models.response import EventORM
    import json
    while True:
        try:
            async with async_session_factory() as db:
                result = await db.execute(select(EventORM).where(EventORM.processed == False))
                for event_orm in result.scalars().all():
                    event_dict = {"event_type": event_orm.event_type, "source": event_orm.source, "severity": event_orm.severity, "payload": json.loads(event_orm.payload)}
                    logger = AuditLogger(db, Path(settings.audit_log_file))
                    eng = PlaybookEngine(db, logger)
                    eng.load_playbooks()
                    await eng.process_event(event_dict)
                    event_orm.processed = True
                await db.commit()
        except Exception as e:
            logger.error(f"Background task _poll_events error: {e}", exc_info=True)
        await asyncio.sleep(settings.engine_poll_interval)


async def _check_approval_timeouts():
    while True:
        try:
            async with async_session_factory() as db:
                logger = AuditLogger(db, Path(settings.audit_log_file))
                escalation = EscalationManager(db, logger)
                await escalation.check_timeouts()
        except Exception as e:
            logger.error(f"Background task _check_approval_timeouts error: {e}", exc_info=True)
        await asyncio.sleep(settings.approval_check_interval)


async def _check_containment_expirations():
    from app.services.containment_manager import ContainmentManager
    from app.services.iptables_manager import IptablesManager
    while True:
        try:
            async with async_session_factory() as db:
                ipt = IptablesManager()
                logger = AuditLogger(db, Path(settings.audit_log_file))
                cm = ContainmentManager(db, ipt, logger)
                await cm.check_expirations()
        except Exception as e:
            logger.error(f"Background task _check_containment_expirations error: {e}", exc_info=True)
        await asyncio.sleep(30)


async def _dispatch_pending_alerts():
    from app.services.siem.dispatch_router import DispatchRouter
    from app.models.enrichment import AlertORM
    from sqlalchemy import select
    import random as _random
    while True:
        try:
            async with async_session_factory() as db:
                result = await db.execute(
                    select(AlertORM).where(AlertORM.status == "open").limit(50)
                )
                alerts_list = list(result.scalars().all())
                if alerts_list:
                    router = DispatchRouter(db)
                    for alert in alerts_list:
                        # Simulate human SOC response time (APT evasion)
                        if settings.alert_delay_min_seconds > 0:
                            delay = _random.randint(
                                settings.alert_delay_min_seconds,
                                max(settings.alert_delay_min_seconds, settings.alert_delay_max_seconds),
                            )
                            await asyncio.sleep(delay)
                        await router.dispatch(alert, None)
        except Exception as e:
            logger.error(f"Background task _dispatch_pending_alerts error: {e}", exc_info=True)
        await asyncio.sleep(settings.siem_dispatch_interval)


async def _auto_escalate_incidents():
    from app.models.enrichment import IncidentORM, AlertORM
    from sqlalchemy import select
    import json
    while True:
        try:
            async with async_session_factory() as db:
                result = await db.execute(
                    select(IncidentORM).where(
                        IncidentORM.status.in_(["open", "investigating"]),
                        IncidentORM.auto_escalated == False,
                    )
                )
                for incident in result.scalars().all():
                    alert_ids = json.loads(incident.alert_ids)
                    if len(alert_ids) >= settings.alert_auto_escalation_threshold:
                        alert_result = await db.execute(
                            select(AlertORM).where(
                                AlertORM.id.in_(alert_ids),
                                AlertORM.severity == "high",
                            )
                        )
                        high_count = len(list(alert_result.scalars().all()))
                        if high_count >= settings.alert_auto_escalation_threshold:
                            incident.severity = "critical"
                            incident.escalation_level = "critical"
                            incident.auto_escalated = True
                await db.commit()
        except Exception as e:
            logger.error(f"Background task _auto_escalate_incidents error: {e}", exc_info=True)
        await asyncio.sleep(settings.incident_escalation_interval)


async def _collect_honeypot_logs():
    import docker as _docker
    from app.services.log_collector import LogCollector
    while True:
        try:
            docker_client = _docker.from_env()
            async with async_session_factory() as db:
                collector = LogCollector(db, docker_client)
                await collector.collect_all()
        except Exception as e:
            logger.error(f"Background task _collect_honeypot_logs error: {e}", exc_info=True)
        await asyncio.sleep(settings.log_collect_interval)


async def _refresh_threat_intel():
    from datetime import datetime, timedelta, timezone
    import json
    from sqlalchemy import select
    from app.models.enrichment import AttackerProfileORM
    from app.services.enrichment.providers import ThreatIntelProvider
    while True:
        try:
            async with async_session_factory() as db:
                cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
                result = await db.execute(
                    select(AttackerProfileORM)
                    .where(AttackerProfileORM.last_seen >= cutoff)
                    .order_by(AttackerProfileORM.total_events.desc())
                    .limit(50)
                )
                profiles = list(result.scalars().all())
                provider = ThreatIntelProvider()
                for profile in profiles:
                    intel_raw = profile.known_threat_intel or "{}"
                    intel = json.loads(intel_raw) if isinstance(intel_raw, str) else intel_raw
                    if provider._is_cache_fresh(intel):
                        continue
                    event = {"source": profile.ip_address, "event_type": "refresh", "severity": "low", "payload": {}}
                    fragment = await provider.enrich(event, profile)
                    new_intel = fragment.data.get("intel", {})
                    if new_intel:
                        profile.known_threat_intel = json.dumps(new_intel)
                        profile.is_known_malicious = fragment.data.get("is_known_malicious", False)
                await db.commit()
        except Exception as e:
            logger.error(f"Background task _refresh_threat_intel error: {e}", exc_info=True)
        await asyncio.sleep(settings.threat_intel_refresh_interval)


async def _check_campaign_expirations():
    from app.services.campaign_orchestrator import CampaignOrchestrator
    from app.services.credential_manager import CredentialManager
    while True:
        try:
            async with async_session_factory() as db:
                cred_mgr = CredentialManager(db)
                orchestrator = CampaignOrchestrator(db, None, cred_mgr)
                await orchestrator.check_expirations()
        except Exception as e:
            logger.error(f"Background task _check_campaign_expirations error: {e}", exc_info=True)
        await asyncio.sleep(settings.campaign_check_interval)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    if settings.jwt_secret_key == "CHANGE-ME-IN-PRODUCTION-use-a-real-secret-key":
        logging.getLogger(__name__).warning(
            "JWT_SECRET_KEY is using the default value! Set JWT_SECRET_KEY environment variable for production."
        )
    async with async_session_factory() as db:
        from app.services.auth_service import AuthService
        await AuthService(db).seed_default_admin()
    poll_task = asyncio.create_task(_poll_events())
    timeout_task = asyncio.create_task(_check_approval_timeouts())
    containment_task = asyncio.create_task(_check_containment_expirations())
    dispatch_task = asyncio.create_task(_dispatch_pending_alerts())
    escalation_task = asyncio.create_task(_auto_escalate_incidents())
    log_collect_task = asyncio.create_task(_collect_honeypot_logs())
    threat_intel_task = asyncio.create_task(_refresh_threat_intel())
    vm_listener_task = asyncio.create_task(listen_vm_agents(async_session_factory))
    campaign_task = asyncio.create_task(_check_campaign_expirations())
    yield
    campaign_task.cancel()
    vm_listener_task.cancel()
    poll_task.cancel()
    timeout_task.cancel()
    containment_task.cancel()
    dispatch_task.cancel()
    escalation_task.cancel()
    log_collect_task.cancel()
    threat_intel_task.cancel()


app = FastAPI(
    title="Cyber Deception Framework",
    description="API for the Cyber Deception Framework",
    version="0.1.0",
    lifespan=lifespan,
)

from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allowed_origins.split(",") if settings.cors_allowed_origins else ["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router, prefix="/api")
app.include_router(segments.router, prefix="/api")
app.include_router(honeypots.router, prefix="/api")
app.include_router(suggestions.router, prefix="/api")
app.include_router(events.router, prefix="/api")
app.include_router(approvals.router, prefix="/api")
app.include_router(playbooks_api.router, prefix="/api")
app.include_router(audit.router, prefix="/api")
app.include_router(containment.router, prefix="/api")
app.include_router(alerts.router, prefix="/api")
app.include_router(incidents.router, prefix="/api")
app.include_router(attackers.router, prefix="/api")
app.include_router(siem.router, prefix="/api")
app.include_router(fingerprints.router, prefix="/api")
app.include_router(credentials.router, prefix="/api")
app.include_router(decoys.router, prefix="/api")
app.include_router(auth_router.router, prefix="/api")
app.include_router(users.router, prefix="/api")
app.include_router(api_keys.router, prefix="/api")
app.include_router(simulations.router, prefix="/api")
app.include_router(forensics.router, prefix="/api")
app.include_router(hardening.router, prefix="/api")
app.include_router(vm_images.router, prefix="/api")
app.include_router(campaigns.router, prefix="/api")
app.include_router(tenants.router, prefix="/api")
app.include_router(ws.router)
