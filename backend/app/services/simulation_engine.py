"""Simulation engine — processes events through the pipeline WITHOUT production side effects."""

import asyncio
import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.response import EventORM
from app.models.simulation import SimulationResultORM, SimulationRunORM
from app.services.enrichment.providers import (
    EnrichmentFragment,
    GeoIPProvider,
    HistoricalProvider,
    ThreatIntelProvider,
    TTPClassifier,
)
from app.services.enrichment.pipeline import EnrichmentResult
from app.services.correlation.engine import CorrelationEngine
from app.services.escalation import ESCALATION_CONFIG


class SimulationEngine:
    """Run events through enrichment, correlation, alerting, and action pipelines
    in simulation mode. No real alerts, incidents, or containment records are created."""

    def __init__(self, db_session: AsyncSession) -> None:
        self.db = db_session

    # ------------------------------------------------------------------
    # Step 1: Enrichment (no profile persistence)
    # ------------------------------------------------------------------

    async def _simulate_enrichment(self, event: dict) -> dict:
        geoip = GeoIPProvider()
        historical = HistoricalProvider(self.db)
        threat_intel = ThreatIntelProvider()
        ttp_classifier = TTPClassifier()

        fragments = await asyncio.gather(
            geoip.enrich(event, profile=None),
            historical.enrich(event, profile=None),
            threat_intel.enrich(event, profile=None),
            ttp_classifier.enrich(event, profile=None),
        )
        fragments = list(fragments)

        frag_map = {f.provider_name: f.data for f in fragments}

        # Extract techniques
        techniques: list[str] = []
        ttp_data = frag_map.get("ttp_classifier", {})
        techniques = ttp_data.get("techniques", [])

        # Compute threat score heuristic (mirrors pipeline logic)
        score = 0.0

        ti = frag_map.get("threat_intel", {})
        if ti.get("is_known_malicious"):
            score += 0.35
        elif ti.get("cached"):
            score += 0.15

        hist = frag_map.get("historical", {})
        total_prior = hist.get("total_prior_events", 0)
        if total_prior > 50:
            score += 0.25
        elif total_prior > 10:
            score += 0.15
        elif total_prior > 0:
            score += 0.05

        if len(techniques) > 3:
            score += 0.25
        elif len(techniques) > 1:
            score += 0.15
        elif len(techniques) > 0:
            score += 0.08

        prior_honeypots = hist.get("prior_honeypots", [])
        if len(prior_honeypots) > 3:
            score += 0.15
        elif len(prior_honeypots) > 1:
            score += 0.08
        elif len(prior_honeypots) > 0:
            score += 0.03

        score = min(score, 1.0)

        attacker_ip = event.get("source_ip", "0.0.0.0")

        return {
            "attacker_ip": attacker_ip,
            "threat_score": score,
            "techniques": techniques,
            "fragments": frag_map,
        }

    # ------------------------------------------------------------------
    # Step 2: Correlation
    # ------------------------------------------------------------------

    async def _simulate_correlation(self, enriched: dict, event: dict) -> dict:
        # Build EnrichmentResult from enriched dict
        fragments = [
            EnrichmentFragment(provider_name=name, data=data)
            for name, data in enriched.get("fragments", {}).items()
        ]
        enrichment_result = EnrichmentResult(
            attacker_ip=enriched["attacker_ip"],
            attacker_profile_id=f"sim-{enriched['attacker_ip']}",
            event=event,
            fragments=fragments,
            threat_score=enriched["threat_score"],
            techniques=enriched["techniques"],
        )

        engine = CorrelationEngine(self.db)
        match = await engine.evaluate(enrichment_result, recent_alerts=[])

        return {
            "rule_name": match.rule_name,
            "severity_override": match.severity_override,
            "incident_grouping_key": match.incident_grouping_key,
            "matched_event_ids": match.matched_event_ids,
        }

    # ------------------------------------------------------------------
    # Step 3: Alert (no persistence)
    # ------------------------------------------------------------------

    async def _simulate_alert(
        self, enriched: dict, correlation: dict, event: dict
    ) -> dict:
        event_type = event.get("event_type", "unknown")
        attacker_ip = enriched.get("attacker_ip", "unknown")
        severity = correlation.get("severity_override") or event.get("severity", "medium")
        title = f"[SIM] {event_type} from {attacker_ip}"

        dedup_raw = f"{event_type}:{attacker_ip}:{severity}"
        dedup_hash = hashlib.sha256(dedup_raw.encode()).hexdigest()[:16]

        return {
            "title": title,
            "severity": severity,
            "dedup_hash": dedup_hash,
            "status": "simulated",
            "correlation_rule": correlation.get("rule_name"),
            "attacker_ip": attacker_ip,
        }

    # ------------------------------------------------------------------
    # Step 4: Incident (no persistence)
    # ------------------------------------------------------------------

    async def _simulate_incident(
        self, alert_data: dict, correlation: dict
    ) -> dict:
        severity = alert_data.get("severity", "medium")
        grouping_key = correlation.get("incident_grouping_key", "unknown")
        title = f"[SIM] Incident: {alert_data.get('title', 'unknown')}"

        return {
            "title": title,
            "severity": severity,
            "grouping_key": grouping_key,
            "status": "simulated",
        }

    # ------------------------------------------------------------------
    # Step 5: Actions (validate only, never execute)
    # ------------------------------------------------------------------

    async def _simulate_actions(self, event: dict) -> list[dict]:
        from app.services.playbook_engine import PlaybookEngine
        from app.services.audit_logger import AuditLogger
        from app.services.action_registry import ACTION_REGISTRY
        from pathlib import Path
        import tempfile

        # Create a throwaway audit logger (never used for real logging)
        tmp_audit = Path(tempfile.mkdtemp()) / "sim_audit.jsonl"
        audit_logger = AuditLogger(self.db, tmp_audit)

        engine = PlaybookEngine(self.db, audit_logger)
        engine.load_playbooks()

        results: list[dict] = []

        for pb_id, playbook in engine.playbooks.items():
            if not playbook.get("enabled", True):
                continue
            if not engine._matches_trigger(playbook, event):
                continue

            for action_def in playbook.get("actions", []):
                action_type = action_def["type"]
                escalation = action_def.get("escalation", "low")
                params = engine._resolve_params(action_def.get("params", {}), event)

                action_cls = ACTION_REGISTRY.get(action_type)
                is_valid = False
                if action_cls:
                    action = action_cls()
                    try:
                        is_valid = await action.validate(params, {"event": event})
                    except Exception:
                        is_valid = False

                esc_config = ESCALATION_CONFIG.get(escalation, {})
                would_require_approval = esc_config.get("requires_approval", False)
                required_approvals = esc_config.get("required_approvals", 0)

                results.append({
                    "status": "simulated",
                    "playbook_id": pb_id,
                    "action_type": action_type,
                    "params": params,
                    "escalation": escalation,
                    "is_valid": is_valid,
                    "would_require_approval": would_require_approval,
                    "required_approvals": required_approvals,
                })

        return results

    # ------------------------------------------------------------------
    # Public: run a single event through the full simulation pipeline
    # ------------------------------------------------------------------

    async def run_single_event(
        self,
        event: dict,
        config: dict,
        run_id: str,
    ) -> list[SimulationResultORM]:
        results: list[SimulationResultORM] = []
        event_id = event.get("event_id") or event.get("id") or str(uuid.uuid4())

        # 1. Enrichment
        enriched = await self._simulate_enrichment(event)
        results.append(SimulationResultORM(
            id=str(uuid.uuid4()),
            run_id=run_id,
            result_type="enrichment",
            data=json.dumps(enriched),
            event_id=event_id,
            created_at=datetime.now(timezone.utc),
        ))

        # 2. Correlation
        correlation = await self._simulate_correlation(enriched, event)

        # 3. Alert
        alert_data = await self._simulate_alert(enriched, correlation, event)
        results.append(SimulationResultORM(
            id=str(uuid.uuid4()),
            run_id=run_id,
            result_type="alert",
            data=json.dumps(alert_data),
            event_id=event_id,
            created_at=datetime.now(timezone.utc),
        ))

        # 4. Incident
        incident_data = await self._simulate_incident(alert_data, correlation)
        results.append(SimulationResultORM(
            id=str(uuid.uuid4()),
            run_id=run_id,
            result_type="incident",
            data=json.dumps(incident_data),
            event_id=event_id,
            created_at=datetime.now(timezone.utc),
        ))

        # 5. Actions
        action_results = await self._simulate_actions(event)
        for action_data in action_results:
            results.append(SimulationResultORM(
                id=str(uuid.uuid4()),
                run_id=run_id,
                result_type="action",
                data=json.dumps(action_data),
                event_id=event_id,
                created_at=datetime.now(timezone.utc),
            ))

        for r in results:
            self.db.add(r)
        await self.db.commit()

        return results

    # ------------------------------------------------------------------
    # Public: batch replay historical events
    # ------------------------------------------------------------------

    async def run_batch_replay(
        self,
        config_json: dict,
        run_id: str,
    ) -> list[SimulationResultORM]:
        from_time = config_json.get("from_time")
        to_time = config_json.get("to_time")

        query = select(EventORM)
        if from_time:
            query = query.where(EventORM.created_at >= datetime.fromisoformat(from_time))
        if to_time:
            query = query.where(EventORM.created_at <= datetime.fromisoformat(to_time))
        query = query.order_by(EventORM.created_at.asc())

        result = await self.db.execute(query)
        events = list(result.scalars().all())

        all_results: list[SimulationResultORM] = []

        for evt in events:
            payload = json.loads(evt.payload) if isinstance(evt.payload, str) else evt.payload
            event_dict = {
                "event_id": evt.id,
                "event_type": evt.event_type,
                "source": evt.source,
                "severity": evt.severity,
                "payload": payload,
                "source_ip": payload.get("source_ip", "0.0.0.0"),
            }
            event_results = await self.run_single_event(event_dict, config_json, run_id)
            all_results.extend(event_results)

        # Update run record
        run_result = await self.db.execute(
            select(SimulationRunORM).where(SimulationRunORM.id == run_id)
        )
        run = run_result.scalar_one_or_none()
        if run:
            run.total_events = len(events)
            run.status = "completed"
            run.completed_at = datetime.now(timezone.utc)
            run.summary = json.dumps({
                "total_events": len(events),
                "total_results": len(all_results),
                "result_types": {
                    rt: sum(1 for r in all_results if r.result_type == rt)
                    for rt in {"enrichment", "alert", "incident", "action"}
                },
            })
            await self.db.commit()

        return all_results
