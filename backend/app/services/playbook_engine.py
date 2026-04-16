import json
import re
from pathlib import Path

import yaml
from sqlalchemy.ext.asyncio import AsyncSession

import app.services.actions  # noqa: F401 — registers all actions
from app.services.action_registry import ACTION_REGISTRY
from app.services.audit_logger import AuditLogger
from app.core.config import settings


class PlaybookEngine:
    def __init__(self, db_session: AsyncSession, audit_logger: AuditLogger, playbooks_dir: Path | None = None):
        self.db = db_session
        self.audit_logger = audit_logger
        self.playbooks_dir = playbooks_dir or Path(settings.playbooks_dir)
        self.playbooks: dict[str, dict] = {}

    def _validate_playbook(self, pb: dict) -> bool:
        """Validate playbook has required fields with correct types."""
        required = {"id", "name", "trigger", "actions"}
        if not isinstance(pb, dict) or not required.issubset(pb.keys()):
            return False
        trigger = pb.get("trigger", {})
        if not isinstance(trigger, dict) or "event_type" not in trigger:
            return False
        actions = pb.get("actions", [])
        if not isinstance(actions, list):
            return False
        for action in actions:
            if not isinstance(action, dict) or "type" not in action:
                return False
        return True

    def load_playbooks(self):
        self.playbooks.clear()
        if not self.playbooks_dir.exists():
            return
        for path in self.playbooks_dir.glob("*.yml"):
            with open(path) as f:
                pb = yaml.safe_load(f)
            if pb and "id" in pb and self._validate_playbook(pb):
                self.playbooks[pb["id"]] = pb

    def _evaluate_condition(self, condition: dict, event: dict) -> bool:
        field_path = condition["field"]
        operator = condition["operator"]
        expected = condition["value"]
        value = event
        for part in field_path.split("."):
            if isinstance(value, dict):
                value = value.get(part)
            else:
                return False
            if value is None:
                return False
        if operator == "eq": return value == expected
        elif operator == "neq": return value != expected
        elif operator == "gt": return value > expected
        elif operator == "gte": return value >= expected
        elif operator == "lt": return value < expected
        elif operator == "lte": return value <= expected
        elif operator == "in": return value in expected
        elif operator == "contains": return expected in value
        return False

    def _matches_trigger(self, playbook: dict, event: dict) -> bool:
        trigger = playbook.get("trigger", {})
        if trigger.get("event_type") != event.get("event_type"):
            return False
        conditions = trigger.get("conditions", [])
        return all(self._evaluate_condition(c, event) for c in conditions)

    def _resolve_template(self, value: str, event: dict) -> str:
        if not isinstance(value, str):
            return value
        def replacer(match):
            var = match.group(1)
            if var == "source": return event.get("source", "")
            elif var == "source_segment": return event.get("source", "").rsplit("-", 1)[0] if event.get("source") else ""
            elif var == "event_type": return event.get("event_type", "")
            elif var == "severity": return event.get("severity", "")
            elif var.startswith("payload."): return str(event.get("payload", {}).get(var[len("payload."):], ""))
            elif var.startswith("config."): return str(getattr(settings, var[len("config."):], ""))
            return match.group(0)
        return re.sub(r"\{(\w+(?:\.\w+)*)\}", replacer, value)

    def _resolve_params(self, params: dict, event: dict) -> dict:
        return {k: self._resolve_template(v, event) if isinstance(v, str) else v for k, v in params.items()}

    async def _execute_action(self, action_def: dict, event: dict, playbook_id: str) -> dict | None:
        action_type = action_def["type"]
        escalation = action_def.get("escalation", "low")
        params = self._resolve_params(action_def.get("params", {}), event)
        action_cls = ACTION_REGISTRY.get(action_type)
        if not action_cls:
            return None
        if escalation in ("low", "medium"):
            action = action_cls()
            if await action.validate(params, {"event": event}):
                result = await action.execute(params, {"event": event})
                await self.audit_logger.log(
                    playbook_id=playbook_id, action_type=action_type,
                    escalation_level=escalation, decision="auto_executed",
                    target=params.get("segment_id", params.get("target", event.get("source", "unknown"))),
                    details={"params": params, "result": result, "event": event},
                )
                return result
        return {"status": "requires_approval", "escalation": escalation}

    async def process_event(self, event: dict) -> list[dict]:
        results = []
        for pb_id, playbook in self.playbooks.items():
            if not playbook.get("enabled", True):
                continue
            if self._matches_trigger(playbook, event):
                action_results = []
                for action_def in playbook.get("actions", []):
                    result = await self._execute_action(action_def, event, pb_id)
                    if result:
                        action_results.append(result)
                results.append({"playbook_id": pb_id, "actions_executed": action_results})
        return results
