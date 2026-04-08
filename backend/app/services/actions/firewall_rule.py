from app.core.config import settings
from app.services.action_registry import Action, register_action


@register_action
class FirewallRuleAction(Action):
    action_type = "firewall_rule"

    async def validate(self, params: dict, context: dict) -> bool:
        return "rule_spec" in params

    async def execute(self, params: dict, context: dict) -> dict:
        manager = context.get("containment_manager")
        if not manager:
            return {"status": "stub", "message": f"Would add rule: {params['rule_spec']}"}
        record = await manager.add_firewall_rule(
            rule_spec=params["rule_spec"], direction=params.get("direction", "both"),
            target=params.get("target", "unknown"),
            ttl=params.get("ttl", settings.containment_default_ttl),
            created_by=context.get("playbook_id", "manual"),
        )
        return {"status": "applied", "containment_id": record.id}

    async def rollback(self, params: dict, context: dict) -> None:
        manager = context.get("containment_manager")
        containment_id = context.get("last_result", {}).get("containment_id")
        if manager and containment_id:
            await manager.release(containment_id, reason="rollback")
