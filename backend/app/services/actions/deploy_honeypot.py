from app.services.action_registry import Action, register_action


@register_action
class DeployHoneypotAction(Action):
    action_type = "deploy_honeypot"

    async def validate(self, params: dict, context: dict) -> bool:
        return "segment_id" in params and "service_type" in params

    async def execute(self, params: dict, context: dict) -> dict:
        manager = context.get("honeypot_manager")
        if manager:
            honeypot = await manager.deploy(params["segment_id"], params["service_type"])
            return {"status": "deployed", "honeypot_id": honeypot.id, "segment_id": params["segment_id"], "service_type": params["service_type"]}
        return {"status": "stub", "message": f"Would deploy {params['service_type']} to {params['segment_id']}"}

    async def rollback(self, params: dict, context: dict) -> None:
        manager = context.get("honeypot_manager")
        honeypot_id = context.get("last_result", {}).get("honeypot_id")
        if manager and honeypot_id:
            await manager.remove(honeypot_id)
