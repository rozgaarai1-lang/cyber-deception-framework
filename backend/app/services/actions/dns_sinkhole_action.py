from app.core.config import settings
from app.services.action_registry import Action, register_action


@register_action
class DNSSinkholeAction(Action):
    action_type = "dns_sinkhole"

    async def validate(self, params: dict, context: dict) -> bool:
        return "segment_id" in params

    async def execute(self, params: dict, context: dict) -> dict:
        manager = context.get("containment_manager")
        if not manager:
            return {"status": "stub", "message": f"Would sinkhole DNS for {params['segment_id']}"}
        record = await manager.sinkhole_segment(
            segment_id=params["segment_id"], subnet=params.get("subnet", ""),
            domains=params.get("domains", ["*"]),
            sinkhole_ip=params.get("sinkhole_ip", "127.0.0.1"),
            ttl=params.get("ttl", settings.containment_default_ttl),
            created_by=context.get("playbook_id", "manual"),
        )
        return {"status": "sinkholed", "containment_id": record.id}

    async def rollback(self, params: dict, context: dict) -> None:
        manager = context.get("containment_manager")
        containment_id = context.get("last_result", {}).get("containment_id")
        if manager and containment_id:
            await manager.release(containment_id, reason="rollback")
