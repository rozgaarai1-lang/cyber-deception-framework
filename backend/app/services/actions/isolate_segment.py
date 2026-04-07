from app.services.action_registry import Action, register_action


@register_action
class IsolateSegmentAction(Action):
    action_type = "isolate_segment"

    async def validate(self, params: dict, context: dict) -> bool:
        return "segment_id" in params

    async def execute(self, params: dict, context: dict) -> dict:
        return {"status": "stub", "message": f"Would isolate segment {params['segment_id']}", "segment_id": params["segment_id"]}
