from app.services.action_registry import Action, register_action


@register_action
class LogOnlyAction(Action):
    action_type = "log_only"

    async def validate(self, params: dict, context: dict) -> bool:
        return True

    async def execute(self, params: dict, context: dict) -> dict:
        message = params.get("message", "No message")
        return {"status": "logged", "message": message}
