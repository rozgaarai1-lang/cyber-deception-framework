import httpx
from app.services.action_registry import Action, register_action


@register_action
class NotifySOCAction(Action):
    action_type = "notify_soc"

    async def validate(self, params: dict, context: dict) -> bool:
        return "webhook_url" in params or context.get("soc_webhook_url")

    async def execute(self, params: dict, context: dict) -> dict:
        webhook_url = params.get("webhook_url") or context.get("soc_webhook_url", "")
        if not webhook_url:
            return {"status": "skipped", "message": "No webhook URL configured"}
        payload = {
            "priority": params.get("priority", "medium"),
            "event": context.get("event", {}),
            "playbook_id": context.get("playbook_id", "unknown"),
            "message": params.get("message", "SOC notification from Cyber Deception Framework"),
        }
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(webhook_url, json=payload, timeout=10.0)
                return {"status": "sent", "webhook_url": webhook_url, "http_status": response.status_code}
        except httpx.HTTPError as e:
            return {"status": "failed", "error": str(e)}
