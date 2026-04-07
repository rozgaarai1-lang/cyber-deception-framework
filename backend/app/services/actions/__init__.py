"""Playbook action implementations. Importing this package registers all actions."""
from app.services.actions.log_only import LogOnlyAction
from app.services.actions.deploy_honeypot import DeployHoneypotAction
from app.services.actions.isolate_segment import IsolateSegmentAction
from app.services.actions.notify_soc import NotifySOCAction

__all__ = ["LogOnlyAction", "DeployHoneypotAction", "IsolateSegmentAction", "NotifySOCAction"]
