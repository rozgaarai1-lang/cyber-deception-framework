import json
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.response import ApprovalRequestORM
from app.services.audit_logger import AuditLogger

ESCALATION_CONFIG = {
    "low": {"requires_approval": False},
    "medium": {"requires_approval": False},
    "high": {
        "requires_approval": True,
        "required_approvals": 1,
        "timeout_seconds": settings.escalation_high_timeout,
        "timeout_action": settings.escalation_high_timeout_action,
    },
    "critical": {
        "requires_approval": True,
        "required_approvals": 2,
        "timeout_seconds": settings.escalation_critical_timeout,
        "timeout_action": settings.escalation_critical_timeout_action,
    },
}


class EscalationManager:
    def __init__(self, db_session: AsyncSession, audit_logger: AuditLogger):
        self.db = db_session
        self.audit_logger = audit_logger

    def requires_approval(self, escalation_level: str) -> bool:
        return ESCALATION_CONFIG.get(escalation_level, {}).get("requires_approval", False)

    async def create_approval(self, playbook_id, action_type, escalation_level, target, context, remaining_actions):
        config = ESCALATION_CONFIG[escalation_level]
        timeout = config["timeout_seconds"]
        now = datetime.now(timezone.utc)
        full_context = {**context, "remaining_actions": remaining_actions}
        approval = ApprovalRequestORM(
            id=str(uuid.uuid4()), playbook_id=playbook_id, action_type=action_type,
            escalation_level=escalation_level, target=target, context=json.dumps(full_context),
            status="pending", required_approvals=config["required_approvals"],
            current_approvals=0, approved_by=json.dumps([]),
            timeout_seconds=timeout, timeout_action=config["timeout_action"],
            created_at=now, expires_at=now + timedelta(seconds=timeout),
        )
        self.db.add(approval)
        await self.db.commit()
        return approval

    async def approve(self, approval_id, approver_id):
        result = await self.db.execute(select(ApprovalRequestORM).where(ApprovalRequestORM.id == approval_id))
        approval = result.scalar_one()
        approvers = json.loads(approval.approved_by)
        approvers.append(approver_id)
        approval.approved_by = json.dumps(approvers)
        approval.current_approvals += 1
        if approval.current_approvals >= approval.required_approvals:
            approval.status = "approved"
            approval.resolved_at = datetime.now(timezone.utc)
            await self.audit_logger.log(
                playbook_id=approval.playbook_id, action_type=approval.action_type,
                escalation_level=approval.escalation_level, decision="approved",
                target=approval.target, details={"approved_by": approvers}, approved_by=approver_id,
            )
        await self.db.commit()
        return approval

    async def reject(self, approval_id, approver_id, reason):
        result = await self.db.execute(select(ApprovalRequestORM).where(ApprovalRequestORM.id == approval_id))
        approval = result.scalar_one()
        approval.status = "rejected"
        approval.resolved_at = datetime.now(timezone.utc)
        await self.audit_logger.log(
            playbook_id=approval.playbook_id, action_type=approval.action_type,
            escalation_level=approval.escalation_level, decision="rejected",
            target=approval.target, details={"rejected_by": approver_id, "reason": reason},
        )
        await self.db.commit()
        return approval

    async def override(self, approval_id, commander_id, decision, reason):
        result = await self.db.execute(select(ApprovalRequestORM).where(ApprovalRequestORM.id == approval_id))
        approval = result.scalar_one()
        approval.status = "approved" if decision == "approve" else "rejected"
        approval.resolved_at = datetime.now(timezone.utc)
        await self.audit_logger.log(
            playbook_id=approval.playbook_id, action_type=approval.action_type,
            escalation_level=approval.escalation_level, decision="overridden",
            target=approval.target,
            details={"commander_id": commander_id, "override_decision": decision, "reason": reason},
            approved_by=commander_id,
        )
        await self.db.commit()
        return approval

    async def check_timeouts(self):
        now = datetime.now(timezone.utc)
        result = await self.db.execute(
            select(ApprovalRequestORM).where(ApprovalRequestORM.status == "pending", ApprovalRequestORM.expires_at < now)
        )
        for approval in result.scalars().all():
            approval.status = "timed_out"
            approval.resolved_at = now
            await self.audit_logger.log(
                playbook_id=approval.playbook_id, action_type=approval.action_type,
                escalation_level=approval.escalation_level, decision="timed_out",
                target=approval.target, details={"timeout_action": approval.timeout_action},
            )
            if approval.timeout_action == "escalate" and approval.escalation_level == "high":
                context = json.loads(approval.context)
                await self.create_approval(
                    playbook_id=approval.playbook_id, action_type=approval.action_type,
                    escalation_level="critical", target=approval.target,
                    context=context, remaining_actions=context.get("remaining_actions", []),
                )
        await self.db.commit()
