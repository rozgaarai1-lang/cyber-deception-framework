import json
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.containment import ContainmentRecordORM, FirewallRuleORM, SinkholeEntryORM
from app.services.audit_logger import AuditLogger
from app.services.iptables_manager import IptablesManager


class ContainmentManager:
    def __init__(self, db_session: AsyncSession, iptables_manager: IptablesManager, audit_logger: AuditLogger, dns_sinkhole=None):
        self.db = db_session
        self.ipt = iptables_manager
        self.audit = audit_logger
        self.sinkhole = dns_sinkhole

    async def _create_record(self, containment_type, target, ttl, created_by, details):
        now = datetime.now(timezone.utc)
        record = ContainmentRecordORM(
            id=str(uuid.uuid4()), containment_type=containment_type, target=target,
            status="active", created_by=created_by, ttl_seconds=ttl,
            expires_at=now + timedelta(seconds=ttl), details=json.dumps(details), created_at=now,
        )
        self.db.add(record)
        await self.db.commit()
        from app.core.event_bus import event_bus
        try:
            await event_bus.publish("containment", {"id": record.id, "containment_type": record.containment_type, "target": record.target, "status": record.status})
        except Exception:
            pass
        return record

    async def _create_fw_rule(self, containment_id, rule_spec, direction):
        rule = FirewallRuleORM(
            id=str(uuid.uuid4()), containment_id=containment_id, chain="CDF-CONTAINMENT",
            rule_spec=rule_spec, direction=direction, active=True, created_at=datetime.now(timezone.utc),
        )
        self.db.add(rule)
        return rule

    async def isolate_segment(self, segment_id, subnet, ttl, created_by):
        outbound_spec = f"-s {subnet} -j DROP"
        inbound_spec = f"-d {subnet} -j DROP"
        await self.ipt.add_rule(outbound_spec)
        await self.ipt.add_rule(inbound_spec)
        record = await self._create_record("segment_isolation", segment_id, ttl, created_by, {"subnet": subnet, "rules": [outbound_spec, inbound_spec]})
        await self._create_fw_rule(record.id, outbound_spec, "outbound")
        await self._create_fw_rule(record.id, inbound_spec, "inbound")
        await self.db.commit()
        await self.audit.log(playbook_id=created_by, action_type="isolate_segment", escalation_level="high", decision="auto_executed", target=segment_id, details={"subnet": subnet, "containment_id": record.id})
        return record

    async def add_firewall_rule(self, rule_spec, direction, target, ttl, created_by):
        await self.ipt.add_rule(rule_spec)
        record = await self._create_record("firewall_rule", target, ttl, created_by, {"rule_spec": rule_spec, "direction": direction})
        await self._create_fw_rule(record.id, rule_spec, direction)
        await self.db.commit()
        await self.audit.log(playbook_id=created_by, action_type="firewall_rule", escalation_level="medium", decision="auto_executed", target=target, details={"rule_spec": rule_spec, "containment_id": record.id})
        return record

    async def sinkhole_segment(self, segment_id, subnet, domains, sinkhole_ip, ttl, created_by):
        dnat_spec = f"-s {subnet} -p udp --dport 53 -j DNAT --to-destination {settings.sinkhole_listen_ip}:{settings.sinkhole_listen_port}"
        await self.ipt.add_rule(dnat_spec, table="nat", chain="PREROUTING")
        record = await self._create_record("dns_sinkhole", segment_id, ttl, created_by, {"subnet": subnet, "domains": domains, "sinkhole_ip": sinkhole_ip, "dnat_spec": dnat_spec})
        await self._create_fw_rule(record.id, dnat_spec, "outbound")
        for domain in domains:
            entry = SinkholeEntryORM(id=str(uuid.uuid4()), containment_id=record.id, segment_id=segment_id, domain_pattern=domain, sinkhole_ip=sinkhole_ip, active=True, created_at=datetime.now(timezone.utc))
            self.db.add(entry)
            if self.sinkhole:
                self.sinkhole.add_sinkhole(domain, sinkhole_ip)
        await self.db.commit()
        await self.audit.log(playbook_id=created_by, action_type="dns_sinkhole", escalation_level="high", decision="auto_executed", target=segment_id, details={"domains": domains, "sinkhole_ip": sinkhole_ip, "containment_id": record.id})
        return record

    async def release(self, containment_id, reason="manual"):
        result = await self.db.execute(
            select(ContainmentRecordORM)
            .where(ContainmentRecordORM.id == containment_id)
            .with_for_update()
        )
        record = result.scalar_one_or_none()
        if record is None or record.status != "active":
            return None  # Already released or doesn't exist
        fw_result = await self.db.execute(select(FirewallRuleORM).where(FirewallRuleORM.containment_id == containment_id, FirewallRuleORM.active == True))
        for rule in fw_result.scalars().all():
            if record.containment_type == "dns_sinkhole":
                await self.ipt.remove_rule(rule.rule_spec, table="nat", chain="PREROUTING")
            else:
                await self.ipt.remove_rule(rule.rule_spec)
            rule.active = False
        sh_result = await self.db.execute(select(SinkholeEntryORM).where(SinkholeEntryORM.containment_id == containment_id, SinkholeEntryORM.active == True))
        for entry in sh_result.scalars().all():
            if self.sinkhole:
                self.sinkhole.remove_sinkhole(entry.domain_pattern)
            entry.active = False
        record.status = "released"
        record.release_reason = reason
        record.released_at = datetime.now(timezone.utc)
        await self.db.commit()
        await self.audit.log(playbook_id=record.created_by, action_type=f"release_{record.containment_type}", escalation_level="low", decision="auto_executed", target=record.target, details={"containment_id": containment_id, "reason": reason})
        return record

    async def check_expirations(self):
        now = datetime.now(timezone.utc)
        result = await self.db.execute(select(ContainmentRecordORM).where(ContainmentRecordORM.status == "active", ContainmentRecordORM.expires_at < now))
        for record in result.scalars().all():
            await self.release(record.id, reason="expired")

    async def flush_all(self):
        result = await self.db.execute(select(ContainmentRecordORM).where(ContainmentRecordORM.status == "active"))
        records = result.scalars().all()
        count = len(records)
        await self.ipt.flush_chain()
        for record in records:
            fw_result = await self.db.execute(select(FirewallRuleORM).where(FirewallRuleORM.containment_id == record.id))
            for rule in fw_result.scalars().all():
                rule.active = False
            sh_result = await self.db.execute(select(SinkholeEntryORM).where(SinkholeEntryORM.containment_id == record.id))
            for entry in sh_result.scalars().all():
                if self.sinkhole:
                    self.sinkhole.remove_sinkhole(entry.domain_pattern)
                entry.active = False
            record.status = "released"
            record.release_reason = "flush"
            record.released_at = datetime.now(timezone.utc)
        await self.db.commit()
        await self.audit.log(playbook_id="system", action_type="flush_all", escalation_level="critical", decision="auto_executed", target="all", details={"released_count": count})
        return count

    async def list_active(self):
        result = await self.db.execute(select(ContainmentRecordORM).where(ContainmentRecordORM.status == "active"))
        return list(result.scalars().all())

    async def get_detail(self, containment_id):
        result = await self.db.execute(select(ContainmentRecordORM).where(ContainmentRecordORM.id == containment_id))
        record = result.scalar_one_or_none()
        if not record:
            return None
        fw_result = await self.db.execute(select(FirewallRuleORM).where(FirewallRuleORM.containment_id == containment_id))
        sh_result = await self.db.execute(select(SinkholeEntryORM).where(SinkholeEntryORM.containment_id == containment_id))
        return {"containment": record, "firewall_rules": list(fw_result.scalars().all()), "sinkhole_entries": list(sh_result.scalars().all())}
