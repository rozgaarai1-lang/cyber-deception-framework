import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.response import AuditLogORM


class AuditLogger:
    """Dual-persistence audit logger with cryptographic chaining."""

    def __init__(self, db_session: AsyncSession, audit_file_path: Path) -> None:
        self.db = db_session
        self.file_path = audit_file_path

    def _compute_hash(self, timestamp, playbook_id, action_type, decision, target, details, previous_hash):
        content = f"{timestamp}{playbook_id}{action_type}{decision}{target}{details}{previous_hash}"
        return hashlib.sha256(content.encode()).hexdigest()

    async def _get_last_hash(self) -> str:
        result = await self.db.execute(
            select(AuditLogORM).order_by(AuditLogORM.timestamp.desc()).limit(1)
        )
        last = result.scalar_one_or_none()
        if last is None:
            return "0" * 64
        return last.entry_hash

    async def log(self, playbook_id, action_type, escalation_level, decision, target, details, approved_by=None):
        now = datetime.now(timezone.utc)
        timestamp_str = now.isoformat()
        details_str = json.dumps(details, sort_keys=True)
        previous_hash = await self._get_last_hash()
        entry_hash = self._compute_hash(timestamp_str, playbook_id, action_type, decision, target, details_str, previous_hash)

        entry = AuditLogORM(
            id=str(uuid.uuid4()), timestamp=now, playbook_id=playbook_id,
            action_type=action_type, escalation_level=escalation_level,
            decision=decision, approved_by=approved_by, target=target,
            details=details_str, previous_hash=previous_hash, entry_hash=entry_hash,
        )
        self.db.add(entry)
        await self.db.commit()

        file_entry = {
            "id": entry.id, "timestamp": timestamp_str, "playbook_id": playbook_id,
            "action_type": action_type, "escalation_level": escalation_level,
            "decision": decision, "approved_by": approved_by, "target": target,
            "details": details_str, "previous_hash": previous_hash, "entry_hash": entry_hash,
        }
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.file_path, "a") as f:
            f.write(json.dumps(file_entry) + "\n")
            f.flush()
        return entry

    async def get_all(self):
        result = await self.db.execute(select(AuditLogORM).order_by(AuditLogORM.timestamp.asc()))
        return list(result.scalars().all())

    async def verify(self, audit_file_path=None):
        file_path = audit_file_path or self.file_path
        if not file_path.exists():
            return {"total_entries": 0, "valid_entries": 0, "chain_intact": True, "first_break_index": None, "db_file_consistent": True}

        lines = file_path.read_text().strip().split("\n")
        db_entries = await self.get_all()
        total = len(lines)
        valid = 0
        first_break = None
        expected_prev = "0" * 64

        for i, line in enumerate(lines):
            entry = json.loads(line)
            recomputed = self._compute_hash(entry["timestamp"], entry["playbook_id"], entry["action_type"], entry["decision"], entry["target"], entry["details"], expected_prev)
            if recomputed == entry["entry_hash"] and entry["previous_hash"] == expected_prev:
                valid += 1
                expected_prev = entry["entry_hash"]
            else:
                if first_break is None:
                    first_break = i
                expected_prev = entry["entry_hash"]

        db_consistent = True
        db_hashes = {e.id: e.entry_hash for e in db_entries}
        for line in lines:
            entry = json.loads(line)
            if entry["id"] in db_hashes and db_hashes[entry["id"]] != entry["entry_hash"]:
                db_consistent = False
                break

        return {"total_entries": total, "valid_entries": valid, "chain_intact": first_break is None, "first_break_index": first_break, "db_file_consistent": db_consistent}
