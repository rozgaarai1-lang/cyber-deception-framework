"""Cowrie SSH honeypot log parser."""

from __future__ import annotations

import json
from datetime import datetime

from . import ParsedLogEntry

_EVENT_MAP = {
    "cowrie.login.failed": "ssh_login_attempt",
    "cowrie.login.success": "ssh_login_attempt",
    "cowrie.command.input": "ssh_command",
    "cowrie.session.file_download": "file_download",
    "cowrie.session.connect": "session_open",
    "cowrie.session.closed": "session_close",
}


class CowrieParser:
    """Parses Cowrie JSON log lines."""

    def can_parse(self, service_type: str) -> bool:
        return service_type == "ssh"

    def parse(self, raw_log: str, service_type: str) -> list[ParsedLogEntry]:
        entries: list[ParsedLogEntry] = []
        for line in raw_log.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue

            event_id = data.get("eventid", "")
            event_type = _EVENT_MAP.get(event_id)
            if event_type is None:
                continue

            timestamp = _parse_timestamp(data.get("timestamp", ""))
            source_ip = data.get("src_ip", "")
            session_id = data.get("session", None)

            details = _build_details(event_id, data)

            entries.append(
                ParsedLogEntry(
                    timestamp=timestamp,
                    source_ip=source_ip,
                    event_type=event_type,
                    service_type="ssh",
                    session_id=session_id,
                    details=details,
                )
            )
        return entries


def _parse_timestamp(ts: str) -> datetime:
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            continue
    return datetime.utcnow()


def _build_details(event_id: str, data: dict) -> dict:
    if event_id in ("cowrie.login.failed", "cowrie.login.success"):
        return {
            "username": data.get("username", ""),
            "password": data.get("password", ""),
            "success": event_id == "cowrie.login.success",
        }
    if event_id == "cowrie.command.input":
        return {"command": data.get("input", "")}
    if event_id == "cowrie.session.file_download":
        return {
            "url": data.get("url", ""),
            "sha256": data.get("shasum", ""),
            "filename": data.get("filename", ""),
        }
    if event_id == "cowrie.session.closed":
        return {"duration": data.get("duration", 0)}
    return {}
