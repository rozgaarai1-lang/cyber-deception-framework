"""SNARE HTTP/HTTPS honeypot log parser."""

from __future__ import annotations

import json
from datetime import datetime

from . import ParsedLogEntry

_CREDENTIAL_KEYWORDS = {"password", "user", "login", "passwd", "username"}


class SNAREParser:
    """Parses SNARE JSON log lines."""

    def can_parse(self, service_type: str) -> bool:
        return service_type in ("http", "https")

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

            peer = data.get("peer", "")
            source_ip = peer.split(":")[0] if ":" in peer else peer
            if not source_ip:
                continue

            timestamp = _parse_timestamp(data.get("timestamp", ""))
            session_id = data.get("session", None)

            post_data = data.get("post_data", "")
            post_lower = post_data.lower() if post_data else ""

            if post_data and any(kw in post_lower for kw in _CREDENTIAL_KEYWORDS):
                event_type = "credential_submission"
                details = {
                    "username": data.get("username", _extract_field(post_data, "user")),
                    "password": data.get("password", _extract_field(post_data, "pass")),
                    "form_action": data.get("path", ""),
                }
            else:
                event_type = "http_request"
                details = {
                    "method": data.get("method", ""),
                    "path": data.get("path", ""),
                    "user_agent": data.get("user_agent", ""),
                    "status_code": data.get("status", 0),
                }

            entries.append(
                ParsedLogEntry(
                    timestamp=timestamp,
                    source_ip=source_ip,
                    event_type=event_type,
                    service_type=service_type,
                    session_id=session_id,
                    details=details,
                )
            )
        return entries


def _extract_field(post_data: str, prefix: str) -> str:
    """Best-effort extraction of a field from form-encoded post data."""
    for part in post_data.split("&"):
        if "=" in part:
            key, _, value = part.partition("=")
            if prefix in key.lower():
                return value
    return ""


def _parse_timestamp(ts: str) -> datetime:
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            continue
    return datetime.utcnow()
