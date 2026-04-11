"""Dionaea SMB/FTP honeypot log parser."""

from __future__ import annotations

import json
from datetime import datetime

from . import ParsedLogEntry


class DionaeaParser:
    """Parses Dionaea JSON log lines."""

    def can_parse(self, service_type: str) -> bool:
        return service_type in ("smb", "ftp")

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

            source_ip = data.get("remote_host", data.get("src_ip", ""))
            if not source_ip:
                continue

            timestamp = _parse_timestamp(data.get("timestamp", ""))
            session_id = data.get("session", data.get("connection", None))
            protocol = data.get("connection_protocol", data.get("protocol", service_type))
            event_id = data.get("eventid", "")

            if "download" in event_id or "md5" in data:
                event_type = "malware_upload"
                details = {
                    "md5": data.get("md5", ""),
                    "sha256": data.get("sha256", ""),
                    "file_size": data.get("file_size", 0),
                }
            elif "exploit" in event_id:
                event_type = "exploit_attempt"
                details = {
                    "protocol": protocol,
                    "vulnerability": data.get("vulnerability", ""),
                }
            else:
                svc = protocol.lower() if protocol else service_type
                event_type = f"{svc}_connection"
                details = {"protocol": protocol}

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


def _parse_timestamp(ts: str) -> datetime:
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            continue
    return datetime.utcnow()
