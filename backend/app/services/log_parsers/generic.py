"""Generic regex-based log parser for RDP, SMTP, ICS honeypots."""

from __future__ import annotations

import re
from datetime import datetime

from . import ParsedLogEntry

_IP_PATTERN = re.compile(
    r"\b((?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\."
    r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\."
    r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\."
    r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))\b"
)

_TIMESTAMP_PATTERNS = [
    (re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+"), "%Y-%m-%dT%H:%M:%S.%f"),
    (re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"), "%Y-%m-%dT%H:%M:%S"),
    (re.compile(r"\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"), "%b %d %H:%M:%S"),
]


class GenericParser:
    """Regex-based fallback parser for RDP, SMTP, ICS logs."""

    def can_parse(self, service_type: str) -> bool:
        return service_type in ("rdp", "smtp", "ics")

    def parse(self, raw_log: str, service_type: str) -> list[ParsedLogEntry]:
        entries: list[ParsedLogEntry] = []
        for line in raw_log.strip().split("\n"):
            line = line.strip()
            if not line:
                continue

            ip_match = _IP_PATTERN.search(line)
            if not ip_match:
                continue

            source_ip = ip_match.group(1)
            timestamp = _extract_timestamp(line)

            entries.append(
                ParsedLogEntry(
                    timestamp=timestamp,
                    source_ip=source_ip,
                    event_type="generic_interaction",
                    service_type=service_type,
                    details={"raw_line": line[:500]},
                )
            )
        return entries


def _extract_timestamp(line: str) -> datetime:
    for pattern, fmt in _TIMESTAMP_PATTERNS:
        match = pattern.search(line)
        if match:
            try:
                return datetime.strptime(match.group(), fmt)
            except ValueError:
                continue
    return datetime.utcnow()
