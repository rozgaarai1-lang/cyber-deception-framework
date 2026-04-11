"""Pluggable log parser system for honeypot log formats."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol, runtime_checkable


@dataclass
class ParsedLogEntry:
    """Normalized log entry from any honeypot parser."""

    timestamp: datetime
    source_ip: str
    event_type: str
    service_type: str
    session_id: str | None = None
    details: dict = field(default_factory=dict)


@runtime_checkable
class LogParser(Protocol):
    """Protocol for honeypot log parsers."""

    def can_parse(self, service_type: str) -> bool:
        """Return True if this parser handles the given service type."""
        ...

    def parse(self, raw_log: str, service_type: str) -> list[ParsedLogEntry]:
        """Parse raw log text into normalized entries."""
        ...


PARSER_REGISTRY: dict[str, "LogParser"] = {}


def _register_parsers() -> None:
    """Populate PARSER_REGISTRY with all built-in parsers."""
    from .cowrie import CowrieParser
    from .dionaea import DionaeaParser
    from .snare import SNAREParser
    from .generic import GenericParser

    cowrie = CowrieParser()
    dionaea = DionaeaParser()
    snare = SNAREParser()
    generic = GenericParser()

    PARSER_REGISTRY["ssh"] = cowrie
    PARSER_REGISTRY["smb"] = dionaea
    PARSER_REGISTRY["ftp"] = dionaea
    PARSER_REGISTRY["http"] = snare
    PARSER_REGISTRY["https"] = snare
    PARSER_REGISTRY["rdp"] = generic
    PARSER_REGISTRY["smtp"] = generic
    PARSER_REGISTRY["ics"] = generic


_register_parsers()
