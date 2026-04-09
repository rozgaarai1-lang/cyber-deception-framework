"""SIEM connector implementations for Splunk HEC, Elastic, Syslog, and Webhook."""

from __future__ import annotations

import asyncio
import json
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx

from app.models.enrichment import AlertORM, IncidentORM


@dataclass
class DispatchResult:
    success: bool
    error: str = ""
    http_status: int | None = None


SEVERITY_TO_CEF = {"low": 3, "medium": 5, "high": 8, "critical": 10}


def _alert_dict(alert: AlertORM) -> dict[str, Any]:
    return {
        "id": alert.id,
        "title": alert.title,
        "severity": alert.severity,
        "status": alert.status,
        "correlation_rule": alert.correlation_rule,
        "attacker_id": alert.attacker_id,
        "created_at": alert.created_at.isoformat() if alert.created_at else None,
    }


def _incident_dict(incident: IncidentORM | None) -> dict[str, Any] | None:
    if incident is None:
        return None
    return {
        "id": incident.id,
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
        "escalation_level": incident.escalation_level,
        "created_at": incident.created_at.isoformat() if incident.created_at else None,
    }


# ---------------------------------------------------------------------------
# Splunk HEC
# ---------------------------------------------------------------------------

class SplunkHECConnector:
    def __init__(self, config: dict[str, Any]) -> None:
        self.endpoint = config["endpoint"].rstrip("/")
        self.token = config["token"]
        self.sourcetype = config.get("sourcetype", "cyber_deception_framework")

    def serialize(self, alert: AlertORM, incident: IncidentORM | None = None) -> bytes:
        payload = {
            "source": "cyber-deception-framework",
            "sourcetype": self.sourcetype,
            "event": {
                **_alert_dict(alert),
                "incident": _incident_dict(incident),
            },
        }
        return json.dumps(payload).encode()

    async def dispatch(self, payload: bytes) -> DispatchResult:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.post(
                    f"{self.endpoint}/services/collector/event",
                    content=payload,
                    headers={
                        "Authorization": f"Splunk {self.token}",
                        "Content-Type": "application/json",
                    },
                )
                if resp.status_code < 300:
                    return DispatchResult(success=True, http_status=resp.status_code)
                return DispatchResult(
                    success=False,
                    error=f"HTTP {resp.status_code}: {resp.text}",
                    http_status=resp.status_code,
                )
        except Exception as exc:
            return DispatchResult(success=False, error=str(exc))

    async def health_check(self) -> str:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(f"{self.endpoint}/services/collector/health")
                return "healthy" if resp.status_code < 300 else "unhealthy"
        except Exception:
            return "unhealthy"


# ---------------------------------------------------------------------------
# Elastic
# ---------------------------------------------------------------------------

class ElasticConnector:
    def __init__(self, config: dict[str, Any]) -> None:
        self.endpoint = config["endpoint"].rstrip("/")
        self.index = config.get("index", "cdf-alerts")
        self.api_key = config.get("api_key", "")

    def serialize(self, alert: AlertORM, incident: IncidentORM | None = None) -> bytes:
        payload = {
            "@timestamp": datetime.now(timezone.utc).isoformat(),
            "event": {
                "kind": "alert",
                "category": "intrusion_detection",
            },
            "threat": {
                "framework": "cyber-deception-framework",
            },
            "alert": _alert_dict(alert),
            "incident": _incident_dict(incident),
        }
        return json.dumps(payload).encode()

    async def dispatch(self, payload: bytes) -> DispatchResult:
        try:
            headers: dict[str, str] = {"Content-Type": "application/json"}
            if self.api_key:
                headers["Authorization"] = f"ApiKey {self.api_key}"
            async with httpx.AsyncClient() as client:
                resp = await client.post(
                    f"{self.endpoint}/{self.index}/_doc",
                    content=payload,
                    headers=headers,
                )
                if resp.status_code < 300:
                    return DispatchResult(success=True, http_status=resp.status_code)
                return DispatchResult(
                    success=False,
                    error=f"HTTP {resp.status_code}: {resp.text}",
                    http_status=resp.status_code,
                )
        except Exception as exc:
            return DispatchResult(success=False, error=str(exc))

    async def health_check(self) -> str:
        try:
            headers: dict[str, str] = {}
            if self.api_key:
                headers["Authorization"] = f"ApiKey {self.api_key}"
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.endpoint}/_cluster/health", headers=headers,
                )
                return "healthy" if resp.status_code < 300 else "unhealthy"
        except Exception:
            return "unhealthy"


# ---------------------------------------------------------------------------
# Syslog (CEF)
# ---------------------------------------------------------------------------

class SyslogConnector:
    def __init__(self, config: dict[str, Any]) -> None:
        self.host = config["host"]
        self.port = int(config.get("port", 514))
        self.protocol = config.get("protocol", "udp").lower()

    def serialize(self, alert: AlertORM, incident: IncidentORM | None = None) -> bytes:
        rule = alert.correlation_rule or "unknown"
        title = alert.title or "Alert"
        severity = alert.severity or "medium"
        cef_severity = SEVERITY_TO_CEF.get(severity, 5)
        ip = alert.attacker_id or "unknown"
        cef = (
            f"CEF:0|CDF|CyberDeceptionFramework|1.0|{rule}|{title}|{cef_severity}|"
            f"src={ip} severity={severity} alertId={alert.id}"
        )
        return cef.encode()

    async def dispatch(self, payload: bytes) -> DispatchResult:
        try:
            if self.protocol == "tcp":
                reader, writer = await asyncio.open_connection(self.host, self.port)
                writer.write(payload + b"\n")
                await writer.drain()
                writer.close()
                await writer.wait_closed()
            else:
                loop = asyncio.get_running_loop()
                transport, _ = await loop.create_datagram_endpoint(
                    asyncio.DatagramProtocol,
                    remote_addr=(self.host, self.port),
                )
                transport.sendto(payload)
                transport.close()
            return DispatchResult(success=True)
        except Exception as exc:
            return DispatchResult(success=False, error=str(exc))

    async def health_check(self) -> str:
        if self.protocol == "udp":
            return "healthy"
        try:
            reader, writer = await asyncio.open_connection(self.host, self.port)
            writer.close()
            await writer.wait_closed()
            return "healthy"
        except Exception:
            return "unhealthy"


# ---------------------------------------------------------------------------
# Webhook
# ---------------------------------------------------------------------------

class WebhookConnector:
    def __init__(self, config: dict[str, Any]) -> None:
        self.url = config["url"]
        self.headers = config.get("headers", {})

    def serialize(self, alert: AlertORM, incident: IncidentORM | None = None) -> bytes:
        payload = {
            "source": "cyber-deception-framework",
            "alert": _alert_dict(alert),
            "incident": _incident_dict(incident),
        }
        return json.dumps(payload).encode()

    async def dispatch(self, payload: bytes) -> DispatchResult:
        try:
            headers = {**self.headers, "Content-Type": "application/json"}
            async with httpx.AsyncClient() as client:
                resp = await client.post(self.url, content=payload, headers=headers)
                if resp.status_code < 300:
                    return DispatchResult(success=True, http_status=resp.status_code)
                return DispatchResult(
                    success=False,
                    error=f"HTTP {resp.status_code}: {resp.text}",
                    http_status=resp.status_code,
                )
        except Exception as exc:
            return DispatchResult(success=False, error=str(exc))

    async def health_check(self) -> str:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(self.url, headers=self.headers)
                return "healthy" if resp.status_code < 300 else "unhealthy"
        except Exception:
            return "unhealthy"


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

CONNECTOR_CLASSES: dict[str, type] = {
    "splunk_hec": SplunkHECConnector,
    "elastic": ElasticConnector,
    "syslog": SyslogConnector,
    "webhook": WebhookConnector,
}
