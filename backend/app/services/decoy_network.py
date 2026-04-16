import asyncio
import uuid
from datetime import datetime, timezone
from functools import partial

import docker
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.honeypot import DecoyServiceORM, SegmentORM

_HTTP_BODY = (
    "<!DOCTYPE html><html><head><title>Welcome</title></head>"
    "<body><h1>It works!</h1></body></html>"
)

_HTTP_RESPONSE = (
    "HTTP/1.1 200 OK\\r\\n"
    "Server: nginx/1.24.0\\r\\n"
    "Content-Type: text/html; charset=utf-8\\r\\n"
    "Connection: close\\r\\n"
    "\\r\\n"
    f"{_HTTP_BODY}"
)

# DNS NXDOMAIN: transaction-id placeholder (2 bytes zeroed, overwritten by
# the first 2 bytes of the query), flags 0x8183 (response, recursion
# available, RCODE=3 NXDOMAIN), QDCOUNT=1, rest zeros.
_DNS_NXDOMAIN_HEADER = (
    "\\x00\\x00"   # transaction id placeholder
    "\\x81\\x83"   # flags: QR=1 RD=1 RA=1 RCODE=3
    "\\x00\\x01"   # QDCOUNT
    "\\x00\\x00"   # ANCOUNT
    "\\x00\\x00"   # NSCOUNT
    "\\x00\\x00"   # ARCOUNT
)

DECOY_CONFIGS = {
    "echo_http": {
        "image": settings.decoy_echo_image,
        "command": (
            "sh -c 'while true; do "
            f'echo -e "{_HTTP_RESPONSE}" | nc -l -p 80; '
            "done'"
        ),
        "port": 80,
    },
    "echo_https": {
        "image": settings.decoy_echo_image,
        "command": (
            "sh -c '"
            "openssl req -x509 -newkey rsa:2048 -keyout /tmp/key.pem "
            "-out /tmp/cert.pem -days 365 -nodes "
            '-subj "/CN=localhost" 2>/dev/null && '
            "while true; do "
            "openssl s_server -key /tmp/key.pem -cert /tmp/cert.pem "
            "-accept 443 -www -quiet "
            '-HTTP -servername nginx/1.24.0 2>/dev/null || break; '
            "done'"
        ),
        "port": 443,
    },
    "icmp_responder": {
        "image": settings.decoy_icmp_image,
        "command": "sh -c 'exec sleep infinity'",
        "port": None,
    },
    "dns_responder": {
        "image": settings.decoy_echo_image,
        "command": (
            "sh -c 'while true; do "
            f'echo -ne "{_DNS_NXDOMAIN_HEADER}" | nc -u -l -p 53; '
            "done'"
        ),
        "port": 53,
    },
}


class DecoyNetworkManager:
    def __init__(self, docker_client: docker.DockerClient, db_session: AsyncSession):
        self.client = docker_client
        self.db = db_session

    async def deploy_decoy(
        self, segment_id: str, ip_address: str, decoy_type: str
    ) -> DecoyServiceORM:
        result = await self.db.execute(
            select(SegmentORM).where(SegmentORM.id == segment_id)
        )
        segment = result.scalar_one_or_none()
        if segment is None:
            raise ValueError(f"Segment {segment_id} not found")

        config = DECOY_CONFIGS.get(decoy_type)
        if config is None:
            raise ValueError(f"Unknown decoy type: {decoy_type}")

        container = await asyncio.to_thread(
            partial(
                self.client.containers.run,
                image=config["image"],
                detach=True,
                name=f"cdf-decoy-{decoy_type}-{uuid.uuid4().hex[:8]}",
                network=f"cdf-seg-{segment_id}",
                command=config["command"],
            )
        )

        decoy = DecoyServiceORM(
            id=str(uuid.uuid4()),
            segment_id=segment_id,
            ip_address=ip_address,
            decoy_type=decoy_type,
            container_id=container.id,
            status="running",
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(decoy)
        await self.db.commit()
        return decoy

    async def list_for_segment(self, segment_id: str) -> list[DecoyServiceORM]:
        result = await self.db.execute(
            select(DecoyServiceORM).where(DecoyServiceORM.segment_id == segment_id)
        )
        return list(result.scalars().all())

    async def remove(self, decoy_id: str) -> None:
        result = await self.db.execute(
            select(DecoyServiceORM).where(DecoyServiceORM.id == decoy_id)
        )
        decoy = result.scalar_one_or_none()
        if decoy is None:
            raise ValueError(f"Decoy {decoy_id} not found")

        if decoy.container_id:
            try:
                container = await asyncio.to_thread(
                    self.client.containers.get, decoy.container_id
                )
                await asyncio.to_thread(partial(container.remove, force=True))
            except docker.errors.NotFound:
                pass

        await self.db.delete(decoy)
        await self.db.commit()
