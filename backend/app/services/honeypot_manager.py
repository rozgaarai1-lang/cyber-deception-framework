import asyncio
import json
import uuid
from datetime import datetime, timezone
from functools import partial

import docker
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.honeypot import HoneypotORM, SegmentORM
from app.services.container_configs import CONTAINER_CONFIGS, VALID_SERVICE_TYPES
from app.core.config import settings


class HoneypotManager:
    """Manages honeypot container lifecycle via Docker SDK."""

    def __init__(self, docker_client: docker.DockerClient, db_session: AsyncSession) -> None:
        self.client = docker_client
        self.db = db_session

    async def _find_available_port(self) -> int:
        result = await self.db.execute(
            select(HoneypotORM.host_port).where(
                HoneypotORM.status.in_(["pending", "running"])
            )
        )
        used_ports = set(result.scalars().all())

        for port in range(settings.honeypot_port_min, settings.honeypot_port_max):
            if port not in used_ports:
                return port

        raise RuntimeError("No available ports in range")

    async def deploy(self, segment_id: str, service_type: str,
                     fingerprint_profile_id: str | None = None,
                     credential_bait_ids: list[str] | None = None,
                     hardening_profile_id: str | None = None) -> HoneypotORM:
        if service_type not in VALID_SERVICE_TYPES:
            raise ValueError(f"Unknown service type: {service_type}")

        result = await self.db.execute(
            select(SegmentORM).where(SegmentORM.id == segment_id)
        )
        segment = result.scalar_one_or_none()
        if segment is None:
            raise ValueError(f"Segment {segment_id} not found")

        config = CONTAINER_CONFIGS[service_type]
        host_port = await self._find_available_port()

        environment = dict(config.environment)
        if fingerprint_profile_id:
            from app.models.honeypot import FingerprintProfileORM
            fp_result = await self.db.execute(
                select(FingerprintProfileORM).where(FingerprintProfileORM.id == fingerprint_profile_id)
            )
            fp = fp_result.scalar_one_or_none()
            if fp:
                import json as json_mod
                fp_config = json_mod.loads(fp.config) if isinstance(fp.config, str) else fp.config
                for key, value in fp_config.items():
                    env_key = f"SVC_{key.upper()}"
                    environment[env_key] = str(value) if not isinstance(value, str) else value

        # Inject credential baits into honeypot
        if credential_bait_ids:
            from app.services.credential_manager import CredentialManager
            cred_mgr = CredentialManager(self.db)
            cred_env = await cred_mgr.build_injection_env(credential_bait_ids)
            environment.update(cred_env)

        # Apply anti-fingerprinting hardening
        extra_volumes = {}
        extra_kwargs = {}
        if hardening_profile_id:
            from app.services.hardening_service import HardeningService
            hardening_svc = HardeningService(self.db)
            hardening_config = await hardening_svc.prepare(
                honeypot_id=str(uuid.uuid4()),
                hardening_profile_id=hardening_profile_id,
                service_type=service_type,
            )
            extra_volumes = hardening_config.volumes
            extra_kwargs = {
                "mac_address": hardening_config.mac_address,
                "cap_add": hardening_config.cap_add,
                "cap_drop": hardening_config.cap_drop,
                "entrypoint": hardening_config.entrypoint,
            }
            environment.update(hardening_config.environment)

        raw_volumes = dict(getattr(config, 'volumes', {}) or {})
        raw_volumes.update(extra_volumes)
        # Convert simple "name: /path" to Docker SDK format
        all_volumes = {}
        for vol_name, mount_path in raw_volumes.items():
            if isinstance(mount_path, str):
                all_volumes[vol_name] = {"bind": mount_path, "mode": "rw"}
            else:
                all_volumes[vol_name] = mount_path

        container = await asyncio.to_thread(
            partial(
                self.client.containers.run,
                image=config.image,
                detach=True,
                name=f"svc-{service_type}-{uuid.uuid4().hex[:8]}",
                environment=environment,
                ports={f"{config.internal_port}/tcp": host_port},
                network=f"cdf-seg-{segment_id}",
                security_opt=config.security_opt,
                mem_limit=config.mem_limit,
                cpu_shares=config.cpu_shares,
                **({"volumes": all_volumes} if all_volumes else {}),
                **extra_kwargs,
            )
        )

        honeypot = HoneypotORM(
            id=str(uuid.uuid4()),
            container_id=container.id,
            segment_id=segment_id,
            service_type=service_type,
            status="running",
            host_port=host_port,
            container_image=config.image,
            fingerprint_profile_id=fingerprint_profile_id,
            credential_bait_ids=json.dumps(credential_bait_ids or []),
            hardening_profile_id=hardening_profile_id,
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(honeypot)
        await self.db.commit()
        return honeypot

    async def stop(self, honeypot_id: str) -> HoneypotORM:
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"Honeypot {honeypot_id} not found")

        if honeypot.container_id:
            container = await asyncio.to_thread(
                self.client.containers.get, honeypot.container_id
            )
            await asyncio.to_thread(container.stop)

        honeypot.status = "stopped"
        honeypot.stopped_at = datetime.now(timezone.utc)

        if honeypot.hardening_profile_id:
            from app.services.hardening_service import HardeningService
            HardeningService(self.db).cleanup(honeypot.id)

        await self.db.commit()
        return honeypot

    async def remove(self, honeypot_id: str) -> None:
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"Honeypot {honeypot_id} not found")

        if honeypot.container_id:
            try:
                container = await asyncio.to_thread(
                    self.client.containers.get, honeypot.container_id
                )
                await asyncio.to_thread(partial(container.remove, force=True))
            except docker.errors.NotFound:
                pass

        await self.db.delete(honeypot)
        await self.db.commit()

    async def get_status(self, honeypot_id: str) -> dict:
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"Honeypot {honeypot_id} not found")

        container_status = "unknown"
        if honeypot.container_id:
            try:
                container = await asyncio.to_thread(
                    self.client.containers.get, honeypot.container_id
                )
                container_status = container.status
            except docker.errors.NotFound:
                container_status = "removed"

        return {
            "honeypot_id": honeypot.id,
            "db_status": honeypot.status,
            "container_status": container_status,
        }

    async def list_all(self) -> list[HoneypotORM]:
        result = await self.db.execute(select(HoneypotORM))
        return list(result.scalars().all())

    async def get_logs(self, honeypot_id: str, tail: int = 100) -> list[str]:
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"Honeypot {honeypot_id} not found")

        if not honeypot.container_id:
            return []

        container = await asyncio.to_thread(
            self.client.containers.get, honeypot.container_id
        )
        raw_logs = await asyncio.to_thread(partial(container.logs, tail=tail))
        return [line for line in raw_logs.decode("utf-8").strip().split("\n") if line]
