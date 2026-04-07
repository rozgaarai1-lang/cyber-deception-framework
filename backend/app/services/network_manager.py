import asyncio
from functools import partial

import docker
from docker.errors import NotFound
from docker.types import IPAMConfig, IPAMPool


class NetworkManager:
    """Manages Docker bridge networks for honeypot segments."""

    def __init__(self, docker_client: docker.DockerClient) -> None:
        self.client = docker_client

    def _network_name(self, segment_id: str) -> str:
        return f"cdf-seg-{segment_id}"

    async def create_segment_network(self, segment_id: str, subnet: str) -> str:
        ipam_pool = IPAMPool(subnet=subnet)
        ipam_config = IPAMConfig(pool_configs=[ipam_pool])

        network = await asyncio.to_thread(
            partial(
                self.client.networks.create,
                name=self._network_name(segment_id),
                driver="bridge",
                ipam=ipam_config,
            )
        )
        return network.id

    async def remove_segment_network(self, segment_id: str) -> None:
        try:
            network = await asyncio.to_thread(
                self.client.networks.get, self._network_name(segment_id)
            )
            await asyncio.to_thread(network.remove)
        except NotFound:
            pass

    async def list_networks(self) -> list[dict]:
        networks = await asyncio.to_thread(self.client.networks.list)
        result = []
        for net in networks:
            if net.name.startswith("cdf-seg-"):
                ipam = net.attrs.get("IPAM", {}).get("Config", [{}])
                subnet = ipam[0].get("Subnet", "") if ipam else ""
                result.append({
                    "name": net.name,
                    "id": net.id,
                    "subnet": subnet,
                })
        return result
