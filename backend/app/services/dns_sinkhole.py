import asyncio
import logging
import socket
import struct

logger = logging.getLogger(__name__)


class DNSSinkhole:
    """Async UDP DNS responder that sinkholes matched domains."""

    def __init__(self, listen_ip: str, listen_port: int, upstream_dns: str) -> None:
        self.listen_ip = listen_ip
        self.listen_port = listen_port
        self.upstream_dns = upstream_dns
        self.sinkhole_map: dict[str, str] = {}
        self._transport = None
        self._protocol = None

    def add_sinkhole(self, domain_pattern: str, sinkhole_ip: str) -> None:
        self.sinkhole_map[domain_pattern] = sinkhole_ip

    def remove_sinkhole(self, domain_pattern: str) -> None:
        self.sinkhole_map.pop(domain_pattern, None)

    def _matches_domain(self, query_domain: str, pattern: str) -> bool:
        if pattern == "*":
            return True
        if pattern.startswith("*."):
            suffix = pattern[2:]
            return query_domain.endswith("." + suffix) and len(query_domain) > len(suffix) + 1
        return query_domain == pattern

    def _get_sinkhole_ip(self, domain: str) -> str | None:
        for pattern, ip in self.sinkhole_map.items():
            if self._matches_domain(domain, pattern):
                return ip
        return None

    def _parse_query_domain(self, data: bytes) -> str:
        offset = 12
        labels = []
        while offset < len(data):
            length = data[offset]
            if length == 0:
                break
            offset += 1
            labels.append(data[offset:offset + length].decode("ascii"))
            offset += length
        return ".".join(labels)

    def _build_response(self, query: bytes, sinkhole_ip: str) -> bytes:
        txn_id = query[:2]
        flags = struct.pack("!H", 0x8580)
        # Extract question section
        offset = 12
        while offset < len(query) and query[offset] != 0:
            offset += query[offset] + 1
        offset += 1
        offset += 4
        question = query[12:offset]

        # Answer
        answer = b"\xc0\x0c"
        answer += struct.pack("!HH", 1, 1)
        answer += struct.pack("!I", 60)
        answer += struct.pack("!H", 4)
        ip_parts = [int(p) for p in sinkhole_ip.split(".")]
        answer += struct.pack("!4B", *ip_parts)

        counts = struct.pack("!HHH", 1, 0, 0)
        header = txn_id + flags + struct.pack("!H", 1) + counts
        return header + question + answer

    async def handle_query(self, data: bytes, addr: tuple, send_func) -> None:
        domain = self._parse_query_domain(data)
        sinkhole_ip = self._get_sinkhole_ip(domain)

        if sinkhole_ip:
            response = self._build_response(data, sinkhole_ip)
            send_func(response, addr)
        else:
            try:
                loop = asyncio.get_event_loop()
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(5)
                await loop.run_in_executor(None, sock.sendto, data, (self.upstream_dns, 53))
                response = await loop.run_in_executor(None, lambda: sock.recv(4096))
                sock.close()
                send_func(response, addr)
            except Exception as e:
                logger.error("DNS sinkhole error: %s", e)

    async def start(self) -> None:
        loop = asyncio.get_event_loop()

        class SinkholeProtocol(asyncio.DatagramProtocol):
            def __init__(self, sinkhole_instance):
                self.sinkhole = sinkhole_instance

            def datagram_received(self, data, addr):
                asyncio.ensure_future(self.sinkhole.handle_query(data, addr, self.transport.sendto))

            def connection_made(self, transport):
                self.transport = transport

        self._transport, self._protocol = await loop.create_datagram_endpoint(
            lambda: SinkholeProtocol(self),
            local_addr=(self.listen_ip, self.listen_port),
        )

    async def stop(self) -> None:
        if self._transport:
            self._transport.close()
