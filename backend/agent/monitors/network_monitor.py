"""Monitor network connections via /proc/net/tcp."""

import os
import struct
import socket
from datetime import datetime, timezone


class NetworkMonitor:
    """Detects new ESTABLISHED TCP connections by parsing /proc/net/tcp{,6}."""

    # TCP_ESTABLISHED state in kernel hex
    _ESTABLISHED = "01"

    def __init__(self) -> None:
        self._known_connections: set[tuple[str, str]] = set()

    @staticmethod
    def _hex_to_ip_port(hex_str: str) -> tuple[str, int]:
        """Convert kernel hex address:port (e.g. '0100007F:0050') to IP and port."""
        addr_hex, port_hex = hex_str.split(":")
        port = int(port_hex, 16)
        # IPv4: 8 hex chars
        if len(addr_hex) == 8:
            addr_int = int(addr_hex, 16)
            ip = socket.inet_ntoa(struct.pack("<I", addr_int))
        else:
            ip = addr_hex  # leave IPv6 as hex for simplicity
        return ip, port

    def check(self) -> list[dict]:
        """Parse /proc/net/tcp{,6} and return connection_opened events."""
        events: list[dict] = []
        current: set[tuple[str, str]] = set()

        for tcp_path in ("/proc/net/tcp", "/proc/net/tcp6"):
            if not os.path.exists(tcp_path):
                continue
            try:
                with open(tcp_path, "r") as f:
                    lines = f.readlines()[1:]  # skip header
            except OSError:
                continue

            for line in lines:
                parts = line.strip().split()
                if len(parts) < 4:
                    continue
                state = parts[3]
                if state != self._ESTABLISHED:
                    continue

                local_str = parts[1]
                remote_str = parts[2]
                key = (local_str, remote_str)
                current.add(key)

                if key not in self._known_connections:
                    try:
                        local_ip, local_port = self._hex_to_ip_port(local_str)
                        remote_ip, remote_port = self._hex_to_ip_port(remote_str)
                    except (ValueError, struct.error):
                        continue
                    events.append({
                        "event_type": "connection_opened",
                        "source": "network_monitor",
                        "severity": "medium",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "payload": {
                            "local_ip": local_ip,
                            "local_port": local_port,
                            "remote_ip": remote_ip,
                            "remote_port": remote_port,
                        },
                    })

        self._known_connections = current
        return events
