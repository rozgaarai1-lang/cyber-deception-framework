"""TCP fallback transport for when virtio is unavailable."""

import json
import socket


class TCPTransport:
    """Sends events over a TCP socket connection."""

    def __init__(self, host: str = "10.0.0.1", port: int = 9999) -> None:
        self.host = host
        self.port = port

    def is_available(self) -> bool:
        """Try to establish a TCP connection with a 2-second timeout."""
        try:
            sock = socket.create_connection((self.host, self.port), timeout=2)
            sock.close()
            return True
        except (OSError, socket.timeout):
            return False

    def send(self, event: dict) -> bool:
        """Connect and send a JSON-encoded event followed by newline.

        Returns False on connection or I/O error.
        """
        try:
            sock = socket.create_connection((self.host, self.port), timeout=5)
            try:
                sock.sendall((json.dumps(event) + "\n").encode("utf-8"))
            finally:
                sock.close()
            return True
        except (OSError, socket.timeout):
            return False
