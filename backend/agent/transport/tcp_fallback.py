"""TCP fallback transport for when virtio is unavailable."""

import json
import socket
import ssl


class TCPTransport:
    """Sends events over a TCP socket connection."""

    def __init__(self, host: str = "10.0.0.1", port: int = 9999) -> None:
        self.host = host
        self.port = port
        self._ssl_ctx = ssl.create_default_context()
        self._ssl_ctx.check_hostname = False
        self._ssl_ctx.verify_mode = ssl.CERT_NONE

    def is_available(self) -> bool:
        """Try to establish a TLS connection with a 2-second timeout."""
        try:
            sock = socket.create_connection((self.host, self.port), timeout=2)
            sock = self._ssl_ctx.wrap_socket(sock, server_hostname=self.host)
            sock.close()
            return True
        except (OSError, socket.timeout, ssl.SSLError):
            return False

    def send(self, event: dict) -> bool:
        """Connect and send a JSON-encoded event followed by newline over TLS.

        Returns False on connection or I/O error.
        """
        try:
            sock = socket.create_connection((self.host, self.port), timeout=5)
            sock = self._ssl_ctx.wrap_socket(sock, server_hostname=self.host)
            try:
                sock.sendall((json.dumps(event) + "\n").encode("utf-8"))
            finally:
                sock.close()
            return True
        except (OSError, socket.timeout, ssl.SSLError):
            return False
