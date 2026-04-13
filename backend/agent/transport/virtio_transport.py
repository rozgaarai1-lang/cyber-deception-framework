"""Virtio serial port transport for hypervisor communication."""

import json
import os


class VirtioTransport:
    """Sends events over a virtio serial port device file."""

    def __init__(self, path: str = "/dev/virtio-ports/cdf-agent") -> None:
        self.path = path

    def is_available(self) -> bool:
        """Check whether the virtio device file exists."""
        return os.path.exists(self.path)

    def send(self, event: dict) -> bool:
        """Write a JSON-encoded event followed by newline to the device.

        Returns False on I/O error.
        """
        try:
            with open(self.path, "w") as f:
                f.write(json.dumps(event) + "\n")
            return True
        except OSError:
            return False
