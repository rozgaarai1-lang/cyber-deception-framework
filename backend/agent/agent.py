"""Main agent loop — orchestrates monitors and transports."""

import time
import random
import logging

from agent.stealth import set_process_name, set_argv
from agent.transport.virtio_transport import VirtioTransport
from agent.transport.tcp_fallback import TCPTransport
from agent.monitors.auth_monitor import AuthMonitor
from agent.monitors.process_monitor import ProcessMonitor
from agent.monitors.file_monitor import FileMonitor
from agent.monitors.network_monitor import NetworkMonitor
from agent.monitors.command_monitor import CommandMonitor

AGENT_NAME = "systemd-journald-audit"

logger = logging.getLogger(AGENT_NAME)


def get_config() -> dict:
    """Read honeypot ID and agent token from well-known config files."""
    config: dict = {}
    try:
        with open("/etc/.sysaudit-hid", "r") as f:
            config["honeypot_id"] = f.read().strip()
    except OSError:
        config["honeypot_id"] = "unknown"
    try:
        with open("/etc/.sysaudit-tok", "r") as f:
            config["agent_token"] = f.read().strip()
    except OSError:
        config["agent_token"] = ""
    return config


def create_transport():
    """Try VirtioTransport first, fall back to TCP, or return None."""
    vt = VirtioTransport()
    if vt.is_available():
        return vt
    tcp = TCPTransport()
    if tcp.is_available():
        return tcp
    return None


def run() -> None:
    """Main agent loop: hide process, start monitors, send events."""
    set_process_name(AGENT_NAME)
    set_argv(AGENT_NAME)

    config = get_config()
    transport = create_transport()

    monitors = [
        AuthMonitor(),
        ProcessMonitor(),
        FileMonitor(),
        NetworkMonitor(),
        CommandMonitor(),
    ]

    logger.info("Agent started (honeypot=%s, transport=%s)",
                config["honeypot_id"],
                type(transport).__name__ if transport else "none")

    while True:
        for monitor in monitors:
            try:
                events = monitor.check()
            except Exception:
                logger.exception("Monitor %s failed", type(monitor).__name__)
                continue

            for event in events:
                event["honeypot_id"] = config["honeypot_id"]
                if transport:
                    try:
                        transport.send(event)
                    except Exception:
                        logger.exception("Transport send failed")

        time.sleep(random.randint(30, 120))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    run()
