"""Monitor commands executed in shell sessions via /proc scanning."""

import os
from datetime import datetime, timezone


_SHELL_NAMES = {"bash", "sh", "zsh", "dash"}


class CommandMonitor:
    """Detects new commands spawned by shell processes."""

    def __init__(self) -> None:
        self._known_commands: set[tuple[int, str]] = set()

    def check(self) -> list[dict]:
        """Scan /proc for processes whose parent is a shell."""
        events: list[dict] = []

        if not os.path.isdir("/proc"):
            return events

        try:
            entries = os.listdir("/proc")
        except OSError:
            return events

        current: set[tuple[int, str]] = set()

        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)

            # Read parent PID
            ppid = None
            try:
                with open(f"/proc/{pid}/status", "r") as f:
                    for line in f:
                        if line.startswith("PPid:"):
                            ppid = int(line.split()[1])
                            break
            except (OSError, IOError, ValueError):
                continue

            if ppid is None:
                continue

            # Check if parent is a shell
            parent_comm = ""
            try:
                with open(f"/proc/{ppid}/comm", "r") as f:
                    parent_comm = f.read().strip()
            except (OSError, IOError):
                continue

            if parent_comm not in _SHELL_NAMES:
                continue

            # Read this process cmdline
            cmdline = ""
            try:
                with open(f"/proc/{pid}/cmdline", "r") as f:
                    cmdline = f.read().replace("\x00", " ").strip()
            except (OSError, IOError):
                pass

            if not cmdline:
                continue

            key = (pid, cmdline)
            current.add(key)

            if key not in self._known_commands:
                events.append({
                    "event_type": "command_executed",
                    "source": "command_monitor",
                    "severity": "medium",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "payload": {
                        "pid": pid,
                        "ppid": ppid,
                        "cmdline": cmdline,
                        "parent_shell": parent_comm,
                    },
                })

        self._known_commands = current
        return events
