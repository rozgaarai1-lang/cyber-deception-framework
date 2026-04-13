"""Monitor new process creation via /proc scanning."""

import os
from datetime import datetime, timezone


class ProcessMonitor:
    """Detects new processes by scanning /proc for numeric directories."""

    def __init__(self) -> None:
        self._known_pids: set[int] = set()

    def check(self) -> list[dict]:
        """Scan /proc for new PIDs and return process_created events."""
        events: list[dict] = []

        if not os.path.isdir("/proc"):
            return events

        try:
            entries = os.listdir("/proc")
        except OSError:
            return events

        current_pids: set[int] = set()
        for entry in entries:
            if entry.isdigit():
                current_pids.add(int(entry))

        new_pids = current_pids - self._known_pids

        for pid in new_pids:
            cmdline = ""
            uid = ""
            try:
                with open(f"/proc/{pid}/cmdline", "r") as f:
                    cmdline = f.read().replace("\x00", " ").strip()
            except (OSError, IOError):
                pass
            try:
                with open(f"/proc/{pid}/status", "r") as f:
                    for line in f:
                        if line.startswith("Uid:"):
                            uid = line.split()[1]
                            break
            except (OSError, IOError):
                pass

            events.append({
                "event_type": "process_created",
                "source": "process_monitor",
                "severity": "low",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "payload": {
                    "pid": pid,
                    "cmdline": cmdline,
                    "uid": uid,
                },
            })

        self._known_pids = current_pids
        return events
