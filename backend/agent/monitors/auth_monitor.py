"""Monitor authentication events from /var/log/auth.log."""

import re
from datetime import datetime, timezone


_RE_ACCEPTED = re.compile(
    r"Accepted\s+(\w+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)"
)
_RE_FAILED = re.compile(
    r"Failed\s+(\w+)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)"
)


class AuthMonitor:
    """Watches auth.log for login success/failure events."""

    def __init__(self, log_path: str = "/var/log/auth.log") -> None:
        self.log_path = log_path
        self._last_pos: int = 0

    def check(self) -> list[dict]:
        """Read new lines from auth.log and return parsed events."""
        events: list[dict] = []
        try:
            with open(self.log_path, "r") as f:
                f.seek(self._last_pos)
                lines = f.readlines()
                self._last_pos = f.tell()
        except (OSError, IOError):
            return events

        for line in lines:
            m = _RE_ACCEPTED.search(line)
            if m:
                method, user, src_ip, port = m.groups()
                events.append({
                    "event_type": "login_success",
                    "source": "auth_monitor",
                    "severity": "medium",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "payload": {
                        "method": method,
                        "user": user,
                        "src_ip": src_ip,
                        "port": int(port),
                    },
                })
                continue

            m = _RE_FAILED.search(line)
            if m:
                method, user, src_ip, port = m.groups()
                events.append({
                    "event_type": "login_failure",
                    "source": "auth_monitor",
                    "severity": "high",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "payload": {
                        "method": method,
                        "user": user,
                        "src_ip": src_ip,
                        "port": int(port),
                    },
                })

        return events
