"""Monitor file modifications and new file creation."""

import os
from datetime import datetime, timezone


_DEFAULT_PATHS = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/crontab",
    "/var/spool/cron/crontabs/root",
]

_DEFAULT_DIRS = [
    "/tmp",
    "/var/tmp",
]


class FileMonitor:
    """Watches files for modification and directories for new files."""

    def __init__(
        self,
        watched_paths: list[str] | None = None,
        watched_dirs: list[str] | None = None,
    ) -> None:
        self.watched_paths = watched_paths if watched_paths is not None else list(_DEFAULT_PATHS)
        self.watched_dirs = watched_dirs if watched_dirs is not None else list(_DEFAULT_DIRS)
        self._mtimes: dict[str, float] = {}
        self._dir_contents: dict[str, set[str]] = {}

        # Initialise baseline mtimes
        for path in self.watched_paths:
            try:
                self._mtimes[path] = os.path.getmtime(path)
            except OSError:
                pass

        # Initialise baseline directory listings
        for d in self.watched_dirs:
            try:
                self._dir_contents[d] = set(os.listdir(d))
            except OSError:
                self._dir_contents[d] = set()

    def check(self) -> list[dict]:
        """Return events for modified files and new files in watched dirs."""
        events: list[dict] = []
        now = datetime.now(timezone.utc).isoformat()

        # Check file modifications
        for path in self.watched_paths:
            try:
                mtime = os.path.getmtime(path)
            except OSError:
                continue
            prev = self._mtimes.get(path)
            if prev is not None and mtime != prev:
                events.append({
                    "event_type": "file_modified",
                    "source": "file_monitor",
                    "severity": "high",
                    "timestamp": now,
                    "payload": {"path": path, "mtime": mtime},
                })
            self._mtimes[path] = mtime

        # Check for new files in watched directories
        for d in self.watched_dirs:
            try:
                current = set(os.listdir(d))
            except OSError:
                continue
            previous = self._dir_contents.get(d, set())
            new_files = current - previous
            for fname in new_files:
                full_path = os.path.join(d, fname)
                events.append({
                    "event_type": "file_download",
                    "source": "file_monitor",
                    "severity": "medium",
                    "timestamp": now,
                    "payload": {"path": full_path, "directory": d},
                })
            self._dir_contents[d] = current

        return events
