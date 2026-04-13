"""Tests for the CDF stealth agent monitors and transports."""

import os
import tempfile
import time

import pytest

from agent.monitors.auth_monitor import AuthMonitor
from agent.monitors.file_monitor import FileMonitor
from agent.transport.virtio_transport import VirtioTransport
from agent.transport.tcp_fallback import TCPTransport


# ---------------------------------------------------------------------------
# AuthMonitor
# ---------------------------------------------------------------------------

class TestAuthMonitor:
    def test_auth_monitor_parses_accepted(self, tmp_path):
        log = tmp_path / "auth.log"
        log.write_text(
            "Apr 13 10:00:01 honeypot sshd[1234]: Accepted publickey for root from 192.168.1.50 port 52100 ssh2\n"
        )
        mon = AuthMonitor(log_path=str(log))
        events = mon.check()
        assert len(events) == 1
        e = events[0]
        assert e["event_type"] == "login_success"
        assert e["source"] == "auth_monitor"
        assert e["severity"] == "medium"
        assert e["payload"]["user"] == "root"
        assert e["payload"]["src_ip"] == "192.168.1.50"
        assert e["payload"]["method"] == "publickey"
        assert e["payload"]["port"] == 52100

    def test_auth_monitor_parses_failed(self, tmp_path):
        log = tmp_path / "auth.log"
        log.write_text(
            "Apr 13 10:01:00 honeypot sshd[1235]: Failed password for invalid user admin from 10.0.0.5 port 44000 ssh2\n"
        )
        mon = AuthMonitor(log_path=str(log))
        events = mon.check()
        assert len(events) == 1
        e = events[0]
        assert e["event_type"] == "login_failure"
        assert e["severity"] == "high"
        assert e["payload"]["user"] == "admin"
        assert e["payload"]["src_ip"] == "10.0.0.5"

    def test_auth_monitor_tracks_position(self, tmp_path):
        log = tmp_path / "auth.log"
        log.write_text(
            "Apr 13 10:00:01 honeypot sshd[1234]: Accepted password for user1 from 1.2.3.4 port 22 ssh2\n"
        )
        mon = AuthMonitor(log_path=str(log))
        events1 = mon.check()
        assert len(events1) == 1

        # No new lines — should return empty
        events2 = mon.check()
        assert len(events2) == 0

        # Append a new line
        with open(str(log), "a") as f:
            f.write("Apr 13 10:05:00 honeypot sshd[1236]: Failed password for root from 5.6.7.8 port 33000 ssh2\n")
        events3 = mon.check()
        assert len(events3) == 1
        assert events3[0]["event_type"] == "login_failure"

    def test_auth_monitor_missing_file(self):
        mon = AuthMonitor(log_path="/nonexistent/auth.log")
        events = mon.check()
        assert events == []


# ---------------------------------------------------------------------------
# FileMonitor
# ---------------------------------------------------------------------------

class TestFileMonitor:
    def test_file_monitor_detects_modification(self, tmp_path):
        watched = tmp_path / "passwd"
        watched.write_text("root:x:0:0:root:/root:/bin/bash\n")
        mon = FileMonitor(watched_paths=[str(watched)], watched_dirs=[])

        # First check — baseline, no events expected
        events = mon.check()
        assert len(events) == 0

        # Modify the file (ensure mtime actually changes)
        time.sleep(0.05)
        watched.write_text("root:x:0:0:root:/root:/bin/bash\nhacker:x:1000:1000::/home/hacker:/bin/sh\n")
        events = mon.check()
        assert len(events) == 1
        assert events[0]["event_type"] == "file_modified"
        assert events[0]["payload"]["path"] == str(watched)

    def test_file_monitor_detects_new_files(self, tmp_path):
        watch_dir = tmp_path / "downloads"
        watch_dir.mkdir()
        mon = FileMonitor(watched_paths=[], watched_dirs=[str(watch_dir)])

        # Baseline
        events = mon.check()
        assert len(events) == 0

        # Drop a new file
        (watch_dir / "malware.bin").write_bytes(b"\xde\xad\xbe\xef")
        events = mon.check()
        assert len(events) == 1
        assert events[0]["event_type"] == "file_download"
        assert "malware.bin" in events[0]["payload"]["path"]


# ---------------------------------------------------------------------------
# Transports
# ---------------------------------------------------------------------------

class TestTransports:
    def test_virtio_transport_not_available(self):
        t = VirtioTransport(path="/nonexistent/virtio-port")
        assert t.is_available() is False
        assert t.send({"test": True}) is False

    def test_tcp_transport_not_available(self):
        t = TCPTransport(host="192.0.2.1", port=1)
        assert t.is_available() is False
        assert t.send({"test": True}) is False
