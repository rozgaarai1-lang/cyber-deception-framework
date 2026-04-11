"""Comprehensive tests for all honeypot log parsers."""

import json

import pytest

from app.services.log_parsers import PARSER_REGISTRY, ParsedLogEntry
from app.services.log_parsers.cowrie import CowrieParser
from app.services.log_parsers.dionaea import DionaeaParser
from app.services.log_parsers.snare import SNAREParser
from app.services.log_parsers.generic import GenericParser


# ---------------------------------------------------------------------------
# CowrieParser tests (10)
# ---------------------------------------------------------------------------

class TestCowrieParser:
    def setup_method(self):
        self.parser = CowrieParser()

    def test_can_parse_ssh_true_http_false(self):
        assert self.parser.can_parse("ssh") is True
        assert self.parser.can_parse("http") is False

    def test_parse_login_failed(self):
        log = json.dumps({
            "eventid": "cowrie.login.failed",
            "src_ip": "10.0.0.1",
            "session": "abc123",
            "timestamp": "2026-01-15T10:30:00.000Z",
            "username": "root",
            "password": "toor",
        })
        entries = self.parser.parse(log, "ssh")
        assert len(entries) == 1
        e = entries[0]
        assert e.event_type == "ssh_login_attempt"
        assert e.source_ip == "10.0.0.1"
        assert e.details["success"] is False
        assert e.details["username"] == "root"
        assert e.details["password"] == "toor"

    def test_parse_login_success(self):
        log = json.dumps({
            "eventid": "cowrie.login.success",
            "src_ip": "10.0.0.2",
            "session": "def456",
            "timestamp": "2026-01-15T10:31:00.000Z",
            "username": "admin",
            "password": "admin",
        })
        entries = self.parser.parse(log, "ssh")
        assert len(entries) == 1
        assert entries[0].details["success"] is True

    def test_parse_command_input(self):
        log = json.dumps({
            "eventid": "cowrie.command.input",
            "src_ip": "10.0.0.3",
            "session": "ghi789",
            "timestamp": "2026-01-15T10:32:00.000Z",
            "input": "cat /etc/passwd",
        })
        entries = self.parser.parse(log, "ssh")
        assert len(entries) == 1
        assert entries[0].event_type == "ssh_command"
        assert entries[0].details["command"] == "cat /etc/passwd"

    def test_parse_file_download(self):
        log = json.dumps({
            "eventid": "cowrie.session.file_download",
            "src_ip": "10.0.0.4",
            "session": "jkl012",
            "timestamp": "2026-01-15T10:33:00.000Z",
            "url": "http://evil.com/malware.sh",
            "shasum": "abcdef1234567890",
            "filename": "malware.sh",
        })
        entries = self.parser.parse(log, "ssh")
        assert len(entries) == 1
        assert entries[0].event_type == "file_download"
        assert entries[0].details["sha256"] == "abcdef1234567890"
        assert entries[0].details["url"] == "http://evil.com/malware.sh"

    def test_parse_session_open(self):
        log = json.dumps({
            "eventid": "cowrie.session.connect",
            "src_ip": "10.0.0.5",
            "session": "mno345",
            "timestamp": "2026-01-15T10:34:00.000Z",
        })
        entries = self.parser.parse(log, "ssh")
        assert len(entries) == 1
        assert entries[0].event_type == "session_open"

    def test_parse_session_close(self):
        log = json.dumps({
            "eventid": "cowrie.session.closed",
            "src_ip": "10.0.0.5",
            "session": "mno345",
            "timestamp": "2026-01-15T10:34:30.000Z",
            "duration": 42.5,
        })
        entries = self.parser.parse(log, "ssh")
        assert len(entries) == 1
        assert entries[0].event_type == "session_close"
        assert entries[0].details["duration"] == 42.5

    def test_parse_multiline(self):
        line1 = json.dumps({
            "eventid": "cowrie.session.connect",
            "src_ip": "10.0.0.6",
            "session": "pqr678",
            "timestamp": "2026-01-15T10:35:00.000Z",
        })
        line2 = json.dumps({
            "eventid": "cowrie.login.failed",
            "src_ip": "10.0.0.6",
            "session": "pqr678",
            "timestamp": "2026-01-15T10:35:01.000Z",
            "username": "root",
            "password": "123456",
        })
        entries = self.parser.parse(f"{line1}\n{line2}", "ssh")
        assert len(entries) == 2

    def test_invalid_json_skipped(self):
        entries = self.parser.parse("this is not json at all", "ssh")
        assert entries == []

    def test_ssh_in_registry(self):
        assert "ssh" in PARSER_REGISTRY
        assert isinstance(PARSER_REGISTRY["ssh"], CowrieParser)


# ---------------------------------------------------------------------------
# DionaeaParser tests (4)
# ---------------------------------------------------------------------------

class TestDionaeaParser:
    def setup_method(self):
        self.parser = DionaeaParser()

    def test_can_parse_smb_ftp_true_ssh_false(self):
        assert self.parser.can_parse("smb") is True
        assert self.parser.can_parse("ftp") is True
        assert self.parser.can_parse("ssh") is False

    def test_parse_connection(self):
        log = json.dumps({
            "remote_host": "192.168.1.50",
            "connection_protocol": "smb",
            "timestamp": "2026-01-15T11:00:00.000Z",
            "eventid": "dionaea.connection.tcp.accept",
        })
        entries = self.parser.parse(log, "smb")
        assert len(entries) == 1
        assert entries[0].event_type == "smb_connection"
        assert entries[0].source_ip == "192.168.1.50"

    def test_parse_malware_upload(self):
        log = json.dumps({
            "remote_host": "192.168.1.51",
            "connection_protocol": "smb",
            "timestamp": "2026-01-15T11:01:00.000Z",
            "eventid": "dionaea.download.complete",
            "md5": "d41d8cd98f00b204e9800998ecf8427e",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb924",
            "file_size": 4096,
        })
        entries = self.parser.parse(log, "smb")
        assert len(entries) == 1
        assert entries[0].event_type == "malware_upload"
        assert entries[0].details["sha256"] == "e3b0c44298fc1c149afbf4c8996fb924"

    def test_smb_ftp_in_registry(self):
        assert "smb" in PARSER_REGISTRY
        assert "ftp" in PARSER_REGISTRY
        assert isinstance(PARSER_REGISTRY["smb"], DionaeaParser)
        assert isinstance(PARSER_REGISTRY["ftp"], DionaeaParser)


# ---------------------------------------------------------------------------
# SNAREParser tests (4)
# ---------------------------------------------------------------------------

class TestSNAREParser:
    def setup_method(self):
        self.parser = SNAREParser()

    def test_can_parse_http_https_true_ssh_false(self):
        assert self.parser.can_parse("http") is True
        assert self.parser.can_parse("https") is True
        assert self.parser.can_parse("ssh") is False

    def test_parse_http_request(self):
        log = json.dumps({
            "peer": "172.16.0.10:54321",
            "method": "GET",
            "path": "/admin",
            "user_agent": "Mozilla/5.0",
            "status": 200,
            "timestamp": "2026-01-15T12:00:00.000Z",
        })
        entries = self.parser.parse(log, "http")
        assert len(entries) == 1
        e = entries[0]
        assert e.event_type == "http_request"
        assert e.source_ip == "172.16.0.10"
        assert e.details["method"] == "GET"
        assert e.details["path"] == "/admin"

    def test_parse_credential_submission(self):
        log = json.dumps({
            "peer": "172.16.0.11:54322",
            "method": "POST",
            "path": "/login",
            "user_agent": "Mozilla/5.0",
            "status": 302,
            "timestamp": "2026-01-15T12:01:00.000Z",
            "post_data": "username=admin&password=secret123",
        })
        entries = self.parser.parse(log, "http")
        assert len(entries) == 1
        e = entries[0]
        assert e.event_type == "credential_submission"
        assert e.details["username"] == "admin"
        assert e.details["password"] == "secret123"

    def test_http_https_in_registry(self):
        assert "http" in PARSER_REGISTRY
        assert "https" in PARSER_REGISTRY
        assert isinstance(PARSER_REGISTRY["http"], SNAREParser)
        assert isinstance(PARSER_REGISTRY["https"], SNAREParser)


# ---------------------------------------------------------------------------
# GenericParser tests (4)
# ---------------------------------------------------------------------------

class TestGenericParser:
    def setup_method(self):
        self.parser = GenericParser()

    def test_can_parse_rdp_smtp_ics_true_ssh_false(self):
        assert self.parser.can_parse("rdp") is True
        assert self.parser.can_parse("smtp") is True
        assert self.parser.can_parse("ics") is True
        assert self.parser.can_parse("ssh") is False

    def test_parse_line_with_ip(self):
        log = "2026-01-15T13:00:00.000 RDP connection from 10.0.0.99 established"
        entries = self.parser.parse(log, "rdp")
        assert len(entries) == 1
        assert entries[0].event_type == "generic_interaction"
        assert entries[0].source_ip == "10.0.0.99"

    def test_parse_line_without_ip_skipped(self):
        log = "Some log line with no IP address whatsoever"
        entries = self.parser.parse(log, "rdp")
        assert entries == []

    def test_rdp_smtp_ics_in_registry(self):
        assert "rdp" in PARSER_REGISTRY
        assert "smtp" in PARSER_REGISTRY
        assert "ics" in PARSER_REGISTRY
        assert isinstance(PARSER_REGISTRY["rdp"], GenericParser)
        assert isinstance(PARSER_REGISTRY["smtp"], GenericParser)
        assert isinstance(PARSER_REGISTRY["ics"], GenericParser)
