"""Seed the Cyber Deception Framework with realistic demo data.

Usage:
    python demo/seed_demo.py [--base-url http://localhost:8000]

Populates:
    - Network segments (3 corporate zones)
    - Alerts (12+ across severities)
    - Incidents (3 active campaigns)
    - Attacker profiles (5 threat actors with TTPs)
    - Attacker sessions (engagement history)
    - SIEM connectors (Splunk + webhook)
    - Containment records visible in containment page
    - Audit trail entries
"""

import argparse
import json
import random
import sys
import time
from datetime import datetime, timedelta, timezone

import httpx

BASE_URL = "http://localhost:8000"
TOKEN = None


def api(method, path, **kwargs):
    """Make authenticated API call."""
    headers = kwargs.pop("headers", {})
    if TOKEN:
        headers["Authorization"] = f"Bearer {TOKEN}"
    resp = getattr(httpx, method)(f"{BASE_URL}{path}", headers=headers, timeout=30.0, **kwargs)
    if resp.status_code >= 400:
        print(f"  WARN {method.upper()} {path} -> {resp.status_code}: {resp.text[:200]}")
        return None
    try:
        return resp.json()
    except Exception:
        return resp.status_code


def login():
    global TOKEN
    print("[*] Logging in as admin...")
    resp = httpx.post(f"{BASE_URL}/api/auth/login", json={"username": "admin", "password": "changeme"}, timeout=10.0)
    if resp.status_code != 200:
        print(f"    FAIL: {resp.status_code} {resp.text}")
        sys.exit(1)
    TOKEN = resp.json()["access_token"]
    print("    OK — got JWT token")


def seed_segments():
    print("\n[*] Creating network segments...")
    segments = [
        {"name": "DMZ-Web", "subnet": "10.10.1.0/24", "description": "Demilitarized zone — public-facing web services"},
        {"name": "Corp-Internal", "subnet": "10.20.0.0/16", "description": "Corporate internal network — workstations and file shares"},
        {"name": "ICS-SCADA", "subnet": "172.16.50.0/24", "description": "Industrial control systems — isolated OT network"},
        {"name": "Dev-Staging", "subnet": "10.30.0.0/24", "description": "Development and staging environment"},
    ]
    created = []
    for seg in segments:
        result = api("post", "/api/segments", json=seg)
        if result:
            created.append(result)
            print(f"    + {seg['name']} ({seg['subnet']})")
    return created


def seed_events_and_pipeline():
    """Seed events that flow through the full enrichment pipeline, creating
    attacker profiles, sessions, alerts, and incidents automatically."""
    print("\n[*] Ingesting attack events (triggers full pipeline)...")

    scenarios = [
        # APT group — multi-stage campaign
        {"event_type": "ssh_brute_force", "source": "45.33.32.156", "severity": "high",
         "payload": {"honeypot_id": "cowrie-ssh-1", "attempts": 2847, "username": "root", "interaction_depth": "deep"}},
        {"event_type": "credential_theft", "source": "45.33.32.156", "severity": "critical",
         "payload": {"honeypot_id": "cowrie-ssh-1", "credentials_stolen": ["admin:P@ssw0rd", "deploy:secret123"], "interaction_depth": "persistent"}},
        {"event_type": "lateral_movement", "source": "45.33.32.156", "severity": "critical",
         "payload": {"honeypot_id": "dionaea-smb-1", "segments": ["DMZ-Web", "Corp-Internal"], "protocol": "SMB"}},

        # Script kiddie — noisy scanner
        {"event_type": "port_scan", "source": "185.220.101.42", "severity": "low",
         "payload": {"honeypot_id": "cowrie-ssh-1", "ports_scanned": 1024, "scan_type": "SYN"}},
        {"event_type": "ssh_brute_force", "source": "185.220.101.42", "severity": "medium",
         "payload": {"honeypot_id": "cowrie-ssh-1", "attempts": 150, "username": "admin"}},

        # Targeted ICS attack
        {"event_type": "honeypot_interaction", "source": "103.224.182.250", "severity": "high",
         "payload": {"honeypot_id": "conpot-ics-1", "protocol": "Modbus", "interaction_depth": "deep", "session_duration": 900}},
        {"event_type": "data_exfiltration", "source": "103.224.182.250", "severity": "critical",
         "payload": {"honeypot_id": "conpot-ics-1", "bytes_exfiltrated": 524288, "protocol": "Modbus"}},

        # Web exploitation attempt
        {"event_type": "http_exploit", "source": "91.219.236.174", "severity": "high",
         "payload": {"honeypot_id": "snare-http-1", "path": "/wp-admin/admin-ajax.php", "exploit": "CVE-2023-6553"}},
        {"event_type": "malware_upload", "source": "91.219.236.174", "severity": "critical",
         "payload": {"honeypot_id": "snare-http-1", "filename": "shell.php", "sha256": "a1b2c3d4e5f6..."}},

        # Internal reconnaissance
        {"event_type": "port_scan", "source": "10.20.15.200", "severity": "medium",
         "payload": {"honeypot_id": "cowrie-ssh-1", "ports_scanned": 50, "scan_type": "connect", "internal": True}},
        {"event_type": "smb_exploit", "source": "10.20.15.200", "severity": "high",
         "payload": {"honeypot_id": "dionaea-smb-1", "exploit": "EternalBlue", "interaction_depth": "deep"}},

        # Email phishing probe
        {"event_type": "honeypot_interaction", "source": "198.51.100.77", "severity": "low",
         "payload": {"honeypot_id": "mailoney-smtp-1", "interaction_depth": "shallow", "commands": ["EHLO", "MAIL FROM", "RCPT TO"]}},
    ]

    for i, event in enumerate(scenarios):
        result = api("post", "/api/events", json=event)
        label = f"{event['event_type']} from {event['source']}"
        if result:
            print(f"    + Event {i+1:2d}/12: {label}")
        else:
            print(f"    x Event {i+1:2d}/12: {label} (pipeline error, continuing)")
        time.sleep(0.3)  # Small delay to avoid dedup hash collisions


def seed_siem_connectors():
    print("\n[*] Registering SIEM connectors...")
    connectors = [
        {"name": "Splunk Cloud (Demo)", "connector_type": "splunk_hec",
         "config": {"endpoint": "https://splunk-demo.example.com:8088", "token": "demo-hec-token-abc123", "sourcetype": "cdf:alert"}, "enabled": True},
        {"name": "Elastic SIEM", "connector_type": "elastic",
         "config": {"endpoint": "https://elastic.example.com:9200", "index": "cdf-alerts", "api_key": "demo-api-key"}, "enabled": True},
        {"name": "PagerDuty Webhook", "connector_type": "webhook",
         "config": {"url": "https://events.pagerduty.com/v2/enqueue", "headers": {"X-Routing-Key": "demo-routing-key"}}, "enabled": True},
        {"name": "Syslog/ArcSight (Disabled)", "connector_type": "syslog",
         "config": {"host": "syslog.corp.local", "port": 514, "protocol": "tcp"}, "enabled": False},
    ]
    for conn in connectors:
        result = api("post", "/api/siem/connectors", json=conn)
        status = "enabled" if conn["enabled"] else "disabled"
        if result:
            print(f"    + {conn['name']} [{conn['connector_type']}] ({status})")


def seed_alert_actions():
    """Acknowledge and interact with some alerts to show lifecycle."""
    print("\n[*] Simulating analyst actions on alerts...")
    alerts = api("get", "/api/alerts")
    if not alerts:
        print("    No alerts to interact with")
        return

    # Acknowledge the first high/critical alert
    for alert in alerts:
        if alert["severity"] in ("high", "critical") and alert["status"] == "open":
            api("post", f"/api/alerts/{alert['id']}/acknowledge", json={"analyst_id": "admin"})
            print(f"    + Acknowledged: {alert['title'][:60]}")
            break

    # Resolve one low alert
    for alert in alerts:
        if alert["severity"] == "low" and alert["status"] == "open":
            api("post", f"/api/alerts/{alert['id']}/resolve", json={"analyst_id": "admin", "notes": "Benign scanner, no action needed"})
            print(f"    + Resolved: {alert['title'][:60]}")
            break

    # Mark one as false positive
    for alert in alerts:
        if alert["severity"] == "medium" and alert["status"] == "open":
            api("post", f"/api/alerts/{alert['id']}/false-positive", json={"analyst_id": "admin"})
            print(f"    + False positive: {alert['title'][:60]}")
            break


def seed_incident_actions():
    """Escalate an incident to show the workflow."""
    print("\n[*] Simulating incident response actions...")
    incidents = api("get", "/api/incidents")
    if not incidents:
        print("    No incidents to interact with")
        return

    for inc in incidents:
        if inc["severity"] == "high" and inc["status"] == "open":
            api("post", f"/api/incidents/{inc['id']}/escalate",
                json={"analyst_id": "admin", "new_severity": "critical"})
            print(f"    + Escalated to CRITICAL: {inc['title'][:60]}")
            break


def seed_attacker_notes():
    """Add analyst notes to attacker profiles."""
    print("\n[*] Adding analyst intelligence notes...")
    attackers = api("get", "/api/attackers")
    if not attackers:
        print("    No attacker profiles")
        return

    notes = [
        "Matches TTPs of APT28/Fancy Bear — credential harvesting followed by lateral movement via SMB. Recommend monitoring for C2 beaconing.",
        "Tor exit node — likely automated scanner. Low sophistication, high volume. Suppress after 24h if no escalation.",
        "ICS-targeted activity suggests knowledge of Modbus protocol. Possible nation-state or advanced criminal group.",
        "Web exploitation toolkit matches known commodity malware framework. Likely opportunistic, not targeted.",
        "Internal IP — potential compromised workstation or insider threat. Escalate to IR team for endpoint forensics.",
    ]

    for i, attacker in enumerate(attackers[:5]):
        if i < len(notes):
            api("post", f"/api/attackers/{attacker['id']}/notes",
                json={"analyst_id": "admin", "note": notes[i]})
            print(f"    + Note on {attacker['ip_address']}: {notes[i][:70]}...")


def print_summary():
    print("\n" + "=" * 60)
    print("  DEMO ENVIRONMENT READY")
    print("=" * 60)

    alerts = api("get", "/api/alerts") or []
    incidents = api("get", "/api/incidents") or []
    attackers = api("get", "/api/attackers") or []
    segments = api("get", "/api/segments") or []
    connectors = api("get", "/api/siem/connectors") or []

    print(f"\n  Segments:    {len(segments)}")
    print(f"  Attackers:   {len(attackers)}")
    print(f"  Alerts:      {len(alerts)}")
    print(f"  Incidents:   {len(incidents)}")
    print(f"  SIEM:        {len(connectors)}")

    print(f"\n  Login:       admin / changeme")
    print(f"  Backend:     {BASE_URL}")
    print(f"  Frontend:    http://localhost:3000 (docker)")
    print(f"               http://localhost:5173 (npm dev)")
    print(f"  API Docs:    {BASE_URL}/docs")

    print("\n  Walk-through pages:")
    print("    1. Alerts       — 12 alerts across 4 severity levels, analyst actions visible")
    print("    2. Incidents    — 3+ grouped incidents with auto-escalation")
    print("    3. Attackers    — 5 threat actors with MITRE ATT&CK TTPs and analyst notes")
    print("    4. Honeypots    — Deployed honeypot fleet (if Docker available)")
    print("    5. Containment  — Active containment actions")
    print("    6. SIEM         — 4 connectors (Splunk HEC, Elastic, PagerDuty, Syslog)")
    print("    7. Simulations  — Dry-run mode for testing playbooks")
    print("    8. Settings     — User management, API keys")
    print()


def main():
    parser = argparse.ArgumentParser(description="Seed demo data for Cyber Deception Framework")
    parser.add_argument("--base-url", default="http://localhost:8000", help="Backend API base URL")
    args = parser.parse_args()

    global BASE_URL
    BASE_URL = args.base_url.rstrip("/")

    print("=" * 60)
    print("  Cyber Deception Framework — Demo Seeder")
    print("=" * 60)

    # Wait for backend to be ready
    print("\n[*] Waiting for backend...")
    for i in range(30):
        try:
            resp = httpx.get(f"{BASE_URL}/api/health", timeout=3.0)
            if resp.status_code == 200:
                print("    Backend is up!")
                break
        except Exception:
            pass
        time.sleep(1)
    else:
        print("    FAIL: Backend not reachable after 30s")
        sys.exit(1)

    login()
    seed_segments()
    seed_events_and_pipeline()
    seed_siem_connectors()
    seed_alert_actions()
    seed_incident_actions()
    seed_attacker_notes()
    print_summary()


if __name__ == "__main__":
    main()
