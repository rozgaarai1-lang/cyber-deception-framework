"""
Cyber Deception Framework — Fully Automated Demo

Single script that:
  1. Starts backend server
  2. Starts frontend dev server
  3. Waits for both to be healthy
  4. Creates network segments + deploys live honeypots
  5. Seeds realistic attack scenarios through the full pipeline
  6. Registers SIEM connectors
  7. Simulates analyst actions (acknowledge, resolve, escalate, false-positive)
  8. Tests live honeypots (SSH brute force, SMB probe)
  9. Prints summary with all URLs

Usage:
    python demo/run_demo.py

Cleanup:
    python demo/run_demo.py --teardown
"""

import argparse
import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
FRONTEND_DIR = ROOT / "frontend"
BACKEND_URL = "http://localhost:8000"
FRONTEND_URL = "http://localhost:5173"
DB_PATH = BACKEND_DIR / "data" / "cdf.db"
AUDIT_PATH = BACKEND_DIR / "data" / "audit_chain.jsonl"

TOKEN = None
PROCS: list[subprocess.Popen] = []

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

try:
    import httpx
except ImportError:
    print("[!] httpx not installed. Installing...")
    subprocess.check_call([sys.executable, "-m", "pip", "install", "httpx", "-q"])
    import httpx


def banner(text: str):
    w = 62
    print()
    print("=" * w)
    print(f"  {text}")
    print("=" * w)


def step(text: str):
    print(f"\n[*] {text}")


def ok(text: str):
    print(f"    + {text}")


def warn(text: str):
    print(f"    ! {text}")


def fail(text: str):
    print(f"    x {text}")


def api(method: str, path: str, **kwargs) -> dict | list | None:
    headers = kwargs.pop("headers", {})
    if TOKEN:
        headers["Authorization"] = f"Bearer {TOKEN}"
    try:
        resp = getattr(httpx, method)(
            f"{BACKEND_URL}{path}", headers=headers, timeout=30.0, **kwargs
        )
        if resp.status_code >= 400:
            return None
        return resp.json()
    except Exception:
        return None


def wait_for(url: str, name: str, timeout: int = 60):
    step(f"Waiting for {name}...")
    for i in range(timeout):
        try:
            resp = httpx.get(url, timeout=3.0)
            if resp.status_code < 500:
                ok(f"{name} is up!")
                return True
        except Exception:
            pass
        time.sleep(1)
    fail(f"{name} not reachable after {timeout}s")
    return False


def login():
    global TOKEN
    step("Authenticating as admin...")
    resp = httpx.post(
        f"{BACKEND_URL}/api/auth/login",
        json={"username": "admin", "password": "changeme"},
        timeout=10.0,
    )
    if resp.status_code != 200:
        fail(f"Login failed: {resp.status_code}")
        sys.exit(1)
    TOKEN = resp.json()["access_token"]
    ok("Authenticated (JWT token acquired)")


# ---------------------------------------------------------------------------
# Phase 1: Start Services
# ---------------------------------------------------------------------------

def start_services():
    banner("Phase 1: Starting Services")

    # Clear old DB for clean demo
    if DB_PATH.exists():
        step("Clearing old database for clean demo...")
        DB_PATH.unlink()
        ok("Database cleared")
    if AUDIT_PATH.exists():
        AUDIT_PATH.unlink()

    # Detect Docker
    docker_env = os.environ.copy()
    try:
        result = subprocess.run(
            ["docker", "info"], capture_output=True, timeout=10
        )
        if result.returncode == 0:
            # Check for Windows named pipe
            ctx = subprocess.run(
                ["docker", "context", "ls", "--format", "{{.Name}}:{{.DockerEndpoint}}"],
                capture_output=True, text=True, timeout=10,
            )
            for line in ctx.stdout.splitlines():
                if "npipe:" in line:
                    pipe = line.split(":", 1)[1] if ":" in line else ""
                    # Find the active context
                    active = subprocess.run(
                        ["docker", "context", "ls", "--format", "{{.Current}}:{{.DockerEndpoint}}"],
                        capture_output=True, text=True, timeout=10,
                    )
                    for aline in active.stdout.splitlines():
                        if aline.startswith("true:") and "npipe:" in aline:
                            docker_env["DOCKER_HOST"] = aline.split(":", 1)[1]
                            break
                    break
            ok("Docker detected")
        else:
            warn("Docker not available — honeypots will be skipped")
    except Exception:
        warn("Docker not available — honeypots will be skipped")

    # Start backend
    step("Starting backend server (port 8000)...")
    backend_proc = subprocess.Popen(
        ["poetry", "run", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"],
        cwd=str(BACKEND_DIR),
        env=docker_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    PROCS.append(backend_proc)
    ok(f"Backend process started (PID {backend_proc.pid})")

    # Start frontend
    step("Starting frontend dev server (port 5173)...")
    frontend_proc = subprocess.Popen(
        ["npm", "run", "dev"],
        cwd=str(FRONTEND_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=True,
    )
    PROCS.append(frontend_proc)
    ok(f"Frontend process started (PID {frontend_proc.pid})")

    # Wait for health
    if not wait_for(f"{BACKEND_URL}/api/health", "Backend", timeout=30):
        sys.exit(1)
    wait_for(FRONTEND_URL, "Frontend", timeout=30)

    login()


# ---------------------------------------------------------------------------
# Phase 2: Deploy Infrastructure
# ---------------------------------------------------------------------------

def deploy_infrastructure():
    banner("Phase 2: Deploying Deception Infrastructure")

    # Create segments
    step("Creating network segments...")
    segments = [
        {"id": "dmz-web", "name": "DMZ-Web", "subnet": "10.10.1.0/24"},
        {"id": "corp-internal", "name": "Corp-Internal", "subnet": "10.20.0.0/24"},
        {"id": "ics-scada", "name": "ICS-SCADA", "subnet": "172.16.50.0/24"},
    ]
    created_segments = []
    for seg in segments:
        result = api("post", "/api/segments", json=seg)
        if result:
            created_segments.append(result)
            ok(f"{seg['name']} ({seg['subnet']}) - Docker network created")
        else:
            warn(f"{seg['name']} - failed (Docker may not be available)")

    # Deploy honeypots
    step("Deploying honeypot containers...")
    honeypots = [
        ("dmz-web", "ssh", "Cowrie SSH Honeypot"),
        ("dmz-web", "http", "SNARE HTTP Honeypot"),
        ("dmz-web", "smtp", "Mailoney SMTP Honeypot"),
        ("corp-internal", "smb", "Dionaea SMB Honeypot"),
        ("corp-internal", "ssh", "Cowrie SSH Honeypot"),
        ("ics-scada", "ics", "Conpot ICS/SCADA Honeypot"),
    ]
    deployed = []
    for seg_id, svc_type, label in honeypots:
        result = api("post", "/api/honeypots", json={
            "segment_id": seg_id, "service_type": svc_type,
        })
        if result and result.get("id"):
            deployed.append(result)
            port = result.get("port", "?")
            ok(f"{label} -> {seg_id} (port {port})")
        else:
            warn(f"{label} -> {seg_id} (image unavailable, skipped)")

    return created_segments, deployed


# ---------------------------------------------------------------------------
# Phase 3: Simulate Attacks
# ---------------------------------------------------------------------------

def simulate_attacks():
    banner("Phase 3: Simulating Attack Scenarios")

    scenarios = [
        # APT28 Campaign
        ("APT Campaign — Initial Access",
         {"event_type": "ssh_brute_force", "source": "45.33.32.156", "severity": "high",
          "payload": {"honeypot_id": "cowrie-ssh-1", "attempts": 2847, "username": "root", "interaction_depth": "deep"}}),
        ("APT Campaign — Credential Theft",
         {"event_type": "credential_theft", "source": "45.33.32.156", "severity": "critical",
          "payload": {"honeypot_id": "cowrie-ssh-1", "credentials_stolen": ["admin:P@ssw0rd"], "interaction_depth": "persistent"}}),
        ("APT Campaign — Lateral Movement",
         {"event_type": "lateral_movement", "source": "45.33.32.156", "severity": "critical",
          "payload": {"honeypot_id": "dionaea-smb-1", "segments": ["DMZ-Web", "Corp-Internal"], "protocol": "SMB"}}),

        # Script Kiddie
        ("Script Kiddie — Port Scan",
         {"event_type": "port_scan", "source": "185.220.101.42", "severity": "low",
          "payload": {"honeypot_id": "cowrie-ssh-1", "ports_scanned": 1024, "scan_type": "SYN"}}),
        ("Script Kiddie — SSH Brute Force",
         {"event_type": "ssh_brute_force", "source": "185.220.101.42", "severity": "medium",
          "payload": {"honeypot_id": "cowrie-ssh-1", "attempts": 150, "username": "admin"}}),

        # ICS Attack
        ("ICS Attack — Modbus Interaction",
         {"event_type": "honeypot_interaction", "source": "103.224.182.250", "severity": "high",
          "payload": {"honeypot_id": "conpot-ics-1", "protocol": "Modbus", "interaction_depth": "deep", "session_duration": 900}}),
        ("ICS Attack — Data Exfiltration",
         {"event_type": "data_exfiltration", "source": "103.224.182.250", "severity": "critical",
          "payload": {"honeypot_id": "conpot-ics-1", "bytes_exfiltrated": 524288, "protocol": "Modbus"}}),

        # Web Exploitation
        ("Web Exploit — CVE-2023-6553",
         {"event_type": "http_exploit", "source": "91.219.236.174", "severity": "high",
          "payload": {"honeypot_id": "snare-http-1", "path": "/wp-admin/admin-ajax.php", "exploit": "CVE-2023-6553"}}),
        ("Web Exploit — Webshell Upload",
         {"event_type": "malware_upload", "source": "91.219.236.174", "severity": "critical",
          "payload": {"honeypot_id": "snare-http-1", "filename": "shell.php", "sha256": "a1b2c3d4e5f6abcdef1234567890abcdef1234567890abcdef1234567890abcd"}}),

        # Insider Threat
        ("Insider Threat — Internal Recon",
         {"event_type": "port_scan", "source": "10.20.15.200", "severity": "medium",
          "payload": {"honeypot_id": "cowrie-ssh-1", "ports_scanned": 50, "scan_type": "connect", "internal": True}}),
        ("Insider Threat — EternalBlue",
         {"event_type": "smb_exploit", "source": "10.20.15.200", "severity": "high",
          "payload": {"honeypot_id": "dionaea-smb-1", "exploit": "EternalBlue", "interaction_depth": "deep"}}),

        # Email Probe
        ("Email Probe — SMTP Interaction",
         {"event_type": "honeypot_interaction", "source": "198.51.100.77", "severity": "low",
          "payload": {"honeypot_id": "mailoney-smtp-1", "interaction_depth": "shallow", "commands": ["EHLO", "MAIL FROM", "RCPT TO"]}}),
    ]

    step(f"Ingesting {len(scenarios)} attack events through enrichment pipeline...")
    for i, (label, event) in enumerate(scenarios, 1):
        result = api("post", "/api/events", json=event)
        if result:
            ok(f"[{i:2d}/{len(scenarios)}] {label}")
        else:
            warn(f"[{i:2d}/{len(scenarios)}] {label} (pipeline warning)")
        time.sleep(0.3)


# ---------------------------------------------------------------------------
# Phase 4: Register SIEM
# ---------------------------------------------------------------------------

def register_siem():
    banner("Phase 4: Registering SIEM Connectors")

    step("Adding SIEM integrations...")
    connectors = [
        {"name": "Splunk Cloud", "connector_type": "splunk_hec",
         "config": {"endpoint": "https://splunk.corp.example.com:8088", "token": "HEC-TOKEN-abc123", "sourcetype": "cdf:alert"}, "enabled": True},
        {"name": "Elastic SIEM", "connector_type": "elastic",
         "config": {"endpoint": "https://elastic.corp.example.com:9200", "index": "cdf-alerts", "api_key": "elastic-api-key"}, "enabled": True},
        {"name": "PagerDuty (Critical Only)", "connector_type": "webhook",
         "config": {"url": "https://events.pagerduty.com/v2/enqueue", "headers": {"X-Routing-Key": "pd-routing-key"}}, "enabled": True},
        {"name": "ArcSight Syslog", "connector_type": "syslog",
         "config": {"host": "syslog.corp.example.com", "port": 514, "protocol": "tcp"}, "enabled": False},
    ]
    for conn in connectors:
        result = api("post", "/api/siem/connectors", json=conn)
        status = "enabled" if conn["enabled"] else "disabled"
        if result:
            ok(f"{conn['name']} [{conn['connector_type']}] ({status})")


# ---------------------------------------------------------------------------
# Phase 5: Simulate SOC Response
# ---------------------------------------------------------------------------

def simulate_soc_response():
    banner("Phase 5: Simulating SOC Analyst Response")

    alerts = api("get", "/api/alerts") or []
    incidents = api("get", "/api/incidents") or []
    attackers = api("get", "/api/attackers") or []

    # Acknowledge critical/high alerts
    step("Analyst acknowledging alerts...")
    ack_count = 0
    for alert in alerts:
        if alert["severity"] in ("high", "critical") and alert["status"] == "open" and ack_count < 3:
            api("post", f"/api/alerts/{alert['id']}/acknowledge", json={"analyst_id": "admin"})
            ok(f"Acknowledged: {alert['title'][:65]}")
            ack_count += 1

    # Resolve low-severity alerts
    step("Resolving low-severity alerts...")
    for alert in alerts:
        if alert["severity"] == "low" and alert["status"] == "open":
            api("post", f"/api/alerts/{alert['id']}/resolve",
                json={"analyst_id": "admin", "notes": "Benign activity, no action needed"})
            ok(f"Resolved: {alert['title'][:65]}")
            break

    # Mark false positive
    step("Marking false positives...")
    for alert in alerts:
        if alert["severity"] == "medium" and alert["status"] == "open":
            api("post", f"/api/alerts/{alert['id']}/false-positive", json={"analyst_id": "admin"})
            ok(f"False positive: {alert['title'][:65]}")
            break

    # Escalate incident
    step("Escalating incidents...")
    for inc in incidents:
        if inc["severity"] == "high" and inc["status"] == "open":
            api("post", f"/api/incidents/{inc['id']}/escalate",
                json={"analyst_id": "admin", "new_severity": "critical"})
            ok(f"Escalated to CRITICAL: {inc['title'][:55]}")
            break

    # Add intel notes
    step("Adding threat intelligence notes...")
    notes = {
        "45.33.32.156": "APT28/Fancy Bear TTP match — credential harvesting + lateral movement via SMB. C2 beaconing expected.",
        "185.220.101.42": "Known Tor exit node. Automated scanner, low sophistication. Suppress after 24h.",
        "103.224.182.250": "ICS-targeted, Modbus protocol expertise. Possible nation-state. Priority: HIGH.",
        "91.219.236.174": "Commodity exploit toolkit (CVE-2023-6553). Opportunistic, not targeted.",
        "10.20.15.200": "INTERNAL IP — possible compromised workstation or insider. Escalate for endpoint forensics.",
        "198.51.100.77": "Email enumeration probe. Low risk. Monitor for follow-up phishing campaigns.",
    }
    for attacker in attackers:
        note = notes.get(attacker["ip_address"])
        if note:
            api("post", f"/api/attackers/{attacker['id']}/notes",
                json={"analyst_id": "admin", "note": note})
            ok(f"{attacker['ip_address']}: {note[:65]}...")


# ---------------------------------------------------------------------------
# Phase 6: Live Honeypot Test
# ---------------------------------------------------------------------------

def test_live_honeypots():
    banner("Phase 6: Testing Live Honeypots")

    step("Probing deployed honeypots...")
    honeypots = api("get", "/api/honeypots") or []

    if not honeypots:
        warn("No honeypots deployed (Docker may not be available)")
        return

    for hp in honeypots:
        port = hp.get("port")
        svc = hp.get("service_type", "unknown")
        status = hp.get("status", "unknown")
        if port:
            # TCP connect test
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                result = sock.connect_ex(("localhost", port))
                sock.close()
                if result == 0:
                    ok(f"{svc} on port {port} — LISTENING ({status})")
                else:
                    warn(f"{svc} on port {port} — not responding")
            except Exception as e:
                warn(f"{svc} on port {port} — {e}")
        else:
            ok(f"{svc} — {status} (no host port)")

    # SSH brute force simulation
    ssh_honeypots = [hp for hp in honeypots if hp.get("service_type") == "ssh" and hp.get("port")]
    if ssh_honeypots:
        step("Simulating SSH brute force against live honeypot...")
        hp = ssh_honeypots[0]
        port = hp["port"]
        try:
            import asyncio as _aio
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect(("localhost", port))
            banner_data = sock.recv(1024).decode("utf-8", errors="replace")
            sock.close()
            ok(f"SSH banner received on port {port}: {banner_data.strip()[:80]}")
        except Exception as e:
            warn(f"SSH probe on port {port}: {e}")


# ---------------------------------------------------------------------------
# Phase 7: Summary
# ---------------------------------------------------------------------------

def print_summary():
    banner("DEMO ENVIRONMENT READY")

    alerts = api("get", "/api/alerts") or []
    incidents = api("get", "/api/incidents") or []
    attackers = api("get", "/api/attackers") or []
    honeypots = api("get", "/api/honeypots") or []
    segments = api("get", "/api/segments") or []
    connectors = api("get", "/api/siem/connectors") or []

    sev_counts = {}
    for a in alerts:
        sev_counts[a["severity"]] = sev_counts.get(a["severity"], 0) + 1
    status_counts = {}
    for a in alerts:
        status_counts[a["status"]] = status_counts.get(a["status"], 0) + 1

    print(f"""
  +---------------------------------------------+
  | INFRASTRUCTURE                              |
  +---------------------------------------------+
  | Network Segments:    {len(segments):<24}|
  | Honeypot Containers: {len(honeypots):<24}|
  | SIEM Connectors:     {len(connectors):<24}|
  +---------------------------------------------+
  | THREAT INTELLIGENCE                         |
  +---------------------------------------------+
  | Attacker Profiles:   {len(attackers):<24}|
  | Alerts:              {len(alerts):<24}|
  |   Critical:          {sev_counts.get("critical", 0):<24}|
  |   High:              {sev_counts.get("high", 0):<24}|
  |   Medium:            {sev_counts.get("medium", 0):<24}|
  |   Low:               {sev_counts.get("low", 0):<24}|
  | Incidents:           {len(incidents):<24}|
  +---------------------------------------------+
  | ALERT STATUS                                |
  +---------------------------------------------+
  |   Open:              {status_counts.get("open", 0):<24}|
  |   Acknowledged:      {status_counts.get("acknowledged", 0):<24}|
  |   Resolved:          {status_counts.get("resolved", 0):<24}|
  |   False Positive:    {status_counts.get("false_positive", 0):<24}|
  +---------------------------------------------+

  URLS
  ----
  Dashboard:   {FRONTEND_URL}
  API Docs:    {BACKEND_URL}/docs
  Login:       admin / changeme
""")

    if honeypots:
        print("  LIVE HONEYPOTS")
        print("  ----")
        for hp in honeypots:
            port = hp.get("port", "N/A")
            print(f"  {hp.get('service_type','?'):>6} -> localhost:{port} ({hp.get('segment_id','?')})")
        print()

    print("  DEMO WALK-THROUGH")
    print("  ----")
    print("  1. Dashboard    — Overview stats, severity bar, top threat actors")
    print("  2. Alerts       — Alert triage workflow (ack, resolve, false-positive)")
    print("  3. Incidents    — Grouped incidents with auto-escalation")
    print("  4. Attackers    — MITRE ATT&CK TTPs, analyst notes, session history")
    print("  5. Honeypots    — Live containers with port mappings")
    print("  6. SIEM         — Connector health (Splunk, Elastic, PagerDuty)")
    print("  7. API Docs     — Interactive Swagger UI at /docs")
    print()
    print("  Press Ctrl+C to stop all services")
    print()


# ---------------------------------------------------------------------------
# Teardown
# ---------------------------------------------------------------------------

def teardown():
    banner("Tearing Down Demo Environment")

    step("Stopping honeypot containers...")
    try:
        result = subprocess.run(
            ["docker", "ps", "-q", "--filter", "name=cdf-"],
            capture_output=True, text=True, timeout=10,
        )
        container_ids = result.stdout.strip().split("\n")
        for cid in container_ids:
            if cid:
                subprocess.run(["docker", "rm", "-f", cid], capture_output=True, timeout=10)
                ok(f"Removed container {cid[:12]}")
    except Exception as e:
        warn(f"Container cleanup: {e}")

    step("Removing Docker networks...")
    try:
        result = subprocess.run(
            ["docker", "network", "ls", "-q", "--filter", "name=cdf-seg-"],
            capture_output=True, text=True, timeout=10,
        )
        for nid in result.stdout.strip().split("\n"):
            if nid:
                subprocess.run(["docker", "network", "rm", nid], capture_output=True, timeout=10)
                ok(f"Removed network {nid[:12]}")
    except Exception as e:
        warn(f"Network cleanup: {e}")

    step("Clearing database...")
    if DB_PATH.exists():
        DB_PATH.unlink()
        ok("Database cleared")
    if AUDIT_PATH.exists():
        AUDIT_PATH.unlink()
        ok("Audit log cleared")

    ok("Teardown complete")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Cyber Deception Framework — Automated Demo")
    parser.add_argument("--teardown", action="store_true", help="Clean up demo environment")
    args = parser.parse_args()

    if args.teardown:
        teardown()
        return

    banner("Cyber Deception Framework — Automated Demo")
    print("  This will start all services, deploy honeypots, simulate")
    print("  attack scenarios, and set up the full demo environment.")

    try:
        start_services()
        segments, honeypots = deploy_infrastructure()
        simulate_attacks()
        register_siem()
        simulate_soc_response()
        test_live_honeypots()
        print_summary()

        # Keep running until Ctrl+C
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\n\n[*] Shutting down...")
        for proc in PROCS:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        ok("All services stopped")
        print("    Run 'python demo/run_demo.py --teardown' to clean up Docker resources")

    except Exception as e:
        print(f"\n[!] Error: {e}")
        for proc in PROCS:
            try:
                proc.kill()
            except Exception:
                pass
        raise


if __name__ == "__main__":
    main()
