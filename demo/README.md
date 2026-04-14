# Demo Setup

## Option A: Docker Compose (recommended)

```bash
docker compose up -d --build
python demo/seed_demo.py
```

Open http://localhost:3000 — login as `admin` / `changeme`

## Option B: Local Development

Terminal 1 — Backend:
```bash
cd backend && poetry install && poetry run uvicorn app.main:app --reload --port 8000
```

Terminal 2 — Frontend:
```bash
cd frontend && npm install && npm run dev
```

Terminal 3 — Seed demo data:
```bash
pip install httpx
python demo/seed_demo.py
```

Open http://localhost:5173 — login as `admin` / `changeme`

## What to show

| Page | What's there |
|------|-------------|
| Alerts | 12 alerts (low → critical), analyst actions (ack/resolve/FP) |
| Incidents | 3+ grouped incidents, auto-escalation to critical |
| Attackers | 5 threat actors with MITRE ATT&CK TTPs, analyst notes |
| SIEM | 4 connectors (Splunk HEC, Elastic, PagerDuty, Syslog) |
| API Docs | Interactive Swagger at http://localhost:8000/docs |
