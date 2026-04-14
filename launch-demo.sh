#!/bin/bash
# Cyber Deception Framework — One-click demo launcher
set -e

echo "============================================"
echo "  Cyber Deception Framework — Demo Launch"
echo "============================================"
echo ""

echo "[1/3] Building containers..."
docker compose build --quiet

echo "[2/3] Starting services..."
docker compose up -d backend frontend

echo "[3/3] Waiting for backend + seeding demo data..."
docker compose up demo-seed

echo ""
echo "============================================"
echo "  DEMO IS LIVE"
echo "============================================"
echo ""
echo "  Dashboard:  http://localhost:3000"
echo "  API Docs:   http://localhost:8000/docs"
echo "  Login:      admin / changeme"
echo ""
echo "  To stop:    docker compose down"
echo "  To reset:   docker compose down -v"
echo ""
