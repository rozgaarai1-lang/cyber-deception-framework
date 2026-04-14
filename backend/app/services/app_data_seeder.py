"""Generates realistic application data for honeypot deception depth."""

from __future__ import annotations

import json
import random
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path


class AppDataSeeder:
    """Creates fake but realistic application databases and config files."""

    def seed(self, root: Path, profile: dict, template: dict) -> None:
        """Generate all application data artifacts."""
        self._generate_app_database(root)
        self._generate_env_file(root)
        self._generate_config_files(root)
        self._generate_redis_dump(root)

    def _generate_app_database(self, root: Path) -> None:
        """Create a SQLite database with fake users, sessions, and audit logs."""
        db_dir = root / "var" / "lib" / "app"
        db_dir.mkdir(parents=True, exist_ok=True)
        db_path = db_dir / "production.db"

        conn = sqlite3.connect(str(db_path))
        c = conn.cursor()

        # Users table
        c.execute("""CREATE TABLE users (
            id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT,
            password_hash TEXT, role TEXT, created_at TEXT, last_login TEXT, active INTEGER
        )""")

        # Generate 50-200 fake users
        domains = ["company.com", "corp.internal", "acme.org"]
        first_names = ["James", "Mary", "John", "Patricia", "Robert", "Jennifer", "Michael",
                       "Linda", "David", "Elizabeth", "William", "Barbara", "Richard", "Susan",
                       "Joseph", "Jessica", "Thomas", "Sarah", "Christopher", "Karen",
                       "Daniel", "Lisa", "Matthew", "Nancy", "Anthony", "Betty", "Mark", "Helen",
                       "Andrew", "Sandra", "Steven", "Donna", "Paul", "Carol", "Joshua", "Ruth"]
        last_names = ["Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller",
                      "Davis", "Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez",
                      "Wilson", "Anderson", "Thomas", "Taylor", "Moore", "Jackson", "Martin",
                      "Lee", "Perez", "Thompson", "White", "Harris", "Sanchez", "Clark",
                      "Ramirez", "Lewis", "Robinson", "Walker", "Young", "Allen", "King"]

        user_count = random.randint(50, 200)
        now = datetime.now(timezone.utc)
        for i in range(user_count):
            first = random.choice(first_names)
            last = random.choice(last_names)
            domain = random.choice(domains)
            email = f"{first.lower()}.{last.lower()}{random.randint(1,99)}@{domain}"
            name = f"{first} {last}"
            # bcrypt-like hash (fake but realistic format)
            pw_hash = f"$2b$12${secrets.token_hex(22)}"
            role = random.choices(["user", "admin", "manager", "viewer"], weights=[70, 5, 15, 10])[0]
            created = now - timedelta(days=random.randint(30, 730))
            last_login = now - timedelta(hours=random.randint(1, 720))
            c.execute("INSERT INTO users VALUES (?,?,?,?,?,?,?,?)",
                      (i+1, email, name, pw_hash, role, created.isoformat(), last_login.isoformat(), 1))

        # Sessions table
        c.execute("""CREATE TABLE sessions (
            id TEXT PRIMARY KEY, user_id INTEGER, ip_address TEXT,
            user_agent TEXT, created_at TEXT, expires_at TEXT
        )""")

        user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/119.0.0.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
        ]

        for _ in range(random.randint(20, 50)):
            sess_id = str(uuid.uuid4())
            user_id = random.randint(1, user_count)
            ip = f"10.0.{random.randint(1,10)}.{random.randint(1,254)}"
            ua = random.choice(user_agents)
            created = now - timedelta(hours=random.randint(0, 48))
            expires = created + timedelta(hours=24)
            c.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",
                      (sess_id, user_id, ip, ua, created.isoformat(), expires.isoformat()))

        # Audit log table
        c.execute("""CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, action TEXT,
            resource TEXT, ip_address TEXT, timestamp TEXT
        )""")

        actions = ["login", "logout", "view_dashboard", "update_profile", "export_report",
                   "create_user", "delete_record", "update_settings", "upload_file", "api_call"]
        resources = ["/dashboard", "/api/users", "/api/reports", "/settings", "/api/data/export",
                     "/api/auth/login", "/admin/users", "/api/upload", "/api/metrics"]

        for _ in range(random.randint(500, 2000)):
            user_id = random.randint(1, user_count)
            action = random.choice(actions)
            resource = random.choice(resources)
            ip = f"10.0.{random.randint(1,10)}.{random.randint(1,254)}"
            ts = now - timedelta(minutes=random.randint(0, 43200))  # Last 30 days
            c.execute("INSERT INTO audit_log (user_id, action, resource, ip_address, timestamp) VALUES (?,?,?,?,?)",
                      (user_id, action, resource, ip, ts.isoformat()))

        conn.commit()
        conn.close()

    def _generate_env_file(self, root: Path) -> None:
        """Create a realistic .env file with fake secrets."""
        app_dir = root / "opt" / "app"
        app_dir.mkdir(parents=True, exist_ok=True)

        env_content = f"""# Application Configuration — DO NOT COMMIT
NODE_ENV=production
APP_PORT=3000
APP_SECRET={secrets.token_hex(32)}

# Database
DATABASE_URL=postgresql://app_user:{secrets.token_hex(16)}@db-primary.internal:5432/production
REDIS_URL=redis://:{secrets.token_hex(16)}@redis-01.internal:6379/0

# External Services
AWS_ACCESS_KEY_ID=AKIA{secrets.token_hex(8).upper()}
AWS_SECRET_ACCESS_KEY={secrets.token_hex(20)}
AWS_REGION=us-east-1
S3_BUCKET=company-prod-assets

# Monitoring
DATADOG_API_KEY={secrets.token_hex(16)}
SENTRY_DSN=https://{secrets.token_hex(16)}@sentry.internal/2

# SMTP
SMTP_HOST=smtp.internal
SMTP_PORT=587
SMTP_USER=noreply@company.com
SMTP_PASS={secrets.token_hex(12)}

# LDAP
LDAP_URL=ldap://ldap.internal:389
LDAP_BIND_DN=cn=svc-app,ou=services,dc=company,dc=com
LDAP_BIND_PASSWORD={secrets.token_hex(16)}
"""
        (app_dir / ".env").write_text(env_content, encoding="utf-8", newline="\n")

    def _generate_config_files(self, root: Path) -> None:
        """Create realistic application config files."""
        app_dir = root / "opt" / "app"
        app_dir.mkdir(parents=True, exist_ok=True)

        # nginx site config
        nginx_dir = root / "etc" / "nginx" / "sites-enabled"
        nginx_dir.mkdir(parents=True, exist_ok=True)
        (nginx_dir / "app.conf").write_text("""server {
    listen 80;
    server_name app.internal;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location /static/ {
        alias /opt/app/public/;
        expires 30d;
    }

    access_log /var/log/nginx/app-access.log;
    error_log /var/log/nginx/app-error.log;
}
""", encoding="utf-8", newline="\n")

        # package.json (looks like a Node.js app)
        (app_dir / "package.json").write_text(json.dumps({
            "name": "company-internal-app",
            "version": "2.4.1",
            "private": True,
            "scripts": {
                "start": "node dist/server.js",
                "build": "tsc && webpack --mode production",
                "dev": "nodemon src/server.ts",
                "test": "jest --coverage",
                "migrate": "prisma migrate deploy"
            },
            "dependencies": {
                "express": "^4.18.2",
                "prisma": "^5.7.0",
                "redis": "^4.6.12",
                "jsonwebtoken": "^9.0.2",
                "bcrypt": "^5.1.1",
                "winston": "^3.11.0",
                "cors": "^2.8.5"
            }
        }, indent=2), encoding="utf-8", newline="\n")

    def _generate_redis_dump(self, root: Path) -> None:
        """Create a fake Redis dump file."""
        redis_dir = root / "var" / "lib" / "redis"
        redis_dir.mkdir(parents=True, exist_ok=True)
        # RDB file header (minimal valid-looking header)
        rdb_header = b"REDIS0011\xfa\x09redis-ver\x057.2.3"
        rdb_data = rdb_header + b"\x00" * random.randint(1024, 4096) + b"\xff"
        (redis_dir / "dump.rdb").write_bytes(rdb_data)
