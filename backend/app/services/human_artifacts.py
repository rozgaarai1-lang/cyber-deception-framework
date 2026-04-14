"""Generates realistic human activity artifacts — git repos, browser state, draft files."""

from __future__ import annotations

import random
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path


class HumanArtifactGenerator:
    """Plants artifacts that make it look like real humans use this server."""

    def generate(self, root: Path, human_users: list[str], hostname: str) -> None:
        """Generate all human artifacts."""
        for user in human_users:
            home = root / "home" / user
            home.mkdir(parents=True, exist_ok=True)
            self._generate_ssh_known_hosts(home, hostname)
            self._generate_git_config(home, user)
            self._generate_git_repo(home, user)
            self._generate_vim_artifacts(home)
            self._generate_partial_downloads(home)
            self._generate_notes(home, user)

        # Root user artifacts
        root_home = root / "root"
        root_home.mkdir(parents=True, exist_ok=True)
        self._generate_ssh_known_hosts(root_home, hostname)
        self._generate_vim_artifacts(root_home)

    def _generate_ssh_known_hosts(self, home: Path, hostname: str) -> None:
        """Create .ssh/known_hosts with realistic entries."""
        ssh_dir = home / ".ssh"
        ssh_dir.mkdir(exist_ok=True)

        hosts = [
            f"db-primary.internal,10.0.1.{random.randint(1,254)}",
            f"redis-01.internal,10.0.2.{random.randint(1,254)}",
            f"monitoring.internal,10.0.3.{random.randint(1,254)}",
            f"git.internal,10.0.1.{random.randint(1,254)}",
            f"ci.internal,10.0.1.{random.randint(1,254)}",
            f"{hostname},127.0.1.1",
            "github.com,140.82.121.4",
        ]

        lines = []
        for host_entry in hosts:
            key_type = random.choice(["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256"])
            key_data = secrets.token_hex(33)
            lines.append(f"{host_entry} {key_type} AAAA{key_data}")

        (ssh_dir / "known_hosts").write_text(
            "\n".join(lines) + "\n", encoding="utf-8", newline="\n"
        )

    def _generate_git_config(self, home: Path, user: str) -> None:
        """Create .gitconfig."""
        config = f"""[user]
    name = {user.title()}
    email = {user}@company.com
[core]
    editor = vim
    autocrlf = input
[pull]
    rebase = true
[alias]
    st = status
    co = checkout
    br = branch
    lg = log --oneline --graph --decorate
"""
        (home / ".gitconfig").write_text(config, encoding="utf-8", newline="\n")

    def _generate_git_repo(self, home: Path, user: str) -> None:
        """Create a fake git repo with commit history (without actual git)."""
        repo_names = ["deploy-scripts", "monitoring-config", "infra-automation", "api-tools", "runbooks"]
        repo_name = random.choice(repo_names)
        repo = home / repo_name
        repo.mkdir(parents=True, exist_ok=True)

        # Fake .git directory structure
        git_dir = repo / ".git"
        git_dir.mkdir(parents=True, exist_ok=True)
        (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8", newline="\n")
        (git_dir / "config").write_text(f"""[core]
    repositoryformatversion = 0
    filemode = true
    bare = false
[remote "origin"]
    url = git@git.internal:infra/{repo_name}.git
    fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
    remote = origin
    merge = refs/heads/main
""", encoding="utf-8", newline="\n")

        # Fake git log (plain text, not real git objects)
        now = datetime.now(timezone.utc)
        log_entries = []
        for i in range(random.randint(10, 30)):
            ts = now - timedelta(days=random.randint(1, 180))
            commit_hash = secrets.token_hex(20)
            messages = [
                "Update deployment config for prod",
                "Fix monitoring alert threshold",
                "Add new runbook for DB failover",
                "Update SSH key rotation script",
                "Refactor backup verification",
                "Add health check endpoint monitoring",
                "Fix log rotation config",
                "Update firewall rules",
                "Add automated certificate renewal",
                "Fix ansible playbook for new servers",
            ]
            msg = random.choice(messages)
            log_entries.append(f"commit {commit_hash}\nAuthor: {user.title()} <{user}@company.com>\nDate:   {ts.strftime('%a %b %d %H:%M:%S %Y %z')}\n\n    {msg}\n")

        refs_dir = git_dir / "refs" / "heads"
        refs_dir.mkdir(parents=True, exist_ok=True)
        (refs_dir / "main").write_text(secrets.token_hex(20) + "\n", encoding="utf-8", newline="\n")

        # Some actual files in the repo
        if "deploy" in repo_name:
            (repo / "deploy.sh").write_text("""#!/bin/bash
# Production deployment script
set -euo pipefail

ENV="${1:-staging}"
echo "Deploying to $ENV..."
ansible-playbook -i inventory/$ENV playbooks/deploy.yml
echo "Done."
""", encoding="utf-8", newline="\n")
            (repo / "README.md").write_text(f"# {repo_name}\n\nInternal deployment automation.\n\n## Usage\n\n```bash\n./deploy.sh production\n```\n", encoding="utf-8", newline="\n")
        elif "monitoring" in repo_name:
            (repo / "alertmanager.yml").write_text("""route:
  receiver: 'slack-notifications'
  group_wait: 30s

receivers:
  - name: 'slack-notifications'
    slack_configs:
      - channel: '#ops-alerts'
        api_url: 'https://hooks.slack.com/services/T00/B00/xxxx'
""", encoding="utf-8", newline="\n")

    def _generate_vim_artifacts(self, home: Path) -> None:
        """Create .vimrc and swap files."""
        (home / ".vimrc").write_text("""set number
set tabstop=4
set shiftwidth=4
set expandtab
set autoindent
syntax on
set hlsearch
set ignorecase
set smartcase
""", encoding="utf-8", newline="\n")

        (home / ".viminfo").write_text(
            f"# This viminfo file was generated by Vim 8.2.\n"
            f"# Value of 'encoding' when this file was written: utf-8\n"
            f"~MSle0\n", encoding="utf-8", newline="\n"
        )

    def _generate_partial_downloads(self, home: Path) -> None:
        """Create partial download artifacts in Downloads/."""
        downloads = home / "Downloads"
        downloads.mkdir(exist_ok=True)

        files = [
            ("terraform_1.6.4_linux_amd64.zip.part", random.randint(10000, 50000)),
            ("kubectl-v1.28.4", random.randint(5000, 20000)),
        ]

        for fname, size in files:
            if random.random() < 0.5:
                (downloads / fname).write_bytes(b"\x00" * size)

    def _generate_notes(self, home: Path, user: str) -> None:
        """Create draft documents and notes."""
        docs = home / "Documents"
        docs.mkdir(exist_ok=True)

        notes = [
            ("todo.txt", f"""TODO - {user}
- [ ] Update SSL certs (expires next month)
- [x] Patch CVE-2024-1234 on web servers
- [ ] Review access logs for Q1
- [ ] Schedule DB maintenance window
- [x] Deploy monitoring agent to new nodes
"""),
            ("meeting-notes.txt", """Team Standup - Infrastructure
================================
- DB replication lag resolved (was network MTU issue)
- New monitoring dashboards ready for review
- Certificate rotation automated for *.internal domains
- Next: migrate remaining services to new VPC
"""),
        ]

        for fname, content in notes:
            if random.random() < 0.7:
                (docs / fname).write_text(content, encoding="utf-8", newline="\n")
