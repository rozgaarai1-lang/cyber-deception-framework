"""Cloud-init generator for VM honeypot customization at boot."""

from __future__ import annotations

import secrets
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

TEMPLATE_DIR = Path(__file__).parent.parent.parent / "cloud-init"


class CloudInitGenerator:
    """Renders cloud-init user-data / meta-data and optionally creates an ISO."""

    def __init__(self) -> None:
        self._env = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            keep_trailing_newline=True,
        )

    # ------------------------------------------------------------------
    # Public helpers
    # ------------------------------------------------------------------

    @staticmethod
    def generate_users(
        human_user_names: list[str] | None = None,
        user_count: int = 1,
    ) -> list[dict[str, str]]:
        """Create user entries with fake SSH public keys.

        If *human_user_names* is provided its length takes precedence over
        *user_count*.  Each user gets a deterministic-looking but random
        fake SSH public key.
        """
        names: list[str] = list(human_user_names) if human_user_names else []
        while len(names) < user_count:
            names.append(f"user{len(names)}")

        users: list[dict[str, str]] = []
        for name in names:
            fake_key = (
                f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"
                f"{secrets.token_hex(32)} {name}@cdf"
            )
            users.append({"name": name, "ssh_pubkey": fake_key})
        return users

    # ------------------------------------------------------------------
    # ISO / fallback generation
    # ------------------------------------------------------------------

    def generate_iso(
        self,
        honeypot_id: str,
        hostname: str,
        mac_address: str,
        timezone: str = "UTC",
        users: list[dict[str, str]] | None = None,
        output_dir: str | Path = ".",
    ) -> Path:
        """Render cloud-init templates and package them.

        Tries *genisoimage* then *mkisofs* to create a proper
        ``cidata`` ISO.  When neither tool is available the rendered
        files are written into a plain directory instead (fallback).

        Returns the ``Path`` to the ISO file **or** the fallback
        directory.
        """
        if users is None:
            users = self.generate_users(user_count=1)

        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        agent_token = secrets.token_hex(32)
        instance_id = str(uuid.uuid4())

        # Render templates ------------------------------------------------
        user_data_content = self._env.get_template("user-data.yaml.j2").render(
            hostname=hostname,
            timezone=timezone,
            users=users,
            agent_token=agent_token,
            honeypot_id=honeypot_id,
        )
        meta_data_content = self._env.get_template("meta-data.yaml.j2").render(
            instance_id=instance_id,
            hostname=hostname,
            mac_address=mac_address,
        )

        # Try ISO tools ---------------------------------------------------
        iso_path = output_dir / f"{honeypot_id}-cidata.iso"
        iso_tool = shutil.which("genisoimage") or shutil.which("mkisofs")

        if iso_tool is not None:
            return self._create_iso(
                iso_tool,
                iso_path,
                user_data_content,
                meta_data_content,
                output_dir,
                honeypot_id,
            )

        # Fallback: plain directory ----------------------------------------
        return self._create_fallback_dir(
            output_dir,
            honeypot_id,
            user_data_content,
            meta_data_content,
        )

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _create_iso(
        iso_tool: str,
        iso_path: Path,
        user_data: str,
        meta_data: str,
        output_dir: Path,
        honeypot_id: str,
    ) -> Path:
        staging = output_dir / f".{honeypot_id}-staging"
        staging.mkdir(parents=True, exist_ok=True)
        try:
            (staging / "user-data").write_text(
                user_data, encoding="utf-8", newline="\n"
            )
            (staging / "meta-data").write_text(
                meta_data, encoding="utf-8", newline="\n"
            )
            subprocess.run(
                [
                    iso_tool,
                    "-output", str(iso_path),
                    "-volid", "cidata",
                    "-joliet",
                    "-rock",
                    str(staging),
                ],
                check=True,
                capture_output=True,
            )
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return iso_path

    @staticmethod
    def _create_fallback_dir(
        output_dir: Path,
        honeypot_id: str,
        user_data: str,
        meta_data: str,
    ) -> Path:
        fallback = output_dir / f"{honeypot_id}-cloud-init"
        fallback.mkdir(parents=True, exist_ok=True)
        (fallback / "user-data").write_text(
            user_data, encoding="utf-8", newline="\n"
        )
        (fallback / "meta-data").write_text(
            meta_data, encoding="utf-8", newline="\n"
        )
        return fallback
