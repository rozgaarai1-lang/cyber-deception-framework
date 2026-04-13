"""OS template loader for hardening profiles."""

import json
from pathlib import Path

_TEMPLATE_DIR = Path(__file__).parent


def load_template(os_template: str) -> dict:
    """Load an OS template by key. Raises FileNotFoundError if not found."""
    path = _TEMPLATE_DIR / f"{os_template}.json"
    if not path.exists():
        raise FileNotFoundError(f"OS template not found: {os_template}")
    return json.loads(path.read_text())


def list_templates() -> list[str]:
    """Return list of available template keys."""
    return [p.stem for p in _TEMPLATE_DIR.glob("*.json")]
