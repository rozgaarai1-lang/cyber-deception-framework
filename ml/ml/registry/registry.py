import json
from datetime import datetime, timezone
from pathlib import Path


class ModelRegistry:
    """Tracks trained model artifacts via a registry.json file."""

    def __init__(self, artifacts_dir: Path) -> None:
        self.artifacts_dir = artifacts_dir
        self.registry_path = artifacts_dir / "registry.json"
        self._data: dict = self._load()

    def _load(self) -> dict:
        if self.registry_path.exists():
            return json.loads(self.registry_path.read_text())
        return {}

    def _save(self) -> None:
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.registry_path.write_text(json.dumps(self._data, indent=2))

    def register(
        self,
        model_name: str,
        artifact_filename: str,
        metrics: dict,
        samples: int,
    ) -> dict:
        existing = self._data.get(model_name)
        version = (existing["version"] + 1) if existing else 1

        entry = {
            "version": version,
            "path": artifact_filename,
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "metrics": metrics,
            "samples": samples,
        }
        self._data[model_name] = entry
        self._save()
        return entry

    def get(self, model_name: str) -> dict | None:
        return self._data.get(model_name)

    def get_all(self) -> dict:
        return dict(self._data)
