import json
from pathlib import Path

from ml.registry.registry import ModelRegistry


def test_register_and_load_entry(tmp_path: Path):
    registry = ModelRegistry(artifacts_dir=tmp_path)

    registry.register(
        model_name="test_model",
        artifact_filename="test_model_v1.joblib",
        metrics={"accuracy": 0.95},
        samples=1000,
    )

    entry = registry.get("test_model")
    assert entry is not None
    assert entry["version"] == 1
    assert entry["path"] == "test_model_v1.joblib"
    assert entry["metrics"] == {"accuracy": 0.95}
    assert entry["samples"] == 1000
    assert "trained_at" in entry


def test_register_increments_version(tmp_path: Path):
    registry = ModelRegistry(artifacts_dir=tmp_path)

    registry.register("m", "m_v1.joblib", {"acc": 0.9}, 100)
    registry.register("m", "m_v2.joblib", {"acc": 0.95}, 200)

    entry = registry.get("m")
    assert entry["version"] == 2
    assert entry["path"] == "m_v2.joblib"


def test_get_all(tmp_path: Path):
    registry = ModelRegistry(artifacts_dir=tmp_path)
    registry.register("a", "a.joblib", {}, 10)
    registry.register("b", "b.joblib", {}, 20)

    all_models = registry.get_all()
    assert "a" in all_models
    assert "b" in all_models


def test_registry_persists_to_disk(tmp_path: Path):
    registry1 = ModelRegistry(artifacts_dir=tmp_path)
    registry1.register("m", "m_v1.joblib", {"acc": 0.9}, 100)

    registry2 = ModelRegistry(artifacts_dir=tmp_path)
    entry = registry2.get("m")
    assert entry is not None
    assert entry["version"] == 1


def test_get_missing_returns_none(tmp_path: Path):
    registry = ModelRegistry(artifacts_dir=tmp_path)
    assert registry.get("nonexistent") is None
