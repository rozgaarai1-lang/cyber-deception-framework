# ML Analytics Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build three ML models (anomaly detection, threat classification, deployment recommendation) with training pipelines, model registry, and a FastAPI inference service inside the `/ml` package.

**Architecture:** Domain-grouped subpackages (`ml/anomaly/`, `ml/threat/`, `ml/recommender/`) each containing model, training, data generation, and preprocessing. A shared registry tracks model artifacts. A FastAPI service on port 8001 serves predictions.

**Tech Stack:** Python 3.12, scikit-learn, PyTorch, FastAPI, pydantic, numpy, joblib, pytest

---

## File Map

### New files to create:
- `ml/ml/anomaly/__init__.py` — package init
- `ml/ml/anomaly/data.py` — NetworkFlow schema + synthetic flow generator
- `ml/ml/anomaly/preprocess.py` — feature extraction and scaling for flows
- `ml/ml/anomaly/model.py` — IsolationForestDetector, AutoencoderDetector, EnsembleDetector
- `ml/ml/anomaly/train.py` — CLI training script for anomaly models
- `ml/ml/threat/__init__.py` — package init
- `ml/ml/threat/data.py` — AttackSession schema + synthetic attack generator
- `ml/ml/threat/preprocess.py` — feature engineering for attack sessions
- `ml/ml/threat/model.py` — ThreatClassifier (GBT)
- `ml/ml/threat/train.py` — CLI training script for threat model
- `ml/ml/recommender/__init__.py` — package init
- `ml/ml/recommender/data.py` — HoneypotEngagement, NetworkSegment, DeploymentRecommendation schemas + generator
- `ml/ml/recommender/preprocess.py` — segment/engagement feature extraction
- `ml/ml/recommender/model.py` — DeploymentRecommender (GBR)
- `ml/ml/recommender/train.py` — CLI training script for recommender
- `ml/ml/registry/__init__.py` — package init
- `ml/ml/registry/registry.py` — ModelRegistry class (load/save registry.json, register models)
- `ml/ml/utils/common.py` — shared preprocessing helpers (StandardScaler wrapper, metrics)
- `ml/ml/service/__init__.py` — package init
- `ml/ml/service/app.py` — FastAPI app with lifespan
- `ml/ml/service/routes.py` — prediction endpoints
- `ml/ml/service/dependencies.py` — model loading and FastAPI dependencies
- `ml/ml/artifacts/.gitkeep` — placeholder for artifacts dir
- `ml/tests/test_anomaly.py` — anomaly model tests
- `ml/tests/test_threat.py` — threat model tests
- `ml/tests/test_recommender.py` — recommender model tests
- `ml/tests/test_service.py` — inference service tests

### Files to modify:
- `ml/pyproject.toml` — add torch, fastapi, uvicorn, joblib deps
- `ml/ml/__init__.py` — update docstring
- `ml/ml/models/__init__.py` — remove (replaced by domain subpackages)
- `ml/ml/utils/__init__.py` — already exists, keep as-is
- `ml/tests/test_ml.py` — remove (replaced by domain-specific tests)
- `.gitignore` — add ml/ml/artifacts/ exclusion (keep .gitkeep)

---

### Task 1: Project Setup — Dependencies and Directory Structure

**Files:**
- Modify: `ml/pyproject.toml`
- Modify: `.gitignore`
- Create: `ml/ml/artifacts/.gitkeep`
- Create: `ml/ml/anomaly/__init__.py`
- Create: `ml/ml/threat/__init__.py`
- Create: `ml/ml/recommender/__init__.py`
- Create: `ml/ml/registry/__init__.py`
- Create: `ml/ml/service/__init__.py`
- Remove: `ml/ml/models/__init__.py`
- Remove: `ml/tests/test_ml.py`

- [ ] **Step 1: Update pyproject.toml with new dependencies**

Replace the full contents of `ml/pyproject.toml` with:

```toml
[tool.poetry]
name = "ml"
version = "0.1.0"
description = "ML analytics engine for the Cyber Deception Framework"
authors = []
packages = [{include = "ml"}]

[tool.poetry.dependencies]
python = "^3.12"
numpy = "^1.26"
scikit-learn = "^1.4"
pydantic = "^2.0"
torch = "^2.2"
joblib = "^1.3"
fastapi = "^0.115"
uvicorn = {extras = ["standard"], version = "^0.34"}

[tool.poetry.group.dev.dependencies]
pytest = "^8.0"
httpx = "^0.28"

[build-system]
requires = ["poetry-core"]
build-backend = "poetry.core.masonry.api"
```

- [ ] **Step 2: Add artifacts directory to .gitignore**

Append to the root `.gitignore`:

```
# ML artifacts (keep .gitkeep)
ml/ml/artifacts/*
!ml/ml/artifacts/.gitkeep
```

- [ ] **Step 3: Create directory structure and package inits**

Create these empty files:

`ml/ml/artifacts/.gitkeep` — empty file

`ml/ml/anomaly/__init__.py`:
```python
"""Anomaly detection models for network telemetry."""
```

`ml/ml/threat/__init__.py`:
```python
"""Threat sophistication classification."""
```

`ml/ml/recommender/__init__.py`:
```python
"""Adaptive honeypot deployment recommendation."""
```

`ml/ml/registry/__init__.py`:
```python
"""Model registry for tracking trained artifacts."""
```

`ml/ml/service/__init__.py`:
```python
"""FastAPI inference service."""
```

- [ ] **Step 4: Remove old placeholder files**

Delete `ml/ml/models/__init__.py` and `ml/tests/test_ml.py`. These are replaced by the domain-specific modules.

- [ ] **Step 5: Commit**

```bash
git add ml/pyproject.toml .gitignore ml/ml/artifacts/.gitkeep ml/ml/anomaly/__init__.py ml/ml/threat/__init__.py ml/ml/recommender/__init__.py ml/ml/registry/__init__.py ml/ml/service/__init__.py
git rm ml/ml/models/__init__.py ml/tests/test_ml.py
git commit -m "chore: set up ML engine directory structure and dependencies"
```

---

### Task 2: Model Registry

**Files:**
- Create: `ml/ml/registry/registry.py`
- Create: `ml/tests/test_registry.py`

- [ ] **Step 1: Write failing test for registry**

Create `ml/tests/test_registry.py`:

```python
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ml && poetry run pytest tests/test_registry.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'ml.registry.registry'`

- [ ] **Step 3: Implement registry**

Create `ml/ml/registry/registry.py`:

```python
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
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd ml && poetry run pytest tests/test_registry.py -v`
Expected: All 5 tests PASS

- [ ] **Step 5: Commit**

```bash
git add ml/ml/registry/registry.py ml/tests/test_registry.py
git commit -m "feat(ml): add model registry with versioning and persistence"
```

---

### Task 3: Shared Utils

**Files:**
- Create: `ml/ml/utils/common.py`

- [ ] **Step 1: Implement shared utilities**

Create `ml/ml/utils/common.py`:

```python
import numpy as np
from sklearn.preprocessing import StandardScaler


def scale_features(X_train: np.ndarray, X_test: np.ndarray | None = None) -> tuple:
    """Fit StandardScaler on train, optionally transform test."""
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    if X_test is not None:
        X_test_scaled = scaler.transform(X_test)
        return X_train_scaled, X_test_scaled, scaler
    return X_train_scaled, scaler


def compute_entropy(values: list) -> float:
    """Shannon entropy of a discrete distribution."""
    if not values:
        return 0.0
    arr = np.array(values)
    counts = np.bincount(arr) if arr.dtype == int else np.unique(arr, return_counts=True)[1]
    probs = counts / counts.sum()
    probs = probs[probs > 0]
    return -np.sum(probs * np.log2(probs))
```

- [ ] **Step 2: Commit**

```bash
git add ml/ml/utils/common.py
git commit -m "feat(ml): add shared utility functions for scaling and entropy"
```

---

### Task 4: Anomaly Detection — Data and Schemas

**Files:**
- Create: `ml/ml/anomaly/data.py`
- Create: `ml/tests/test_anomaly.py` (first portion)

- [ ] **Step 1: Write failing test for synthetic data generation**

Create `ml/tests/test_anomaly.py`:

```python
import numpy as np

from ml.anomaly.data import NetworkFlow, generate_flows


def test_generate_flows_returns_correct_count():
    flows = generate_flows(n_samples=100, anomaly_ratio=0.05, seed=42)
    assert len(flows) == 100


def test_generate_flows_returns_network_flow_objects():
    flows = generate_flows(n_samples=50, anomaly_ratio=0.05, seed=42)
    for flow in flows:
        assert isinstance(flow, NetworkFlow)


def test_generate_flows_anomaly_ratio():
    flows = generate_flows(n_samples=1000, anomaly_ratio=0.05, seed=42)
    labels = [f.is_anomaly for f in flows]
    anomaly_count = sum(labels)
    assert 20 <= anomaly_count <= 80  # ~5% of 1000, with tolerance


def test_network_flow_schema_fields():
    flows = generate_flows(n_samples=1, anomaly_ratio=0.0, seed=42)
    flow = flows[0]
    assert isinstance(flow.src_ip, str)
    assert isinstance(flow.dst_port, int)
    assert isinstance(flow.bytes_sent, int)
    assert isinstance(flow.duration_ms, float)
    assert isinstance(flow.flags, list)
    assert flow.protocol in ("TCP", "UDP", "ICMP")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ml && poetry run pytest tests/test_anomaly.py::test_generate_flows_returns_correct_count -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'ml.anomaly.data'`

- [ ] **Step 3: Implement data schemas and synthetic generator**

Create `ml/ml/anomaly/data.py`:

```python
import random
from datetime import datetime, timezone

import numpy as np
from pydantic import BaseModel


class NetworkFlow(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    bytes_sent: int
    bytes_recv: int
    packets_sent: int
    packets_recv: int
    duration_ms: float
    flags: list[str]
    timestamp: datetime
    is_anomaly: bool


def _random_ip(rng: random.Random) -> str:
    return f"{rng.randint(1,254)}.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}"


def _generate_normal_flow(rng: random.Random, np_rng: np.random.Generator) -> NetworkFlow:
    protocol = rng.choice(["TCP", "TCP", "TCP", "UDP", "ICMP"])
    common_ports = [80, 443, 22, 53, 8080, 8443, 3306, 5432]
    return NetworkFlow(
        src_ip=_random_ip(rng),
        dst_ip=_random_ip(rng),
        src_port=rng.randint(1024, 65535),
        dst_port=rng.choice(common_ports),
        protocol=protocol,
        bytes_sent=int(np_rng.lognormal(mean=7, sigma=1.0)),
        bytes_recv=int(np_rng.lognormal(mean=8, sigma=1.0)),
        packets_sent=int(np_rng.lognormal(mean=3, sigma=0.5)),
        packets_recv=int(np_rng.lognormal(mean=3, sigma=0.5)),
        duration_ms=float(np_rng.lognormal(mean=5, sigma=1.0)),
        flags=rng.sample(["SYN", "ACK", "FIN"], k=rng.randint(1, 3)),
        timestamp=datetime.now(timezone.utc),
        is_anomaly=False,
    )


def _generate_anomalous_flow(rng: random.Random, np_rng: np.random.Generator) -> NetworkFlow:
    anomaly_type = rng.choice(["high_bytes", "odd_port", "long_duration", "odd_flags"])
    flow = _generate_normal_flow(rng, np_rng)

    if anomaly_type == "high_bytes":
        flow.bytes_sent = int(np_rng.lognormal(mean=14, sigma=1.5))
        flow.bytes_recv = int(np_rng.lognormal(mean=14, sigma=1.5))
    elif anomaly_type == "odd_port":
        flow.dst_port = rng.choice([4444, 31337, 12345, 9999, 6667])
    elif anomaly_type == "long_duration":
        flow.duration_ms = float(np_rng.lognormal(mean=12, sigma=1.0))
    elif anomaly_type == "odd_flags":
        flow.flags = ["SYN", "FIN", "RST"]
        flow.packets_sent = rng.randint(1, 3)

    flow.is_anomaly = True
    return flow


def generate_flows(
    n_samples: int = 10000,
    anomaly_ratio: float = 0.05,
    seed: int = 42,
) -> list[NetworkFlow]:
    rng = random.Random(seed)
    np_rng = np.random.default_rng(seed)
    n_anomalies = int(n_samples * anomaly_ratio)
    n_normal = n_samples - n_anomalies

    flows = [_generate_normal_flow(rng, np_rng) for _ in range(n_normal)]
    flows += [_generate_anomalous_flow(rng, np_rng) for _ in range(n_anomalies)]
    rng.shuffle(flows)
    return flows
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd ml && poetry run pytest tests/test_anomaly.py -v`
Expected: All 4 tests PASS

- [ ] **Step 5: Commit**

```bash
git add ml/ml/anomaly/data.py ml/tests/test_anomaly.py
git commit -m "feat(ml): add anomaly detection data schemas and synthetic generator"
```

---

### Task 5: Anomaly Detection — Preprocessing

**Files:**
- Create: `ml/ml/anomaly/preprocess.py`
- Modify: `ml/tests/test_anomaly.py` (append tests)

- [ ] **Step 1: Write failing test for preprocessing**

Append to `ml/tests/test_anomaly.py`:

```python
from ml.anomaly.preprocess import flows_to_features


def test_flows_to_features_shape():
    flows = generate_flows(n_samples=100, anomaly_ratio=0.05, seed=42)
    X, y = flows_to_features(flows)
    assert X.shape[0] == 100
    assert X.shape[1] == 6  # bytes_sent, bytes_recv, packets_sent, packets_recv, duration_ms, dst_port
    assert y.shape[0] == 100


def test_flows_to_features_labels():
    flows = generate_flows(n_samples=100, anomaly_ratio=0.1, seed=42)
    X, y = flows_to_features(flows)
    assert set(np.unique(y)).issubset({0, 1})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ml && poetry run pytest tests/test_anomaly.py::test_flows_to_features_shape -v`
Expected: FAIL — `ImportError: cannot import name 'flows_to_features'`

- [ ] **Step 3: Implement preprocessing**

Create `ml/ml/anomaly/preprocess.py`:

```python
import numpy as np

from ml.anomaly.data import NetworkFlow


def flows_to_features(flows: list[NetworkFlow]) -> tuple[np.ndarray, np.ndarray]:
    """Extract numeric feature matrix and anomaly labels from flows."""
    X = np.array([
        [
            f.bytes_sent,
            f.bytes_recv,
            f.packets_sent,
            f.packets_recv,
            f.duration_ms,
            f.dst_port,
        ]
        for f in flows
    ], dtype=np.float64)

    y = np.array([int(f.is_anomaly) for f in flows], dtype=np.int32)
    return X, y
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd ml && poetry run pytest tests/test_anomaly.py -v`
Expected: All 6 tests PASS

- [ ] **Step 5: Commit**

```bash
git add ml/ml/anomaly/preprocess.py ml/tests/test_anomaly.py
git commit -m "feat(ml): add anomaly detection feature preprocessing"
```

---

### Task 6: Anomaly Detection — IsolationForest Model

**Files:**
- Create: `ml/ml/anomaly/model.py` (first class)
- Modify: `ml/tests/test_anomaly.py` (append tests)

- [ ] **Step 1: Write failing test for IsolationForestDetector**

Append to `ml/tests/test_anomaly.py`:

```python
from pathlib import Path

from ml.anomaly.model import IsolationForestDetector
from ml.anomaly.preprocess import flows_to_features


def test_isolation_forest_fit_predict():
    flows = generate_flows(n_samples=200, anomaly_ratio=0.05, seed=42)
    X, y = flows_to_features(flows)
    detector = IsolationForestDetector()
    detector.fit(X)
    scores = detector.predict_scores(X)
    assert scores.shape == (200,)
    assert np.all((scores >= 0) & (scores <= 1))


def test_isolation_forest_save_load(tmp_path: Path):
    flows = generate_flows(n_samples=100, anomaly_ratio=0.05, seed=42)
    X, _ = flows_to_features(flows)
    detector = IsolationForestDetector()
    detector.fit(X)

    path = tmp_path / "iso_forest.joblib"
    detector.save(path)

    loaded = IsolationForestDetector.load(path)
    scores_orig = detector.predict_scores(X)
    scores_loaded = loaded.predict_scores(X)
    np.testing.assert_array_equal(scores_orig, scores_loaded)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ml && poetry run pytest tests/test_anomaly.py::test_isolation_forest_fit_predict -v`
Expected: FAIL — `ImportError: cannot import name 'IsolationForestDetector'`

- [ ] **Step 3: Implement IsolationForestDetector**

Create `ml/ml/anomaly/model.py`:

```python
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest


class IsolationForestDetector:
    """Anomaly detector using scikit-learn IsolationForest."""

    def __init__(self, contamination: float = 0.05, random_state: int = 42) -> None:
        self.model = IsolationForest(
            contamination=contamination,
            random_state=random_state,
            n_estimators=100,
        )
        self._fitted = False

    def fit(self, X: np.ndarray) -> None:
        self.model.fit(X)
        self._fitted = True

    def predict_scores(self, X: np.ndarray) -> np.ndarray:
        """Return anomaly scores in [0, 1]. Higher = more anomalous."""
        raw_scores = self.model.decision_function(X)
        # IsolationForest: lower decision_function = more anomalous
        # Normalize to [0, 1] where 1 = most anomalous
        min_s, max_s = raw_scores.min(), raw_scores.max()
        if max_s == min_s:
            return np.zeros(len(X))
        normalized = (max_s - raw_scores) / (max_s - min_s)
        return normalized

    def save(self, path: Path) -> None:
        joblib.dump(self.model, path)

    @classmethod
    def load(cls, path: Path) -> "IsolationForestDetector":
        instance = cls()
        instance.model = joblib.load(path)
        instance._fitted = True
        return instance
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd ml && poetry run pytest tests/test_anomaly.py -v`
Expected: All 8 tests PASS

- [ ] **Step 5: Commit**

```bash
git add ml/ml/anomaly/model.py ml/tests/test_anomaly.py
git commit -m "feat(ml): add IsolationForest anomaly detector"
```

---

### Task 7: Anomaly Detection — Autoencoder Model

**Files:**
- Modify: `ml/ml/anomaly/model.py` (add AutoencoderDetector)
- Modify: `ml/tests/test_anomaly.py` (append tests)

- [ ] **Step 1: Write failing test for AutoencoderDetector**

Append to `ml/tests/test_anomaly.py`:

```python
from ml.anomaly.model import AutoencoderDetector


def test_autoencoder_fit_predict():
    flows = generate_flows(n_samples=200, anomaly_ratio=0.05, seed=42)
    X, _ = flows_to_features(flows)
    detector = AutoencoderDetector(input_dim=X.shape[1])
    detector.fit(X, epochs=5, lr=1e-3)
    scores = detector.predict_scores(X)
    assert scores.shape == (200,)
    assert np.all(scores >= 0)


def test_autoencoder_save_load(tmp_path: Path):
    flows = generate_flows(n_samples=100, anomaly_ratio=0.05, seed=42)
    X, _ = flows_to_features(flows)
    detector = AutoencoderDetector(input_dim=X.shape[1])
    detector.fit(X, epochs=5, lr=1e-3)

    save_dir = tmp_path / "autoencoder_v1"
    detector.save(save_dir)

    loaded = AutoencoderDetector.load(save_dir)
    scores_orig = detector.predict_scores(X)
    scores_loaded = loaded.predict_scores(X)
    np.testing.assert_array_almost_equal(scores_orig, scores_loaded, decimal=5)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ml && poetry run pytest tests/test_anomaly.py::test_autoencoder_fit_predict -v`
Expected: FAIL — `ImportError: cannot import name 'AutoencoderDetector'`

- [ ] **Step 3: Implement AutoencoderDetector**

Add to `ml/ml/anomaly/model.py` (after the IsolationForestDetector class):

```python
import json

import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset


class _Autoencoder(nn.Module):
    """Symmetric autoencoder: input → 64 → 32 → 16 → 32 → 64 → input."""

    def __init__(self, input_dim: int) -> None:
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 64),
            nn.ReLU(),
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Linear(32, 16),
            nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(16, 32),
            nn.ReLU(),
            nn.Linear(32, 64),
            nn.ReLU(),
            nn.Linear(64, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


class AutoencoderDetector:
    """Anomaly detector using a PyTorch autoencoder. High reconstruction error = anomaly."""

    def __init__(self, input_dim: int = 6) -> None:
        self.input_dim = input_dim
        self.model = _Autoencoder(input_dim)
        self._threshold: float = 0.0

    def fit(
        self,
        X: np.ndarray,
        epochs: int = 50,
        lr: float = 1e-3,
        batch_size: int = 64,
    ) -> None:
        self.model.train()
        tensor = torch.tensor(X, dtype=torch.float32)
        dataset = TensorDataset(tensor, tensor)
        loader = DataLoader(dataset, batch_size=batch_size, shuffle=True)
        optimizer = torch.optim.Adam(self.model.parameters(), lr=lr)
        criterion = nn.MSELoss()

        for _ in range(epochs):
            for batch_X, _ in loader:
                optimizer.zero_grad()
                output = self.model(batch_X)
                loss = criterion(output, batch_X)
                loss.backward()
                optimizer.step()

        # Set threshold as mean + 2*std of training reconstruction errors
        self.model.eval()
        with torch.no_grad():
            recon = self.model(tensor)
            errors = ((tensor - recon) ** 2).mean(dim=1).numpy()
            self._threshold = float(errors.mean() + 2 * errors.std())

    def predict_scores(self, X: np.ndarray) -> np.ndarray:
        """Return reconstruction error per sample. Higher = more anomalous."""
        self.model.eval()
        tensor = torch.tensor(X, dtype=torch.float32)
        with torch.no_grad():
            recon = self.model(tensor)
            errors = ((tensor - recon) ** 2).mean(dim=1).numpy()
        return errors

    def save(self, directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        torch.save(self.model.state_dict(), directory / "state_dict.pt")
        config = {"input_dim": self.input_dim, "threshold": self._threshold}
        (directory / "config.json").write_text(json.dumps(config))

    @classmethod
    def load(cls, directory: Path) -> "AutoencoderDetector":
        config = json.loads((directory / "config.json").read_text())
        instance = cls(input_dim=config["input_dim"])
        instance._threshold = config["threshold"]
        instance.model.load_state_dict(
            torch.load(directory / "state_dict.pt", weights_only=True)
        )
        instance.model.eval()
        return instance
```

Note: the existing imports at the top of the file (`from pathlib import Path`, `import joblib`, `import numpy as np`) stay. Add the new imports (`import json`, `import torch`, `import torch.nn as nn`, `from torch.utils.data import DataLoader, TensorDataset`) at the top of the file alongside the existing ones.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd ml && poetry run pytest tests/test_anomaly.py -v`
Expected: All 10 tests PASS

- [ ] **Step 5: Commit**

```bash
git add ml/ml/anomaly/model.py ml/tests/test_anomaly.py
git commit -m "feat(ml): add autoencoder anomaly detector with PyTorch"
```

---

### Task 8: Anomaly Detection — Ensemble and Training CLI

**Files:**
- Modify: `ml/ml/anomaly/model.py` (add EnsembleDetector)
- Create: `ml/ml/anomaly/train.py`
- Modify: `ml/tests/test_anomaly.py` (append test)

- [ ] **Step 1: Write failing test for EnsembleDetector**

Append to `ml/tests/test_anomaly.py`:

```python
from ml.anomaly.model import EnsembleDetector


def test_ensemble_combines_scores():
    flows = generate_flows(n_samples=200, anomaly_ratio=0.05, seed=42)
    X, _ = flows_to_features(flows)

    iso = IsolationForestDetector()
    iso.fit(X)

    ae = AutoencoderDetector(input_dim=X.shape[1])
    ae.fit(X, epochs=5, lr=1e-3)

    ensemble = EnsembleDetector(iso, ae)
    result = ensemble.predict(X)

    assert "anomaly_score" in result
    assert "is_anomaly" in result
    assert "detector_scores" in result
    assert result["anomaly_score"].shape == (200,)
    assert result["is_anomaly"].dtype == bool
    assert np.all((result["anomaly_score"] >= 0) & (result["anomaly_score"] <= 1))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ml && poetry run pytest tests/test_anomaly.py::test_ensemble_combines_scores -v`
Expected: FAIL — `ImportError: cannot import name 'EnsembleDetector'`

- [ ] **Step 3: Implement EnsembleDetector**

Add to `ml/ml/anomaly/model.py` (after AutoencoderDetector):

```python
class EnsembleDetector:
    """Combines IsolationForest and Autoencoder scores."""

    def __init__(
        self,
        isolation_forest: IsolationForestDetector,
        autoencoder: AutoencoderDetector,
        weight_if: float = 0.5,
        weight_ae: float = 0.5,
        threshold: float = 0.7,
    ) -> None:
        self.isolation_forest = isolation_forest
        self.autoencoder = autoencoder
        self.weight_if = weight_if
        self.weight_ae = weight_ae
        self.threshold = threshold

    def predict(self, X: np.ndarray) -> dict:
        if_scores = self.isolation_forest.predict_scores(X)
        ae_scores_raw = self.autoencoder.predict_scores(X)

        # Normalize autoencoder scores to [0, 1]
        ae_min, ae_max = ae_scores_raw.min(), ae_scores_raw.max()
        if ae_max == ae_min:
            ae_scores = np.zeros_like(ae_scores_raw)
        else:
            ae_scores = (ae_scores_raw - ae_min) / (ae_max - ae_min)

        combined = self.weight_if * if_scores + self.weight_ae * ae_scores

        return {
            "anomaly_score": combined,
            "is_anomaly": combined >= self.threshold,
            "detector_scores": {
                "isolation_forest": if_scores,
                "autoencoder": ae_scores,
            },
        }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd ml && poetry run pytest tests/test_anomaly.py -v`
Expected: All 11 tests PASS

- [ ] **Step 5: Implement training CLI**

Create `ml/ml/anomaly/train.py`:

```python
"""Training script for anomaly detection models.

Usage: poetry run python -m ml.anomaly.train --samples 10000
"""

import argparse
from pathlib import Path

import numpy as np

from ml.anomaly.data import generate_flows
from ml.anomaly.model import AutoencoderDetector, IsolationForestDetector
from ml.anomaly.preprocess import flows_to_features
from ml.registry.registry import ModelRegistry
from ml.utils.common import scale_features

ARTIFACTS_DIR = Path(__file__).resolve().parent.parent / "artifacts"


def main() -> None:
    parser = argparse.ArgumentParser(description="Train anomaly detection models")
    parser.add_argument("--samples", type=int, default=10000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--data-path", type=str, default=None)
    parser.add_argument("--epochs", type=int, default=50)
    args = parser.parse_args()

    # Generate or load data
    print(f"Generating {args.samples} synthetic flows (seed={args.seed})...")
    flows = generate_flows(n_samples=args.samples, anomaly_ratio=0.05, seed=args.seed)
    X, y = flows_to_features(flows)

    # Scale features
    X_scaled, scaler = scale_features(X)

    # Train IsolationForest
    print("Training IsolationForest...")
    iso_detector = IsolationForestDetector()
    iso_detector.fit(X_scaled)
    iso_scores = iso_detector.predict_scores(X_scaled)

    # Evaluate IsolationForest
    from sklearn.metrics import f1_score, roc_auc_score
    iso_preds = (iso_scores >= 0.5).astype(int)
    iso_auc = roc_auc_score(y, iso_scores)
    iso_f1 = f1_score(y, iso_preds)
    print(f"  IsolationForest — AUC: {iso_auc:.4f}, F1: {iso_f1:.4f}")

    # Save IsolationForest
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    registry = ModelRegistry(ARTIFACTS_DIR)

    iso_path = ARTIFACTS_DIR / "anomaly_isolation_forest.joblib"
    iso_detector.save(iso_path)
    registry.register(
        "anomaly_isolation_forest",
        "anomaly_isolation_forest.joblib",
        {"auc_roc": round(iso_auc, 4), "f1": round(iso_f1, 4)},
        args.samples,
    )
    print(f"  Saved to {iso_path}")

    # Train Autoencoder (on normal traffic only)
    print("Training Autoencoder...")
    normal_mask = y == 0
    X_normal = X_scaled[normal_mask]
    ae_detector = AutoencoderDetector(input_dim=X_scaled.shape[1])
    ae_detector.fit(X_normal, epochs=args.epochs)
    ae_scores = ae_detector.predict_scores(X_scaled)

    # Evaluate Autoencoder
    ae_norm = (ae_scores - ae_scores.min()) / (ae_scores.max() - ae_scores.min() + 1e-10)
    ae_auc = roc_auc_score(y, ae_norm)
    ae_preds = (ae_norm >= 0.5).astype(int)
    ae_f1 = f1_score(y, ae_preds)
    print(f"  Autoencoder — AUC: {ae_auc:.4f}, F1: {ae_f1:.4f}")

    # Save Autoencoder
    ae_dir = ARTIFACTS_DIR / "anomaly_autoencoder"
    ae_detector.save(ae_dir)
    registry.register(
        "anomaly_autoencoder",
        "anomaly_autoencoder/",
        {"auc_roc": round(ae_auc, 4), "f1": round(ae_f1, 4), "reconstruction_mse": round(float(ae_scores.mean()), 6)},
        args.samples,
    )
    print(f"  Saved to {ae_dir}")

    # Save scaler
    import joblib
    scaler_path = ARTIFACTS_DIR / "anomaly_scaler.joblib"
    joblib.dump(scaler, scaler_path)
    print(f"  Scaler saved to {scaler_path}")

    print("Done.")


if __name__ == "__main__":
    main()
```

- [ ] **Step 6: Add `__main__.py` for CLI invocation**

Create `ml/ml/anomaly/__main__.py`:

```python
from ml.anomaly.train import main

main()
```

- [ ] **Step 7: Commit**

```bash
git add ml/ml/anomaly/model.py ml/ml/anomaly/train.py ml/ml/anomaly/__main__.py ml/tests/test_anomaly.py
git commit -m "feat(ml): add ensemble detector and anomaly training pipeline"
```

---

### Task 9: Threat Classifier — Data, Preprocessing, and Schemas

**Files:**
- Create: `ml/ml/threat/data.py`
- Create: `ml/ml/threat/preprocess.py`
- Create: `ml/tests/test_threat.py` (first portion)

- [ ] **Step 1: Write failing tests for threat data and preprocessing**

Create `ml/tests/test_threat.py`:

```python
import numpy as np

from ml.threat.data import AttackSession, generate_attack_sessions


def test_generate_attack_sessions_count():
    sessions = generate_attack_sessions(n_samples=100, seed=42)
    assert len(sessions) == 100


def test_attack_session_schema():
    sessions = generate_attack_sessions(n_samples=10, seed=42)
    for s in sessions:
        assert isinstance(s, AttackSession)
        assert s.sophistication in ("script_kiddie", "intermediate", "apt")
        assert len(s.flows) > 0
        assert s.tool_diversity >= 1
        assert s.dwell_time_hours >= 0
        assert s.evasion_attempts >= 0


def test_attack_session_class_distribution():
    sessions = generate_attack_sessions(n_samples=300, seed=42)
    labels = [s.sophistication for s in sessions]
    assert "script_kiddie" in labels
    assert "intermediate" in labels
    assert "apt" in labels
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ml && poetry run pytest tests/test_threat.py::test_generate_attack_sessions_count -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'ml.threat.data'`

- [ ] **Step 3: Implement threat data schemas and generator**

Create `ml/ml/threat/data.py`:

```python
import random
from datetime import datetime, timezone

from pydantic import BaseModel

from ml.anomaly.data import NetworkFlow, _random_ip


class AttackSession(BaseModel):
    flows: list[NetworkFlow]
    sophistication: str
    attack_type: str
    tool_diversity: int
    dwell_time_hours: float
    evasion_attempts: int


def _generate_flows_for_session(
    rng: random.Random, n_flows: int, sophistication: str
) -> list[NetworkFlow]:
    """Generate flows that match the attack sophistication profile."""
    src_ip = _random_ip(rng)
    dst_ip = _random_ip(rng)
    flows = []
    for _ in range(n_flows):
        if sophistication == "script_kiddie":
            dst_port = rng.choice([22, 23, 80, 3389])
            protocol = "TCP"
            duration = rng.uniform(10, 500)
        elif sophistication == "apt":
            dst_port = rng.choice([443, 8443, 53, 80])
            protocol = rng.choice(["TCP", "UDP"])
            duration = rng.uniform(1000, 60000)
        else:
            dst_port = rng.choice([22, 80, 443, 8080, 3306])
            protocol = rng.choice(["TCP", "UDP"])
            duration = rng.uniform(100, 5000)

        flows.append(NetworkFlow(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=rng.randint(1024, 65535),
            dst_port=dst_port,
            protocol=protocol,
            bytes_sent=rng.randint(100, 50000),
            bytes_recv=rng.randint(100, 50000),
            packets_sent=rng.randint(1, 200),
            packets_recv=rng.randint(1, 200),
            duration_ms=duration,
            flags=rng.sample(["SYN", "ACK", "FIN", "RST"], k=rng.randint(1, 3)),
            timestamp=datetime.now(timezone.utc),
            is_anomaly=True,
        ))
    return flows


def generate_attack_sessions(
    n_samples: int = 5000,
    seed: int = 42,
) -> list[AttackSession]:
    rng = random.Random(seed)
    sessions = []
    attack_types_by_soph = {
        "script_kiddie": ["port_scan", "brute_force"],
        "intermediate": ["port_scan", "brute_force", "lateral_movement"],
        "apt": ["lateral_movement", "exfiltration", "c2"],
    }

    for _ in range(n_samples):
        soph = rng.choices(
            ["script_kiddie", "intermediate", "apt"],
            weights=[0.5, 0.3, 0.2],
        )[0]

        if soph == "script_kiddie":
            n_flows = rng.randint(5, 50)
            tool_diversity = rng.randint(1, 2)
            dwell_time = rng.uniform(0.01, 1.0)
            evasion = rng.randint(0, 1)
        elif soph == "intermediate":
            n_flows = rng.randint(20, 200)
            tool_diversity = rng.randint(2, 5)
            dwell_time = rng.uniform(1.0, 24.0)
            evasion = rng.randint(1, 5)
        else:
            n_flows = rng.randint(50, 500)
            tool_diversity = rng.randint(4, 10)
            dwell_time = rng.uniform(24.0, 720.0)
            evasion = rng.randint(5, 20)

        flows = _generate_flows_for_session(rng, n_flows, soph)
        attack_type = rng.choice(attack_types_by_soph[soph])

        sessions.append(AttackSession(
            flows=flows,
            sophistication=soph,
            attack_type=attack_type,
            tool_diversity=tool_diversity,
            dwell_time_hours=round(dwell_time, 2),
            evasion_attempts=evasion,
        ))

    return sessions
```

- [ ] **Step 4: Run data tests to verify they pass**

Run: `cd ml && poetry run pytest tests/test_threat.py -v`
Expected: All 3 tests PASS

- [ ] **Step 5: Write failing test for preprocessing**

Append to `ml/tests/test_threat.py`:

```python
from ml.threat.preprocess import sessions_to_features

SOPHISTICATION_CLASSES = ["script_kiddie", "intermediate", "apt"]


def test_sessions_to_features_shape():
    sessions = generate_attack_sessions(n_samples=50, seed=42)
    X, y = sessions_to_features(sessions)
    assert X.shape[0] == 50
    assert X.shape[1] == 8  # flow_count, total_bytes, mean_duration, dwell_time, tool_div, evasion, port_entropy, protocol_dist
    assert y.shape[0] == 50


def test_sessions_to_features_labels():
    sessions = generate_attack_sessions(n_samples=50, seed=42)
    X, y = sessions_to_features(sessions)
    for label in y:
        assert label in range(len(SOPHISTICATION_CLASSES))
```

- [ ] **Step 6: Run test to verify it fails**

Run: `cd ml && poetry run pytest tests/test_threat.py::test_sessions_to_features_shape -v`
Expected: FAIL — `ImportError: cannot import name 'sessions_to_features'`

- [ ] **Step 7: Implement threat preprocessing**

Create `ml/ml/threat/preprocess.py`:

```python
import numpy as np

from ml.threat.data import AttackSession
from ml.utils.common import compute_entropy

SOPHISTICATION_CLASSES = ["script_kiddie", "intermediate", "apt"]


def sessions_to_features(sessions: list[AttackSession]) -> tuple[np.ndarray, np.ndarray]:
    """Extract feature matrix and label vector from attack sessions."""
    features = []
    labels = []

    for session in sessions:
        flow_count = len(session.flows)
        total_bytes = sum(f.bytes_sent + f.bytes_recv for f in session.flows)
        mean_duration = np.mean([f.duration_ms for f in session.flows]) if session.flows else 0.0
        port_values = [f.dst_port for f in session.flows]
        port_entropy = compute_entropy(port_values)
        protocols = [f.protocol for f in session.flows]
        tcp_ratio = protocols.count("TCP") / len(protocols) if protocols else 0.0

        features.append([
            flow_count,
            total_bytes,
            mean_duration,
            session.dwell_time_hours,
            session.tool_diversity,
            session.evasion_attempts,
            port_entropy,
            tcp_ratio,
        ])

        labels.append(SOPHISTICATION_CLASSES.index(session.sophistication))

    return np.array(features, dtype=np.float64), np.array(labels, dtype=np.int32)
```

- [ ] **Step 8: Run all threat tests to verify they pass**

Run: `cd ml && poetry run pytest tests/test_threat.py -v`
Expected: All 5 tests PASS

- [ ] **Step 9: Commit**

```bash
git add ml/ml/threat/data.py ml/ml/threat/preprocess.py ml/tests/test_threat.py
git commit -m "feat(ml): add threat classifier data schemas, generator, and preprocessing"
```

---

### Task 10: Threat Classifier — Model and Training CLI

**Files:**
- Create: `ml/ml/threat/model.py`
- Create: `ml/ml/threat/train.py`
- Create: `ml/ml/threat/__main__.py`
- Modify: `ml/tests/test_threat.py` (append tests)

- [ ] **Step 1: Write failing test for ThreatClassifier**

Append to `ml/tests/test_threat.py`:

```python
from pathlib import Path

from ml.threat.model import ThreatClassifier


def test_threat_classifier_fit_predict():
    sessions = generate_attack_sessions(n_samples=200, seed=42)
    X, y = sessions_to_features(sessions)
    clf = ThreatClassifier()
    clf.fit(X, y)
    result = clf.predict(X[:5])
    assert "predicted_class" in result
    assert "probabilities" in result
    assert len(result["predicted_class"]) == 5
    for cls_name in result["predicted_class"]:
        assert cls_name in SOPHISTICATION_CLASSES
    for probs in result["probabilities"]:
        assert abs(sum(probs.values()) - 1.0) < 1e-6


def test_threat_classifier_save_load(tmp_path: Path):
    sessions = generate_attack_sessions(n_samples=200, seed=42)
    X, y = sessions_to_features(sessions)
    clf = ThreatClassifier()
    clf.fit(X, y)

    path = tmp_path / "threat.joblib"
    clf.save(path)

    loaded = ThreatClassifier.load(path)
    result_orig = clf.predict(X[:5])
    result_loaded = loaded.predict(X[:5])
    assert result_orig["predicted_class"] == result_loaded["predicted_class"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ml && poetry run pytest tests/test_threat.py::test_threat_classifier_fit_predict -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'ml.threat.model'`

- [ ] **Step 3: Implement ThreatClassifier**

Create `ml/ml/threat/model.py`:

```python
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier

from ml.threat.preprocess import SOPHISTICATION_CLASSES


class ThreatClassifier:
    """Classifies attacker sophistication using Gradient Boosted Trees."""

    def __init__(self, random_state: int = 42) -> None:
        self.model = GradientBoostingClassifier(
            n_estimators=100,
            max_depth=5,
            random_state=random_state,
        )
        self._fitted = False

    def fit(self, X: np.ndarray, y: np.ndarray) -> None:
        self.model.fit(X, y)
        self._fitted = True

    def predict(self, X: np.ndarray) -> dict:
        pred_indices = self.model.predict(X)
        pred_probs = self.model.predict_proba(X)

        predicted_classes = [SOPHISTICATION_CLASSES[int(i)] for i in pred_indices]
        probabilities = [
            {SOPHISTICATION_CLASSES[j]: float(row[j]) for j in range(len(SOPHISTICATION_CLASSES))}
            for row in pred_probs
        ]

        return {
            "predicted_class": predicted_classes,
            "probabilities": probabilities,
        }

    def save(self, path: Path) -> None:
        joblib.dump(self.model, path)

    @classmethod
    def load(cls, path: Path) -> "ThreatClassifier":
        instance = cls()
        instance.model = joblib.load(path)
        instance._fitted = True
        return instance
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd ml && poetry run pytest tests/test_threat.py -v`
Expected: All 7 tests PASS

- [ ] **Step 5: Implement training CLI**

Create `ml/ml/threat/train.py`:

```python
"""Training script for threat sophistication classifier.

Usage: poetry run python -m ml.threat.train --samples 5000
"""

import argparse
from pathlib import Path

from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

from ml.registry.registry import ModelRegistry
from ml.threat.data import generate_attack_sessions
from ml.threat.model import ThreatClassifier
from ml.threat.preprocess import SOPHISTICATION_CLASSES, sessions_to_features
from ml.utils.common import scale_features

ARTIFACTS_DIR = Path(__file__).resolve().parent.parent / "artifacts"


def main() -> None:
    parser = argparse.ArgumentParser(description="Train threat classifier")
    parser.add_argument("--samples", type=int, default=5000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    print(f"Generating {args.samples} synthetic attack sessions (seed={args.seed})...")
    sessions = generate_attack_sessions(n_samples=args.samples, seed=args.seed)
    X, y = sessions_to_features(sessions)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=args.seed, stratify=y
    )

    X_train_scaled, X_test_scaled, scaler = scale_features(X_train, X_test)

    print("Training GradientBoostingClassifier...")
    clf = ThreatClassifier(random_state=args.seed)
    clf.fit(X_train_scaled, y_train)

    # Evaluate
    result = clf.predict(X_test_scaled)
    pred_indices = [SOPHISTICATION_CLASSES.index(c) for c in result["predicted_class"]]
    acc = accuracy_score(y_test, pred_indices)
    print(f"  Accuracy: {acc:.4f}")
    print(classification_report(y_test, pred_indices, target_names=SOPHISTICATION_CLASSES))

    # Save
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    registry = ModelRegistry(ARTIFACTS_DIR)

    model_path = ARTIFACTS_DIR / "threat_classifier.joblib"
    clf.save(model_path)
    registry.register(
        "threat_classifier",
        "threat_classifier.joblib",
        {"accuracy": round(acc, 4)},
        args.samples,
    )

    import joblib
    scaler_path = ARTIFACTS_DIR / "threat_scaler.joblib"
    joblib.dump(scaler, scaler_path)

    print(f"  Saved to {model_path}")
    print("Done.")


if __name__ == "__main__":
    main()
```

Create `ml/ml/threat/__main__.py`:

```python
from ml.threat.train import main

main()
```

- [ ] **Step 6: Commit**

```bash
git add ml/ml/threat/model.py ml/ml/threat/train.py ml/ml/threat/__main__.py ml/tests/test_threat.py
git commit -m "feat(ml): add threat classifier model and training pipeline"
```

---

### Task 11: Deployment Recommender — Data, Preprocessing, and Schemas

**Files:**
- Create: `ml/ml/recommender/data.py`
- Create: `ml/ml/recommender/preprocess.py`
- Create: `ml/tests/test_recommender.py` (first portion)

- [ ] **Step 1: Write failing tests for recommender data**

Create `ml/tests/test_recommender.py`:

```python
import numpy as np

from ml.recommender.data import (
    HoneypotEngagement,
    NetworkSegment,
    generate_training_data,
)


def test_generate_training_data_count():
    segments, engagements, effectiveness = generate_training_data(n_segments=10, seed=42)
    assert len(segments) == 10
    assert len(engagements) > 0
    assert len(effectiveness) > 0


def test_segment_schema():
    segments, _, _ = generate_training_data(n_segments=5, seed=42)
    for seg in segments:
        assert isinstance(seg, NetworkSegment)
        assert seg.honeypot_coverage >= 0
        assert seg.production_host_count > 0
        assert len(seg.services_exposed) > 0


def test_engagement_schema():
    _, engagements, _ = generate_training_data(n_segments=5, seed=42)
    for eng in engagements:
        assert isinstance(eng, HoneypotEngagement)
        assert eng.interactions_24h >= 0
        assert eng.unique_attackers_24h >= 0
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ml && poetry run pytest tests/test_recommender.py::test_generate_training_data_count -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'ml.recommender.data'`

- [ ] **Step 3: Implement recommender data schemas and generator**

Create `ml/ml/recommender/data.py`:

```python
import random

from pydantic import BaseModel


class NetworkSegment(BaseModel):
    segment_id: str
    honeypot_count: int
    production_host_count: int
    honeypot_coverage: float
    attack_volume_24h: int
    services_exposed: list[str]


class HoneypotEngagement(BaseModel):
    honeypot_id: str
    segment: str
    service_type: str
    interactions_24h: int
    unique_attackers_24h: int
    avg_session_duration_s: float
    sophistication_dist: dict[str, float]


class DeploymentRecommendation(BaseModel):
    segment_id: str
    service_type: str
    priority_score: float
    rationale: str


SERVICE_TYPES = ["ssh", "http", "smb", "rdp", "ftp", "mysql", "dns"]


def generate_training_data(
    n_segments: int = 15,
    seed: int = 42,
) -> tuple[list[NetworkSegment], list[HoneypotEngagement], list[dict]]:
    """Generate synthetic segments, engagements, and effectiveness labels.

    Returns:
        segments: list of NetworkSegment
        engagements: list of HoneypotEngagement
        effectiveness: list of dicts with {segment_id, service_type, effectiveness_score}
    """
    rng = random.Random(seed)
    segments = []
    engagements = []
    effectiveness = []

    for i in range(n_segments):
        seg_id = f"seg-{i:03d}"
        prod_hosts = rng.randint(10, 200)
        hp_count = rng.randint(0, max(1, prod_hosts // 10))
        coverage = hp_count / prod_hosts if prod_hosts > 0 else 0.0
        n_services = rng.randint(1, 4)
        services = rng.sample(SERVICE_TYPES, k=min(n_services, len(SERVICE_TYPES)))
        attack_vol = rng.randint(0, 500)

        segments.append(NetworkSegment(
            segment_id=seg_id,
            honeypot_count=hp_count,
            production_host_count=prod_hosts,
            honeypot_coverage=round(coverage, 4),
            attack_volume_24h=attack_vol,
            services_exposed=services,
        ))

        # Generate engagements for existing honeypots in this segment
        for hp_idx in range(hp_count):
            svc = rng.choice(services)
            interactions = rng.randint(0, 100)
            unique_att = rng.randint(0, interactions) if interactions > 0 else 0
            avg_dur = rng.uniform(5.0, 300.0)

            sk_pct = rng.uniform(0.3, 0.8)
            apt_pct = rng.uniform(0.0, 0.3)
            int_pct = 1.0 - sk_pct - apt_pct
            if int_pct < 0:
                int_pct = 0.0
                total = sk_pct + apt_pct
                sk_pct /= total
                apt_pct /= total

            engagements.append(HoneypotEngagement(
                honeypot_id=f"{seg_id}-hp-{hp_idx:02d}",
                segment=seg_id,
                service_type=svc,
                interactions_24h=interactions,
                unique_attackers_24h=unique_att,
                avg_session_duration_s=round(avg_dur, 2),
                sophistication_dist={
                    "script_kiddie": round(sk_pct, 2),
                    "intermediate": round(int_pct, 2),
                    "apt": round(apt_pct, 2),
                },
            ))

        # Generate effectiveness scores for each service type in this segment
        for svc in SERVICE_TYPES:
            # Effectiveness correlates with: service matching attack patterns + coverage gap
            base_score = rng.uniform(0.1, 0.9)
            if svc in services:
                base_score += 0.2
            if coverage < 0.05:
                base_score += 0.3
            base_score = min(base_score, 1.0)

            effectiveness.append({
                "segment_id": seg_id,
                "service_type": svc,
                "effectiveness_score": round(base_score, 4),
            })

    return segments, engagements, effectiveness
```

- [ ] **Step 4: Run data tests to verify they pass**

Run: `cd ml && poetry run pytest tests/test_recommender.py -v`
Expected: All 3 tests PASS

- [ ] **Step 5: Write failing test for recommender preprocessing**

Append to `ml/tests/test_recommender.py`:

```python
from ml.recommender.preprocess import build_feature_matrix


def test_build_feature_matrix_shape():
    segments, engagements, effectiveness = generate_training_data(n_segments=10, seed=42)
    X, y, meta = build_feature_matrix(segments, engagements, effectiveness)
    # One row per (segment, service_type) pair
    assert X.shape[0] == len(effectiveness)
    assert y.shape[0] == len(effectiveness)
    assert len(meta) == len(effectiveness)


def test_build_feature_matrix_meta():
    segments, engagements, effectiveness = generate_training_data(n_segments=5, seed=42)
    X, y, meta = build_feature_matrix(segments, engagements, effectiveness)
    for m in meta:
        assert "segment_id" in m
        assert "service_type" in m
```

- [ ] **Step 6: Run test to verify it fails**

Run: `cd ml && poetry run pytest tests/test_recommender.py::test_build_feature_matrix_shape -v`
Expected: FAIL — `ImportError: cannot import name 'build_feature_matrix'`

- [ ] **Step 7: Implement recommender preprocessing**

Create `ml/ml/recommender/preprocess.py`:

```python
import numpy as np

from ml.recommender.data import (
    HoneypotEngagement,
    NetworkSegment,
    SERVICE_TYPES,
)


def build_feature_matrix(
    segments: list[NetworkSegment],
    engagements: list[HoneypotEngagement],
    effectiveness: list[dict],
) -> tuple[np.ndarray, np.ndarray, list[dict]]:
    """Build feature matrix for the recommender from segments and engagements.

    Each row is a (segment, service_type) pair.

    Returns:
        X: feature matrix
        y: effectiveness scores
        meta: list of {segment_id, service_type} dicts for each row
    """
    seg_map = {s.segment_id: s for s in segments}
    eng_by_seg = {}
    for e in engagements:
        eng_by_seg.setdefault(e.segment, []).append(e)

    svc_index = {s: i for i, s in enumerate(SERVICE_TYPES)}

    features = []
    labels = []
    meta = []

    for eff in effectiveness:
        seg_id = eff["segment_id"]
        svc = eff["service_type"]
        seg = seg_map[seg_id]

        seg_engs = eng_by_seg.get(seg_id, [])
        total_interactions = sum(e.interactions_24h for e in seg_engs)
        total_unique = sum(e.unique_attackers_24h for e in seg_engs)
        avg_duration = (
            np.mean([e.avg_session_duration_s for e in seg_engs]) if seg_engs else 0.0
        )
        svc_match = 1.0 if svc in seg.services_exposed else 0.0

        features.append([
            seg.honeypot_count,
            seg.production_host_count,
            seg.honeypot_coverage,
            seg.attack_volume_24h,
            len(seg.services_exposed),
            total_interactions,
            total_unique,
            avg_duration,
            svc_index.get(svc, 0),
            svc_match,
        ])
        labels.append(eff["effectiveness_score"])
        meta.append({"segment_id": seg_id, "service_type": svc})

    return np.array(features, dtype=np.float64), np.array(labels, dtype=np.float64), meta
```

- [ ] **Step 8: Run all recommender tests to verify they pass**

Run: `cd ml && poetry run pytest tests/test_recommender.py -v`
Expected: All 5 tests PASS

- [ ] **Step 9: Commit**

```bash
git add ml/ml/recommender/data.py ml/ml/recommender/preprocess.py ml/tests/test_recommender.py
git commit -m "feat(ml): add recommender data schemas, generator, and preprocessing"
```

---

### Task 12: Deployment Recommender — Model and Training CLI

**Files:**
- Create: `ml/ml/recommender/model.py`
- Create: `ml/ml/recommender/train.py`
- Create: `ml/ml/recommender/__main__.py`
- Modify: `ml/tests/test_recommender.py` (append tests)

- [ ] **Step 1: Write failing test for DeploymentRecommender**

Append to `ml/tests/test_recommender.py`:

```python
from pathlib import Path

from ml.recommender.data import DeploymentRecommendation
from ml.recommender.model import DeploymentRecommender
from ml.recommender.preprocess import build_feature_matrix


def test_recommender_fit_recommend():
    segments, engagements, effectiveness = generate_training_data(n_segments=10, seed=42)
    X, y, meta = build_feature_matrix(segments, engagements, effectiveness)

    recommender = DeploymentRecommender()
    recommender.fit(X, y)

    recommendations = recommender.recommend(segments, engagements)
    assert len(recommendations) > 0
    for rec in recommendations:
        assert isinstance(rec, DeploymentRecommendation)
        assert rec.priority_score >= 0
        assert len(rec.rationale) > 0


def test_recommender_ranks_underprotected_first():
    segments, engagements, effectiveness = generate_training_data(n_segments=10, seed=42)
    X, y, meta = build_feature_matrix(segments, engagements, effectiveness)

    recommender = DeploymentRecommender()
    recommender.fit(X, y)

    recommendations = recommender.recommend(segments, engagements)
    # Should be sorted by priority_score descending
    scores = [r.priority_score for r in recommendations]
    assert scores == sorted(scores, reverse=True)


def test_recommender_save_load(tmp_path: Path):
    segments, engagements, effectiveness = generate_training_data(n_segments=10, seed=42)
    X, y, meta = build_feature_matrix(segments, engagements, effectiveness)

    recommender = DeploymentRecommender()
    recommender.fit(X, y)

    path = tmp_path / "recommender.joblib"
    recommender.save(path)

    loaded = DeploymentRecommender.load(path)
    recs_orig = recommender.recommend(segments, engagements)
    recs_loaded = loaded.recommend(segments, engagements)
    assert len(recs_orig) == len(recs_loaded)
    assert recs_orig[0].segment_id == recs_loaded[0].segment_id
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ml && poetry run pytest tests/test_recommender.py::test_recommender_fit_recommend -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'ml.recommender.model'`

- [ ] **Step 3: Implement DeploymentRecommender**

Create `ml/ml/recommender/model.py`:

```python
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingRegressor

from ml.recommender.data import (
    SERVICE_TYPES,
    DeploymentRecommendation,
    HoneypotEngagement,
    NetworkSegment,
)
from ml.recommender.preprocess import build_feature_matrix


class DeploymentRecommender:
    """Recommends honeypot deployments using a GradientBoostingRegressor."""

    def __init__(self, random_state: int = 42) -> None:
        self.model = GradientBoostingRegressor(
            n_estimators=100,
            max_depth=4,
            random_state=random_state,
        )
        self._fitted = False

    def fit(self, X: np.ndarray, y: np.ndarray) -> None:
        self.model.fit(X, y)
        self._fitted = True

    def recommend(
        self,
        segments: list[NetworkSegment],
        engagements: list[HoneypotEngagement],
    ) -> list[DeploymentRecommendation]:
        """Score all (segment, service_type) pairs and return ranked recommendations."""
        # Build feature matrix for all possible (segment, service) combos
        candidate_effectiveness = [
            {"segment_id": seg.segment_id, "service_type": svc, "effectiveness_score": 0.0}
            for seg in segments
            for svc in SERVICE_TYPES
        ]
        X, _, meta = build_feature_matrix(segments, engagements, candidate_effectiveness)

        scores = self.model.predict(X)

        recommendations = []
        for i, score in enumerate(scores):
            seg_id = meta[i]["segment_id"]
            svc = meta[i]["service_type"]
            seg = next(s for s in segments if s.segment_id == seg_id)

            rationale_parts = []
            if seg.honeypot_coverage < 0.05:
                rationale_parts.append(f"very low coverage ({seg.honeypot_coverage:.1%})")
            if seg.attack_volume_24h > 100:
                rationale_parts.append(f"high attack volume ({seg.attack_volume_24h}/24h)")
            if svc in seg.services_exposed:
                rationale_parts.append(f"{svc} matches exposed services")
            rationale = "; ".join(rationale_parts) if rationale_parts else "general coverage improvement"

            recommendations.append(DeploymentRecommendation(
                segment_id=seg_id,
                service_type=svc,
                priority_score=round(float(score), 4),
                rationale=rationale,
            ))

        recommendations.sort(key=lambda r: r.priority_score, reverse=True)
        return recommendations

    def save(self, path: Path) -> None:
        joblib.dump(self.model, path)

    @classmethod
    def load(cls, path: Path) -> "DeploymentRecommender":
        instance = cls()
        instance.model = joblib.load(path)
        instance._fitted = True
        return instance
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd ml && poetry run pytest tests/test_recommender.py -v`
Expected: All 8 tests PASS

- [ ] **Step 5: Implement training CLI**

Create `ml/ml/recommender/train.py`:

```python
"""Training script for deployment recommender.

Usage: poetry run python -m ml.recommender.train --segments 15
"""

import argparse
from pathlib import Path

import joblib
from sklearn.metrics import mean_squared_error, r2_score
from sklearn.model_selection import train_test_split

from ml.recommender.data import generate_training_data
from ml.recommender.model import DeploymentRecommender
from ml.recommender.preprocess import build_feature_matrix
from ml.registry.registry import ModelRegistry
from ml.utils.common import scale_features

ARTIFACTS_DIR = Path(__file__).resolve().parent.parent / "artifacts"


def main() -> None:
    parser = argparse.ArgumentParser(description="Train deployment recommender")
    parser.add_argument("--segments", type=int, default=15)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    print(f"Generating training data for {args.segments} segments (seed={args.seed})...")
    segments, engagements, effectiveness = generate_training_data(
        n_segments=args.segments, seed=args.seed
    )
    X, y, meta = build_feature_matrix(segments, engagements, effectiveness)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=args.seed
    )

    X_train_scaled, X_test_scaled, scaler = scale_features(X_train, X_test)

    print("Training GradientBoostingRegressor...")
    recommender = DeploymentRecommender(random_state=args.seed)
    recommender.fit(X_train_scaled, y_train)

    # Evaluate
    y_pred = recommender.model.predict(X_test_scaled)
    mse = mean_squared_error(y_test, y_pred)
    r2 = r2_score(y_test, y_pred)
    print(f"  MSE: {mse:.4f}, R2: {r2:.4f}")

    # Save
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    registry = ModelRegistry(ARTIFACTS_DIR)

    model_path = ARTIFACTS_DIR / "deployment_recommender.joblib"
    recommender.save(model_path)
    registry.register(
        "deployment_recommender",
        "deployment_recommender.joblib",
        {"mse": round(mse, 4), "r2": round(r2, 4)},
        len(effectiveness),
    )

    scaler_path = ARTIFACTS_DIR / "recommender_scaler.joblib"
    joblib.dump(scaler, scaler_path)

    print(f"  Saved to {model_path}")
    print("Done.")


if __name__ == "__main__":
    main()
```

Create `ml/ml/recommender/__main__.py`:

```python
from ml.recommender.train import main

main()
```

- [ ] **Step 6: Commit**

```bash
git add ml/ml/recommender/model.py ml/ml/recommender/train.py ml/ml/recommender/__main__.py ml/tests/test_recommender.py
git commit -m "feat(ml): add deployment recommender model and training pipeline"
```

---

### Task 13: FastAPI Inference Service

**Files:**
- Create: `ml/ml/service/dependencies.py`
- Create: `ml/ml/service/routes.py`
- Create: `ml/ml/service/app.py`
- Create: `ml/tests/test_service.py`

- [ ] **Step 1: Write failing tests for inference service**

Create `ml/tests/test_service.py`:

```python
import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pytest
from httpx import ASGITransport, AsyncClient

from ml.anomaly.data import generate_flows
from ml.anomaly.model import AutoencoderDetector, EnsembleDetector, IsolationForestDetector
from ml.anomaly.preprocess import flows_to_features
from ml.recommender.data import generate_training_data
from ml.recommender.model import DeploymentRecommender
from ml.recommender.preprocess import build_feature_matrix
from ml.registry.registry import ModelRegistry
from ml.threat.data import generate_attack_sessions
from ml.threat.model import ThreatClassifier
from ml.threat.preprocess import sessions_to_features


@pytest.fixture
def trained_artifacts(tmp_path: Path):
    """Train small models and save to a temp artifacts directory."""
    registry = ModelRegistry(tmp_path)

    # Anomaly models
    flows = generate_flows(n_samples=200, anomaly_ratio=0.05, seed=42)
    X_anom, y_anom = flows_to_features(flows)

    iso = IsolationForestDetector()
    iso.fit(X_anom)
    iso.save(tmp_path / "anomaly_isolation_forest.joblib")
    registry.register("anomaly_isolation_forest", "anomaly_isolation_forest.joblib", {}, 200)

    ae = AutoencoderDetector(input_dim=X_anom.shape[1])
    ae.fit(X_anom[y_anom == 0], epochs=5)
    ae.save(tmp_path / "anomaly_autoencoder")
    registry.register("anomaly_autoencoder", "anomaly_autoencoder/", {}, 200)

    # Threat model
    sessions = generate_attack_sessions(n_samples=200, seed=42)
    X_threat, y_threat = sessions_to_features(sessions)
    clf = ThreatClassifier()
    clf.fit(X_threat, y_threat)
    clf.save(tmp_path / "threat_classifier.joblib")
    registry.register("threat_classifier", "threat_classifier.joblib", {}, 200)

    # Recommender
    segments, engagements, effectiveness = generate_training_data(n_segments=10, seed=42)
    X_rec, y_rec, _ = build_feature_matrix(segments, engagements, effectiveness)
    rec = DeploymentRecommender()
    rec.fit(X_rec, y_rec)
    rec.save(tmp_path / "deployment_recommender.joblib")
    registry.register("deployment_recommender", "deployment_recommender.joblib", {}, 100)

    return tmp_path


@pytest.fixture
def app(trained_artifacts):
    with patch("ml.service.dependencies.ARTIFACTS_DIR", trained_artifacts):
        from ml.service.app import create_app
        return create_app()


@pytest.mark.anyio
async def test_health(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


@pytest.mark.anyio
async def test_models_endpoint(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/models")
    assert response.status_code == 200
    data = response.json()
    assert "anomaly_isolation_forest" in data
    assert "threat_classifier" in data


@pytest.mark.anyio
async def test_predict_anomaly(app):
    flow = {
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 12345,
        "dst_port": 80,
        "protocol": "TCP",
        "bytes_sent": 1000,
        "bytes_recv": 2000,
        "packets_sent": 10,
        "packets_recv": 15,
        "duration_ms": 150.0,
        "flags": ["SYN", "ACK"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/predict/anomaly", json=flow)
    assert response.status_code == 200
    data = response.json()
    assert "anomaly_score" in data
    assert "is_anomaly" in data
    assert isinstance(data["anomaly_score"], float)
    assert isinstance(data["is_anomaly"], bool)


@pytest.mark.anyio
async def test_predict_threat(app):
    flow = {
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 12345,
        "dst_port": 22,
        "protocol": "TCP",
        "bytes_sent": 500,
        "bytes_recv": 300,
        "packets_sent": 5,
        "packets_recv": 5,
        "duration_ms": 100.0,
        "flags": ["SYN"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "is_anomaly": True,
    }
    session = {
        "flows": [flow],
        "sophistication": "script_kiddie",
        "attack_type": "brute_force",
        "tool_diversity": 1,
        "dwell_time_hours": 0.5,
        "evasion_attempts": 0,
    }
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/predict/threat", json=session)
    assert response.status_code == 200
    data = response.json()
    assert "predicted_class" in data
    assert "probabilities" in data
    assert data["predicted_class"] in ["script_kiddie", "intermediate", "apt"]


@pytest.mark.anyio
async def test_predict_recommend(app):
    segments = [
        {
            "segment_id": "seg-001",
            "honeypot_count": 0,
            "production_host_count": 100,
            "honeypot_coverage": 0.0,
            "attack_volume_24h": 200,
            "services_exposed": ["ssh", "http"],
        }
    ]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/predict/recommend", json=segments)
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) > 0
    assert "segment_id" in data[0]
    assert "service_type" in data[0]
    assert "priority_score" in data[0]


@pytest.mark.anyio
async def test_predict_anomaly_invalid_input(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/predict/anomaly", json={"bad": "data"})
    assert response.status_code == 422
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ml && poetry run pytest tests/test_service.py::test_health -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'ml.service.dependencies'`

- [ ] **Step 3: Implement dependencies.py**

Create `ml/ml/service/dependencies.py`:

```python
from pathlib import Path

import numpy as np

from ml.anomaly.model import AutoencoderDetector, EnsembleDetector, IsolationForestDetector
from ml.recommender.model import DeploymentRecommender
from ml.registry.registry import ModelRegistry
from ml.threat.model import ThreatClassifier

ARTIFACTS_DIR = Path(__file__).resolve().parent.parent / "artifacts"


class ModelStore:
    """Holds loaded model instances for the inference service."""

    def __init__(self) -> None:
        self.ensemble: EnsembleDetector | None = None
        self.threat_classifier: ThreatClassifier | None = None
        self.recommender: DeploymentRecommender | None = None
        self.registry_data: dict = {}

    def load_all(self, artifacts_dir: Path | None = None) -> None:
        artifacts = artifacts_dir or ARTIFACTS_DIR
        registry = ModelRegistry(artifacts)
        self.registry_data = registry.get_all()

        # Load anomaly models
        iso_entry = registry.get("anomaly_isolation_forest")
        ae_entry = registry.get("anomaly_autoencoder")
        if iso_entry and ae_entry:
            iso = IsolationForestDetector.load(artifacts / iso_entry["path"])
            ae_path = artifacts / ae_entry["path"]
            ae = AutoencoderDetector.load(ae_path)
            self.ensemble = EnsembleDetector(iso, ae)

        # Load threat classifier
        threat_entry = registry.get("threat_classifier")
        if threat_entry:
            self.threat_classifier = ThreatClassifier.load(artifacts / threat_entry["path"])

        # Load recommender
        rec_entry = registry.get("deployment_recommender")
        if rec_entry:
            self.recommender = DeploymentRecommender.load(artifacts / rec_entry["path"])


model_store = ModelStore()
```

- [ ] **Step 4: Implement routes.py**

Create `ml/ml/service/routes.py`:

```python
import numpy as np
from fastapi import APIRouter, HTTPException

from ml.anomaly.data import NetworkFlow
from ml.anomaly.preprocess import flows_to_features
from ml.recommender.data import DeploymentRecommendation, NetworkSegment
from ml.service.dependencies import model_store
from ml.threat.data import AttackSession
from ml.threat.preprocess import sessions_to_features

router = APIRouter()


@router.get("/health")
async def health():
    return {"status": "ok"}


@router.get("/models")
async def models():
    return model_store.registry_data


@router.post("/predict/anomaly")
async def predict_anomaly(flow: NetworkFlow):
    if model_store.ensemble is None:
        raise HTTPException(status_code=503, detail="Anomaly models not loaded")

    X, _ = flows_to_features([flow])
    result = model_store.ensemble.predict(X)

    return {
        "anomaly_score": float(result["anomaly_score"][0]),
        "is_anomaly": bool(result["is_anomaly"][0]),
        "detector_scores": {
            k: float(v[0]) for k, v in result["detector_scores"].items()
        },
    }


@router.post("/predict/threat")
async def predict_threat(session: AttackSession):
    if model_store.threat_classifier is None:
        raise HTTPException(status_code=503, detail="Threat model not loaded")

    X, _ = sessions_to_features([session])
    result = model_store.threat_classifier.predict(X)

    return {
        "predicted_class": result["predicted_class"][0],
        "probabilities": result["probabilities"][0],
    }


@router.post("/predict/recommend")
async def predict_recommend(segments: list[NetworkSegment]):
    if model_store.recommender is None:
        raise HTTPException(status_code=503, detail="Recommender not loaded")

    recommendations = model_store.recommender.recommend(segments, [])
    return [rec.model_dump() for rec in recommendations]
```

- [ ] **Step 5: Implement app.py**

Create `ml/ml/service/app.py`:

```python
from contextlib import asynccontextmanager

from fastapi import FastAPI

from ml.service.dependencies import ARTIFACTS_DIR, model_store
from ml.service.routes import router


@asynccontextmanager
async def lifespan(app: FastAPI):
    model_store.load_all()
    yield


def create_app() -> FastAPI:
    application = FastAPI(
        title="Cyber Deception ML Service",
        version="0.1.0",
        lifespan=lifespan,
    )
    application.include_router(router)
    return application


app = create_app()
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `cd ml && poetry run pytest tests/test_service.py -v`
Expected: All 7 tests PASS

Note: you may need to add `anyio` and `pytest-anyio` (or `pytest-asyncio`) to dev dependencies for async test support. If using pytest-anyio, add to pyproject.toml dev deps: `anyio = {extras = ["trio"], version = "^4.0"}` and `pytest-anyio = "^0.0.0"`. Alternatively, use `pytest-asyncio` and change `@pytest.mark.anyio` to `@pytest.mark.asyncio`.

If async test fixtures cause issues, an alternative synchronous approach:

```python
from starlette.testclient import TestClient

def test_health(app):
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
```

Use whichever approach works with the installed dependencies.

- [ ] **Step 7: Commit**

```bash
git add ml/ml/service/dependencies.py ml/ml/service/routes.py ml/ml/service/app.py ml/tests/test_service.py
git commit -m "feat(ml): add FastAPI inference service with prediction endpoints"
```

---

### Task 14: Update CLAUDE.md and Final Integration

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Update CLAUDE.md with ML engine documentation**

Add the following section to `CLAUDE.md` under the existing `/ml` section, replacing the current `/ml` content:

```markdown
### `/ml` — ML Analytics Engine
- **Stack**: Python 3.12, scikit-learn, PyTorch, FastAPI, pydantic, numpy
- **Package manager**: Poetry
- **Structure** (domain-grouped):
  - `ml/anomaly/` — anomaly detection (IsolationForest + Autoencoder ensemble)
  - `ml/threat/` — threat sophistication classifier (GBT, 3-class)
  - `ml/recommender/` — honeypot deployment recommender (GBR)
  - `ml/service/` — FastAPI inference service (port 8001)
  - `ml/registry/` — model registry (registry.json in artifacts/)
  - `ml/utils/` — shared preprocessing helpers
  - `ml/artifacts/` — trained model files (.gitignored)
- **Usage**: imported by the backend as a Poetry path dependency
- **Train models**:
  - `cd ml && poetry run python -m ml.anomaly.train --samples 10000`
  - `cd ml && poetry run python -m ml.threat.train --samples 5000`
  - `cd ml && poetry run python -m ml.recommender.train --segments 15`
- **Run inference service**: `cd ml && poetry run uvicorn ml.service.app:app --port 8001`
- **Test**: `cd ml && poetry run pytest`
- **Inference endpoints**:
  - `POST /predict/anomaly` — anomaly score for a network flow
  - `POST /predict/threat` — classify attacker sophistication
  - `POST /predict/recommend` — suggest honeypot deployments
  - `GET /health` — service health check
  - `GET /models` — list loaded model versions
```

- [ ] **Step 2: Run full test suite**

Run: `cd ml && poetry run pytest -v`
Expected: All tests PASS

- [ ] **Step 3: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with ML analytics engine documentation"
```
