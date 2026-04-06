# ML Analytics Engine — Design Spec

## Overview

Three ML models for the Cyber Deception Framework: anomaly detection on network telemetry, threat sophistication classification, and adaptive honeypot deployment recommendation. Organized as domain-grouped subpackages within `/ml`, with a standalone FastAPI inference service on port 8001.

## Directory Structure

```
ml/
├── pyproject.toml              # Add torch, fastapi, uvicorn deps
├── ml/
│   ├── __init__.py
│   ├── anomaly/                # Model 1: Anomaly Detection
│   │   ├── __init__.py
│   │   ├── model.py            # IsolationForestDetector + AutoencoderDetector + EnsembleDetector
│   │   ├── train.py            # CLI: python -m ml.anomaly.train
│   │   ├── data.py             # Synthetic flow generator + pydantic schemas
│   │   └── preprocess.py       # Feature scaling, encoding
│   ├── threat/                 # Model 2: Threat Classifier
│   │   ├── __init__.py
│   │   ├── model.py            # GBT sophistication classifier
│   │   ├── train.py            # CLI: python -m ml.threat.train
│   │   ├── data.py             # Synthetic labeled attack data
│   │   └── preprocess.py       # Feature engineering for attack patterns
│   ├── recommender/            # Model 3: Deployment Recommender
│   │   ├── __init__.py
│   │   ├── model.py            # Honeypot deployment recommender
│   │   ├── train.py            # CLI: python -m ml.recommender.train
│   │   ├── data.py             # Synthetic engagement + network topology
│   │   └── preprocess.py       # Segment/engagement feature extraction
│   ├── service/                # FastAPI inference service
│   │   ├── __init__.py
│   │   ├── app.py              # FastAPI app, port 8001
│   │   ├── routes.py           # /predict/anomaly, /predict/threat, /predict/recommend
│   │   └── dependencies.py     # Model loading, registry access
│   ├── registry/               # Model registry
│   │   ├── __init__.py
│   │   └── registry.py         # Load/save registry.json, model versioning
│   ├── utils/                  # Shared utilities
│   │   ├── __init__.py
│   │   └── common.py           # Shared preprocessing, metrics helpers
│   └── artifacts/              # .gitignored — saved models + registry.json
│       └── .gitkeep
└── tests/
    ├── test_anomaly.py
    ├── test_threat.py
    ├── test_recommender.py
    └── test_service.py
```

## Data Schemas

### NetworkFlow (base telemetry unit)

```python
class NetworkFlow(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str          # TCP, UDP, ICMP
    bytes_sent: int
    bytes_recv: int
    packets_sent: int
    packets_recv: int
    duration_ms: float
    flags: list[str]       # SYN, ACK, FIN, RST, etc.
    timestamp: datetime
```

### AttackSession (threat classifier input)

```python
class AttackSession(BaseModel):
    flows: list[NetworkFlow]
    sophistication: str     # "script_kiddie", "intermediate", "apt"
    attack_type: str        # "port_scan", "brute_force", "lateral_movement", "exfiltration", "c2"
    tool_diversity: int     # number of distinct tools/techniques observed
    dwell_time_hours: float
    evasion_attempts: int   # e.g., protocol switching, timing jitter
```

### HoneypotEngagement & NetworkSegment (recommender input)

```python
class HoneypotEngagement(BaseModel):
    honeypot_id: str
    segment: str            # network segment identifier
    service_type: str       # "ssh", "http", "smb", "rdap", etc.
    interactions_24h: int
    unique_attackers_24h: int
    avg_session_duration_s: float
    sophistication_dist: dict[str, float]  # {"script_kiddie": 0.7, "apt": 0.3}

class NetworkSegment(BaseModel):
    segment_id: str
    honeypot_count: int
    production_host_count: int
    honeypot_coverage: float  # ratio
    attack_volume_24h: int
    services_exposed: list[str]
```

### DeploymentRecommendation (recommender output)

```python
class DeploymentRecommendation(BaseModel):
    segment_id: str
    service_type: str
    priority_score: float
    rationale: str
```

## Synthetic Data Generation

Each domain's `data.py` generates realistic distributions:

- **Anomaly**: normal traffic is 95% of flows with tight distributions on bytes/packets/duration. Anomalies (5%) have unusual byte ratios, unexpected ports, extreme durations, or odd flag combinations.
- **Threat**: feature combinations determine labels. APTs: long dwell time (days), high evasion attempts, diverse tools, lateral movement patterns. Script kiddies: short sessions, single tool, port scans and brute force. Intermediate: mixed signals.
- **Recommender**: random network topologies with 5-20 segments, varying honeypot coverage. Engagement effectiveness correlates with matching service types to attack patterns in each segment.

All generators accept a `--samples` CLI arg and optional `--seed` for reproducibility.

## Model Details

### Model 1: Anomaly Detection

Two detectors with an ensemble:

- **IsolationForestDetector**: scikit-learn `IsolationForest` on numeric flow features (bytes_sent, bytes_recv, packets_sent, packets_recv, duration_ms, dst_port). Returns contamination-based anomaly score.
- **AutoencoderDetector**: PyTorch autoencoder trained on normal traffic to minimize reconstruction error. Architecture: input_dim → 64 → 32 → 16 → 32 → 64 → input_dim. ReLU activations, MSE loss, Adam optimizer. High reconstruction error = anomaly.
- **EnsembleDetector**: combines both scores with configurable weights (default 0.5/0.5). Returns `anomaly_score: float` (0-1) and `is_anomaly: bool` (threshold configurable, default 0.7).

Sklearn model saved with joblib. Autoencoder saved as PyTorch `state_dict` + architecture config JSON.

### Model 2: Threat Classifier

- scikit-learn `GradientBoostingClassifier` on engineered features from `AttackSession`: flow count, total bytes, mean duration, dwell time, tool diversity, evasion attempts, port entropy, protocol distribution.
- Three-class output: `script_kiddie`, `intermediate`, `apt`.
- Returns `predicted_class: str` and `class_probabilities: dict[str, float]`.
- Saved with joblib.

### Model 3: Deployment Recommender

- Takes current `NetworkSegment` states and `HoneypotEngagement` history.
- Scores each segment by a coverage gap metric: high attack volume + low honeypot coverage = high priority.
- Uses scikit-learn `GradientBoostingRegressor` trained on engagement effectiveness data (which segment/service_type combos yield the most attacker interaction).
- Returns ranked `list[DeploymentRecommendation]` with segment, suggested service type, priority score, and human-readable rationale.
- Saved with joblib.

## Training Pipeline

CLI scripts per model, each following the same pattern:

1. Generate synthetic data (or load from file if `--data-path` provided)
2. Preprocess features
3. Train model
4. Evaluate (print metrics to stdout)
5. Save artifact to `ml/artifacts/`
6. Update `ml/artifacts/registry.json`

```bash
poetry run python -m ml.anomaly.train --samples 10000
poetry run python -m ml.threat.train --samples 5000
poetry run python -m ml.recommender.train --samples 3000
```

### Model Registry

`ml/artifacts/registry.json` tracks all trained models:

```json
{
  "anomaly_isolation_forest": {
    "version": 1,
    "path": "anomaly_isolation_forest_v1.joblib",
    "trained_at": "2026-04-06T12:00:00Z",
    "metrics": {"auc_roc": 0.94, "f1": 0.87},
    "samples": 10000
  },
  "anomaly_autoencoder": {
    "version": 1,
    "path": "anomaly_autoencoder_v1/",
    "trained_at": "2026-04-06T12:00:00Z",
    "metrics": {"reconstruction_mse": 0.012},
    "samples": 10000
  }
}
```

Autoencoder artifacts stored as a directory: `state_dict.pt` + `config.json` (architecture params).

## Inference Service

FastAPI app on port 8001 (`ml/service/app.py`).

### Endpoints

| Endpoint | Method | Input | Output |
|---|---|---|---|
| `/predict/anomaly` | POST | `NetworkFlow` | `{anomaly_score, is_anomaly, detector_scores}` |
| `/predict/threat` | POST | `AttackSession` | `{predicted_class, probabilities}` |
| `/predict/recommend` | POST | `list[NetworkSegment]` | `list[DeploymentRecommendation]` |
| `/health` | GET | — | `{status: "ok"}` |
| `/models` | GET | — | registry contents (loaded model versions) |

### Model Loading

Models loaded once at startup via FastAPI lifespan handler. `dependencies.py` reads `registry.json`, loads the latest version of each model, and provides them as FastAPI dependencies via `Depends()`.

### Running

```bash
cd ml && poetry run uvicorn ml.service.app:app --port 8001
```

## Dependencies (pyproject.toml additions)

```toml
torch = "^2.2"
fastapi = "^0.115"
uvicorn = {extras = ["standard"], version = "^0.34"}
httpx = "^0.28"        # dev dep for testing service
```

## Testing

- **test_anomaly.py** — synthetic data produces valid schemas, both detectors return scores in 0-1, ensemble combines correctly, save/load round-trip works
- **test_threat.py** — feature engineering produces expected columns, classifier returns valid class and probabilities summing to 1.0, save/load round-trip
- **test_recommender.py** — scoring ranks high-attack/low-coverage segments first, output matches DeploymentRecommendation schema, save/load round-trip
- **test_service.py** — each endpoint returns correct response shape via httpx TestClient, /health and /models work, malformed input returns 422

All tests use small synthetic datasets (100-500 samples) for speed. No mocking — tests train real small models to catch integration issues.
