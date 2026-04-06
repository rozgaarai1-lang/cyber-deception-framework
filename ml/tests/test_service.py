from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from starlette.testclient import TestClient

from ml.anomaly.data import generate_flows
from ml.anomaly.model import AutoencoderDetector, IsolationForestDetector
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
def client(trained_artifacts):
    with patch("ml.service.dependencies.ARTIFACTS_DIR", trained_artifacts):
        # Re-import to get fresh app with patched path
        from ml.service.dependencies import model_store
        model_store.load_all(trained_artifacts)
        from ml.service.app import create_app
        app = create_app()
        with TestClient(app) as c:
            yield c


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_models_endpoint(client):
    response = client.get("/models")
    assert response.status_code == 200
    data = response.json()
    assert "anomaly_isolation_forest" in data
    assert "threat_classifier" in data


def test_predict_anomaly(client):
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
        "is_anomaly": False,
    }
    response = client.post("/predict/anomaly", json=flow)
    assert response.status_code == 200
    data = response.json()
    assert "anomaly_score" in data
    assert "is_anomaly" in data
    assert isinstance(data["anomaly_score"], float)
    assert isinstance(data["is_anomaly"], bool)


def test_predict_threat(client):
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
    response = client.post("/predict/threat", json=session)
    assert response.status_code == 200
    data = response.json()
    assert "predicted_class" in data
    assert "probabilities" in data
    assert data["predicted_class"] in ["script_kiddie", "intermediate", "apt"]


def test_predict_recommend(client):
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
    response = client.post("/predict/recommend", json=segments)
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) > 0
    assert "segment_id" in data[0]
    assert "service_type" in data[0]
    assert "priority_score" in data[0]


def test_predict_anomaly_invalid_input(client):
    response = client.post("/predict/anomaly", json={"bad": "data"})
    assert response.status_code == 422
