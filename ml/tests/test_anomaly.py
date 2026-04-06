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
    assert 20 <= anomaly_count <= 80


def test_network_flow_schema_fields():
    flows = generate_flows(n_samples=1, anomaly_ratio=0.0, seed=42)
    flow = flows[0]
    assert isinstance(flow.src_ip, str)
    assert isinstance(flow.dst_port, int)
    assert isinstance(flow.bytes_sent, int)
    assert isinstance(flow.duration_ms, float)
    assert isinstance(flow.flags, list)
    assert flow.protocol in ("TCP", "UDP", "ICMP")


from ml.anomaly.preprocess import flows_to_features


def test_flows_to_features_shape():
    flows = generate_flows(n_samples=100, anomaly_ratio=0.05, seed=42)
    X, y = flows_to_features(flows)
    assert X.shape[0] == 100
    assert X.shape[1] == 6
    assert y.shape[0] == 100


def test_flows_to_features_labels():
    flows = generate_flows(n_samples=100, anomaly_ratio=0.1, seed=42)
    X, y = flows_to_features(flows)
    assert set(np.unique(y)).issubset({0, 1})


from pathlib import Path

from ml.anomaly.model import IsolationForestDetector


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
