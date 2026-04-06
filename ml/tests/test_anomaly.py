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
