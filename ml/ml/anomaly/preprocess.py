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
