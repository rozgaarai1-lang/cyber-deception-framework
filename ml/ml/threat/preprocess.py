import numpy as np

from ml.threat.data import AttackSession
from ml.utils.common import compute_entropy

SOPHISTICATION_CLASSES = ["script_kiddie", "intermediate", "apt"]


def sessions_to_features(sessions: list[AttackSession]) -> tuple[np.ndarray, np.ndarray]:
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
