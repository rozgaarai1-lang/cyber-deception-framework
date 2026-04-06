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
