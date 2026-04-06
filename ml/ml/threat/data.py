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
