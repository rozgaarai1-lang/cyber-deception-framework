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

        for svc in SERVICE_TYPES:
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
