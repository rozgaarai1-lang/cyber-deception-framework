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
