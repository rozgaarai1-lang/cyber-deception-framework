from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingRegressor

from ml.recommender.data import (
    SERVICE_TYPES,
    DeploymentRecommendation,
    HoneypotEngagement,
    NetworkSegment,
)
from ml.recommender.preprocess import build_feature_matrix


class DeploymentRecommender:
    def __init__(self, random_state: int = 42) -> None:
        self.model = GradientBoostingRegressor(
            n_estimators=100,
            max_depth=4,
            random_state=random_state,
        )
        self._fitted = False

    def fit(self, X: np.ndarray, y: np.ndarray) -> None:
        self.model.fit(X, y)
        self._fitted = True

    def recommend(
        self,
        segments: list[NetworkSegment],
        engagements: list[HoneypotEngagement],
    ) -> list[DeploymentRecommendation]:
        candidate_effectiveness = [
            {"segment_id": seg.segment_id, "service_type": svc, "effectiveness_score": 0.0}
            for seg in segments
            for svc in SERVICE_TYPES
        ]
        X, _, meta = build_feature_matrix(segments, engagements, candidate_effectiveness)

        scores = self.model.predict(X)

        recommendations = []
        for i, score in enumerate(scores):
            seg_id = meta[i]["segment_id"]
            svc = meta[i]["service_type"]
            seg = next(s for s in segments if s.segment_id == seg_id)

            rationale_parts = []
            if seg.honeypot_coverage < 0.05:
                rationale_parts.append(f"very low coverage ({seg.honeypot_coverage:.1%})")
            if seg.attack_volume_24h > 100:
                rationale_parts.append(f"high attack volume ({seg.attack_volume_24h}/24h)")
            if svc in seg.services_exposed:
                rationale_parts.append(f"{svc} matches exposed services")
            rationale = "; ".join(rationale_parts) if rationale_parts else "general coverage improvement"

            recommendations.append(DeploymentRecommendation(
                segment_id=seg_id,
                service_type=svc,
                priority_score=round(float(score), 4),
                rationale=rationale,
            ))

        recommendations.sort(key=lambda r: r.priority_score, reverse=True)
        return recommendations

    def save(self, path: Path) -> None:
        joblib.dump(self.model, path)

    @classmethod
    def load(cls, path: Path) -> "DeploymentRecommender":
        instance = cls()
        instance.model = joblib.load(path)
        instance._fitted = True
        return instance
