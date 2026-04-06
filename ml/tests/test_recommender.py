import numpy as np

from ml.recommender.data import (
    HoneypotEngagement,
    NetworkSegment,
    generate_training_data,
)


def test_generate_training_data_count():
    segments, engagements, effectiveness = generate_training_data(n_segments=10, seed=42)
    assert len(segments) == 10
    assert len(engagements) > 0
    assert len(effectiveness) > 0


def test_segment_schema():
    segments, _, _ = generate_training_data(n_segments=5, seed=42)
    for seg in segments:
        assert isinstance(seg, NetworkSegment)
        assert seg.honeypot_coverage >= 0
        assert seg.production_host_count > 0
        assert len(seg.services_exposed) > 0


def test_engagement_schema():
    _, engagements, _ = generate_training_data(n_segments=5, seed=42)
    for eng in engagements:
        assert isinstance(eng, HoneypotEngagement)
        assert eng.interactions_24h >= 0
        assert eng.unique_attackers_24h >= 0


from ml.recommender.preprocess import build_feature_matrix


def test_build_feature_matrix_shape():
    segments, engagements, effectiveness = generate_training_data(n_segments=10, seed=42)
    X, y, meta = build_feature_matrix(segments, engagements, effectiveness)
    assert X.shape[0] == len(effectiveness)
    assert y.shape[0] == len(effectiveness)
    assert len(meta) == len(effectiveness)


def test_build_feature_matrix_meta():
    segments, engagements, effectiveness = generate_training_data(n_segments=5, seed=42)
    X, y, meta = build_feature_matrix(segments, engagements, effectiveness)
    for m in meta:
        assert "segment_id" in m
        assert "service_type" in m


from pathlib import Path

from ml.recommender.data import DeploymentRecommendation
from ml.recommender.model import DeploymentRecommender


def test_recommender_fit_recommend():
    segments, engagements, effectiveness = generate_training_data(n_segments=10, seed=42)
    X, y, meta = build_feature_matrix(segments, engagements, effectiveness)

    recommender = DeploymentRecommender()
    recommender.fit(X, y)

    recommendations = recommender.recommend(segments, engagements)
    assert len(recommendations) > 0
    for rec in recommendations:
        assert isinstance(rec, DeploymentRecommendation)
        assert rec.priority_score >= 0
        assert len(rec.rationale) > 0


def test_recommender_ranks_underprotected_first():
    segments, engagements, effectiveness = generate_training_data(n_segments=10, seed=42)
    X, y, meta = build_feature_matrix(segments, engagements, effectiveness)

    recommender = DeploymentRecommender()
    recommender.fit(X, y)

    recommendations = recommender.recommend(segments, engagements)
    scores = [r.priority_score for r in recommendations]
    assert scores == sorted(scores, reverse=True)


def test_recommender_save_load(tmp_path: Path):
    segments, engagements, effectiveness = generate_training_data(n_segments=10, seed=42)
    X, y, meta = build_feature_matrix(segments, engagements, effectiveness)

    recommender = DeploymentRecommender()
    recommender.fit(X, y)

    path = tmp_path / "recommender.joblib"
    recommender.save(path)

    loaded = DeploymentRecommender.load(path)
    recs_orig = recommender.recommend(segments, engagements)
    recs_loaded = loaded.recommend(segments, engagements)
    assert len(recs_orig) == len(recs_loaded)
    assert recs_orig[0].segment_id == recs_loaded[0].segment_id
