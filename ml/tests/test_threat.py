import numpy as np

from ml.threat.data import AttackSession, generate_attack_sessions


def test_generate_attack_sessions_count():
    sessions = generate_attack_sessions(n_samples=100, seed=42)
    assert len(sessions) == 100


def test_attack_session_schema():
    sessions = generate_attack_sessions(n_samples=10, seed=42)
    for s in sessions:
        assert isinstance(s, AttackSession)
        assert s.sophistication in ("script_kiddie", "intermediate", "apt")
        assert len(s.flows) > 0
        assert s.tool_diversity >= 1
        assert s.dwell_time_hours >= 0
        assert s.evasion_attempts >= 0


def test_attack_session_class_distribution():
    sessions = generate_attack_sessions(n_samples=300, seed=42)
    labels = [s.sophistication for s in sessions]
    assert "script_kiddie" in labels
    assert "intermediate" in labels
    assert "apt" in labels


from ml.threat.preprocess import sessions_to_features

SOPHISTICATION_CLASSES = ["script_kiddie", "intermediate", "apt"]


def test_sessions_to_features_shape():
    sessions = generate_attack_sessions(n_samples=50, seed=42)
    X, y = sessions_to_features(sessions)
    assert X.shape[0] == 50
    assert X.shape[1] == 8
    assert y.shape[0] == 50


def test_sessions_to_features_labels():
    sessions = generate_attack_sessions(n_samples=50, seed=42)
    X, y = sessions_to_features(sessions)
    for label in y:
        assert label in range(len(SOPHISTICATION_CLASSES))


from pathlib import Path

from ml.threat.model import ThreatClassifier


def test_threat_classifier_fit_predict():
    sessions = generate_attack_sessions(n_samples=200, seed=42)
    X, y = sessions_to_features(sessions)
    clf = ThreatClassifier()
    clf.fit(X, y)
    result = clf.predict(X[:5])
    assert "predicted_class" in result
    assert "probabilities" in result
    assert len(result["predicted_class"]) == 5
    for cls_name in result["predicted_class"]:
        assert cls_name in SOPHISTICATION_CLASSES
    for probs in result["probabilities"]:
        assert abs(sum(probs.values()) - 1.0) < 1e-6


def test_threat_classifier_save_load(tmp_path: Path):
    sessions = generate_attack_sessions(n_samples=200, seed=42)
    X, y = sessions_to_features(sessions)
    clf = ThreatClassifier()
    clf.fit(X, y)

    path = tmp_path / "threat.joblib"
    clf.save(path)

    loaded = ThreatClassifier.load(path)
    result_orig = clf.predict(X[:5])
    result_loaded = loaded.predict(X[:5])
    assert result_orig["predicted_class"] == result_loaded["predicted_class"]
