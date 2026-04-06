"""Training script for threat sophistication classifier.

Usage: poetry run python -m ml.threat.train --samples 5000
"""

import argparse
from pathlib import Path

import joblib
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

from ml.registry.registry import ModelRegistry
from ml.threat.data import generate_attack_sessions
from ml.threat.model import ThreatClassifier
from ml.threat.preprocess import SOPHISTICATION_CLASSES, sessions_to_features
from ml.utils.common import scale_features

ARTIFACTS_DIR = Path(__file__).resolve().parent.parent / "artifacts"


def main() -> None:
    parser = argparse.ArgumentParser(description="Train threat classifier")
    parser.add_argument("--samples", type=int, default=5000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    print(f"Generating {args.samples} synthetic attack sessions (seed={args.seed})...")
    sessions = generate_attack_sessions(n_samples=args.samples, seed=args.seed)
    X, y = sessions_to_features(sessions)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=args.seed, stratify=y
    )

    X_train_scaled, X_test_scaled, scaler = scale_features(X_train, X_test)

    print("Training GradientBoostingClassifier...")
    clf = ThreatClassifier(random_state=args.seed)
    clf.fit(X_train_scaled, y_train)

    result = clf.predict(X_test_scaled)
    pred_indices = [SOPHISTICATION_CLASSES.index(c) for c in result["predicted_class"]]
    acc = accuracy_score(y_test, pred_indices)
    print(f"  Accuracy: {acc:.4f}")
    print(classification_report(y_test, pred_indices, target_names=SOPHISTICATION_CLASSES))

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    registry = ModelRegistry(ARTIFACTS_DIR)

    model_path = ARTIFACTS_DIR / "threat_classifier.joblib"
    clf.save(model_path)
    registry.register(
        "threat_classifier",
        "threat_classifier.joblib",
        {"accuracy": round(acc, 4)},
        args.samples,
    )

    scaler_path = ARTIFACTS_DIR / "threat_scaler.joblib"
    joblib.dump(scaler, scaler_path)

    print(f"  Saved to {model_path}")
    print("Done.")


if __name__ == "__main__":
    main()
