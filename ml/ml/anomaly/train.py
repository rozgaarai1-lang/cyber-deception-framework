"""Training script for anomaly detection models.

Usage: poetry run python -m ml.anomaly.train --samples 10000
"""

import argparse
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import f1_score, roc_auc_score

from ml.anomaly.data import generate_flows
from ml.anomaly.model import AutoencoderDetector, IsolationForestDetector
from ml.anomaly.preprocess import flows_to_features
from ml.registry.registry import ModelRegistry
from ml.utils.common import scale_features

ARTIFACTS_DIR = Path(__file__).resolve().parent.parent / "artifacts"


def main() -> None:
    parser = argparse.ArgumentParser(description="Train anomaly detection models")
    parser.add_argument("--samples", type=int, default=10000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--epochs", type=int, default=50)
    args = parser.parse_args()

    print(f"Generating {args.samples} synthetic flows (seed={args.seed})...")
    flows = generate_flows(n_samples=args.samples, anomaly_ratio=0.05, seed=args.seed)
    X, y = flows_to_features(flows)

    X_scaled, scaler = scale_features(X)

    print("Training IsolationForest...")
    iso_detector = IsolationForestDetector()
    iso_detector.fit(X_scaled)
    iso_scores = iso_detector.predict_scores(X_scaled)

    iso_preds = (iso_scores >= 0.5).astype(int)
    iso_auc = roc_auc_score(y, iso_scores)
    iso_f1 = f1_score(y, iso_preds)
    print(f"  IsolationForest — AUC: {iso_auc:.4f}, F1: {iso_f1:.4f}")

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    registry = ModelRegistry(ARTIFACTS_DIR)

    iso_path = ARTIFACTS_DIR / "anomaly_isolation_forest.joblib"
    iso_detector.save(iso_path)
    registry.register(
        "anomaly_isolation_forest",
        "anomaly_isolation_forest.joblib",
        {"auc_roc": round(iso_auc, 4), "f1": round(iso_f1, 4)},
        args.samples,
    )
    print(f"  Saved to {iso_path}")

    print("Training Autoencoder...")
    normal_mask = y == 0
    X_normal = X_scaled[normal_mask]
    ae_detector = AutoencoderDetector(input_dim=X_scaled.shape[1])
    ae_detector.fit(X_normal, epochs=args.epochs)
    ae_scores = ae_detector.predict_scores(X_scaled)

    ae_norm = (ae_scores - ae_scores.min()) / (ae_scores.max() - ae_scores.min() + 1e-10)
    ae_auc = roc_auc_score(y, ae_norm)
    ae_preds = (ae_norm >= 0.5).astype(int)
    ae_f1 = f1_score(y, ae_preds)
    print(f"  Autoencoder — AUC: {ae_auc:.4f}, F1: {ae_f1:.4f}")

    ae_dir = ARTIFACTS_DIR / "anomaly_autoencoder"
    ae_detector.save(ae_dir)
    registry.register(
        "anomaly_autoencoder",
        "anomaly_autoencoder/",
        {"auc_roc": round(ae_auc, 4), "f1": round(ae_f1, 4), "reconstruction_mse": round(float(ae_scores.mean()), 6)},
        args.samples,
    )
    print(f"  Saved to {ae_dir}")

    scaler_path = ARTIFACTS_DIR / "anomaly_scaler.joblib"
    joblib.dump(scaler, scaler_path)
    print(f"  Scaler saved to {scaler_path}")

    print("Done.")


if __name__ == "__main__":
    main()
