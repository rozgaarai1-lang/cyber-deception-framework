"""Training script for deployment recommender.

Usage: poetry run python -m ml.recommender.train --segments 15
"""

import argparse
from pathlib import Path

import joblib
from sklearn.metrics import mean_squared_error, r2_score
from sklearn.model_selection import train_test_split

from ml.recommender.data import generate_training_data
from ml.recommender.model import DeploymentRecommender
from ml.recommender.preprocess import build_feature_matrix
from ml.registry.registry import ModelRegistry
from ml.utils.common import scale_features

ARTIFACTS_DIR = Path(__file__).resolve().parent.parent / "artifacts"


def main() -> None:
    parser = argparse.ArgumentParser(description="Train deployment recommender")
    parser.add_argument("--segments", type=int, default=15)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    print(f"Generating training data for {args.segments} segments (seed={args.seed})...")
    segments, engagements, effectiveness = generate_training_data(
        n_segments=args.segments, seed=args.seed
    )
    X, y, meta = build_feature_matrix(segments, engagements, effectiveness)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=args.seed
    )

    X_train_scaled, X_test_scaled, scaler = scale_features(X_train, X_test)

    print("Training GradientBoostingRegressor...")
    recommender = DeploymentRecommender(random_state=args.seed)
    recommender.fit(X_train_scaled, y_train)

    y_pred = recommender.model.predict(X_test_scaled)
    mse = mean_squared_error(y_test, y_pred)
    r2 = r2_score(y_test, y_pred)
    print(f"  MSE: {mse:.4f}, R2: {r2:.4f}")

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    registry = ModelRegistry(ARTIFACTS_DIR)

    model_path = ARTIFACTS_DIR / "deployment_recommender.joblib"
    recommender.save(model_path)
    registry.register(
        "deployment_recommender",
        "deployment_recommender.joblib",
        {"mse": round(mse, 4), "r2": round(r2, 4)},
        len(effectiveness),
    )

    scaler_path = ARTIFACTS_DIR / "recommender_scaler.joblib"
    joblib.dump(scaler, scaler_path)

    print(f"  Saved to {model_path}")
    print("Done.")


if __name__ == "__main__":
    main()
