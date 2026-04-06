from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier

from ml.threat.preprocess import SOPHISTICATION_CLASSES


class ThreatClassifier:
    def __init__(self, random_state: int = 42) -> None:
        self.model = GradientBoostingClassifier(
            n_estimators=100,
            max_depth=5,
            random_state=random_state,
        )
        self._fitted = False

    def fit(self, X: np.ndarray, y: np.ndarray) -> None:
        self.model.fit(X, y)
        self._fitted = True

    def predict(self, X: np.ndarray) -> dict:
        pred_indices = self.model.predict(X)
        pred_probs = self.model.predict_proba(X)

        predicted_classes = [SOPHISTICATION_CLASSES[int(i)] for i in pred_indices]
        probabilities = [
            {SOPHISTICATION_CLASSES[j]: float(row[j]) for j in range(len(SOPHISTICATION_CLASSES))}
            for row in pred_probs
        ]

        return {
            "predicted_class": predicted_classes,
            "probabilities": probabilities,
        }

    def save(self, path: Path) -> None:
        joblib.dump(self.model, path)

    @classmethod
    def load(cls, path: Path) -> "ThreatClassifier":
        instance = cls()
        instance.model = joblib.load(path)
        instance._fitted = True
        return instance
