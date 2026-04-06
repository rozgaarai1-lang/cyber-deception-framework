import json
from pathlib import Path

import joblib
import numpy as np
import torch
import torch.nn as nn
from sklearn.ensemble import IsolationForest
from torch.utils.data import DataLoader, TensorDataset


class IsolationForestDetector:
    """Anomaly detector using scikit-learn IsolationForest."""

    def __init__(self, contamination: float = 0.05, random_state: int = 42) -> None:
        self.model = IsolationForest(
            contamination=contamination,
            random_state=random_state,
            n_estimators=100,
        )
        self._fitted = False

    def fit(self, X: np.ndarray) -> None:
        self.model.fit(X)
        self._fitted = True

    def predict_scores(self, X: np.ndarray) -> np.ndarray:
        """Return anomaly scores in [0, 1]. Higher = more anomalous."""
        raw_scores = self.model.decision_function(X)
        min_s, max_s = raw_scores.min(), raw_scores.max()
        if max_s == min_s:
            return np.zeros(len(X))
        normalized = (max_s - raw_scores) / (max_s - min_s)
        return normalized

    def save(self, path: Path) -> None:
        joblib.dump(self.model, path)

    @classmethod
    def load(cls, path: Path) -> "IsolationForestDetector":
        instance = cls()
        instance.model = joblib.load(path)
        instance._fitted = True
        return instance


class _Autoencoder(nn.Module):
    """Symmetric autoencoder: input → 64 → 32 → 16 → 32 → 64 → input."""

    def __init__(self, input_dim: int) -> None:
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 64),
            nn.ReLU(),
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Linear(32, 16),
            nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(16, 32),
            nn.ReLU(),
            nn.Linear(32, 64),
            nn.ReLU(),
            nn.Linear(64, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


class AutoencoderDetector:
    """Anomaly detector using a PyTorch autoencoder. High reconstruction error = anomaly."""

    def __init__(self, input_dim: int = 6) -> None:
        self.input_dim = input_dim
        self.model = _Autoencoder(input_dim)
        self._threshold: float = 0.0

    def fit(
        self,
        X: np.ndarray,
        epochs: int = 50,
        lr: float = 1e-3,
        batch_size: int = 64,
    ) -> None:
        self.model.train()
        tensor = torch.tensor(X, dtype=torch.float32)
        dataset = TensorDataset(tensor, tensor)
        loader = DataLoader(dataset, batch_size=batch_size, shuffle=True)
        optimizer = torch.optim.Adam(self.model.parameters(), lr=lr)
        criterion = nn.MSELoss()

        for _ in range(epochs):
            for batch_X, _ in loader:
                optimizer.zero_grad()
                output = self.model(batch_X)
                loss = criterion(output, batch_X)
                loss.backward()
                optimizer.step()

        self.model.eval()
        with torch.no_grad():
            recon = self.model(tensor)
            errors = ((tensor - recon) ** 2).mean(dim=1).numpy()
            self._threshold = float(errors.mean() + 2 * errors.std())

    def predict_scores(self, X: np.ndarray) -> np.ndarray:
        """Return reconstruction error per sample. Higher = more anomalous."""
        self.model.eval()
        tensor = torch.tensor(X, dtype=torch.float32)
        with torch.no_grad():
            recon = self.model(tensor)
            errors = ((tensor - recon) ** 2).mean(dim=1).numpy()
        return errors

    def save(self, directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        torch.save(self.model.state_dict(), directory / "state_dict.pt")
        config = {"input_dim": self.input_dim, "threshold": self._threshold}
        (directory / "config.json").write_text(json.dumps(config))

    @classmethod
    def load(cls, directory: Path) -> "AutoencoderDetector":
        config = json.loads((directory / "config.json").read_text())
        instance = cls(input_dim=config["input_dim"])
        instance._threshold = config["threshold"]
        instance.model.load_state_dict(
            torch.load(directory / "state_dict.pt", weights_only=True)
        )
        instance.model.eval()
        return instance


class EnsembleDetector:
    """Combines IsolationForest and Autoencoder scores."""

    def __init__(
        self,
        isolation_forest: IsolationForestDetector,
        autoencoder: AutoencoderDetector,
        weight_if: float = 0.5,
        weight_ae: float = 0.5,
        threshold: float = 0.7,
    ) -> None:
        self.isolation_forest = isolation_forest
        self.autoencoder = autoencoder
        self.weight_if = weight_if
        self.weight_ae = weight_ae
        self.threshold = threshold

    def predict(self, X: np.ndarray) -> dict:
        if_scores = self.isolation_forest.predict_scores(X)
        ae_scores_raw = self.autoencoder.predict_scores(X)

        ae_min, ae_max = ae_scores_raw.min(), ae_scores_raw.max()
        if ae_max == ae_min:
            ae_scores = np.zeros_like(ae_scores_raw)
        else:
            ae_scores = (ae_scores_raw - ae_min) / (ae_max - ae_min)

        combined = self.weight_if * if_scores + self.weight_ae * ae_scores

        return {
            "anomaly_score": combined,
            "is_anomaly": combined >= self.threshold,
            "detector_scores": {
                "isolation_forest": if_scores,
                "autoencoder": ae_scores,
            },
        }
