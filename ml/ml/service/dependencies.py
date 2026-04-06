from pathlib import Path

import numpy as np

from ml.anomaly.model import AutoencoderDetector, EnsembleDetector, IsolationForestDetector
from ml.recommender.model import DeploymentRecommender
from ml.registry.registry import ModelRegistry
from ml.threat.model import ThreatClassifier

ARTIFACTS_DIR = Path(__file__).resolve().parent.parent / "artifacts"


class ModelStore:
    """Holds loaded model instances for the inference service."""

    def __init__(self) -> None:
        self.ensemble: EnsembleDetector | None = None
        self.threat_classifier: ThreatClassifier | None = None
        self.recommender: DeploymentRecommender | None = None
        self.registry_data: dict = {}

    def load_all(self, artifacts_dir: Path | None = None) -> None:
        artifacts = artifacts_dir or ARTIFACTS_DIR
        registry = ModelRegistry(artifacts)
        self.registry_data = registry.get_all()

        # Load anomaly models
        iso_entry = registry.get("anomaly_isolation_forest")
        ae_entry = registry.get("anomaly_autoencoder")
        if iso_entry and ae_entry:
            iso = IsolationForestDetector.load(artifacts / iso_entry["path"])
            ae_path = artifacts / ae_entry["path"]
            ae = AutoencoderDetector.load(ae_path)
            self.ensemble = EnsembleDetector(iso, ae)

        # Load threat classifier
        threat_entry = registry.get("threat_classifier")
        if threat_entry:
            self.threat_classifier = ThreatClassifier.load(artifacts / threat_entry["path"])

        # Load recommender
        rec_entry = registry.get("deployment_recommender")
        if rec_entry:
            self.recommender = DeploymentRecommender.load(artifacts / rec_entry["path"])


model_store = ModelStore()
