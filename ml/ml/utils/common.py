import numpy as np
from sklearn.preprocessing import StandardScaler


def scale_features(X_train: np.ndarray, X_test: np.ndarray | None = None) -> tuple:
    """Fit StandardScaler on train, optionally transform test."""
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    if X_test is not None:
        X_test_scaled = scaler.transform(X_test)
        return X_train_scaled, X_test_scaled, scaler
    return X_train_scaled, scaler


def compute_entropy(values: list) -> float:
    """Shannon entropy of a discrete distribution."""
    if not values:
        return 0.0
    arr = np.array(values)
    counts = np.bincount(arr) if arr.dtype == int else np.unique(arr, return_counts=True)[1]
    probs = counts / counts.sum()
    probs = probs[probs > 0]
    return -np.sum(probs * np.log2(probs))
