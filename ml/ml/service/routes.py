import numpy as np
from fastapi import APIRouter, HTTPException

from ml.anomaly.data import NetworkFlow
from ml.anomaly.preprocess import flows_to_features
from ml.recommender.data import DeploymentRecommendation, NetworkSegment
from ml.service.dependencies import model_store
from ml.threat.data import AttackSession
from ml.threat.preprocess import sessions_to_features

router = APIRouter()


@router.get("/health")
async def health():
    return {"status": "ok"}


@router.get("/models")
async def models():
    return model_store.registry_data


@router.post("/predict/anomaly")
async def predict_anomaly(flow: NetworkFlow):
    if model_store.ensemble is None:
        raise HTTPException(status_code=503, detail="Anomaly models not loaded")

    X, _ = flows_to_features([flow])
    result = model_store.ensemble.predict(X)

    return {
        "anomaly_score": float(result["anomaly_score"][0]),
        "is_anomaly": bool(result["is_anomaly"][0]),
        "detector_scores": {
            k: float(v[0]) for k, v in result["detector_scores"].items()
        },
    }


@router.post("/predict/threat")
async def predict_threat(session: AttackSession):
    if model_store.threat_classifier is None:
        raise HTTPException(status_code=503, detail="Threat model not loaded")

    X, _ = sessions_to_features([session])
    result = model_store.threat_classifier.predict(X)

    return {
        "predicted_class": result["predicted_class"][0],
        "probabilities": result["probabilities"][0],
    }


@router.post("/predict/recommend")
async def predict_recommend(segments: list[NetworkSegment]):
    if model_store.recommender is None:
        raise HTTPException(status_code=503, detail="Recommender not loaded")

    recommendations = model_store.recommender.recommend(segments, [])
    return [rec.model_dump() for rec in recommendations]
