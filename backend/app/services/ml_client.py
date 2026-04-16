"""Client for the ML inference service with graceful fallback."""

import logging
from typing import Any

import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)

_ML_TIMEOUT = 5.0


class MLClient:
    """Calls the ML inference service with circuit-breaker fallback."""

    def __init__(self):
        self.base_url = settings.ml_service_url
        self._failure_count = 0
        self._max_failures = 5
        self._is_open = False

    def _check_circuit(self) -> bool:
        """Return True if circuit is closed (OK to call)."""
        if self._is_open and self._failure_count >= self._max_failures:
            return False
        return True

    def _record_success(self):
        self._failure_count = 0
        self._is_open = False

    def _record_failure(self):
        self._failure_count += 1
        if self._failure_count >= self._max_failures:
            self._is_open = True
            logger.warning("ML service circuit breaker OPEN after %d failures", self._failure_count)

    async def predict_anomaly(self, flow_data: dict) -> dict:
        """Get anomaly score for a network flow. Returns {"score": float, "is_anomaly": bool}."""
        if not self._check_circuit():
            return {"score": 0.0, "is_anomaly": False, "source": "fallback"}
        try:
            async with httpx.AsyncClient(timeout=_ML_TIMEOUT) as client:
                resp = await client.post(f"{self.base_url}/predict/anomaly", json=flow_data)
                if resp.status_code == 200:
                    self._record_success()
                    result = resp.json()
                    result["source"] = "ml_service"
                    return result
        except Exception as e:
            logger.debug("ML anomaly prediction failed: %s", e)
        self._record_failure()
        return {"score": 0.0, "is_anomaly": False, "source": "fallback"}

    async def predict_threat(self, attacker_data: dict) -> dict:
        """Classify attacker sophistication. Returns {"class": str, "confidence": float}."""
        if not self._check_circuit():
            return {"class": "unknown", "confidence": 0.0, "source": "fallback"}
        try:
            async with httpx.AsyncClient(timeout=_ML_TIMEOUT) as client:
                resp = await client.post(f"{self.base_url}/predict/threat", json=attacker_data)
                if resp.status_code == 200:
                    self._record_success()
                    result = resp.json()
                    result["source"] = "ml_service"
                    return result
        except Exception as e:
            logger.debug("ML threat prediction failed: %s", e)
        self._record_failure()
        return {"class": "unknown", "confidence": 0.0, "source": "fallback"}

    async def predict_recommend(self, segment_data: dict) -> dict:
        """Get honeypot deployment recommendations. Returns {"recommendations": list}."""
        if not self._check_circuit():
            return {"recommendations": [], "source": "fallback"}
        try:
            async with httpx.AsyncClient(timeout=_ML_TIMEOUT) as client:
                resp = await client.post(f"{self.base_url}/predict/recommend", json=segment_data)
                if resp.status_code == 200:
                    self._record_success()
                    result = resp.json()
                    result["source"] = "ml_service"
                    return result
        except Exception as e:
            logger.debug("ML recommendation failed: %s", e)
        self._record_failure()
        return {"recommendations": [], "source": "fallback"}


# Singleton
ml_client = MLClient()
