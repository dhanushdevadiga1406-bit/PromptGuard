"""Inference helper for the Prompt Guard TF-IDF + Logistic Regression classifier."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict

import joblib

from train import MODEL_PATH, train_and_save


class PromptClassifier:
    """Stateless wrapper around the trained scikit-learn pipeline."""

    def __init__(self, model_path: Path = MODEL_PATH) -> None:
        if not model_path.exists():
            train_and_save(model_path)
        self.pipeline = joblib.load(model_path)

    def predict(self, text: str) -> Dict[str, Any]:
        start = time.perf_counter()
        probs = self.pipeline.predict_proba([text])[0]
        attack_prob = float(probs[1])
        latency_ms = (time.perf_counter() - start) * 1000.0
        return {
            "score": round(attack_prob, 4),
            "label": "attack" if attack_prob >= 0.5 else "benign",
            "latency_ms": round(latency_ms, 3),
        }
