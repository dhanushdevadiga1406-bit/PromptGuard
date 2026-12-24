"""
Stateless FastAPI service for Prompt Guard's ML classifier.

Only returns a prompt-injection probability score; never reads or writes SQLite.
"""

from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel

from predict import PromptClassifier

app = FastAPI(title="Prompt Guard ML Classifier", version="1.0.0")
classifier = PromptClassifier()


class PredictRequest(BaseModel):
    text: str


class PredictResponse(BaseModel):
    score: float
    label: str
    latency_ms: float


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "model": "tfidf-logreg"}


@app.post("/predict", response_model=PredictResponse)
def predict(req: PredictRequest) -> PredictResponse:
    result = classifier.predict(req.text)
    return PredictResponse(**result)
