from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import HTTPException, status

ROOT = Path(__file__).resolve().parents[2]
MODEL_DIR = ROOT / "AI_Model" / "models"


def model_registry() -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for key, filename in (("hdfs", "hdfs_training_metadata.json"), ("cicids", "cicids_training_metadata.json")):
        metadata_path = MODEL_DIR / filename
        if not metadata_path.exists():
            continue
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        artifact = MODEL_DIR / f"{key}_random_forest.pkl"
        metrics = metadata["metrics"]["random_forest"]
        entries.append({
            "id": key,
            "name": "HDFS anomaly classifier" if key == "hdfs" else "CICIDS network-flow classifier",
            "dataset": metadata["dataset"],
            "task": metadata["task"],
            "feature_count": len(metadata["features"]),
            "metrics": metrics,
            "note": metadata["note"],
            "artifact_available": artifact.exists(),
        })
    return entries


def predict(model_id: str, features: dict[str, float]) -> dict[str, Any]:
    entry = next((item for item in model_registry() if item["id"] == model_id), None)
    if not entry:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown model")
    artifact = MODEL_DIR / f"{model_id}_random_forest.pkl"
    if not artifact.exists():
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="The trained model artifact is not present. Add the random_forest .pkl file to AI_Model/models to enable scoring.")
    import joblib
    import pandas as pd

    model = joblib.load(artifact)
    frame = pd.DataFrame([features])
    prediction = int(model.predict(frame)[0])
    probability = float(model.predict_proba(frame)[0][1]) if hasattr(model, "predict_proba") else None
    return {"model_id": model_id, "classification": "suspicious" if prediction else "normal", "confidence": probability, "features_received": len(features)}
