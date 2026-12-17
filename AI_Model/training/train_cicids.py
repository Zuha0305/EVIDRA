"""Train EVIDRA's CICIDS2017 network-flow models without modifying raw data."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (ConfusionMatrixDisplay, accuracy_score,
                             precision_recall_fscore_support)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "dataset" / "CICIDS2017" / "MachineLearningCVE"
MODEL_DIR = ROOT / "models"
VIZ_DIR = ROOT / "visualizations"
RANDOM_STATE = 42
SAMPLE_PER_CLASS = 50_000


def load_balanced_sample() -> tuple[pd.DataFrame, pd.Series]:
    """Use random keys to retain an unbiased capped sample from CSV chunks."""
    rng = np.random.default_rng(RANDOM_STATE)
    retained: dict[int, pd.DataFrame] = {0: pd.DataFrame(), 1: pd.DataFrame()}
    files = sorted(DATA_DIR.glob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No CICIDS CSV files found in {DATA_DIR}")

    if len(files) != 8:
        raise ValueError("Expected all eight verified CICIDS2017 daily CSV files")
    for csv_file in files:
        for chunk in pd.read_csv(csv_file, chunksize=100_000, low_memory=False, encoding="latin-1"):
            chunk.columns = chunk.columns.str.strip()
            label = chunk.pop("Label").astype(str).str.strip()
            chunk["_target"] = (label != "BENIGN").astype("int8")
            chunk["_sample_key"] = rng.random(len(chunk))
            for target in (0, 1):
                candidates = pd.concat(
                    [retained[target], chunk.loc[chunk["_target"] == target]],
                    ignore_index=True,
                )
                retained[target] = candidates.nsmallest(SAMPLE_PER_CLASS, "_sample_key")

    sample = pd.concat(retained.values(), ignore_index=True).sample(
        frac=1, random_state=RANDOM_STATE
    )
    y = sample.pop("_target").astype(int)
    sample = sample.drop(columns="_sample_key")
    features = sample.apply(pd.to_numeric, errors="coerce").astype("float32")
    # CICIDS flow-rate fields can be infinite when a duration is zero.
    return features.replace([np.inf, -np.inf], np.nan), y


def binary_metrics(y_true: pd.Series, y_pred: np.ndarray) -> dict[str, float]:
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="binary", zero_division=0
    )
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
    }


def save_confusion_matrix(y_true, y_pred, name: str) -> None:
    display = ConfusionMatrixDisplay.from_predictions(
        y_true, y_pred, display_labels=["Normal", "Suspicious"], cmap="Blues"
    )
    display.ax_.set_title(name.replace("_", " ").title())
    display.figure_.tight_layout()
    display.figure_.savefig(VIZ_DIR / f"cicids_{name}_confusion_matrix.png", dpi=160)
    plt.close(display.figure_)


def main() -> None:
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    VIZ_DIR.mkdir(parents=True, exist_ok=True)
    X, y = load_balanced_sample()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=RANDOM_STATE
    )

    models = {
        "logistic_regression": Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            ("model", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=RANDOM_STATE)),
        ]),
        "random_forest": Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
            ("model", RandomForestClassifier(
                n_estimators=150, class_weight="balanced", n_jobs=-1,
                random_state=RANDOM_STATE
            )),
        ]),
    }
    results: dict[str, dict[str, float]] = {}
    for name, pipeline in models.items():
        pipeline.fit(X_train, y_train)
        prediction = pipeline.predict(X_test)
        results[name] = binary_metrics(y_test, prediction)
        save_confusion_matrix(y_test, prediction, name)
        joblib.dump(pipeline, MODEL_DIR / f"cicids_{name}.pkl")

    normal_train = X_train.loc[y_train == 0]
    anomaly_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
        ("model", IsolationForest(
            n_estimators=150, contamination=0.10, n_jobs=-1, random_state=RANDOM_STATE
        )),
    ])
    anomaly_pipeline.fit(normal_train)
    anomaly_prediction = (anomaly_pipeline.predict(X_test) == -1).astype(int)
    results["isolation_forest"] = binary_metrics(y_test, anomaly_prediction)
    save_confusion_matrix(y_test, anomaly_prediction, "isolation_forest")
    joblib.dump(anomaly_pipeline, MODEL_DIR / "cicids_isolation_forest.pkl")

    forest = models["random_forest"].named_steps["model"]
    importance = pd.Series(forest.feature_importances_, index=X.columns).nlargest(20).sort_values()
    ax = importance.plot.barh(figsize=(9, 7), title="CICIDS Random Forest: Top 20 Features")
    ax.set_xlabel("Impurity-based importance")
    plt.tight_layout()
    plt.savefig(VIZ_DIR / "cicids_random_forest_feature_importance.png", dpi=160)
    plt.close()

    metadata = {
        "dataset": "CICIDS2017 MachineLearningCVE",
        "task": "Binary BENIGN versus non-BENIGN network-flow classification",
        "sample_per_class": SAMPLE_PER_CLASS,
        "features": X.columns.tolist(),
        "test_size": 0.2,
        "random_state": RANDOM_STATE,
        "metrics": results,
        "note": "Isolation Forest flags statistical outliers; it does not confirm an attack.",
    }
    (MODEL_DIR / "cicids_training_metadata.json").write_text(json.dumps(metadata, indent=2))
    print(json.dumps(metadata, indent=2))


if __name__ == "__main__":
    main()
