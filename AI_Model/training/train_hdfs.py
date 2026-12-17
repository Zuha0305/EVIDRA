"""Train EVIDRA's HDFS block-level anomaly and classification models."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import ConfusionMatrixDisplay, accuracy_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "dataset" / "LogHub" / "HDFS_v1" / "preprocessed"
MODEL_DIR, VIZ_DIR = ROOT / "models", ROOT / "visualizations"
RANDOM_STATE = 42


def metrics(y_true, y_pred):
    p, r, f, _ = precision_recall_fscore_support(y_true, y_pred, average="binary", zero_division=0)
    return {"accuracy": float(accuracy_score(y_true, y_pred)), "precision": float(p), "recall": float(r), "f1": float(f)}


def plot_cm(y_true, y_pred, name):
    display = ConfusionMatrixDisplay.from_predictions(y_true, y_pred, display_labels=["Normal", "Anomaly"], cmap="Purples")
    display.ax_.set_title(name.replace("_", " ").title())
    display.figure_.tight_layout()
    display.figure_.savefig(VIZ_DIR / f"hdfs_{name}_confusion_matrix.png", dpi=160)
    plt.close(display.figure_)


def load_blocks():
    labels = pd.read_csv(DATA_DIR / "anomaly_label.csv")
    matrix = pd.read_csv(DATA_DIR / "Event_occurrence_matrix.csv")
    data = matrix.merge(labels, on="BlockId", validate="one_to_one")
    features = [c for c in data.columns if c.startswith("E")]
    X = data[features].astype("float32")
    y = (data["Label_y"] == "Anomaly").astype(int)
    return X, y


def main():
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    VIZ_DIR.mkdir(parents=True, exist_ok=True)
    X, y = load_blocks()
    features = list(X.columns)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=RANDOM_STATE)

    models = {
        "logistic_regression": Pipeline([("imputer", SimpleImputer(strategy="median")), ("scaler", StandardScaler()), ("model", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=RANDOM_STATE))]),
        "random_forest": Pipeline([("imputer", SimpleImputer(strategy="median")), ("model", RandomForestClassifier(n_estimators=150, class_weight="balanced", n_jobs=-1, random_state=RANDOM_STATE))]),
    }
    results = {}
    for name, model in models.items():
        model.fit(X_train, y_train)
        pred = model.predict(X_test)
        results[name] = metrics(y_test, pred)
        plot_cm(y_test, pred, name)
        joblib.dump(model, MODEL_DIR / f"hdfs_{name}.pkl")

    normal_train = X_train.loc[y_train == 0]
    anomaly = Pipeline([("imputer", SimpleImputer(strategy="median")), ("scaler", StandardScaler()), ("model", IsolationForest(n_estimators=150, contamination=0.03, n_jobs=-1, random_state=RANDOM_STATE))])
    anomaly.fit(normal_train)
    pred = (anomaly.predict(X_test) == -1).astype(int)
    results["isolation_forest"] = metrics(y_test, pred)
    plot_cm(y_test, pred, "isolation_forest")
    joblib.dump(anomaly, MODEL_DIR / "hdfs_isolation_forest.pkl")

    forest = models["random_forest"].named_steps["model"]
    importance = pd.Series(forest.feature_importances_, index=features).nlargest(20).sort_values()
    ax = importance.plot.barh(figsize=(8, 6), title="HDFS Random Forest: Event-count Importance")
    ax.set_xlabel("Impurity-based importance")
    plt.tight_layout(); plt.savefig(VIZ_DIR / "hdfs_random_forest_feature_importance.png", dpi=160); plt.close()
    metadata = {"dataset": "LogHub HDFS v1", "task": "Block-level Normal versus Anomaly classification", "features": features, "test_size": 0.2, "random_state": RANDOM_STATE, "metrics": results, "note": "Isolation Forest reports unusual event-count patterns, not confirmed incidents."}
    (MODEL_DIR / "hdfs_training_metadata.json").write_text(json.dumps(metadata, indent=2))
    print(json.dumps(metadata, indent=2))


if __name__ == "__main__":
    main()
