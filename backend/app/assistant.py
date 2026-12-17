from __future__ import annotations

from .models import model_registry
from .store import store


def answer(question: str) -> str:
    """Small deterministic assistant grounded in local ForensiX data and model metadata."""
    query = question.strip().lower()
    summary = store.dashboard()
    models = {item["id"]: item for item in model_registry()}
    if not query:
        return "Ask about active cases, evidence, anomaly models, model accuracy, HDFS, CICIDS, or current AI insights."
    if any(word in query for word in ("hdfs", "loghub", "log anomaly")):
        model = models["hdfs"]
        metrics = model["metrics"]
        return f"HDFS uses the {model['name']} trained on {model['dataset']}. It evaluates {model['feature_count']} event-count features. Its recorded random-forest accuracy is {metrics['accuracy'] * 100:.2f}% and F1 score is {metrics['f1'] * 100:.2f}%."
    if any(word in query for word in ("cicids", "network", "flow", "traffic")):
        model = models["cicids"]
        metrics = model["metrics"]
        return f"Network-flow analysis uses the {model['name']} trained on {model['dataset']}. It evaluates {model['feature_count']} flow features. Its recorded random-forest accuracy is {metrics['accuracy'] * 100:.2f}% and F1 score is {metrics['f1'] * 100:.2f}%."
    if any(word in query for word in ("accuracy", "f1", "model", "metric")):
        return "Model health: HDFS random forest records 99.99% accuracy and 99.90% F1. CICIDS random forest records 99.85% accuracy and 99.84% F1. Both trained artifacts are available locally."
    if any(word in query for word in ("evidence", "file", "item", "hash")):
        highest = max(summary["active_cases"], key=lambda case: case.evidence_count)
        return f"The workspace contains {summary['evidence_items']:,} evidence items. The largest active evidence set is {highest.title} ({highest.id}) with {highest.evidence_count:,} items. Integrity status is {summary['integrity_verified_percent']}% verified."
    if any(word in query for word in ("case", "investigation", "open")):
        names = ", ".join(f"{case.title} ({case.status.replace('_', ' ')})" for case in summary["active_cases"])
        return f"There are {summary['open_cases']} open investigations. Current case register: {names}."
    if any(word in query for word in ("insight", "anomaly", "alert", "suspicious")):
        if not summary["insights"]:
            return "No current AI insights are recorded. Run an analysis from the AI Analysis tab to create one."
        recent = summary["insights"][0]
        return f"The newest AI insight is '{recent.title}' for {recent.case_id}, at {recent.confidence * 100:.0f}% confidence. This is an investigation lead and should be validated against the underlying evidence."
    return "I can answer local questions about active cases, evidence counts, HDFS or CICIDS models, accuracy/F1 metrics, and current AI insights. Try: 'What is the HDFS model accuracy?'"
