"""Score predeclared controlled cases using the deployed model and CSV adapter."""
import csv
import io
import json
from pathlib import Path
import joblib
from backend.app.auth_features import aggregate
from backend.app.investigation import parse

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = [
    ("routine workstation", False, 3, 0, 1, 1),
    ("one mistyped password", False, 2, 1, 1, 1),
    ("scheduled inventory service", False, 110, 0, 1, 55),
    ("shared office gateway", False, 80, 2, 20, 5),
    ("repeated failures across accounts", True, 60, 55, 15, 4),
    ("single quiet unauthorized logon", True, 1, 0, 1, 1),
    ("repeated failures on one account", True, 40, 39, 1, 1),
    ("short distributed-account burst", True, 12, 11, 12, 2),
]


def evaluate():
    artifact = joblib.load(ROOT / "AI_Model/models/auth_isolation.joblib")
    results = []
    for name, positive, total, failures, users, hosts in SCENARIOS:
        data = io.StringIO()
        writer = csv.writer(data)
        writer.writerow(["timestamp", "event_id", "username", "source_ip", "computer"])
        for i in range(total):
            writer.writerow([f"2026-11-03T09:{i//60:02}:{i%60:02}Z", 4625 if i < failures else 4624,
                             f"user{i%users}", "192.0.2.10", f"PC{i%hosts}"])
        groups = aggregate((t, s, u, d, o) for _, t, s, u, d, _, o in parse(data.getvalue().encode()))
        score = float(-artifact["model"].score_samples([groups[0][2]])[0])
        results.append(dict(scenario=name, positive=positive, score=score, flagged=score >= artifact["threshold"],
                            baseline=failures >= 5))
    return results


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
