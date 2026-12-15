"""Evaluate the frozen model on labeled LANL source windows after training."""
import argparse
import csv
import gzip
import json
from pathlib import Path

import joblib

from backend.app.auth_features import aggregate

ROOT = Path(__file__).resolve().parents[2]
END = 72 * 3600


def evaluate(auth, labels):
    with gzip.open(labels, "rt") as stream:
        positives = {(int(t), u, s, d) for t, u, s, d in csv.reader(stream) if 21600 <= int(t) < END}
    windows = {(t // 300 * 300, s) for t, _, s, _ in positives}
    times = {t for t, _ in windows}
    matched = set()

    def events():
        with gzip.open(auth, "rb") as stream:
            for line in stream:
                t = int(line.partition(b",")[0])
                if t >= END:
                    break
                bucket = t // 300 * 300
                if bucket not in times:
                    continue
                _, user, _, src, dst, _, _, action, outcome = line.decode().rstrip().split(",")
                if (bucket, src) in windows and action == "LogOn" and outcome in {"Success", "Fail"}:
                    key = t, user, src, dst
                    if key in positives:
                        matched.add(key)
                    yield t, src, user, dst, outcome

    groups = aggregate(events())
    artifact = joblib.load(ROOT / "AI_Model/models/auth_isolation.joblib")
    scores = -artifact["model"].score_samples([x[2] for x in groups])
    alerts = {(t, s) for (t, s, _), score in zip(groups, scores) if score >= artifact["threshold"]}
    baseline = {(t, s) for t, s, features in groups if features[1] >= 5}
    verified = {(t // 300 * 300, s) for t, _, s, _ in matched}
    return dict(start_seconds=21600, end_exclusive=END, label_events=len(positives),
                matched_events=len(matched), label_windows=len(windows), matched_windows=len(verified),
                detected_windows=len(verified & alerts), baseline_detected_windows=len(verified & baseline))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("auth")
    parser.add_argument("labels")
    args = parser.parse_args()
    result = evaluate(args.auth, args.labels)
    print(result)
    (ROOT / "submission/validation.json").write_text(json.dumps(result, indent=2) + "\n")
