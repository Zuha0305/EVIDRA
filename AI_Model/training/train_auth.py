"""Train and evaluate on consecutive complete five-minute LANL windows."""
import argparse
import csv
import gzip
import itertools
import json
from pathlib import Path

import joblib
import numpy as np
from AI_Model.training.gpu_forest import fit
from backend.app.auth_features import FEATURES, aggregate

ROOT = Path(__file__).resolve().parents[2]
MODEL = ROOT / "AI_Model/models/auth_isolation.joblib"


def load_windows(path, hours):
    matrices = [[], [], []]
    rows = 0
    with gzip.open(path, "rt", newline="") as stream:
        for bucket, records in itertools.groupby(csv.reader(stream), lambda row: int(row[0]) // 300):
            if bucket >= hours * 12:
                break
            split = int(bucket >= hours * 8) + int(bucket >= hours * 10)
            def events():
                nonlocal rows
                for t, user, _, source, dest, _, _, action, result in records:
                    rows += 1
                    if action == "LogOn" and result in {"Fail", "Success"} and source != "?":
                        yield int(t), source, user, dest, result
            matrices[split].extend(x[2] for x in aggregate(events()))
    return rows, tuple(map(np.asarray, matrices))


def train(path, hours):
    rows, (training, validation, test) = load_windows(path, hours)
    model, device = fit(training)
    threshold = float(np.quantile(-model.score_samples(validation), .99))
    artifact = dict(model=model, threshold=threshold, features=FEATURES)
    joblib.dump(artifact, MODEL, compress=3)
    scores = -model.score_samples(test)
    metadata = dict(device=device, hours=hours, raw_rows=rows, windows=list(map(len, matrices)), threshold=threshold,
                    test_alerts=int(sum(scores >= threshold)), baseline_test_alerts=int(sum(test[:, 1] >= 5)),
                    baseline="At least five failed logons per source per five minutes")
    MODEL.with_suffix(".json").write_text(json.dumps(metadata, indent=2))
    print(metadata)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    parser.add_argument("--hours", type=int, default=6)
    args = parser.parse_args()
    train(args.archive, args.hours)

