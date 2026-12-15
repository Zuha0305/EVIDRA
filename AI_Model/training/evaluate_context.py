"""Fit first-day histories and evaluate the next labeled day after the prior test period."""
import argparse
from collections import Counter, defaultdict
import csv
import gzip
import itertools
import json
from pathlib import Path
import joblib

from backend.app.profile import CUTOFF, PROFILE, unfamiliar_source
from backend.app.auth_features import aggregate

START, END = 120 * 3600, 144 * 3600


def run(archive, labels):
    counts = Counter()
    sources = defaultdict(set)
    with gzip.open(labels, "rt") as stream:
        truth = {(int(t), u, s, d) for t, u, s, d in csv.reader(stream) if START <= int(t) < END}
    positive_windows = {(t // 300, s) for t, _, s, _ in truth}
    verified, context, window_features = set(), set(), {}
    alerts = total = 0
    with gzip.open(archive, "rb") as stream:
        for bucket, block in itertools.groupby(stream, lambda row: int(row.partition(b",")[0]) // 300):
            timestamp = bucket * 300
            if timestamp >= END:
                break
            if timestamp == CUTOFF:
                profile = {u: sorted(sources[u]) for u, n in counts.items() if n >= 5}
                PROFILE.write_text(json.dumps(profile, sort_keys=True))
            if CUTOFF <= timestamp < START:
                continue
            active, flagged, events = set(), set(), []
            for row in block:
                t, u, _, s, d, _, _, action, outcome = row.decode().rstrip().split(",")
                if action != "LogOn" or outcome not in {"Success", "Fail"} or s == "?":
                    continue
                if timestamp < CUTOFF:
                    if outcome == "Success" and u.startswith("U") and "$" not in u:
                        counts[u] += 1
                        sources[u].add(s)
                    continue
                t = int(t)
                active.add(s)
                if unfamiliar_source(t, u, s, outcome):
                    flagged.add(s)
                if (bucket, s) in positive_windows:
                    events.append((t, s, u, d, outcome))
                    if (t, u, s, d) in truth:
                        verified.add((bucket, s))
            alerts += len(flagged)
            total += len(active)
            context.update((bucket, s) for s in flagged if (bucket, s) in positive_windows)
            for start, source, features in aggregate(events):
                window_features[(start // 300, source)] = features
    forest = joblib.load(PROFILE.with_name("auth_isolation.joblib"))
    scores = -forest["model"].score_samples(list(window_features.values())) if window_features else []
    original = {k for k, score in zip(window_features, scores) if score >= forest["threshold"]}
    return dict(period_hours=[START//3600,END//3600], known_windows=len(positive_windows), matched_windows=len(verified),
                original_hits=len(original & verified), combined_hits=len((original | context) & verified),
                context_alert_windows=alerts, eligible_windows=total, profile_accounts=len(profile))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archive")
    parser.add_argument("labels")
    args = parser.parse_args()
    results = run(args.archive, args.labels)
    print(results)
    Path("submission/context-validation.json").write_text(json.dumps(results, indent=2))

