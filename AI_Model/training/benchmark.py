"""Repeatable CPU benchmark. Never replace the deployed CUDA model."""
import gzip
import json
from pathlib import Path
from time import perf_counter
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from AI_Model.training.train_auth import load_windows, MODEL, ROOT
from backend.app.auth_features import FEATURES


def run():
    archive = Path.home() / 'Downloads/auth.txt.gz'
    out = ROOT / 'local-data/datasets'
    with gzip.open(out / 'redteam.txt.gz', 'rt') as stream:
        labels = [line.strip().split(',') for line in stream]
    assert labels and all(len(row)==4 and row[0].isdigit() for row in labels)
    start = perf_counter()
    rows, splits = load_windows(archive, 6)
    result = dict(rows=rows, sizes=list(map(len,splits)), labels=len(labels),
                  extraction=perf_counter()-start, runs=[])
    assert result['sizes']==[101894,24560,25051]
    for trees in (25,50,100):
        model = IsolationForest(n_estimators=trees, max_samples=1024, random_state=42)
        start = perf_counter()
        model.fit(splits[0])
        elapsed = perf_counter()-start
        scores = [-model.score_samples(x) for x in splits[:2]]
        threshold = float(np.quantile(scores[1], .99))
        timings = []
        for _ in range(5):
            start = perf_counter()
            test = -model.score_samples(splits[2])
            timings.append(perf_counter()-start)
        scores.append(test)
        result['runs'].append(dict(trees=trees, fit=elapsed, threshold=threshold,
            alerts=[int((s>=threshold).sum()) for s in scores],
            test_seconds=float(np.median(timings))))
    joblib.dump(dict(model=model,threshold=threshold,features=FEATURES),out/'cpu-100.joblib')
    deployed = joblib.load(MODEL)
    result['production_alerts'] = [int((-deployed['model'].score_samples(x)>=deployed['threshold']).sum()) for x in splits]
    print(result)
    (ROOT/'submission/benchmark.json').write_text(json.dumps(result,indent=2))


if __name__ == '__main__':
    run()
