"""Portable inference for complete binary isolation-tree arrays."""
import numpy as np


def correction(size):
    size = np.asarray(size)
    return np.where(size <= 1, 0., np.where(size == 2, 1.,
        2 * (np.log(np.maximum(size - 1, 1)) + np.euler_gamma) - 2 * (size - 1) / np.maximum(size, 1)))


class IsolationEnsemble:
    def __init__(self, features, cuts, counts, sample_size):
        self.features = features
        self.cuts = cuts
        self.counts = counts
        self.sample_size = sample_size

    def score_samples(self, values):
        values = np.asarray(values, dtype=np.float32)
        paths = np.zeros(len(values))
        depth_limit = int(np.ceil(np.log2(self.sample_size)))
        for features, cuts, counts in zip(self.features, self.cuts, self.counts):
            node = np.zeros(len(values), dtype=int)
            depth = np.zeros(len(values), dtype=int)
            for _ in range(depth_limit):
                selected = features[node]
                active = selected >= 0
                right = values[np.arange(len(values)), selected] >= cuts[node]
                node[active] = 2 * node[active] + 1 + right[active]
                depth += active
            paths += depth + correction(counts[node])
        return -np.exp2(-paths / (len(self.features) * correction(self.sample_size)))

