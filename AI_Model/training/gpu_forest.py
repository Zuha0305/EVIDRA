"""Fit random isolation trees on CUDA and export portable arrays."""
import numpy as np
from backend.app.isolation import IsolationEnsemble

KERNEL = r"""
__device__ unsigned random_bits(unsigned &state) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}
extern "C" __global__ void grow(const float *data, int *samples, int *feature,
        float *cuts, int *counts, int *starts, int sample_size, int nodes, int columns) {
    int tree = blockIdx.x;
    int base = tree * nodes;
    int *rows = samples + tree * sample_size;
    unsigned state = 42u + (tree + 1) * 2654435761u;
    counts[base] = sample_size;
    for (int n = 0; n < nodes / 2; n++) {
        int count = counts[base+n], start = starts[base+n];
        if (count < 2) continue;
        int chosen = -1, candidates = 0;
        float low = 0, high = 0;
        for (int col = 0; col < columns; col++) {
            float a = data[rows[start]*columns+col], b = a;
            for (int j=start+1; j<start+count; j++) {
                float v = data[rows[j]*columns+col];
                a = fminf(a,v); b = fmaxf(b,v);
            }
            if (a < b && random_bits(state) % (++candidates) == 0) {
                chosen = col; low = a; high = b;
            }
        }
        if (chosen < 0) continue;
        float fraction = ((random_bits(state) >> 8) + 1) / 16777216.0f;
        float cut = fminf(high, fmaxf(nextafterf(low,high), low+(high-low)*fraction));
        int mid = start;
        for (int j=start; j<start+count; j++) {
            if (data[rows[j]*columns+chosen] < cut) {
                int tmp = rows[mid]; rows[mid++] = rows[j]; rows[j] = tmp;
            }
        }
        feature[base+n] = chosen; cuts[base+n] = cut;
        int left = base + 2*n + 1;
        counts[left] = mid-start; counts[left+1] = count-counts[left];
        starts[left] = start; starts[left+1] = mid;
    }
}
"""


def fit(values, trees=100):
    import cupy as cp
    size = min(1024, len(values))
    nodes = 2 ** (int(np.ceil(np.log2(size))) + 1) - 1
    rng = np.random.default_rng(42)
    samples = cp.asarray(np.stack([rng.choice(len(values), size, replace=False) for _ in range(trees)]), dtype=cp.int32)
    features = cp.full((trees, nodes), -1, dtype=cp.int32)
    counts = cp.zeros_like(features)
    cuts = cp.zeros(features.shape, dtype=cp.float32)
    starts = cp.zeros_like(features)
    kernel = cp.RawKernel(KERNEL, "grow")
    kernel((trees,), (1,), (cp.asarray(values, dtype=cp.float32), samples, features, cuts, counts,
                             starts, np.int32(size), np.int32(nodes), np.int32(values.shape[1])))
    cp.cuda.runtime.deviceSynchronize()
    device = cp.cuda.runtime.getDeviceProperties(0)["name"].decode()
    return IsolationEnsemble(features.get(), cuts.get(), counts.get(), size), device

