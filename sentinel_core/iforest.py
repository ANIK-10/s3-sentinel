"""Isolation Forest scoring in pure numpy (no scikit-learn / pandas / pickle in the Lambda).
Exported from a fitted sklearn model; verified against sklearn to ~1e-12 in tests."""
import numpy as np

EULER = 0.5772156649015329


def _c(n):
    n = np.asarray(n, dtype=np.float64)
    out = 2.0 * (np.log(np.maximum(n - 1.0, 1e-12)) + EULER) - 2.0 * (n - 1.0) / np.maximum(n, 1.0)
    return np.where(n <= 1, 0.0, np.where(n == 2, 1.0, out))


def export_sklearn(model) -> dict:
    left, right, feat, thr, leaf, roots = [], [], [], [], [], []
    off = 0
    for est, fidx in zip(model.estimators_, model.estimators_features_):
        t = est.tree_
        n = t.node_count
        depth = np.zeros(n)
        stack = [0]
        while stack:                                   # node depth by traversal
            i = stack.pop()
            for ch in (t.children_left[i], t.children_right[i]):
                if ch != -1:
                    depth[ch] = depth[i] + 1; stack.append(ch)
        is_leaf = t.children_left == -1
        roots.append(off)
        left.append(np.where(is_leaf, -1, t.children_left + off))
        right.append(np.where(is_leaf, -1, t.children_right + off))
        feat.append(np.where(is_leaf, -1, np.asarray(fidx)[np.maximum(t.feature, 0)]))
        thr.append(t.threshold)
        leaf.append(np.where(is_leaf, depth + _c(t.n_node_samples), 0.0))
        off += n
    return {"left": np.concatenate(left).astype(np.int64), "right": np.concatenate(right).astype(np.int64),
            "feature": np.concatenate(feat).astype(np.int64), "threshold": np.concatenate(thr).astype(np.float64),
            "leaf_value": np.concatenate(leaf).astype(np.float64), "roots": np.array(roots, dtype=np.int64),
            "norm": np.array([model.max_samples_], dtype=np.float64)}


class Forest:
    def __init__(self, a):
        self.a = {k: np.asarray(v) for k, v in a.items()}
        self.c_norm = float(_c(self.a["norm"][0]))

    def score(self, X) -> np.ndarray:
        """Anomaly score in (0,1); higher = more anomalous (== -sklearn.score_samples)."""
        X = np.atleast_2d(np.asarray(X, dtype=np.float64)).astype(np.float32).astype(np.float64)  # sklearn casts to f32
        a, n = self.a, len(X)
        total = np.zeros(n)
        rows = np.arange(n)
        for root in a["roots"]:
            node = np.full(n, root, dtype=np.int64)
            while True:
                lf = a["left"][node]
                active = lf != -1
                if not active.any():
                    break
                f = a["feature"][node]
                go_left = X[rows, np.where(active, f, 0)] <= a["threshold"][node]
                node = np.where(active, np.where(go_left, lf, a["right"][node]), node)
            total += a["leaf_value"][node]
        return 2.0 ** (-(total / len(a["roots"])) / self.c_norm)
