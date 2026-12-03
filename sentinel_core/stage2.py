"""Stage 2 = supervised attack-likelihood model, scored in pure numpy (no scikit-learn in the Lambda).

Input per window: the 36 contract features + the Stage-1 Isolation-Forest score  ->  probability in (0, 1).
Trained offline on simulated attacks (training/simulator.py) + real benign windows, exported to arrays with the
prefix "s2_" inside model.npz.  Two kinds:  "logistic" (tiny, most robust to unseen attacks)  and  "forest"
(random forest, can model feature interactions).  Both verified against scikit-learn in tests."""
import numpy as np

PREFIX = "s2_"


def _sigmoid(z):
    return 1.0 / (1.0 + np.exp(-np.clip(z, -40, 40)))


class Stage2:
    def __init__(self, arrays: dict, kind: str):
        self.kind = kind
        self.a = {k[len(PREFIX):]: np.asarray(v) for k, v in arrays.items() if k.startswith(PREFIX)}
        if kind not in ("logistic", "forest", "gbm"):
            raise ValueError(f"unknown stage-2 kind {kind!r}")

    @staticmethod
    def stack(X, if_score):
        X = np.atleast_2d(np.asarray(X, dtype=np.float64))
        s = np.asarray(if_score, dtype=np.float64).reshape(-1, 1)
        return np.hstack([X, s])

    def proba(self, X, if_score) -> np.ndarray:
        """P(window is part of an attack). X: (n, n_features) contract features; if_score: (n,) stage-1 scores."""
        return self.proba_z(self.stack(X, if_score))

    def proba_z(self, Z) -> np.ndarray:
        a = self.a
        if self.kind == "logistic":
            return _sigmoid(((Z - a["mean"]) / a["scale"]) @ a["coef"] + float(a["intercept"][0]))
        if self.kind == "gbm":
            return _sigmoid(self.margin(Z))
        Z = Z.astype(np.float32).astype(np.float64)                  # scikit-learn trees cast to float32
        n, rows = len(Z), np.arange(len(Z))
        total = np.zeros(n)
        for root in a["roots"]:
            node = np.full(n, root, dtype=np.int64)
            while True:
                lf = a["left"][node]
                active = lf != -1
                if not active.any():
                    break
                f = a["feature"][node]
                go_left = Z[rows, np.where(active, f, 0)] <= a["threshold"][node]
                node = np.where(active, np.where(go_left, lf, a["right"][node]), node)
            total += a["value"][node]
        return total / len(a["roots"])

    def margin(self, Z, chunk=2000):
        """Boosted trees: base + sum of leaf values. All trees of a row are walked together, so one row is fast too."""
        a, out = self.a, np.zeros(len(Z))
        roots, left, right = a["roots"], a["left"], a["right"]
        feat, thr, val = a["feature"], a["threshold"], a["value"]
        for s in range(0, len(Z), chunk):
            z = Z[s:s + chunk]
            node = np.broadcast_to(roots, (len(z), len(roots))).copy()
            rows = np.arange(len(z))[:, None]
            for _ in range(int(a["depth"][0])):
                f = feat[node]                                        # leaves point to themselves
                node = np.where(z[rows, f] <= thr[node], left[node], right[node])
            out[s:s + chunk] = float(a["base"][0]) + val[node].sum(1)
        return out
