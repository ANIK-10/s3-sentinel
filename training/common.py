"""Shared offline helpers (scikit-learn allowed here, never in the Lambda)."""
from contextlib import contextmanager
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import KFold
from sentinel_core import contract as C

# 'behaviour' is what models are trained on unless you ask otherwise. The others are kept for comparison only: 'volume'
# (the original 36) mostly recognised WHO was acting, 'all' also recognised WHEN (README, "Trained on behaviour").
DEFAULT_FEATURES = C.BEHAVIOUR
FEATURE_CHOICES = {"behaviour": C.BEHAVIOUR, "volume": C.CORE + C.CONTEXT + C.BASELINE, "all": C.FEATURES}

PARAMS = dict(n_estimators=300, max_samples=256, contamination="auto", random_state=42, n_jobs=-1)



@contextmanager
def forest_seed(seed):
    """Train with another Isolation Forest seed, to measure how much a result depends on luck."""
    old = PARAMS["random_state"]
    PARAMS["random_state"] = seed
    try:
        yield
    finally:
        PARAMS["random_state"] = old


def oof_if_scores(X, fit_mask, n_splits=5, params=None):
    """Stage-1 anomaly score for EVERY row, each from a forest that never saw that row's fold.
    Rows must be time-ordered. The forest is fitted only on rows where fit_mask is True (benign, non-grey)."""
    params = params or PARAMS
    out = np.zeros(len(X))
    for a, b in KFold(n_splits, shuffle=False).split(X):
        a = a[fit_mask[a]]
        out[b] = -IsolationForest(**params).fit(X[a]).score_samples(X[b])
    return out
