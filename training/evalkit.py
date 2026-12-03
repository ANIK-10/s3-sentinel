"""OFFLINE evaluation kit shared by the benchmark and the CLI: score windows with an Artifact exactly like the
Lambda does (same features, thresholds, rules, Risk Decision) but vectorised, and compute metrics."""
import numpy as np
import pandas as pd
from sentinel_core import contract as C
from sentinel_core.features import build_matrix
from sentinel_core.risk import decide, is_log_delivery, rule_hits


def score_items(art, items, budget=None, s2_budget=None):
    """items: list of window dicts (time order not required). Returns a DataFrame aligned with the sorted items."""
    s2_budget = s2_budget if s2_budget is not None else budget if budget is not None else art.budget("s2")
    budget = budget if budget is not None else art.budget("if")
    items = sorted(items, key=lambda i: (int(i["window_start"]), i["principal"]))
    X = build_matrix(items, art.baselines, art.feats)
    sc = art.forest.score(X)
    thr = art.threshold(budget)
    p2 = art.stage2.proba(X, sc) if art.stage2 is not None else np.full(len(X), np.nan)
    t2 = art.s2_threshold(s2_budget) if art.stage2 is not None else np.inf
    rules = [rule_hits(i, art) for i in items]
    skip = art.horizon_minutes > max(C.CONTEXT_MINUTES)      # contract 1.3 models: AWS log delivery is not scored
    hist, rows = {}, []
    for n, it in enumerate(items):                       # prior ML alerts of the same principal in the last 3 minutes
        ws, p = int(it["window_start"]), it["principal"]
        if_a, s2_a = bool(sc[n] >= thr), bool(p2[n] >= t2)
        if skip and is_log_delivery(it):
            if_a = s2_a = False
            rules[n] = []
        ml = if_a or s2_a
        prior = sum(1 for (w, a) in hist.get(p, []) if ws - 3 * C.WINDOW_SECONDS <= w < ws and a)
        d = decide(ml, rules[n], prior, False, models_agree=if_a and s2_a)
        hist.setdefault(p, []).append((ws, ml))
        rows.append((if_a, s2_a, ml, bool(rules[n]), d["risk"]))
    r = pd.DataFrame(rows, columns=["if_alert", "s2_alert", "ml_alert", "rule_alert", "risk"])
    r["flagged"] = r.risk.isin(["medium", "high"])
    r["if_score"], r["s2_prob"] = sc, p2
    for k in ("principal", "window_start", "label", "attack_name", "episode"):
        r[k] = [i.get(k, "" if k == "attack_name" else -1) for i in items]
    return r, X


def metrics(flag, y, ep=None, ws=None):
    """Window-level precision / recall / FPR (+ episode-level detection when episode ids are given).
    flag, y: arrays over windows with y in {0, 1} only (drop grey -1 windows before calling)."""
    flag, y = np.asarray(flag, bool), np.asarray(y) == 1
    tp, fp = int((flag & y).sum()), int((flag & ~y).sum())
    out = {"windows": int(len(y)), "attack_windows": int(y.sum()), "flagged": int(flag.sum()),
           "precision": round(tp / max(flag.sum(), 1), 3), "recall": round(tp / max(y.sum(), 1), 3),
           "fpr": round(fp / max((~y).sum(), 1), 4)}
    if ep is not None and y.any():
        ep, ws = np.asarray(ep), np.asarray(ws)
        det, first, delay = 0, 0, []
        eps = [e for e in np.unique(ep[y]) if e >= 0]
        for e in eps:
            m = y & (ep == e)
            order = np.argsort(ws[m]); f = flag[m][order]
            if f.any():
                det += 1; delay.append(int(np.argmax(f))); first += int(f[0])
        out.update(episodes=len(eps), episode_recall=round(det / max(len(eps), 1), 3),
                   first_window_recall=round(first / max(len(eps), 1), 3),
                   median_delay_windows=(float(np.median(delay)) if delay else None))
    return out
