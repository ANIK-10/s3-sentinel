"""OFFLINE: fit Stage 2 (supervised attack likelihood) on simulated attacks + real benign windows."""
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import KFold
from sentinel_core import contract as C
from sentinel_core.baselines import Baselines
from sentinel_core.features import build_matrix
from sentinel_core.stage2 import Stage2, PREFIX
from training.behaviours import BEHAVIOURS, attack_rows, behaviour_sequences
from training.common import PARAMS, oof_if_scores
from training.simulator import simulate, SCENARIOS


def auto_episodes(n_benign, target_ratio=0.5, lo=6, hi=60, n_scn=None):
    """Episodes per scenario so that attack windows are ~target_ratio x benign windows (avg ~5 windows/episode)."""
    return int(np.clip(round(target_ratio * n_benign / ((n_scn or len(SCENARIOS)) * 5)), lo, hi))


def _fit(kind, Z, y, seed, trees=100, depth=7, leaf=5):
    """Returns (sklearn model, arrays dict with the s2_ prefix)."""
    if kind == "logistic":
        mu, sd = Z.mean(0), Z.std(0)
        sd = np.where(sd < 1e-9, 1.0, sd)
        m = LogisticRegression(C=0.5, class_weight="balanced", max_iter=3000).fit((Z - mu) / sd, y)
        return m, {PREFIX + "mean": mu, PREFIX + "scale": sd, PREFIX + "coef": m.coef_[0].astype(np.float64),
                   PREFIX + "intercept": m.intercept_.astype(np.float64)}
    if kind == "forest":
        m = RandomForestClassifier(n_estimators=trees, max_depth=depth, min_samples_leaf=leaf, class_weight="balanced",
                                   random_state=seed, n_jobs=-1).fit(Z, y)
        left, right, feat, thr, val, roots, off = [], [], [], [], [], [], 0
        for est in m.estimators_:
            t = est.tree_
            leaf = t.children_left == -1
            v = t.value[:, 0, :]
            p1 = v[:, 1] / np.maximum(v.sum(1), 1e-12)
            roots.append(off)
            left.append(np.where(leaf, -1, t.children_left + off)); right.append(np.where(leaf, -1, t.children_right + off))
            feat.append(np.where(leaf, -1, t.feature)); thr.append(t.threshold); val.append(np.where(leaf, p1, 0.0))
            off += t.node_count
        return m, {PREFIX + "left": np.concatenate(left).astype(np.int64), PREFIX + "right": np.concatenate(right).astype(np.int64),
                   PREFIX + "feature": np.concatenate(feat).astype(np.int64), PREFIX + "threshold": np.concatenate(thr),
                   PREFIX + "value": np.concatenate(val), PREFIX + "roots": np.array(roots, dtype=np.int64)}
    raise ValueError(kind)


def real_rows(items, bl, sequences, seed, feats=None, copies=10):
    """Real attack windows -> stage-2 rows. Each sequence is transplanted onto a known principal at a time when it is
    active, so the model cannot learn 'foreign account' or 'odd date' instead of the behaviour.
    Only windows with >= 10 events carry a usable volume signal; single calls are left to the rules."""
    if not sequences:
        return np.zeros((0, len(feats or C.FEATURES) + 1))
    rng = np.random.default_rng(seed)
    act = {}
    for i in items:
        act.setdefault((i["principal"], i["ptype"]), []).append(int(i["window_start"]))
    cand = sorted(k for k, v in act.items() if len(v) >= 10 and k[1] != "anonymous") or sorted(act)
    X, keep = [], []
    for seq in sequences:
        t0 = min(int(w["window_start"]) for w in seq)
        for _ in range(copies):
            p, pt = cand[int(rng.integers(len(cand)))]
            sh = int(rng.choice(act[(p, pt)])) - t0
            new = [dict(w, window_start=int(w["window_start"]) + sh, first_ts=w["first_ts"] + sh,
                        last_ts=w["last_ts"] + sh,
                        **({} if w["ptype"] == "anonymous" else {"principal": p, "ptype": pt})) for w in seq]
            X.append(build_matrix(new, Baselines(bl), feats))
            keep += [w["total"] >= 10 for w in new]
    X = np.vstack(X)[np.array(keep, bool)]
    if not len(X):
        return np.zeros((0, len(feats or C.FEATURES) + 1))
    m = IsolationForest(**PARAMS).fit(build_matrix(items, Baselines(bl), feats))
    return Stage2.stack(X, -m.score_samples(X))


def stage2_dataset(items, bl, episodes=None, seed=7, scenarios=None, feats=None):
    """Simulate attacks into BENIGN `items`, return (Z, y, n_eps): Z = contract features + out-of-fold stage-1 score,
    y = 1 attack / 0 benign (grey windows dropped)."""
    n_eps = episodes or auto_episodes(len(items), n_scn=len(scenarios or SCENARIOS))
    aug, eps = simulate(items, seed=seed, episodes_per_scenario=n_eps, scenarios=scenarios)
    X = build_matrix(aug, Baselines(bl), feats)
    y = np.array([i["label"] for i in aug])
    keep = y != -1                                                   # grey windows are neither benign nor attack
    sc = oof_if_scores(X, (y == 0))
    return Stage2.stack(X, sc)[keep], (y[keep] == 1).astype(int), n_eps


def fit_stage2(items, bl, kind="logistic", episodes=None, seed=7, scenarios=None, feats=None,
               real_attacks=None):
    """items: BENIGN windows (list of dicts). Returns (arrays, manifest_section, diagnostics).
    scenarios: restrict the simulated attack types (used by the leave-one-scenario-out benchmark)."""
    Z, yk, n_eps = stage2_dataset(items, bl, episodes, seed, scenarios, feats)
    feats = list(feats or C.FEATURES)
    R = real_rows(items, bl, real_attacks, seed, feats)

    def plus(Z_, y_):                        # real attacks are extra positives: never part of the threshold data
        return (np.vstack([Z_, R]), np.r_[y_, np.ones(len(R), int)])
    if yk.sum() < 10 or (yk == 0).sum() < 10:
        raise ValueError("too few windows to fit stage 2")
    # out-of-fold probabilities (time-ordered) -> thresholds that hold on windows the model did not train on
    oof = np.zeros(len(Z))
    for a, b in KFold(5, shuffle=False).split(Z):
        m, arr = _fit(kind, *plus(Z[a], yk[a]), seed)
        oof[b] = Stage2(arr, kind).proba_z(Z[b])
    model, arrays = _fit(kind, *plus(Z, yk), seed)
    s2 = Stage2(arrays, kind)
    ref = model.predict_proba((Z - arrays[PREFIX + "mean"]) / arrays[PREFIX + "scale"] if kind == "logistic" else Z)[:, 1]
    diff = float(np.max(np.abs(ref - s2.proba_z(Z))))
    assert diff < 1e-6, f"numpy stage-2 disagrees with scikit-learn ({diff})"
    benign_oof = oof[yk == 0]
    section = {"kind": kind, "n_inputs": int(Z.shape[1]),
               "thresholds": {f"{b:g}": float(np.quantile(benign_oof, 1 - b / 100)) for b in C.THRESHOLD_BUDGETS},
               "default_budget_pct": 1.0,
               "trained_on": {"benign_windows": int((yk == 0).sum()), "attack_windows": int(yk.sum()),
                              "real_attack_rows": int(len(R)), "episodes_per_scenario": n_eps, "scenarios": sorted(scenarios or SCENARIOS), "seed": seed,
                              "note": "attacks are SIMULATED (training/simulator.py); thresholds from out-of-fold benign scores"},
               "max_numpy_vs_sklearn_diff": diff}
    return arrays, section, {"oof": oof, "y": yk}


FOREST = dict(trees=300, depth=8, leaf=4)          # enough trees that the result does not depend on the seed


def fit_stage2_behaviour(items, bl, X, oof_if, if_model, kind, seed, feats, real_attacks=None, per_behaviour=None, real_copies=10):
    """Stage 2 on behaviours. X / oof_if: benign rows and their out-of-fold stage-1 scores, normal identities first and
    then the same windows as a new identity (train_offline.prep). Returns (arrays, manifest_section)."""
    n = len(items)
    assert len(X) == 2 * n
    if n < 10:
        raise ValueError("too few windows to fit stage 2")
    per = per_behaviour or int(np.clip(round(n / 50), 40, 80))
    B = Baselines(bl)
    Xa, _ = attack_rows(behaviour_sequences(seed, per), items, B, feats, seed)
    Xr, _ = attack_rows([("real", s) for s in real_attacks or ()], items, B, feats, seed + 1, copies=real_copies, min_total=5)
    att = np.vstack([Xa, Xr])
    Zb, Za = Stage2.stack(X, oof_if), Stage2.stack(att, -if_model.score_samples(att))
    oof = np.zeros(len(Zb))
    for a, b in KFold(5, shuffle=False).split(np.zeros(n)):
        a, b = np.r_[a, a + n], np.r_[b, b + n]
        _, arr = _fit(kind, np.vstack([Zb[a], Za]), np.r_[np.zeros(len(a)), np.ones(len(Za))].astype(int), seed, **FOREST)
        oof[b] = Stage2(arr, kind).proba_z(Zb[b])
    Z, y = np.vstack([Zb, Za]), np.r_[np.zeros(len(Zb)), np.ones(len(Za))].astype(int)
    model, arrays = _fit(kind, Z, y, seed, **FOREST)
    ref = model.predict_proba((Z - arrays[PREFIX + "mean"]) / arrays[PREFIX + "scale"] if kind == "logistic" else Z)[:, 1]
    diff = float(np.max(np.abs(ref - Stage2(arrays, kind).proba_z(Z))))
    assert diff < 1e-6, f"numpy stage-2 disagrees with scikit-learn ({diff})"
    return arrays, {
        "kind": kind, "n_inputs": int(Z.shape[1]), "default_budget_pct": 1.0,
        "thresholds": {f"{b:g}": float(np.quantile(oof, 1 - b / 100)) for b in C.THRESHOLD_BUDGETS},
        "trained_on": {"benign_windows": n, "attack_windows": int(len(Za)), "real_attack_rows": int(len(Xr)),
                       "behaviours": list(BEHAVIOURS), "per_behaviour": per, "seed": seed,
                       "note": "attacks are SYNTHETIC behaviours carried out by known and new identities at normal times; "
                               "thresholds from out-of-fold normal windows, including identity dropout"},
        "max_numpy_vs_sklearn_diff": diff}
