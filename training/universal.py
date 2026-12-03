"""OFFLINE. One behaviour model for every account, then a personal copy for yours.

  python training/universal.py train --out artifacts/universal                # hours of virtual accounts, no logs needed
  python training/universal.py personalise --model artifacts/universal --logs my_logs/ --out artifacts/mine --version v1

train:       many virtual accounts (training/worlds.py). Habits are learned from each account's past and features are computed
             on its future, exactly as in production.  Stage 1 = isolation forest, stage 2 = monotone boosted trees.
personalise: learns YOUR principals' habits, rule limits and habitual changes, and raises the alert thresholds if your normal
             traffic needs it. The trees are not retrained, so a few days of history are enough to start.
"""
import argparse, bisect, os, platform, sys
import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel_core import contract as C
from sentinel_core.baselines import Baselines, fit_baselines, fit_recent
from sentinel_core.where import fit_where
from sentinel_core.control_plane import FLAGS
from sentinel_core.features import build_vector, raw_value
from sentinel_core.iforest import Forest, export_sklearn
from sentinel_core.model_io import Artifact, load_artifact, write_artifact
from sentinel_core.stage2 import PREFIX, Stage2
from training.behaviours import NEW, _merge
from training import worlds as W

NO_TYPE = 10 ** 9                          # never judge a user by "users of the same type"
H = C.HOUR_MINUTES * C.WINDOW_SECONDS
UP = {f for f in C.BEHAVIOUR13 if f.startswith(("z_", "nov_", "mix_", "seq_", "h1_", "flag", "top_", "over_"))} | {
    "pressure_t15", "sse_c_ratio", "denied_ratio", "rekey_ratio", "log_h1_obj", "log_h1_keys", "log_h1_bytes", "log_total", "log_get",
    "log_put", "log_delete", "log_unique_keys", "log_denied", "log_recon", "log_list"}          # more deviation is never less suspicious
BUDGETS = {"if": 0.1, "s2": 0.25}          # % of an average principal's normal windows each stage may alert on, by default
GBM = dict(max_iter=300, learning_rate=0.07, max_leaf_nodes=8, min_samples_leaf=60, l2_regularization=2.0, early_stopping=False)


# the three settings below were chosen on development data only: docs/EVALUATION_PROTOCOL.md, reports_universal/v2_selection_all_18.json
POP_Q = 0.7
ALLOWANCE = 2.0                            # log units; divided by the square root of the windows a principal was learned from
PRIOR = 6                                  # a principal's own habits outweigh the population's after this many windows
COLD = 5                                   # fewer earlier windows than this: a new identity
MATERIAL = 25                              # objects (or probing calls) an attack must have touched before a window counts as detectable


def population(seeds=range(990_000, 990_060), per=40, q=POP_Q, allowance=ALLOWANCE):
    """What users of S3 do in general: the yardstick for anyone without a history. 'Ever done' levels are those of a fairly
    busy principal (the q-th of all principals' own 99th percentiles), not of the busiest application."""
    rows, rng = [], np.random.default_rng(11)
    for s in seeds:
        ix = Index(W.account(s, days=7)[0])
        for v in ix.by.values():
            lo = int(rng.integers(0, max(1, len(v) - per)))
            rows += v[lo:lo + per]                               # contiguous: the last-hour statistics need neighbours
    b = fit_baselines(rows, min_principal=NO_TYPE, min_ptype=NO_TYPE)
    each = fit_recent(rows, 10)["principal"].values()
    rec = dict(b["recent"]["global"], **{k: [float(v) for v in np.quantile([r[k] for r in each], q, axis=0)] for k in ("top", "seq", "h_top")})
    return {"global": b["global"], "habits": b["habits"]["global"], "recent": rec, "allowance": float(allowance)}


def learn(items, pop):
    """Baselines of an account: its own principals, and the general population for everybody else. A principal with little
    history is judged partly by its own habits and partly by the population's (n observations against PRIOR)."""
    b = fit_baselines(items, min_principal=3, min_ptype=NO_TYPE)
    n = {p: r["n"] for p, r in b["recent"]["principal"].items()}

    def mix(a, g, k):
        w = k / (k + PRIOR)
        if isinstance(a, dict):
            return {x: a[x] if x == "n" else mix(a[x], g[x], k) for x in a}
        return [mix(x, y, k) for x, y in zip(a, g)] if isinstance(a, list) else w * a + (1 - w) * g
    # a 99th percentile seen over few windows is too low: raise a principal's own limits by allowance / sqrt(n) (log units)
    up = float(pop.get("allowance", 0.0))
    if up:
        for p, v in b["recent"]["principal"].items():
            for k in ("top", "seq", "h_top"):
                v[k] = [x + up / n[p] ** 0.5 for x in v[k]]
    b["principal"] = {p: mix(v, pop["global"], n[p]) for p, v in b["principal"].items()}
    for part, g in (("habits", pop["habits"]), ("recent", pop["recent"])):
        b[part]["principal"] = {p: mix(v, g, n[p]) for p, v in b[part]["principal"].items()}
    b["global"], b["habits"]["global"], b["recent"]["global"] = pop["global"], pop["habits"], pop["recent"]
    b["n"] = n
    if "where" in pop:                                                  # contract 1.4 models only: where this account works
        b["where"] = fit_where(items, account=pop["where"].get("account", True))
    return b


class Index:
    """Items per principal, sorted, for fast history look-ups."""
    def __init__(self, items):
        self.by = {}
        for it in items:
            self.by.setdefault(it["principal"], []).append(it)
        for v in self.by.values():
            v.sort(key=lambda i: i["window_start"])
        self.ws = {p: [int(i["window_start"]) for i in v] for p, v in self.by.items()}

    def between(self, p, lo, hi):
        """Items of p with lo < window_start < hi."""
        w = self.ws.get(p, [])
        return self.by.get(p, [])[bisect.bisect_right(w, lo):bisect.bisect_left(w, hi)]

    def history(self, it):
        return self.between(it["principal"], int(it["window_start"]) - H, int(it["window_start"]))


def rename(items, name, ptype=None):
    return [dict(i, principal=name, ptype=ptype or i["ptype"]) for i in items]


def place(seq, p, ptype, start, index, keep=True):
    """Attack windows moved to `start`, carried out by p on top of p's own work. -> (attack items, all items of p around them)."""
    atk = {}
    for w in seq:
        t = int(start) + int(w["window_start"]) - int(seq[0]["window_start"])
        a = dict(w, window_start=t, first_ts=t + w["first_ts"] % 60, last_ts=t + w["last_ts"] % 60, principal=p, ptype=ptype, label=1)
        own = index.between(p, t - 1, t + 1) if keep else []
        atk[t] = dict(_merge(a, own[0]), flags=sorted(set(a["flags"]) | set(own[0].get("flags") or ()))) if own else a
    ctx = [i for i in index.between(p, int(start) - H, max(atk) + 1) if int(i["window_start"]) not in atk] if keep else []
    return [atk[t] for t in sorted(atk)], ctx + list(atk.values())


def within_habits(x, pos):
    """True if a window stays inside what this principal normally does: nothing could tell it from normal work."""
    g = lambda f: x[pos[f]]
    return (max(g(f) for f in C.TOP if f in pos) <= 0.25 and max(g(f) for f in C.H1) <= 0.5 and max([g(f) for f in C.HABIT[:7] if f in pos] or [0]) < 0.9 and
            g("flags_t15") == 0 and g("sse_c_ratio") == 0 and
            ("where_new" not in pos or max(g("where_new"), g("where_cold"), g("where_new_b"), g("where_cold_b")) < 0.5))   # contract 1.4


def vectors(items, hist_of, bl, feats):
    X = np.zeros((len(items), len(feats)))
    for n, it in enumerate(items):
        X[n] = build_vector(it, hist_of(it), bl, feats)
    return X


def account_rows(seed, feats, pop, personas=None, per_principal=90, attacks=36, recent=4000, kinds=None):
    """Training rows of one virtual account: dict(Xn, wn, Xa, kind, who, persona). Contract 1.4 features (where) give the account
    a folder layout and aim every attack at some folders (training/worlds.py, add_where and aim)."""
    rng = np.random.default_rng([seed, 5])
    items, split = W.account(seed, personas=personas)
    where = not set(C.WHERE + ["top_qs"]).isdisjoint(feats)
    kinds = kinds or (W.ATTACKS14 if where else W.ATTACKS)
    lay, rng_w = (W.add_where(items, split, seed), np.random.default_rng([seed, 6])) if where else (None, None)
    ix = Index(items)
    past = [i for p, v in ix.by.items() for i in v[max(0, bisect.bisect_left(ix.ws[p], split) - recent):bisect.bisect_left(ix.ws[p], split)]]
    if len(past) < 50:
        return None
    bl = Baselines(learn(past, pop))
    neg, wn, pn, fut = [], [], [], {}                             # every principal weighs the same, however busy it is
    for p, v in ix.by.items():
        f = v[bisect.bisect_left(ix.ws[p], split + H):]
        if not f:
            continue
        fut[p] = f
        tot = np.array([i["total"] for i in f])
        top = np.argsort(-tot, kind="stable")[:per_principal // 3]
        rest = np.setdiff1d(np.arange(len(f)), top)
        pick = rng.choice(rest, min(len(rest), per_principal - len(top)), replace=False) if len(rest) else rest
        for k, wt in [(int(k), 1.0) for k in top] + [(int(k), len(rest) / max(len(pick), 1)) for k in pick]:
            neg.append(f[k]); wn.append(wt / len(f)); pn.append(f[k]["persona"])
    if not neg:
        return None
    pos = {f: n for n, f in enumerate(feats)}
    Xn = vectors(neg, ix.history, bl, feats)
    # policy: a new identity that stays quiet is normal; its first bulk job deserves one alert, so it is neither
    first = np.array([bl.n.get(it["principal"], 0) < COLD and not within_habits(x, pos) for it, x in zip(neg, Xn)], bool)
    neg_w, neg_p = list(wn), list(pn)
    # identity dropout: the same normal activity by someone without a history
    drop = [k for k in range(len(neg)) if rng.random() < 0.3]
    Xd = np.zeros((len(drop), len(feats)))
    for n, k in enumerate(drop):
        Xd[n] = build_vector(dict(neg[k], principal=NEW), rename(ix.history(neg[k]), NEW), bl, feats)
    quiet = np.array([within_habits(x, pos) for x in Xd], bool) if len(Xd) else np.zeros(0, bool)
    Xd, drop = Xd[quiet], [k for k, ok in zip(drop, quiet) if ok]
    n_first, keep = int(first.sum()), ~first
    Xn, wn, pn = Xn[keep], list(np.array(wn)[keep]), [p for p, ok in zip(pn, keep) if ok]
    if not len(Xn):
        return None
    wd, pd_ = [neg_w[k] for k in drop], [neg_p[k] for k in drop]
    who, Xa, kind, by, hard = sorted(fut), [], [], [], []
    for n in range(attacks if who else 0):
        k = kinds[n % len(kinds)]
        seq = W.attack(k, rng)
        u = rng.random()
        p = who[int(rng.integers(len(who)))]
        if lay:
            seq = W.aim(seq, lay, p, u < 0.2, k, rng_w)
        f = fut[p]
        start = int(f[int(rng.integers(len(f)))]["window_start"]) + (60 * int(rng.integers(0, 600)) if rng.random() < 0.3 else 0)
        new = u < 0.2
        atk, ctx = place(seq, NEW, str(rng.choice(["iamuser", "assumedrole"])), start, ix, False) if new else place(seq, p, f[0]["ptype"], start, ix)
        cx = Index(ctx)
        done = 0
        for a, w in zip(atk, seq):
            done += w["get_count"] + w["put_count"] + w["delete_count"] + w["recon_count"] // 2 + w["denied_count"]
            if done < (MATERIAL if k.split("_")[0] not in ("slow", "drip") else 4 * MATERIAL) and not w["flags"] and not w["sse_c_count"]:
                continue                                         # too little has happened yet: neither attack nor normal
            Xa.append(build_vector(a, cx.history(a), bl, feats)); kind.append(k); by.append("new" if new else f[0]["persona"])
            hard.append(bool(within_habits(Xa[-1], pos)))
    return dict(Xn=np.vstack([Xn, Xd]), wn=np.r_[wn, wd], pn=pn + pd_, first=n_first,
                Xa=np.array(Xa).reshape(len(Xa), len(feats)), kind=kind, by=by, hard=np.array(hard, bool))


def _job(a):
    return account_rows(*a)


def accounts(seeds, pop, feats=tuple(C.BEHAVIOUR13), workers=None):
    """account_rows for many virtual accounts, on all processor cores."""
    from concurrent.futures import ProcessPoolExecutor
    with ProcessPoolExecutor(workers or max(1, (os.cpu_count() or 2) // 2)) as ex:
        return [r for r in ex.map(_job, [(s, list(feats), pop) for s in seeds], chunksize=4) if r]


def stack_rows(rows):
    return (np.vstack([r["Xn"] for r in rows]), np.concatenate([r["wn"] for r in rows]), np.vstack([r["Xa"] for r in rows]),
            np.repeat(np.arange(len(rows)), [len(r["Xn"]) for r in rows]), np.repeat(np.arange(len(rows)), [len(r["Xa"]) for r in rows]))


def fit_gbm(Z, y, w, feats, seed, monotone=True, **kw):
    cst = [int(f in UP) for f in feats] + [1] if monotone else None
    return HistGradientBoostingClassifier(random_state=seed, monotonic_cst=cst, **{**GBM, **kw}).fit(Z, y, sample_weight=w)


def export_gbm(models):
    """Average of several boosted models (in log-odds) as one flat set of trees for sentinel_core.stage2."""
    k, left, right, feat, thr, val, roots, off, depth, base = len(models), [], [], [], [], [], [], 0, 1, 0.0
    for m in models:
        base += float(np.ravel(m._baseline_prediction)[0]) / k
        for (tree,) in m._predictors:
            n = tree.nodes
            leaf = n["is_leaf"].astype(bool)
            me = np.arange(len(n)) + off
            roots.append(off)
            left.append(np.where(leaf, me, n["left"].astype(np.int64) + off)); right.append(np.where(leaf, me, n["right"].astype(np.int64) + off))
            feat.append(np.where(leaf, 0, n["feature_idx"]).astype(np.int64)); thr.append(np.where(leaf, 0.0, n["num_threshold"]))
            val.append(np.where(leaf, n["value"], 0.0) / k)
            off, depth = off + len(n), max(depth, int(n["depth"].max()))
    return {PREFIX + a: b for a, b in dict(
        left=np.concatenate(left), right=np.concatenate(right), feature=np.concatenate(feat), threshold=np.concatenate(thr),
        value=np.concatenate(val), roots=np.array(roots, np.int64), depth=np.array([depth]), base=np.array([base])).items()}


def wq(v, w, q):
    """Weighted quantile."""
    o = np.argsort(v)
    c = np.cumsum(w[o])
    return float(v[o][min(np.searchsorted(c, q * c[-1]), len(v) - 1)])


def fit_universal(rows, cal, feats, pop, seed=7, bags=5, monotone=True, pos=0.2, version="universal", note=None, **kw):
    """rows / cal: account_rows of training and of calibration accounts (never trained on). -> (arrays, manifest)"""
    Xn, wn, Xa, gn, ga = stack_rows(rows)
    wa = np.concatenate([r.get("wa", np.ones(len(r["Xa"]))) for r in rows])   # weight of each attack row (1 unless real data is weighted)
    soft = ~np.concatenate([r["hard"] for r in rows])                  # attacks inside a user's habits teach nothing but distrust
    Xa, ga, wa = Xa[soft], ga[soft], wa[soft]
    rng = np.random.default_rng(seed)
    sub = rng.choice(len(Xn), min(len(Xn), 30000), replace=False, p=wn / wn.sum()) if len(Xn) > 30000 else np.arange(len(Xn))
    iso = IsolationForest(n_estimators=300, max_samples=min(512, len(sub)), random_state=seed, n_jobs=-1).fit(Xn[sub])
    arrays = export_sklearn(iso)
    forest = Forest(arrays)
    sn, sa = -iso.score_samples(Xn), -iso.score_samples(Xa)
    diff = float(np.max(np.abs(forest.score(Xn[:2000]) - sn[:2000])))
    assert diff < 1e-9
    Z, y = np.vstack([Stage2.stack(Xn, sn), Stage2.stack(Xa, sa)]), np.r_[np.zeros(len(Xn), int), np.ones(len(Xa), int)]
    w = np.r_[wn, wa]
    w[y == 1] *= pos * w[y == 0].sum() / w[y == 1].sum()
    w *= len(w) / w.sum()
    g, models = np.r_[gn, ga], []
    for b in range(bags):
        n = np.bincount(np.random.default_rng([seed, b]).integers(0, len(rows), len(rows)), minlength=len(rows)) if bags > 1 else np.ones(len(rows))
        m = n[g] > 0
        models.append(fit_gbm(Z[m], y[m], w[m] * n[g][m], feats, seed + b, monotone, **kw))
    arrays.update(export_gbm(models))
    s2 = Stage2(arrays, "gbm")
    ref = np.mean([m.decision_function(Z[:3000]) for m in models], 0)
    diff2 = float(np.max(np.abs(ref - s2.margin(Z[:3000]))))
    assert diff2 < 1e-9, diff2
    Cn, cw, *_ = stack_rows(cal)
    cs = forest.score(Cn)
    cp = s2.proba(Cn, cs)
    q = lambda v: {f"{b:g}": wq(v, cw, 1 - b / 100) for b in C.THRESHOLD_BUDGETS}
    med = np.median(Xn, 0)
    manifest = {"model_version": version, "contract_version": C.CONTRACT_VERSION, "features": list(feats), "thresholds": q(cs),
                "default_budget_pct": 1.0, "budgets": dict(BUDGETS), "rule_limits": {c: float(f) for c, f in C.RULE_FLOORS.items()},
                "anonymous_ok": False, "flags_normal": {}, "personalised": False,
                "feat_med": [float(x) for x in med], "feat_mad": [float(x) for x in np.median(np.abs(Xn - med), 0)],
                "raw_med": {r: 0.0 for r in set(C.RAW_LABEL.values())},
                "stage2": {"kind": "gbm", "n_inputs": int(Z.shape[1]), "thresholds": q(cp), "default_budget_pct": 1.0, "monotone": bool(monotone),
                           "trained_on": {"accounts": len(rows), "normal_rows": len(Xn), "attack_rows": len(Xa), "calibration_accounts": len(cal),
                                          "bags": bags, "seed": seed, "note": note or "virtual accounts only (training/worlds.py)"},
                           "max_numpy_vs_sklearn_diff": diff2},
                "training": {"recipe": "universal", "sklearn": sklearn.__version__, "numpy": np.__version__, "python": platform.python_version(),
                             "max_numpy_vs_sklearn_diff": diff},
                "quality": {"verdict": "NOT PERSONALISED", "deployable": False}}
    manifest["population"] = pop
    manifest["baselines"] = {"principal": {}, "ptype": {}, "global": pop["global"], "hours": {},
                             "habits": {"principal": {}, "ptype": {}, "global": pop["habits"]}, "recent": {"principal": {}, "global": pop["recent"]}}
    return arrays, manifest


def local_scores(art, items, bl):
    ix = Index(items)
    X = vectors(items, ix.history, bl, art.feats)
    s = art.forest.score(X)
    return s, art.stage2.proba(X, s)


MIN_CAL = 300                        # fewer out-of-sample windows than this say nothing about a 0.5% tail


def personalise(manifest, arrays, items, version, anonymous="alert", calibrate=0.3, source="unspecified", quality=None):
    """items: this account's own normal windows (list of dicts). Returns a new manifest; the model arrays do not change."""
    items = sorted((i for i in items if i.get("label", 0) != 1), key=lambda i: i["window_start"])
    if len(items) < 30:
        raise ValueError(f"only {len(items)} windows: at least 30 are needed to learn any habit")
    art = Artifact.from_arrays(manifest, arrays)
    m = dict(manifest, model_version=version, personalised=True)
    k = int(len(items) * (1 - calibrate))
    note = f"{len(items) - k} out-of-sample windows"
    if len(items) - k >= MIN_CAL and k >= 30:
        # earlier windows teach the habits, later ones show how unusual normal life looks. Thresholds may rise, never fall, and
        # not beyond the 0.1% level: an attack hidden in the history must not be able to switch the detector off
        s, p = local_scores(art, items, Baselines(learn(items[:k], manifest["population"])))
        for key, v, t in (("thresholds", s[k:], manifest["thresholds"]), (None, p[k:], manifest["stage2"]["thresholds"])):
            new = {b: float(min(max(x, np.quantile(v, 1 - float(b) / 100)), max(t["0.1"], x))) for b, x in t.items()}
            if key:
                m[key] = new
            else:
                m["stage2"] = dict(manifest["stage2"], thresholds=new)
    else:
        note += ": too few to calibrate, universal thresholds kept"
    m["baselines"] = learn(items, manifest["population"])
    m["rule_limits"] = {c: float(max(f, max(float(i.get(c, 0) or 0) for i in items))) for c, f in C.RULE_FLOORS.items()}
    m["anonymous_ok"] = anonymous == "allow" or (anonymous == "auto" and sum(i["ptype"] == "anonymous" for i in items) >= 5)
    seen = {}
    for i in items:
        for f in i.get("flags") or ():
            seen.setdefault(f, {}).setdefault(i["principal"], set()).add(int(i["window_start"]) // 86400)
    # a change is habitual only if this principal made it on at least three different days
    m["flags_normal"] = {f: sorted(p for p, d in v.items() if len(d) >= 3) for f, v in seen.items() if f in FLAGS}
    m["raw_med"] = {r: float(np.median([raw_value(i, r) for i in items])) for r in set(C.RAW_LABEL.values())}
    m["training"] = dict(manifest["training"], source=source, windows=len(items), principals=len({i["principal"] for i in items}),
                         first_window=int(items[0]["window_start"]), last_window=int(items[-1]["window_start"]), calibration=note)
    m["quality"] = quality or {"verdict": "UNCHECKED", "deployable": False}
    return m


def main(argv=None):
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter, description=__doc__)
    ap.add_argument("cmd", choices=["train", "personalise"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--accounts", type=int, default=700)
    ap.add_argument("--calibration", type=int, default=120)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--model")
    ap.add_argument("--logs", nargs="+")
    ap.add_argument("--version", default="v1")
    ap.add_argument("--anonymous", default="alert", choices=["alert", "auto", "allow"])
    a = ap.parse_args(argv)
    if a.cmd == "train":
        pop = population()
        rows, cal = accounts(range(1000, 1000 + a.accounts), pop), accounts(range(500_000, 500_000 + a.calibration), pop)
        arrays, manifest = fit_universal(rows, cal, C.BEHAVIOUR13, pop, a.seed)
    else:
        if not (a.model and a.logs):
            ap.error("personalise needs --model and --logs")
        from training.logs import load_events
        from training.quality import audit
        from training.windows import build_items
        st = {}
        df = build_items(load_events(a.logs, stats=st))
        with open(f"{a.model}/manifest.json", "rb") as f, open(f"{a.model}/model.npz", "rb") as g:
            mb, nb = f.read(), g.read()
        base = load_artifact(mb, nb)
        with np.load(f"{a.model}/model.npz", allow_pickle=False) as z:
            arrays = {k: z[k] for k in z.files}
        q = audit(df, st)
        manifest = personalise(base.m, arrays, df.to_dict("records"), a.version, a.anonymous, source=",".join(a.logs),
                               quality=dict(q, deployable=False, note="run training/pipeline.py checks before deploying"))
        print(f"{q['verdict']}: {'; '.join(q['reasons']) or 'data checks passed'}")
    print(f"EXPECTED_MANIFEST_SHA256={write_artifact(a.out, arrays, manifest)}")


if __name__ == "__main__":
    main()
