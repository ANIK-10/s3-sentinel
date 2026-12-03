"""OFFLINE. Train + compare MANY models on MANY datasets with one command and get a report you can trust.

  python training/benchmark.py --config configs/datasets.json --out reports
  python training/benchmark.py --demo --out reports            # no data needed (built-in synthetic account)

For every dataset in the config:
  1. benign windows are split by TIME (first 60 % train, last 40 % held-out test)
  2. fresh simulated attacks (8 scenarios, unseen seed) are injected into the held-out period -> labelled test set
  3. every model is trained on the train period only and scored on that test set at a 1 % false-alarm budget:
       iforest (deployed stage 1), lof, ocsvm, maxz (trivial z-score baseline)           - unsupervised
       stage2-logistic, stage2-forest (deployed stage 2), hgb (research only)            - supervised, simulated attacks
       two-stage Risk Decision (stage 1 + stage 2 + rules)                               - what the Lambda alerts on
  4. leave-one-scenario-out: stage 2 is retrained WITHOUT one attack type and tested on it (honest generalisation)
  5. if the dataset has real labels (test_paths) a second table scores the REAL attacks
"""
import argparse, json, os, sys, time, warnings
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.model_selection import KFold
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel_core import contract as C
from sentinel_core.baselines import Baselines
from sentinel_core.features import build_matrix
from sentinel_core.model_io import Artifact
from sentinel_core.stage2 import Stage2
from training.common import FEATURE_CHOICES, PARAMS
from training.evalkit import metrics, score_items
from training.logs import load_events
from training.simulator import HARD, SCENARIOS, simulate
from training.stage2_fit import auto_episodes, stage2_dataset
from training.train_offline import train
from training.windows import build_items

BUDGET = 1.0
VOLUME = FEATURE_CHOICES["volume"]        # this benchmark studies the original simulator; pipeline.py is the evaluation of record
Z_COLS = [VOLUME.index(f) for f in ("z_total", "z_put", "z_get", "z_delete")]


# ---------------------------------------------------------------- unsupervised model zoo (benign windows only)
class _SK:
    """Wrap an sklearn novelty detector; higher score = more anomalous."""
    def __init__(self, name, make, scale, deployable):
        self.name, self.make, self.scale, self.deployable = name, make, scale, deployable

    def fit(self, X):
        self.sc = StandardScaler().fit(X) if self.scale else None
        self.m = self.make().fit(self.sc.transform(X) if self.sc else X)
        return self

    def score(self, X):
        Xs = self.sc.transform(X) if self.sc else X
        return -self.m.score_samples(Xs) if hasattr(self.m, "score_samples") else -self.m.decision_function(Xs)


class _MaxZ:
    name, deployable = "maxz", True          # no training: the biggest robust z-score of any counter

    def fit(self, X): return self
    def score(self, X): return np.max(X[:, Z_COLS], axis=1)


def unsupervised_zoo():
    return [_SK("iforest", lambda: IsolationForest(**PARAMS), False, True),
            _SK("lof", lambda: LocalOutlierFactor(n_neighbors=20, novelty=True), True, False),
            _SK("ocsvm", lambda: OneClassSVM(nu=0.02, gamma="scale"), True, False), _MaxZ()]


def oof_threshold(det, X, budget=BUDGET):
    s = np.zeros(len(X))
    for a, b in KFold(5, shuffle=False).split(X):
        s[b] = _clone(det).fit(X[a]).score(X[b])
    return float(np.quantile(s, 1 - budget / 100))


def _clone(det):
    return _SK(det.name, det.make, det.scale, det.deployable) if isinstance(det, _SK) else _MaxZ()


# ---------------------------------------------------------------- data
def load_items(paths, label_field=None, attack_field=None):
    return build_items(load_events(paths, label_field, attack_field))


def synthetic_items(days=10):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests"))
    import synth
    from sentinel_core.events import normalize_event
    ev = pd.DataFrame([e for e in map(normalize_event, synth.normal(days=days)) if e])
    ev["label"], ev["attack_name"] = None, None
    return build_items(ev)


def time_split(items, frac=0.6):
    cut = np.quantile(items.window_start.values, frac)
    return items[items.window_start < cut], items[items.window_start >= cut]


def block_split(items, n_blocks=10, test_blocks=(2, 4, 7, 9)):
    """For data stitched from several periods/accounts (a plain time split would test on a different environment):
    cut the time-ordered windows into contiguous blocks and hold out some of them. Context stays intact inside a block."""
    items = items.sort_values("window_start").reset_index(drop=True)
    b = np.minimum(np.arange(len(items)) * n_blocks // len(items), n_blocks - 1)
    t = np.isin(b, test_blocks)
    return items[~t], items[t]


# ---------------------------------------------------------------- evaluation of one dataset
def evaluate_dataset(name, tr, te, real_test=None, real_pool=None, seed=1, loso=True, kinds=("logistic", "forest"),
                     log=print):
    t0 = time.time()
    tr_l, te_l = tr.to_dict("records"), te.to_dict("records")
    n_eps_te = max(10, auto_episodes(len(te_l)))
    aug, episodes = simulate(te_l, seed=1000 + seed, episodes_per_scenario=n_eps_te, time_range=(int(te.window_start.min()), int(te.window_start.max())))
    res = {"dataset": name, "train_windows": len(tr_l), "test_windows": len(te_l),
           "simulated_test": {"episodes": len(episodes), "attack_windows": int(sum(i["label"] == 1 for i in aug))}}
    arts = {}
    for k in kinds:
        arrays, manifest = train(tr, f"bench-{k}", source=name, stage2=k, seed=seed, feats=VOLUME, recipe="simulated")
        arts[k] = Artifact.from_arrays(manifest, arrays)
    art = arts[kinds[0]]
    rows = {}
    scored, X_te = score_items(art, aug, BUDGET)
    keep = (scored.label != -1).values
    y, ep, ws = scored.label.values[keep], scored.episode.values[keep], scored.window_start.values[keep]
    M = lambda flag: metrics(np.asarray(flag)[keep], y, ep, ws)
    Xb_tr = build_matrix(tr_l, art.baselines, art.feats)
    # unsupervised zoo
    for det in unsupervised_zoo():
        thr = oof_threshold(det, Xb_tr)
        d = _clone(det).fit(Xb_tr)
        rows[det.name] = {**M(d.score(X_te) >= thr), "deployable": det.deployable, "kind": "unsupervised"}
    rows["rules only"] = {**M(scored.rule_alert.values), "deployable": True, "kind": "rules"}
    # supervised stage 2 + the two-stage Risk Decision
    for k, a in arts.items():
        s, _ = score_items(a, aug, BUDGET)
        rows[f"stage2-{k}"] = {**M(s.s2_alert.values), "deployable": True, "kind": "supervised(simulated)"}
        rows[f"two-stage ({k}) Risk Decision"] = {**M(s.flagged.values), "deployable": True, "kind": "deployed"}
    s1, _ = score_items(Artifact(art.m | {"stage2": None}, art.forest, None), aug, BUDGET)
    rows["stage1 only (iforest) Risk Decision"] = {**M(s1.flagged.values), "deployable": True, "kind": "deployed (v1)"}
    # research-only gradient boosting on the same stage-2 training set
    Z, yk, _ = stage2_dataset(tr_l, art.m["baselines"], None, 7, feats=art.feats)
    oof = np.zeros(len(Z))
    mk = lambda: HistGradientBoostingClassifier(max_depth=4, max_iter=150, class_weight="balanced", random_state=0)
    for a_, b_ in KFold(5, shuffle=False).split(Z):
        oof[b_] = mk().fit(Z[a_], yk[a_]).predict_proba(Z[b_])[:, 1]
    hgb = mk().fit(Z, yk)
    t_h = float(np.quantile(oof[yk == 0], 1 - BUDGET / 100))
    rows["hgb (research only)"] = {**M(hgb.predict_proba(Stage2.stack(X_te, scored.if_score.values))[:, 1] >= t_h),
                                   "deployable": False, "kind": "supervised(simulated)"}
    res["models"] = {k: v for k, v in rows.items() if v}
    res["warnings"] = []
    fpr = rows["iforest"]["fpr"]
    if fpr > 3 * BUDGET / 100 + 0.02:
        res["warnings"].append(f"DISTRIBUTION SHIFT: the held-out benign windows trigger {fpr:.1%} false alarms at a {BUDGET}% budget. "
                               "Train and test look like different environments, so the simulated-attack numbers above are NOT "
                               "trustworthy (use split=\"blocks\" or more history).")
    # by scenario (episode recall of the deployed two-stage vs stage 1 only)
    scn = scored.attack_name.values[keep]
    res["by_scenario"] = {}
    for sname in sorted(SCENARIOS):
        m = (scn == sname) | (y == 0)
        mm = lambda f: metrics(np.asarray(f)[keep][m], y[m], ep[m], ws[m])
        res["by_scenario"][sname] = {"stage1_only": mm(s1.flagged.values).get("episode_recall"),
                                     **{f"two-stage ({k})": mm(score_items(a, aug, BUDGET)[0].flagged.values).get("episode_recall")
                                        for k, a in arts.items()},
                                     "first_window_two-stage": mm(scored.flagged.values).get("first_window_recall")}
    # leave-one-scenario-out: how does stage 2 do on an attack type it never saw?
    if loso:
        res["leave_one_scenario_out"] = {}
        for sname in sorted(SCENARIOS):
            others = [x for x in SCENARIOS if x != sname]
            row = {}
            for k in kinds:
                arrays, manifest = train(tr, "loso", source=name, stage2=k, seed=seed, feats=VOLUME, recipe="simulated", scenarios=others)
                s_, _ = score_items(Artifact.from_arrays(manifest, arrays), aug, BUDGET)
                m = (s_.attack_name.values == sname) | (s_.label.values == 0)
                row[f"two-stage ({k}) unseen"] = metrics(s_.flagged.values[m], s_.label.values[m], s_.episode.values[m],
                                                         s_.window_start.values[m]).get("episode_recall")
            res["leave_one_scenario_out"][sname] = row
    # real labels (e.g. ArielCyber merged_cloudtrail.json): train on the FULL benign pool, test on real attacks
    if real_test is not None and (real_test.label == 1).any():
        pool = real_pool if real_pool is not None else pd.concat([tr, te])
        real, n_real = {}, 0
        for k in kinds:
            arrays, manifest = train(pool, "real", source=name, stage2=k, seed=seed, feats=VOLUME, recipe="simulated")
            a = Artifact.from_arrays(manifest, arrays)
            s, X = score_items(a, real_test.to_dict("records"), BUDGET)
            k_ = (s.label != -1).values
            yy = s.label.values[k_]
            base = lambda flag: metrics(np.asarray(flag)[k_], yy)
            if not real:
                real["stage1 only (iforest) alert"] = base(s.if_alert.values)
                real["rules only"] = base(s.rule_alert.values)
                Xp = build_matrix(pool.to_dict("records"), a.baselines, a.feats)
                for det in unsupervised_zoo()[1:]:
                    real[det.name] = base(_clone(det).fit(Xp).score(X) >= oof_threshold(det, Xp))
                n_real = int(len(s))
            real[f"stage2-{k} alert"] = base(s.s2_alert.values)
            real[f"two-stage ({k}) Risk Decision"] = base(s.flagged.values)
        res["real_labels"] = {"test_windows": n_real, "attack_windows": int((real_test.label == 1).sum()), "models": real}
    res["seconds"] = round(time.time() - t0, 1)
    return res


# ---------------------------------------------------------------- report
def _tbl(rows, cols):
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    out += ["| " + " | ".join(str(r.get(c, "")) for c in cols) + " |" for r in rows]
    return "\n".join(out)


def to_markdown(results):
    md = ["# S3 Sentinel benchmark", "", f"Alert budget: {BUDGET}% of benign windows. Precision/recall/FPR are per 1-minute window; "
          "`episode_recall` = share of attack episodes with at least one window flagged; `first_window` = flagged in the very first "
          "minute (early warning). **Attacks in the held-out test are simulated** (training/simulator.py) unless a table says 'real labels'.", ""]
    for r in results:
        md += [f"## {r['dataset']}", ""] + [f"> **WARNING:** {w}" for w in r.get("warnings", [])] + [""]
        md += [ f"train windows {r['train_windows']}, held-out windows {r['test_windows']}, simulated test attacks: "
               f"{r['simulated_test']['episodes']} episodes / {r['simulated_test']['attack_windows']} windows (took {r['seconds']}s)", "",
               "### Models on the simulated held-out attacks", ""]
        rows = [{"model": k, **v} for k, v in r["models"].items()]
        md.append(_tbl(rows, ["model", "kind", "deployable", "precision", "recall", "fpr", "episode_recall", "first_window_recall", "median_delay_windows"]))
        md += ["", "### Episode recall by attack scenario", ""]
        cols = ["scenario"] + list(next(iter(r["by_scenario"].values())).keys())
        md.append(_tbl([{"scenario": k, **v} for k, v in r["by_scenario"].items()], cols))
        if "leave_one_scenario_out" in r:
            md += ["", "### Leave-one-scenario-out (stage 2 never saw this attack type)", "",
                   _tbl([{"scenario": k, **v} for k, v in r["leave_one_scenario_out"].items()], ["scenario"] + [c for c in next(iter(r["leave_one_scenario_out"].values()))])]
        if "real_labels" in r:
            rl = r["real_labels"]
            md += ["", f"### REAL labels ({rl['attack_windows']} attack windows of {rl['test_windows']})", "",
                   _tbl([{"model": k, **v} for k, v in rl["models"].items()], ["model", "precision", "recall", "fpr", "flagged"])]
        md.append("")
    return "\n".join(md)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", help="JSON file, see configs/datasets.example.json")
    ap.add_argument("--demo", action="store_true", help="built-in synthetic account, no files needed")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--kinds", nargs="+", default=["logistic", "forest"], choices=["logistic", "forest"])
    ap.add_argument("--no-loso", action="store_true")
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    if not a.config and not a.demo:
        ap.error("give --config or --demo")
    warnings.filterwarnings("ignore")
    os.makedirs(a.out, exist_ok=True)
    jobs = []
    if a.demo:
        jobs.append(dict(name="demo_synthetic", items=synthetic_items()))
    if a.config:
        base = os.path.dirname(os.path.abspath(a.config))
        for d in json.load(open(a.config))["datasets"]:
            P = lambda ps: [p if os.path.isabs(p) or os.path.exists(p) else os.path.join(base, p) for p in ps]
            lf, af = d.get("label_field"), d.get("attack_field")
            items = load_items(P(d["paths"]), lf, af)
            if d.get("benign_only", False) or (items.label == 1).any():
                items = items[items.label == 0]
            real = load_items(P(d["test_paths"]), lf, af) if d.get("test_paths") else None
            jobs.append(dict(name=d["name"], items=items, real=real, split=d.get("split", "time")))
    results = []
    for j in jobs:
        print(f"== {j['name']}: {len(j['items'])} benign windows", flush=True)
        tr, te = (block_split if j.get("split") == "blocks" else time_split)(j["items"])
        r = evaluate_dataset(j["name"], tr, te, j.get("real"), real_pool=j["items"], seed=a.seed, loso=not a.no_loso, kinds=tuple(a.kinds))
        results.append(r)
        json.dump(r, open(os.path.join(a.out, f"{j['name']}.json"), "w"), indent=1, default=float)
    md = to_markdown(results)
    open(os.path.join(a.out, "benchmark.md"), "w").write(md)
    print(md)


if __name__ == "__main__":
    main()
