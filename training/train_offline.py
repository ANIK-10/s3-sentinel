"""OFFLINE training (e.g. on a laptop). Produces a pickle-free artifact for the ML Scoring Lambda.

  python training/train_offline.py --logs my_normal_logs/ --out artifacts/v1 --version v1
Prints EXPECTED_MANIFEST_SHA256 - pin it in the Lambda so a tampered model file is refused.
Use the SAME Python/numpy major versions you deploy; scikit-learn is needed only here.
"""
import argparse, os, platform, sys, warnings
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import KFold
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel_core import contract as C
from sentinel_core.baselines import fit_baselines, Baselines
from sentinel_core.features import build_matrix, raw_value
from sentinel_core.iforest import export_sklearn, Forest
from sentinel_core.model_io import write_artifact
from training.logs import load_events
from training.windows import build_items
from training.behaviours import as_new_identity
from training.common import DEFAULT_FEATURES, FEATURE_CHOICES, PARAMS
from training.stage2_fit import fit_stage2, fit_stage2_behaviour


def train(items_df, version, trim=0.0, source="unspecified", stage2="forest", episodes=None, seed=7, scenarios=None,
          feats=None, anonymous="auto", real_attacks=None, quality=None, recipe="behaviour"):
    """stage2: 'logistic' | 'forest' | None (stage 1 only, the original behaviour).
    feats: subset of the contract to train on (default: DEFAULT_FEATURES = behaviour only).
    recipe: 'behaviour' = identity dropout + relocated behaviour attacks (training/behaviours.py); 'simulated' = the
    original volume simulator without dropout (kept for comparison).  real_attacks: window sequences added to stage 2's positives.
    anonymous: 'auto' (>=5 anonymous windows count as normal), 'alert' (always alert) or 'allow'."""
    if anonymous not in ("auto", "alert", "allow"):
        raise ValueError(f"unknown anonymous policy {anonymous!r}")
    if recipe not in ("behaviour", "simulated"):
        raise ValueError(f"unknown recipe {recipe!r}")
    behaviour = recipe == "behaviour" and scenarios is None      # scenario studies need the old simulator
    feats = list(feats or DEFAULT_FEATURES)
    items = items_df.sort_values("window_start").to_dict("records")
    if len(items) < 200:
        warnings.warn(f"only {len(items)} windows: collect more normal history for stable thresholds")

    def prep(its):
        # behaviour: a user without history is judged by everyone's habits, not by those of users of the same type (with
        # few users, 'the habits of IAM users' are one person's habits: identity by the back door)
        bl = fit_baselines(its, min_ptype=10 ** 9) if behaviour else fit_baselines(its)
        X = build_matrix(its, Baselines(bl), feats)
        n = len(X)
        if behaviour:                              # every window is also shown as done by someone with no history
            X = np.vstack([X, build_matrix(as_new_identity(its, seed), Baselines(bl), feats)])
        oof = np.zeros(len(X))
        for a, b in KFold(5, shuffle=False).split(np.zeros(n)):
            if behaviour:                          # both copies of a window stay in the same fold
                a, b = np.r_[a, a + n], np.r_[b, b + n]
            oof[b] = -IsolationForest(**PARAMS).fit(X[a]).score_samples(X[b])
        return bl, X, oof

    bl, X, oof = prep(items)
    if trim > 0:                                   # logs may contain an attack: drop the most unusual windows
        o = oof[:len(items)]
        keep = o <= np.quantile(o, 1 - trim)
        items = [it for it, k in zip(items, keep) if k]
        bl, X, oof = prep(items)
    model = IsolationForest(**PARAMS).fit(X)
    arrays = export_sklearn(model)
    ref = -model.score_samples(X)
    mine = Forest(arrays).score(X)
    assert np.max(np.abs(ref - mine)) < 1e-9, "numpy scorer disagrees with scikit-learn"
    med = np.median(X, 0)
    mad = np.median(np.abs(X - med), 0)
    limits = {c: float(max(f, max(float(it.get(c, 0) or 0) for it in items))) for c, f in C.RULE_FLOORS.items()}
    manifest = {
        "model_version": version, "contract_version": C.CONTRACT_VERSION, "features": feats,
        "thresholds": {f"{b:g}": float(np.quantile(oof, 1 - b / 100)) for b in C.THRESHOLD_BUDGETS},
        "default_budget_pct": 1.0, "rule_limits": limits,
        "anonymous_ok": anonymous == "allow" or (
            anonymous == "auto" and sum(it["ptype"] == "anonymous" for it in items) >= 5), "baselines": bl,
        "feat_med": [float(x) for x in med], "feat_mad": [float(x) for x in mad],
        "raw_med": {r: float(np.median([raw_value(it, r) for it in items])) for r in set(C.RAW_LABEL.values())},
        "training": {"windows": len(items), "principals": len({it["principal"] for it in items}),
                     "first_window": int(min(it["window_start"] for it in items)),
                     "last_window": int(max(it["window_start"] for it in items)), "source": source,
                     "trim": trim, "recipe": "behaviour" if behaviour else "simulated", "sklearn": sklearn.__version__, "numpy": np.__version__,
                     "python": platform.python_version(), "max_numpy_vs_sklearn_diff": float(np.max(np.abs(ref - mine)))}}
    if quality:
        manifest["quality"] = quality
    if stage2:
        if behaviour:
            s2_arrays, s2_section = fit_stage2_behaviour(items, bl, X, oof, model, stage2, seed, feats, real_attacks, episodes)
        else:
            s2_arrays, s2_section, _ = fit_stage2(items, bl, stage2, episodes, seed, scenarios, feats, real_attacks)
        arrays = {**arrays, **s2_arrays}
        manifest["stage2"] = s2_section
    return arrays, manifest


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", nargs="+", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--trim", type=float, default=0.0)
    ap.add_argument("--stage2", default="forest", choices=["logistic", "forest", "none"],
                    help="supervised 2nd stage trained on simulated attacks (default forest)")
    ap.add_argument("--episodes", type=int, default=None, help="simulated attack episodes per scenario (default auto)")
    ap.add_argument("--label-field", default=None, help="only for labelled research data")
    ap.add_argument("--attack-field", default=None)
    ap.add_argument("--benign-only", action="store_true", help="with --label-field: drop attack windows from training")
    ap.add_argument("--features", default="behaviour", choices=sorted(FEATURE_CHOICES),
                    help="'volume' and 'all' are for comparison only; check any result with training/pipeline.py")
    a = ap.parse_args()
    items = build_items(load_events(a.logs, a.label_field, a.attack_field))
    if a.benign_only:
        items = items[items.label == 0]
    arrays, manifest = train(items, a.version, a.trim, source=",".join(a.logs),
                              stage2=None if a.stage2 == "none" else a.stage2, episodes=a.episodes,
                              feats=FEATURE_CHOICES[a.features])
    h = write_artifact(a.out, arrays, manifest)
    print(f"{len(items)} windows -> {a.out}/model.npz + manifest.json")
    print("thresholds (score) by alert budget %:", {k: round(v, 3) for k, v in manifest["thresholds"].items()})
    if "stage2" in manifest:
        s2 = manifest["stage2"]
        print(f"stage 2 ({s2['kind']}): trained on {s2['trained_on']['benign_windows']} benign + "
              f"{s2['trained_on']['attack_windows']} synthetic attack windows; thresholds",
              {k: round(v, 3) for k, v in s2["thresholds"].items()})
    print(f"EXPECTED_MANIFEST_SHA256={h}")


if __name__ == "__main__":
    main()
