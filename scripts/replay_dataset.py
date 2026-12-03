"""Replay a labelled dataset through the Lambda scoring path (numpy scorer + store history + risk decision).
Dev tool: needs pandas+scikit-learn.  python scripts/replay_dataset.py --data-dir raw   (base.json, train_labeled.json, merged_cloudtrail.json)"""
import argparse, os, sys
import pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel_core.model_io import Artifact
from sentinel_core.iforest import Forest
from sentinel_core.risk import rule_hits
from lambda_fn.ml_scoring_handler import score_window
from lambda_fn.store import LocalStore
from training.logs import load_events
from training.train_offline import train
from training.windows import build_items

ap = argparse.ArgumentParser(); ap.add_argument("--data-dir", default="raw"); ap.add_argument("--out", default=None)
a = ap.parse_args()
kw = dict(label_field="should_sample", attack_field="attack_name")
W = {n: build_items(load_events(f"{a.data_dir}/{f}", **kw)) for n, f in
     [("base", "base.json"), ("train", "train_labeled.json"), ("test", "merged_cloudtrail.json")]}
fit = pd.concat([W["base"], W["train"][W["train"].label == 0]], ignore_index=True)
arrays, manifest = train(fit, "replay", source="base+train(benign)")
art = Artifact(manifest, Forest(arrays))
if a.out:
    from sentinel_core.model_io import write_artifact
    print("EXPECTED_MANIFEST_SHA256=" + write_artifact(a.out, arrays, manifest))
test = W["test"]
store = LocalStore(test.to_dict("records"))
cfgs = {"default (rule-only alerts left to existing Lambda)": dict(include_rule_only=False),
        "also alert on rule-only hits": dict(include_rule_only=True)}
for name, extra in cfgs.items():
    store = LocalStore(test.to_dict("records"))
    c = dict(budget=1.0, settle=0, lookback=1, cooldown=600, min_risk="medium", **extra)
    sent, res = [], []
    for ws in sorted(test.window_start.unique()):
        res += score_window(store, art, int(ws), c, sent.append)
    r = pd.DataFrame(res).merge(test[["principal", "window_start", "label", "attack_name"]], on=["principal", "window_start"])
    flagged = r.risk.isin(["medium", "high"]) | (extra["include_rule_only"] & (r.risk == "low"))
    ml = r.ml_alert.astype(bool); y = r.label == 1
    m = lambda p: tuple(float(v) for v in (round((p & y).sum() / max(p.sum(), 1), 2), round((p & y).sum() / y.sum(), 2), round((p & ~y).sum() / (~y).sum(), 4)))
    print(f"\n== {name}\n  windows={len(r)} attack_windows={int(y.sum())}")
    print(f"  ML only            precision/recall/FPR = {m(ml)}")
    print(f"  Risk Decision      precision/recall/FPR = {m(flagged)}   (flagged windows={int(flagged.sum())})")
    print(f"  SNS notifications sent = {len(sent)} (cooldown 10 min groups repeated windows of one incident)")
    print("  recall by scenario:", {k: round(float(flagged[(r.attack_name == k)].mean()), 2) for k in sorted(set(r.attack_name) - {''})})
