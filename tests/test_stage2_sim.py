import copy, os, sys, tempfile
import numpy as np
import pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import synth
from sentinel_core import contract as C
from sentinel_core.events import normalize_event
from sentinel_core.model_io import Artifact, load_artifact, write_artifact
from training.evalkit import metrics, score_items
from training.simulator import SCENARIOS, simulate
from training.train_offline import train
from training.windows import build_items
from lambda_fn.ml_scoring_handler import score_window
from lambda_fn.store import LocalStore


def _benign(days=6):
    ev = pd.DataFrame([e for e in map(normalize_event, synth.normal(days=days)) if e])
    ev["label"], ev["attack_name"] = None, None
    return build_items(ev)


def test_simulator_contract():
    items = _benign().to_dict("records")
    before = copy.deepcopy(items)
    a1, e1 = simulate(items, seed=3, episodes_per_scenario=4)
    a2, e2 = simulate(items, seed=3, episodes_per_scenario=4)
    assert items == before, "simulate() must not modify its input"
    assert a1 == a2 and e1 == e2, "same seed must give the same attacks"
    assert {e["scenario"] for e in e1} == set(SCENARIOS) and len(e1) == 4 * len(SCENARIOS)
    labs = {i["label"] for i in a1}
    assert labs <= {-1, 0, 1} and 1 in labs
    known = {i["principal"] for i in items} | {"anonymous"}
    assert {i["principal"] for i in a1} <= known, "default: attackers use identities that already exist"
    for i in a1:
        if i["attack_name"] in ("sse_c_overwrite", "low_and_slow_sse_c") and i["label"] == 1:
            assert i["sse_c_count"] > 0 and i["put_count"] >= i["sse_c_count"]
        if i["label"] == 1:
            assert i["episode"] >= 0 and i["total"] >= max(i["put_count"], i["get_count"], i["delete_count"]) * 0.999
    assert len(a1) >= len(items) and all(x["window_start"] % C.WINDOW_SECONDS == 0 for x in a1)


def test_stage2_numpy_equals_sklearn_and_roundtrip():
    items = _benign()
    for kind in ("logistic", "forest"):
        arrays, manifest = train(items, f"t-{kind}", stage2=kind, episodes=6)
        assert manifest["stage2"]["max_numpy_vs_sklearn_diff"] < 1e-6
        with tempfile.TemporaryDirectory() as d:
            pin = write_artifact(d, arrays, manifest)
            art = load_artifact(open(f"{d}/manifest.json", "rb").read(), open(f"{d}/model.npz", "rb").read(), pin)
            assert art.stage2 is not None and art.stage2.kind == kind
            assert art.s2_threshold(1) > 0
            bad = open(f"{d}/model.npz", "rb").read()
            try:
                load_artifact(open(f"{d}/manifest.json", "rb").read(), bad[:-1] + b"x", pin); raise AssertionError("tamper")
            except ValueError:
                pass


def test_old_stage1_only_artifact_still_loads():
    d = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "artifacts", "example_v1_NOT_FOR_PRODUCTION")
    art = load_artifact(open(f"{d}/manifest.json", "rb").read(), open(f"{d}/model.npz", "rb").read())
    assert art.stage2 is None and art.threshold(1) > 0


def test_benchmark_scoring_equals_lambda_path():
    """The vectorised evaluator used for reports must make the same decisions as the Lambda's score_window."""
    tr = _benign(6)
    arrays, manifest = train(tr, "p", stage2="forest", episodes=6)
    art = Artifact.from_arrays(manifest, arrays)
    aug, _ = simulate(_benign(3).to_dict("records"), seed=9, episodes_per_scenario=3)
    scored, _ = score_items(art, aug, 1.0)
    store = LocalStore(aug)
    c = dict(budget=1.0, s2_budget=1.0, settle=0, lookback=1, cooldown=600, min_risk="medium", include_rule_only=False)
    got = {}
    for ws in sorted({i["window_start"] for i in aug}):
        for r in score_window(store, art, int(ws), c, lambda r: None):
            got[(r["principal"], r["window_start"])] = r["risk"]
    want = {(p, w): k for p, w, k in zip(scored.principal, scored.window_start, scored.risk)}
    assert got == want, sum(got[k] != want[k] for k in want)


def test_metrics_helper():
    m = metrics([1, 1, 0, 0, 1], [1, 1, 1, 0, 0], ep=[0, 0, 1, -1, -1], ws=[0, 60, 0, 0, 0])
    assert m["recall"] == round(2 / 3, 3) and m["fpr"] == 0.5 and m["episode_recall"] == 0.5 and m["first_window_recall"] == 0.5


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            f(); print("ok", n)
