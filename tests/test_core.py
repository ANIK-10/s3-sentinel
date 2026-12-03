import os, sys, io
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sklearn.ensemble import IsolationForest
from sentinel_core import contract as C
from sentinel_core.baselines import Baselines, fit_baselines
from sentinel_core.features import build_vector
from sentinel_core.iforest import Forest, export_sklearn
from sentinel_core.model_io import load_artifact, write_artifact, sha256


def test_numpy_forest_matches_sklearn():
    rng = np.random.default_rng(0)
    X = np.c_[rng.normal(size=(600, 6)), rng.integers(0, 3, 600)]
    m = IsolationForest(n_estimators=120, max_samples=256, random_state=3).fit(X)
    f = Forest(export_sklearn(m))
    Q = np.r_[X[:200], rng.normal(5, 3, (50, 7))]
    assert np.max(np.abs(-m.score_samples(Q) - f.score(Q))) < 1e-9


def _item(**kw):
    d = dict(principal="role/a", ptype="assumedrole", window_start=6000, total=50, put_count=50, get_count=0,
             delete_count=0, delete_version_count=0, list_count=0, recon_count=0, admin_count=0, sse_c_count=50,
             denied_count=0, unique_keys=40, unique_buckets=2, first_ts=6000, last_ts=6009)
    d.update(kw); return d


def test_feature_vector_hand_checked():
    bl = Baselines(fit_baselines([_item(principal='role/other', window_start=60 * i, total=2, put_count=1, get_count=1) for i in range(30)]))
    hist = [_item(window_start=6000 - 60, total=10, put_count=10, get_count=0),
            _item(window_start=6000 - 600, total=100, put_count=100, get_count=0)]       # only inside the 15-min horizon
    x = build_vector(_item(), hist, bl)
    f = dict(zip(C.FEATURES, x))
    assert len(x) == len(C.FEATURES)
    assert abs(f["put_ratio"] - 1.0) < 1e-12 and abs(f["sse_c_ratio"] - 1.0) < 1e-12 and f["is_assumedrole"] == 1
    assert abs(f["log_rate"] - np.log1p(50 / 10)) < 1e-12                                # span = 10 s
    assert abs(f["log_total_t5"] - np.log1p(60)) < 1e-12                                 # 50 + 10; 100 is 10 min old
    assert abs(f["log_total_t15"] - np.log1p(160)) < 1e-12
    assert f["own_baseline"] == 0 and f["z_put"] > 5                                      # unknown role, big spike


def test_manifest_tamper_detection():
    arrays = {"a": np.arange(5)}
    import tempfile, json
    from sentinel_core.model_io import Artifact
    m = {"model_version": "t", "contract_version": C.CONTRACT_VERSION, "features": C.FEATURES,
         "baselines": {"principal": {}, "ptype": {}, "global": [0] * 8}, "thresholds": {"1": 0.5}}
    arrays = export = None
    rng = np.random.default_rng(1)
    skm = IsolationForest(n_estimators=5, random_state=0).fit(rng.normal(size=(50, len(C.FEATURES))))
    with tempfile.TemporaryDirectory() as d:
        h = write_artifact(d, export_sklearn(skm), m)
        mb, nb = open(f"{d}/manifest.json", "rb").read(), open(f"{d}/model.npz", "rb").read()
        assert load_artifact(mb, nb, h).version == "t"
        for bad in (lambda: load_artifact(mb, nb[:-1] + b"x", h),            # tampered model
                    lambda: load_artifact(mb.replace(b'"t"', b'"u"'), nb, h),  # tampered manifest vs pin
                    lambda: load_artifact(mb, nb, "0" * 64)):                  # wrong pin
            try:
                bad(); raise AssertionError("tampering not detected")
            except ValueError:
                pass


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            f(); print("ok", n)


# ---------------- contract 1.1: new features + backward compatibility ----------------

def _hr(h, day=0):
    """epoch for hour h UTC on 1970-01-01 + day (1970-01-01 was a Thursday)."""
    return day * 86400 + h * 3600


def test_new_features_hand_checked():
    from sentinel_core.baselines import fit_baselines, Baselines
    # a principal that is ONLY ever active at 09:00 UTC on weekdays
    rows = [_item(principal="role/a", window_start=_hr(9, d), total=2, put_count=1, get_count=1,
                  unique_keys=1, unique_buckets=1) for d in range(40)]
    bl = Baselines(fit_baselines(rows))

    # 100 GETs of 100 DISTINCT keys at 03:00 on a Saturday = scan-shaped, off-hours, unusual hour
    sat = _hr(3, 2)                                     # 1970-01-03 was a Saturday
    it = _item(principal="role/a", window_start=sat, total=100, put_count=0, get_count=100, sse_c_count=0,
               denied_count=4, unique_keys=100, unique_buckets=1, first_ts=sat, last_ts=sat + 59)
    f = dict(zip(C.FEATURES, build_vector(it, [], bl)))
    assert f["is_off_hours"] == 1.0 and f["is_weekend"] == 1.0
    assert abs(f["key_diversity"] - 1.0) < 1e-12                 # 100 distinct keys / 100 calls = pure scan
    assert abs(f["bucket_diversity"] - 0.01) < 1e-12             # 1 bucket / 100 calls
    assert abs(f["log_denied"] - np.log1p(4)) < 1e-12
    assert f["own_hour_rarity"] > 0.6                            # never active at 03:00
    assert f["log_active_windows_t15"] == 0.0                    # no history passed

    # same principal at its NORMAL hour on a weekday, re-reading one hot key
    mon = _hr(9, 5)                                              # 1970-01-06 was a Tuesday (weekday)
    it2 = _item(principal="role/a", window_start=mon, total=100, put_count=0, get_count=100, sse_c_count=0,
                denied_count=0, unique_keys=1, unique_buckets=1, first_ts=mon, last_ts=mon + 59)
    hist = [_item(principal="role/a", window_start=mon - 60 * k, total=2, put_count=1, get_count=1) for k in (1, 2, 3)]
    g = dict(zip(C.FEATURES, build_vector(it2, hist, bl)))
    assert g["is_off_hours"] == 0.0 and g["is_weekend"] == 0.0
    assert abs(g["key_diversity"] - 0.01) < 1e-12                # 1 distinct key / 100 calls = re-read
    assert g["own_hour_rarity"] == 0.0                           # 09:00 is this principal's only active hour
    assert abs(g["log_active_windows_t15"] - np.log1p(3)) < 1e-12
    # the scan is clearly separated from the re-read on exactly the feature meant to catch it
    assert f["key_diversity"] > g["key_diversity"] * 50


def test_hour_rarity_is_neutral_without_a_profile():
    from sentinel_core.baselines import Baselines
    bl = Baselines({"principal": {}, "ptype": {}, "global": [0] * 8})      # a contract-1.0 manifest has no "hours"
    assert bl.hour_rarity("role/a", 3) == 0.0
    assert bl.hour_rarity("unknown", 12) == 0.0


def test_contract_1_0_artifact_still_loads_and_gets_its_own_vector():
    """An artifact that declares only the 36 contract-1.0 features must still load and be scored on 36 features."""
    import tempfile
    from sentinel_core.baselines import fit_baselines, Baselines
    old_feats = C.CORE + C.CONTEXT + C.BASELINE
    assert len(old_feats) == 36 and set(old_feats) <= C.KNOWN_FEATURES
    rng = np.random.default_rng(2)
    skm = IsolationForest(n_estimators=5, random_state=0).fit(rng.normal(size=(60, len(old_feats))))
    m = {"model_version": "old", "contract_version": "1.0", "features": old_feats,
         "baselines": {"principal": {}, "ptype": {}, "global": [0.0] * 8}, "thresholds": {"1": 0.5},
         "rule_limits": {}, "anonymous_ok": True, "feat_med": [0.0] * 36, "feat_mad": [1.0] * 36, "raw_med": {}}
    with tempfile.TemporaryDirectory() as d:
        h = write_artifact(d, export_sklearn(skm), m)
        art = load_artifact(open(f"{d}/manifest.json", "rb").read(), open(f"{d}/model.npz", "rb").read(), h)
    assert art.feats == old_feats and len(art.feats) == 36
    bl = Baselines(fit_baselines([_item(window_start=60 * i, total=2, put_count=1, get_count=1) for i in range(30)]))
    x = build_vector(_item(), [], bl, art.feats)
    assert len(x) == 36                                   # NOT len(C.FEATURES)
    assert np.isfinite(art.forest.score(x)[0])
    assert len(build_vector(_item(), [], bl)) == len(C.FEATURES) == 99      # current contract (1.4) is wider


def test_artifact_needing_unknown_features_is_refused():
    """A model trained on a NEWER contract must be refused, never scored on a silently wrong vector."""
    import tempfile
    rng = np.random.default_rng(3)
    feats = C.FEATURES + ["feature_from_the_future"]
    skm = IsolationForest(n_estimators=5, random_state=0).fit(rng.normal(size=(60, len(feats))))
    m = {"model_version": "future", "contract_version": "1.9", "features": feats,
         "baselines": {"principal": {}, "ptype": {}, "global": [0.0] * 8}, "thresholds": {"1": 0.5}}
    with tempfile.TemporaryDirectory() as d:
        h = write_artifact(d, export_sklearn(skm), m)
        mb, nb = open(f"{d}/manifest.json", "rb").read(), open(f"{d}/model.npz", "rb").read()
    try:
        load_artifact(mb, nb, h)
        raise AssertionError("artifact with unknown features was accepted")
    except ValueError as e:
        assert "feature_from_the_future" in str(e)

    m2 = dict(m, contract_version="2.0", features=C.FEATURES)      # different MAJOR version -> refuse
    with tempfile.TemporaryDirectory() as d:
        skm2 = IsolationForest(n_estimators=5, random_state=0).fit(rng.normal(size=(60, len(C.FEATURES))))
        h2 = write_artifact(d, export_sklearn(skm2), m2)
        mb2, nb2 = open(f"{d}/manifest.json", "rb").read(), open(f"{d}/model.npz", "rb").read()
    try:
        load_artifact(mb2, nb2, h2)
        raise AssertionError("major-version mismatch was accepted")
    except ValueError as e:
        assert "major version" in str(e)
