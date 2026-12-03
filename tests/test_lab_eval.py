"""v2: the small-history allowance, and the red-team lab evaluation without replay leakage."""
import copy, json, os, sys
import numpy as np
import pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from training import lab_eval as L, universal as U, worlds as W


def event(name, t, key):
    return {"t": t, "eventSource": "s3.amazonaws.com", "eventName": name, "eventTime": "2026-01-01T00:00:00Z", "recipientAccountId": "111122223333",
            "requestParameters": {"bucketName": "b", "key": key}}


def write_lab(d, recordings=6):
    """Every recording reads objects named after itself, so a replayed recording can be recognised."""
    for n in ("alice", "job"):
        for k in range(recordings):
            rows = [event("GetObject", 1000.0 + 3 * i, f"{n}{k}/{i}") for i in range(4)]
            (d / f"normal.{n}.{k:03d}.jsonl").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf8")
    (d / "attack.grab.001.jsonl").write_text("\n".join(json.dumps(event("GetObject", 1000.0 + 0.1 * i, f"x/{i}")) for i in range(300)), encoding="utf8")
    (d / "schedule.json").write_text(json.dumps({"per_day": {"alice": 6, "job": 12}, "office": ["alice"]}), encoding="utf8")


def test_learning_and_test_periods_never_share_a_recording(tmp_path, monkeypatch):
    write_lab(tmp_path)
    runs, per_day, office = L.load_lab(str(tmp_path))
    assert per_day == {"alice": 6, "job": 12} and office == ("alice",)
    used = {}
    real = L.shift

    def spy(run, t0, arn):
        day = int((t0 - L.BASE) // L.DAY)
        if "intruder" not in arn and run[0]["requestParameters"]["key"].split("/")[0] != "x":
            used.setdefault("learn" if day < 8 else "test", set()).add(run[0]["requestParameters"]["key"].split("/")[0])
        return real(run, t0, arn)
    monkeypatch.setattr(L, "shift", spy)
    for seed in range(5):
        used.clear()
        L.one_seed(runs, per_day, office, {}, seed)
        assert used["learn"] and used["test"] and not used["learn"] & used["test"]


def test_a_user_with_a_single_recording_cannot_be_split(tmp_path):
    write_lab(tmp_path, recordings=1)
    runs, per_day, office = L.load_lab(str(tmp_path))
    with pytest.raises(AssertionError, match="disjoint"):
        L.one_seed(runs, per_day, office, {}, 0)


def test_every_arm_sees_the_same_data(tmp_path):
    write_lab(tmp_path)
    runs, per_day, office = L.load_lab(str(tmp_path))
    seen = []

    def arm(past):
        seen.append(json.dumps(past, default=str, sort_keys=True))
        return L.arm_rules(past)
    r = L.one_seed(runs, per_day, office, {"a": arm, "b": arm}, 1)
    assert seen[0] == seen[1] and r["arms"]["a"]["by_user"] == r["arms"]["b"]["by_user"]
    assert {k: v for k, v in r["arms"]["a"].items() if k != "seconds"} == {k: v for k, v in r["arms"]["b"].items() if k != "seconds"}


def test_total_counts_users_equally_and_windows_once():
    a = {"flagged": 10, "windows": 1010, "by_user": {"busy": [0, 1000], "rare": [10, 10]},
         "attacks": {"k": {"known": [1, 2], "new": [1, 1], "ever": 2, "median_minutes": 1.0}}, "seconds": 0}
    t = L.total([{"arms": {"x": a}}], "x")
    assert t["false_alarms_pooled"]["mean"] == pytest.approx(0.0099) and t["false_alarms_mean_of_users"]["mean"] == 0.5
    assert t["attack_runs"]["mean"] == pytest.approx(0.6667) and t["by_attack"] == {"k": [2, 3]}


def test_users_reported_separately_are_shown_but_never_counted():
    a = {"flagged": 11, "windows": 1010, "by_user": {"busy": [1, 1000], "mover": [10, 10]},
         "attacks": {"k": {"known": [1, 1], "new": [0, 0], "ever": 1, "median_minutes": 1.0}}, "seconds": 0}
    t = L.total([{"arms": {"x": a}}], "x", ("mover", "absent"))
    assert t["false_alarms_pooled"]["mean"] == t["false_alarms_mean_of_users"]["mean"] == 0.001
    assert t["reported_separately"] == {"mover": [10, 10], "absent": [0, 0]} and t["by_user"] == {"busy": [1, 1000]}


def items(n, seed=0):
    rng = np.random.default_rng(seed)
    out = []
    for i in range(n):
        g = int(rng.integers(1, 9))
        out.append(dict({c: 0 for c in ("put_count", "delete_count", "delete_version_count", "list_count", "recon_count", "admin_count", "sse_c_count",
                                        "denied_count", "head_count", "rekey_count", "bytes_in")}, total=g, get_count=g, bytes_out=100 * g, unique_keys=g,
                        unique_buckets=1, principal="p", ptype="iamuser", window_start=1_700_000_000 + 600 * i, first_ts=0, last_ts=9, label=0, flags=[]))
    return out


POP = U.population(seeds=range(990_000, 990_003), per=20, allowance=0.0)


@pytest.mark.parametrize("n", [4, 25, 100])
def test_allowance_raises_own_limits_by_its_size_over_root_n(n):
    zero, two = U.learn(items(n), copy.deepcopy(POP)), U.learn(items(n), dict(copy.deepcopy(POP), allowance=2.0))
    k = n / (n + U.PRIOR)
    for part in ("top", "seq", "h_top"):
        d = np.array(two["recent"]["principal"]["p"][part]) - np.array(zero["recent"]["principal"]["p"][part])
        assert np.allclose(d, k * 2.0 / n ** 0.5)
    for part in ("h_med", "h_mad"):
        assert zero["recent"]["principal"]["p"][part] == two["recent"]["principal"]["p"][part]
    assert zero["principal"] == two["principal"] and zero["recent"]["global"] == two["recent"]["global"]


def test_models_trained_before_the_allowance_learn_exactly_as_before():
    old = {k: v for k, v in copy.deepcopy(POP).items() if k != "allowance"}
    assert U.learn(items(30), old) == U.learn(items(30), dict(old, allowance=0.0))


def test_enumerate_attack_is_probing_only():
    rng = np.random.default_rng(3)
    for _ in range(20):
        for w in W.attack("enumerate", rng):
            assert w["recon_count"] >= 3 and not (w["get_count"] or w["put_count"] or w["delete_count"])
