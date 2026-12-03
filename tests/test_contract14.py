"""Contract 1.4: where a principal works (folders, buckets) and presigned links. Older models must score exactly as before."""
import json, os, sys
import numpy as np
import pandas as pd
import pytest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sentinel_core import contract as C
from sentinel_core.baselines import Baselines
from sentinel_core.events import normalize_event, update_kwargs
from sentinel_core.features import build_matrix, build_vector
from sentinel_core.model_io import load_artifact
from sentinel_core.where import CONF, Where, bucket_id, fit_where, folder, place_id, where_features
from lambda_fn.store import from_dynamo
from training import lab_eval as L, universal as U, worlds as W
from training.adapters import from_access_log
from training.windows import build_items


def rec(name="GetObject", bucket="b", key="data/x/1.csv", who="u1", t="2026-01-01T10:00:05Z", **ae):
    return {"eventSource": "s3.amazonaws.com", "eventName": name, "eventTime": t, "requestParameters": {"bucketName": bucket, "key": key},
            "additionalEventData": ae, "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::111122223333:user/{who}", "accountId": "111122223333"}}


@pytest.mark.parametrize("key, want", [("photos/2019/a.jpg", "photos/#"), ("a.jpg", ""), (None, ""), ("AWSLogs/123456789012/CloudTrail/x.gz", "AWSLogs/#"),
                                       ("u/3f2a9c1e-77aa-4b1c-9d2e-0a1b2c3d4e5f.jpg", "u"), ("2026-12-01/part0.parquet", "#-#-#"),
                                       ("payroll/d000/file00001.csv", "payroll/d#"), ("d000/file1.csv", "d#"), ("3f2a9c1e77aa4b1c9d2e/x/y", "*/x")])
def test_folders_keep_dates_and_ids_together(key, want):
    assert folder(key) == want


def test_events_carry_places_and_presigned_requests():
    e = normalize_event(rec(AuthenticationMethod="QueryString"))
    assert e["places"] == [place_id("b", "data/x/1.csv")] and e["qs_count"] == 1
    assert normalize_event(rec(AuthenticationMethod="AuthHeader"))["qs_count"] == 0
    d = rec("DeleteObjects", key=None)
    d["requestParameters"]["delete"] = {"objects": [{"key": "a/1"}, {"key": "a/2"}, {"key": "b/c/3"}]}
    e = normalize_event(d)
    assert e["places"] == sorted({place_id("b", "a/1"), place_id("b", "b/c/3")}) and e["total"] == 3
    assert normalize_event(rec("HeadBucket", key=None))["places"] == [place_id("b")]


def test_dynamodb_write_adds_places_within_the_key_cap():
    e = normalize_event(rec())
    kw = update_kwargs(e, True)
    names = {v: k for k, v in kw["ExpressionAttributeNames"].items()}
    assert "places" in names and "ConditionExpression" in kw
    assert "places" not in {v for v in update_kwargs(e, False)["ExpressionAttributeNames"].values()}      # key set full: counts only
    b = update_kwargs(normalize_event(rec("HeadBucket", key=None)), False)
    assert "places" in b["ExpressionAttributeNames"].values()                                                 # bucket-level calls have no keys


def test_store_hands_the_model_hashed_buckets_and_places():
    it = from_dynamo({"principal": "p", "window_start": 60, "buckets": {"a", "b"}, "places": {"x1", "x0"}, "keys": {"k"}, "total": 3})
    assert it["unique_buckets"] == 2 and it["bkts"] == sorted([bucket_id("a"), bucket_id("b")]) and it["places"] == ["x0", "x1"] and it["unique_keys"] == 1


def test_training_windows_match_what_the_lambda_reads():
    ev = pd.DataFrame([dict(normalize_event(rec(key=k, t=f"2026-01-01T10:00:{s:02d}Z")), label=False, attack_name=None)
                       for k, s in (("data/x/1", 5), ("data/y/2", 9), ("other.csv", 20))])
    w = build_items(ev).iloc[0]
    assert w["places"] == sorted({place_id("b", "data/x/1"), place_id("b", "data/y/2"), place_id("b")}) and w["bkts"] == [bucket_id("b")]
    assert w["qs_count"] == 0


def item(p, t, places, get=10, bk=("B",), qs=0):
    it = dict.fromkeys(C.COUNTERS, 0)
    it.update(principal=p, ptype="iamuser", window_start=t, first_ts=t + 1, last_ts=t + 30, unique_keys=get, unique_buckets=len(bk), flags=[],
              get_count=get, total=get, qs_count=qs, places=list(places), bkts=list(bk))
    return it


def test_where_features_trust_history_and_never_call_a_stranger_new():
    learn = [item("old", 60 * k, ["home"]) for k in range(200)] + [item("other", 60 * k, ["theirs"]) for k in range(5)]
    wh = Where(fit_where(learn), {"old": 200, "other": 5})
    f = where_features(item("old", 99_999, ["theirs"]), [], wh)
    assert f["where_new"] == pytest.approx(200 / (200 + CONF)) and f["where_cold"] == 0.0           # someone else's folder: new to him, warm for the account
    f = where_features(item("old", 99_999, ["dormant"]), [], wh)
    assert f["where_cold"] == 1.0 and f["where_take_cold_h1"] == pytest.approx(np.log1p(10))
    f = where_features(item("stranger", 99_999, ["home"]), [], wh)
    assert f["where_new"] == 0.0 and f["where_cold"] == 0.0                                          # no history: judged by the account only
    off = Where(fit_where(learn, account=False), {"old": 200})
    assert where_features(item("old", 99_999, ["dormant"]), [], off)["where_cold"] == 0.0
    assert where_features(item("old", 1, ["x"]), [], None) == dict.fromkeys(C.WHERE, 0.0)            # older manifests: neutral


def test_older_models_score_exactly_as_before():
    d = os.path.join(ROOT, "artifacts", "universal_v2")
    art = load_artifact(open(f"{d}/manifest.json", "rb").read(), open(f"{d}/model.npz", "rb").read())
    items = [item("arn:x", 60 * k, [f"p{k % 3}"], get=k % 7 + 1, qs=k % 2) for k in range(90)]
    bare = [{k: v for k, v in i.items() if k not in ("places", "bkts", "qs_count")} for i in items]
    assert np.array_equal(build_matrix(items, art.baselines, art.feats), build_matrix(bare, art.baselines, art.feats))
    assert len(art.feats) == 36 and art.feats == list(C.BEHAVIOUR13)


def test_matrix_and_lambda_vector_agree_on_where():
    pop = dict(U.population(seeds=range(990_000, 990_004)), where={"account": True})
    learn = [item("p", 60 * k, [f"f{k % 4}"], get=k % 5 + 1) for k in range(300)]
    bl = Baselines(U.learn(learn, pop))
    now = [item("p", 60 * (400 + k), ["f9" if k % 3 else "f1"], get=20 + k) for k in range(30)]
    X = build_matrix(now, bl, C.BEHAVIOUR14)
    v = build_vector(now[-1], now[:-1], bl, C.BEHAVIOUR14)
    assert np.allclose(X[-1], v) and X[:, C.BEHAVIOUR14.index("where_take_new_h1")].max() > 3


def test_access_logs_say_when_a_presigned_link_was_used():
    line = ('own bkt [06/Feb/2019:00:00:38 +0000] 192.0.2.3 arn:aws:iam::1:user/u REQ REST.GET.OBJECT a/b/c.jpg "GET /bkt/a/b/c.jpg HTTP/1.1" 200 - 113 - 7 - '
            '"-" "curl/8" - HOSTID SigV4 ECDHE-RSA-AES128-GCM-SHA256 QueryString bkt.s3.amazonaws.com TLSv1.2 - -')
    assert normalize_event(from_access_log(line))["qs_count"] == 1
    assert "additionalEventData" not in from_access_log(line.replace("QueryString", "-"))


def test_virtual_places_do_not_change_the_counters():
    items, split = W.account(4242)
    before = [{k: i[k] for k in C.COUNTERS if k != "qs_count"} for i in items]
    lay = W.add_where(items, split, 4242)
    assert before == [{k: i[k] for k in C.COUNTERS if k != "qs_count"} for i in items]
    assert all(i["places"] and i["bkts"] for i in items) and set(lay.home) == {i["principal"] for i in items}


def test_laboratory_buckets_are_stable_and_attacks_can_be_aimed():
    run = [rec("ListObjects", bucket="hr-r12", key=None), rec(bucket="hr-r12", key="d000/file00001.csv"), rec(bucket="fin-r12", key="payroll/d000/x")]
    assert [r["requestParameters"]["bucketName"] for r in L.logical(run)] == ["hr", "hr", "fin"]
    assert L.homes({("normal", "alice"): [[rec(bucket="kpi-r3", key="reports/2026/a.csv"), rec(bucket="kpi-r3", key="reports/2025/b.csv")]]},
                   {"alice": [0]}) == {"alice": [("kpi", "reports/2026/"), ("kpi", "reports/2025/")]}
    home = {"alice": [("kpi", "reports/"), ("train", "set/a/")], "bob": [("img", "u/")]}
    rng = np.random.default_rng(0)
    own = L.aimed(run, "alice", "own", home, rng)
    assert [(r["requestParameters"]["bucketName"], r["requestParameters"].get("key")) for r in own] == [
        ("kpi", None), ("kpi", "reports/file00001.csv"), ("train", "set/a/x")]                    # the victim's own folders
    assert {folder(r["requestParameters"].get("key")) for r in own[1:]} <= {folder(f + "x") for _, f in home["alice"]}
    other = L.aimed(run, "alice", "other", home, rng)
    assert {r["requestParameters"]["bucketName"] for r in other} == {"img"} and other[1]["requestParameters"]["key"] == "u/file00001.csv"
    assert [r["requestParameters"]["bucketName"] for r in L.aimed(run, "alice", "fresh", home, rng)] == ["hr", "hr", "fin"]


def test_v3_fitted_to_an_account_and_scored_by_the_lambda_like_in_training():
    """Added after F7 was scored. The where-memory must reach the Lambda's own store and give the training path's scores."""
    from lambda_fn import ml_scoring_handler as H
    from lambda_fn.store import LocalStore
    from training import personal as Q
    from training.evalkit import score_items
    from sentinel_core.model_io import Artifact
    base, arrays = Q.load_base(os.path.join(ROOT, "artifacts", "universal_v3"))
    items, split = W.account(77, days=9, personas=["analyst", "etl", "web_app"], n=5)
    W.add_where(items, split, 77)
    past, later = [i for i in items if i["window_start"] < split], [i for i in items if i["window_start"] >= split]
    m = U.personalise(base.m, arrays, past, "t")
    assert m["baselines"]["where"]["own"] and m["baselines"]["where"]["account"] is False          # v3 keeps personal memory only
    art = Artifact.from_arrays(m, arrays)
    ws = sorted({i["window_start"] for i in later})[100:130]
    store, got = LocalStore(items), {}
    for w in ws:
        for r in H.score_window(store, art, w, H.cfg(), lambda r: None):
            got[(r["principal"], w)] = r["s2_prob"]
    s, _ = score_items(art, past[-3000:] + later)
    want = {(p, int(w)): q for p, w, q in zip(s.principal, s.window_start, s.s2_prob) if (p, int(w)) in got}
    assert got and set(got) == set(want) and max(abs(got[k] - want[k]) for k in got) < 1e-9
