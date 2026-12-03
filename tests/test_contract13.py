"""Contract 1.3: risky changes, habit-relative features, universal model, personalisation."""
import copy, os, sys
import numpy as np
import pandas as pd
import pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel_core import contract as C
from sentinel_core.baselines import Baselines, fit_baselines
from sentinel_core.control_plane import CRITICAL, FLAGS, risky
from sentinel_core.events import normalize_event, update_kwargs
from sentinel_core.features import build_vector
from sentinel_core.model_io import Artifact, load_artifact, write_artifact
from sentinel_core.risk import decide, is_log_delivery, new_critical, rule_hits
from sentinel_core.stage2 import Stage2
from training import universal as U, worlds as W
from training.windows import build_items

ME, OTHER = "111111111111", "222222222222"


def ev(name, rp=None, err=None, src="s3.amazonaws.com", ui=None, **kw):
    return {"eventSource": src, "eventTime": "2026-05-05T10:00:00Z", "eventName": name, "requestParameters": {"bucketName": "b", **(rp or {})},
            "userIdentity": ui or {"type": "IAMUser", "arn": f"arn:aws:iam::{ME}:user/a", "accountId": ME}, "recipientAccountId": ME,
            **({"errorCode": err} if err else {}), **kw}


def pol(principal, cond=None, effect="Allow"):
    st = {"Effect": effect, "Principal": principal, "Action": "s3:GetObject", "Resource": "*"}
    return {"bucketPolicy": {"Statement": [dict(st, **({"Condition": cond} if cond else {}))]}}


@pytest.mark.parametrize("flag, e", [
    ("public_acl", ev("PutBucketAcl", {"x-amz-acl": ["public-read"]})),
    ("public_acl", ev("PutObject", {"key": "k", "x-amz-acl": "public-read-write"})),
    ("public_acl", ev("PutBucketAcl", {"AccessControlPolicy": {"AccessControlList": {"Grant": [{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}]}}})),
    ("public_policy", ev("PutBucketPolicy", pol("*"))),
    ("public_policy", ev("PutBucketPolicy", pol({"AWS": ["*"]}))),
    ("public_policy", ev("PutBucketPolicy", pol("*", {"StringLike": {"aws:Referer": "x"}}))),
    ("external_policy", ev("PutBucketPolicy", pol({"AWS": f"arn:aws:iam::{OTHER}:root"}))),
    ("external_policy", ev("PutBucketPolicy", pol({"AWS": OTHER}))),
    ("external_replication", ev("PutBucketReplication", {"ReplicationConfiguration": {"Rule": [{"Destination": {"Bucket": "arn:aws:s3:::x", "Account": OTHER}}]}})),
    ("block_public_off", ev("DeleteBucketPublicAccessBlock")),
    ("block_public_off", ev("PutBucketPublicAccessBlock", {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "BlockPublicPolicy": False}})),
    ("versioning_off", ev("PutBucketVersioning", {"VersioningConfiguration": {"Status": "Suspended"}})),
    ("mfa_delete_off", ev("PutBucketVersioning", {"VersioningConfiguration": {"Status": "Enabled", "MfaDelete": "Disabled"}})),
    ("fast_expiry", ev("PutBucketLifecycle", {"LifecycleConfiguration": {"Rule": {"Status": "Enabled", "Expiration": {"Days": 1}}}})),
    ("logging_off", ev("PutBucketLogging", {"BucketLoggingStatus": {"xmlns": "x"}})),
    ("encryption_off", ev("DeleteBucketEncryption")),
    ("foreign_kms", ev("CopyObject", {"x-amz-server-side-encryption-aws-kms-key-id": f"arn:aws:kms:us-east-1:{OTHER}:key/1"})),
    ("ssec_copy", ev("CopyObject", {"x-amz-server-side-encryption-customer-algorithm": "AES256"})),
    ("foreign_copy", ev("CopyObject", resources=[{"type": "AWS::S3::Bucket", "accountId": OTHER}])),
    ("lock_weakened", ev("DeleteObject", {"key": "k", "x-amz-bypass-governance-retention": "true"})),
    ("ransom_note", ev("PutObject", {"key": "docs/HOW_TO_DECRYPT_FILES.txt"})),
])
def test_risky_changes_are_recognised(flag, e):
    assert flag in risky(e) and flag in CRITICAL and flag in normalize_event(e)["flags"]


@pytest.mark.parametrize("e", [
    ev("PutBucketPolicy", pol({"Service": "cloudtrail.amazonaws.com"})), ev("PutBucketPolicy", pol({"AWS": f"arn:aws:iam::{ME}:root"})),
    ev("PutBucketPolicy", pol("*", effect="Deny")), ev("PutBucketPolicy", pol("*", {"StringEquals": {"aws:PrincipalOrgID": "o-1"}})),
    ev("PutBucketPolicy", pol("*", {"StringEquals": {"aws:SourceVpce": "vpce-1"}})), ev("PutBucketAcl", {"x-amz-acl": "private"}),
    ev("PutBucketVersioning", {"VersioningConfiguration": {"Status": "Enabled"}}), ev("PutBucketLifecycle", {"LifecycleConfiguration": {"Rule": {"Status": "Enabled", "Expiration": {"Days": 365}}}}),
    ev("PutBucketLifecycle", {"LifecycleConfiguration": {"Rule": {"Status": "Disabled", "Expiration": {"Days": 1}}}}),
    ev("PutBucketLogging", {"BucketLoggingStatus": {"LoggingEnabled": {"TargetBucket": "t"}}}),
    ev("PutBucketPublicAccessBlock", {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}}),
    ev("CopyObject", {"x-amz-server-side-encryption-aws-kms-key-id": f"arn:aws:kms:us-east-1:{ME}:key/1"}), ev("PutObject", {"key": "docs/readme.txt"}),
    ev("PutObject", {"key": "reports/data_recovery_plan.pdf"}), ev("GetObject", {"key": "ransom_note.txt"}),
    ev("DeleteBucketEncryption", err="AccessDenied"), ev("PutBucketPolicy", pol("*"), err="MalformedPolicy"),
    ev("PutBucketAcl", {"x-amz-acl": "public-read"}, ui={"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"}),
])
def test_ordinary_changes_are_not_flagged(e):
    assert not risky(e) & CRITICAL


@pytest.mark.parametrize("rp", [None, "x", [], {"bucketPolicy": "not json"}, {"bucketPolicy": {"Statement": "x"}}, {"LifecycleConfiguration": {"Rule": [None, 3]}},
                                {"AccessControlPolicy": "x"}, {"ReplicationConfiguration": {"Rule": "x"}}, {"x-amz-acl": []}])
def test_malformed_parameters_never_crash(rp):
    for n in ("PutBucketPolicy", "PutBucketAcl", "PutBucketLifecycle", "PutBucketReplication", "PutBucketVersioning", "PutBucketEncryption", "PutObject", "CopyObject",
              "PutBucketLogging", "PutBucketCors", "PutObjectLockConfiguration", "PutObjectLegalHold", "PutBucketPublicAccessBlock"):
        e = ev(n)
        e["requestParameters"] = rp
        assert isinstance(risky(e), set)


def test_flags_and_bytes_reach_dynamodb_and_the_training_windows():
    e = normalize_event(ev("PutBucketVersioning", {"VersioningConfiguration": {"Status": "Suspended"}}))
    kw = update_kwargs(e)
    assert {"versioning_off"} in kw["ExpressionAttributeValues"].values() and "flags" in kw["ExpressionAttributeNames"].values()
    g = normalize_event(ev("GetObject", {"key": "k"}, additionalEventData={"bytesTransferredOut": 1234.0}))
    bad = normalize_event(ev("GetObject", {"key": "k"}, additionalEventData={"bytesTransferredOut": "nan"}))
    assert g["bytes_out"] == 1234 and isinstance(g["bytes_out"], int) and bad["bytes_out"] == 0
    rows = [dict(x, label=None, attack_name=None) for x in (e, g, normalize_event(ev("HeadObject", {"key": "k"})))]
    it = build_items(pd.DataFrame(rows)).to_dict("records")
    assert len(it) == 1 and it[0]["flags"] == ["versioning_off"] and it[0]["bytes_out"] == 1234 and it[0]["head_count"] == 1


class Art:
    def __init__(self, **m):
        self.m = {"rule_limits": {}, "anonymous_ok": False, **m}


def test_a_critical_change_alerts_alone_unless_it_is_habitual():
    it = {"principal": "p", "ptype": "iamuser", "flags": ["public_policy", "website_on"]}
    r = rule_hits(it, Art())
    assert any(x.startswith("RULE risky change") for x in r) and any(x.startswith("RULE notable change") for x in r)
    assert decide(False, r, 0)["alert"] and decide(False, r, 0)["risk"] == "medium"
    h = rule_hits(it, Art(flags_normal={"public_policy": ["p"]}))
    assert not decide(False, h, 0)["alert"] and decide(False, rule_hits(dict(it, principal="q"), Art(flags_normal={"public_policy": ["p"]})), 0)["alert"]
    assert not decide(False, rule_hits(dict(it, flags=["website_on"]), Art()), 0)["alert"]


def test_a_new_kind_of_risky_change_is_never_silenced_by_the_cooldown():
    hist = [{"window_start": 60, "ml_alerted": 1, "flags": ["public_acl"]}, {"window_start": 120, "ml_alerted": 0, "flags": ["logging_off"]}]
    assert new_critical({"flags": ["public_acl", "versioning_off"]}, hist, 0) == {"versioning_off"}
    assert new_critical({"flags": ["public_acl"]}, hist, 0) == set() and new_critical({"flags": ["logging_off"]}, hist, 0) == {"logging_off"}
    assert new_critical({"flags": ["public_acl"]}, hist, 61) == {"public_acl"}


def test_only_pure_log_delivery_by_aws_itself_is_exempt():
    w = {"principal": "service:cloudtrail.amazonaws.com", "put_count": 9, "recon_count": 2}
    assert is_log_delivery(w)
    for k in ("get_count", "delete_count", "admin_count", "rekey_count", "sse_c_count"):
        assert not is_log_delivery(dict(w, **{k: 1}))
    assert not is_log_delivery(dict(w, flags=["public_acl"])) and not is_log_delivery(dict(w, principal="arn:aws:iam::1:user/cloudtrail.amazonaws.com"))
    assert not is_log_delivery(dict(w, principal="service:datasync.amazonaws.com"))


# ---- features ----------------------------------------------------------------------------------------------------------
T = 1_700_000_040 - 1_700_000_040 % 60


def it(p="u", t=T, **kw):
    d = dict.fromkeys(C.COUNTERS, 0)
    d.update(principal=p, ptype="iamuser", window_start=t, first_ts=t, last_ts=t + 5, unique_keys=0, unique_buckets=1, flags=[])
    d.update(kw)
    d["total"] = kw.get("total", sum(d[c] for c in ("get_count", "put_count", "delete_count", "list_count", "recon_count", "head_count")))
    return d


def past(n=40, **kw):
    return [it(t=T - 86400 + 600 * k, **kw) for k in range(n)]


POP = {"global": [0.0] * 8, "habits": {"share": [0.1] * 7, "mix": [0.2] * 5 + [0.0], "med": [0.0] * 4, "mad": [0.0] * 4},
       "recent": {"h_med": [1.0] * 6, "h_mad": [0.5] * 6, "h_top": [3.0] * 6, "top": [3.0] * 10, "seq": [1.0] * 4, "n": 0}}


def vec(item, hist=(), rows=None):
    bl = Baselines(U.learn(rows or past(get_count=50, unique_keys=50), POP))
    return dict(zip(C.BEHAVIOUR13, build_vector(item, list(hist), bl, C.BEHAVIOUR13)))


def test_excess_is_measured_against_what_this_user_has_done_before():
    heavy, light = past(get_count=500, unique_keys=200), past(get_count=2, unique_keys=2)
    now = it(get_count=500, unique_keys=200)
    assert vec(now, rows=heavy)["top_get"] < 0.6 and vec(now, rows=light)["top_get"] > 3
    assert vec(it(delete_count=500, unique_keys=200), rows=heavy)["top_delete"] > 3


def test_little_history_is_blended_with_the_population():
    b2, b40 = (U.learn(past(n, get_count=1000, unique_keys=200), POP)["recent"]["principal"]["u"]["top"][1] for n in (3, 40))
    assert POP["recent"]["top"][1] < b2 < b40 < np.log1p(1000)
    assert "u" not in U.learn(past(2, get_count=5), POP)["recent"]["principal"]             # two windows are no habit


def test_universal_features_never_depend_on_date_hour_name_or_type():
    h = [it(t=T - 120, get_count=30, unique_keys=30)]
    ref = vec(it(delete_count=30, unique_keys=30), h)
    for s in (3600, 7 * 3600, 86400, 4 * 86400):
        mv = lambda i: dict(i, window_start=i["window_start"] + s, first_ts=i["first_ts"] + s, last_ts=i["last_ts"] + s)
        assert vec(mv(it(delete_count=30, unique_keys=30)), [mv(x) for x in h]) == ref
    a, b = (vec(dict(it(p, get_count=30, unique_keys=30), ptype=pt)) for p, pt in (("new1", "iamuser"), ("new2", "root")))
    assert a == b and not set(C.BEHAVIOUR13) & set(C.TIME + C.IDENTITY + C.HIST)


def test_the_last_hour_counts_and_older_windows_do_not():
    near, far = [it(t=T - 60 * k, get_count=20, unique_keys=20) for k in range(1, 50)], [it(t=T - 3600 - 60 * k, get_count=20, unique_keys=20) for k in range(0, 50)]
    now = it(get_count=1, unique_keys=1)
    assert vec(now, near)["log_h1_obj"] > np.log1p(900) and vec(now, far) == vec(now)
    assert vec(now, near)["h1_get"] > vec(now)["h1_get"]


# ---- universal model -----------------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def small():
    pop = U.population(seeds=range(990_000, 990_012))
    rows = [r for r in (U.account_rows(s, C.BEHAVIOUR13, pop, per_principal=45, attacks=32) for s in range(10, 34)) if r]
    cal = [r for r in (U.account_rows(s, C.BEHAVIOUR13, pop, per_principal=45, attacks=32) for s in range(60, 72)) if r]
    return (*U.fit_universal(rows, cal, C.BEHAVIOUR13, pop, bags=2, max_iter=120), pop)


def test_virtual_accounts_are_deterministic_and_consistent():
    a, b = W.account(5, days=8), W.account(5, days=8)
    assert a == b and len(a[0]) > 50
    for i in a[0][:500]:
        assert i["total"] == sum(i[c] for c in ("get_count", "put_count", "delete_count", "list_count", "recon_count", "admin_count", "head_count"))
        assert i["unique_keys"] <= C.UNIQUE_KEYS_CAP and i["label"] == 0
    for k in W.ATTACKS:
        s = W.attack(k, np.random.default_rng(1))
        assert s[0]["window_start"] == 0 and all(w["total"] > 0 for w in s)


def test_boosted_trees_match_scikit_learn_and_survive_saving(small, tmp_path):
    arrays, m, _ = small
    assert m["stage2"]["kind"] == "gbm" and m["stage2"]["max_numpy_vs_sklearn_diff"] < 1e-9
    h = write_artifact(str(tmp_path), arrays, m)
    a = load_artifact(open(tmp_path / "manifest.json", "rb").read(), open(tmp_path / "model.npz", "rb").read(), h)
    X = np.random.default_rng(0).normal(0, 2, (50, len(C.BEHAVIOUR13)))
    s = a.forest.score(X)
    assert np.allclose(a.stage2.proba(X, s), Stage2(arrays, "gbm").proba(X, s)) and a.horizon_minutes == 60 and a.budget("s2") == U.BUDGETS["s2"]


def test_more_deviation_never_lowers_the_risk(small):
    arrays, m, _ = small
    s2, rng = Stage2(arrays, "gbm"), np.random.default_rng(3)
    X = rng.normal(0, 2, (200, len(C.BEHAVIOUR13)))
    sc = rng.uniform(0.3, 0.7, 200)
    base = s2.proba(X, sc)
    for j, f in enumerate(C.BEHAVIOUR13):
        if f in U.UP:
            Y = X.copy()
            Y[:, j] += rng.uniform(0.1, 6, 200)
            assert (s2.proba(Y, sc) >= base - 1e-12).all(), f
    assert (s2.proba(X, sc + 0.1) >= base - 1e-12).all()


def test_personalising_learns_habits_and_cannot_switch_the_detector_off(small):
    arrays, m, _ = small
    items = [dict(i, flags=["website_on"] if n % 50 == 0 else []) for n, i in enumerate(W.account(77, days=10, personas=["analyst", "web_app", "etl"], n=3)[0][-3000:])]
    p = U.personalise(m, arrays, items, "v1")
    assert p["personalised"] and not m["personalised"] and p["baselines"]["n"] and p["quality"]["deployable"] is False
    for t, t0 in ((p["stage2"]["thresholds"], m["stage2"]["thresholds"]), (p["thresholds"], m["thresholds"])):
        assert all(t0[b] <= t[b] <= max(t0["0.1"], t0[b]) + 1e-12 for b in t)         # may rise, never fall, never beyond the 0.1% level
    evil = [dict(i, get_count=i["get_count"] + 5000, total=i["total"] + 5000, unique_keys=200) if n % 3 == 0 else i for n, i in enumerate(items)]
    q = U.personalise(m, arrays, evil, "v2")
    assert all(q["stage2"]["thresholds"][b] <= max(m["stage2"]["thresholds"]["0.1"], m["stage2"]["thresholds"][b]) for b in q["stage2"]["thresholds"])
    with pytest.raises(ValueError):
        U.personalise(m, arrays, items[:10], "v3")
    assert Artifact.from_arrays(p, arrays).m["model_version"] == "v1"


def test_a_change_is_habitual_only_after_three_days(small):
    arrays, m, _ = small
    mk = lambda d, f: [it(t=T + 86400 * d + 60 * k, get_count=3, unique_keys=3) | {"flags": f if k == 0 else []} for k in range(20)]
    two = U.personalise(m, arrays, mk(0, ["versioning_off"]) + mk(1, ["versioning_off"]) + mk(2, []), "v")
    three = U.personalise(m, arrays, mk(0, ["versioning_off"]) + mk(1, ["versioning_off"]) + mk(2, ["versioning_off"]), "v")
    assert two["flags_normal"]["versioning_off"] == [] and three["flags_normal"]["versioning_off"] == ["u"]


def test_bulk_theft_is_caught_and_quiet_work_is_not(small):
    from training.evalkit import score_items
    arrays, m, _ = small
    items = past(120, get_count=4, unique_keys=4, list_count=1)
    art = Artifact.from_arrays(U.personalise(m, arrays, items, "v"), arrays)
    quiet = [it(t=T + 60 * k, get_count=4, unique_keys=4, list_count=1) for k in range(5)]
    theft = [it(t=T + 7200 + 60 * k, get_count=600, unique_keys=200, list_count=1, bytes_out=10 ** 8) for k in range(4)]
    wipe = [it(t=T + 99000 + 60 * k, delete_count=800, unique_keys=200, list_count=1) for k in range(3)]
    s, _ = score_items(art, items + quiet + theft + wipe)
    f = dict(zip(s.window_start, s.flagged))
    assert not any(f[i["window_start"]] for i in quiet) and all(f[i["window_start"]] for i in theft + wipe)


def test_account_rows_label_only_what_is_detectable():
    pop = U.population(seeds=range(990_000, 990_006))
    r = U.account_rows(12, C.BEHAVIOUR13, pop, per_principal=30, attacks=32)
    pos = {f: n for n, f in enumerate(C.BEHAVIOUR13)}
    assert len(r["Xa"]) == len(r["hard"]) == len(r["kind"]) and len(r["Xn"]) == len(r["wn"]) == len(r["pn"])
    assert all(U.within_habits(x, pos) == h for x, h in zip(r["Xa"], r["hard"]))
    assert set(FLAGS) >= CRITICAL and copy.deepcopy(r["Xn"]).shape[1] == len(C.BEHAVIOUR13)
