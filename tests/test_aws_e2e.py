"""End-to-end against emulated AWS (moto): existing-Lambda write path -> DynamoDB -> ML Scoring Lambda -> SNS.
Also the TRAINING-SERVING SKEW check: counters written via apply_event must equal training-side windows."""
import json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import boto3
from moto import mock_aws
import synth
from sentinel_core import contract as C
from sentinel_core.events import apply_event, normalize_event
from sentinel_core.model_io import write_artifact
from training.train_offline import train
from training.windows import build_items
import pandas as pd

REGION = "us-east-1"
os.environ.update(AWS_DEFAULT_REGION=REGION, AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x")


def make_table(name="activity"):
    ddb = boto3.resource("dynamodb", region_name=REGION)
    return ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "principal", "KeyType": "HASH"}, {"AttributeName": "window_start", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "principal", "AttributeType": "S"},
                              {"AttributeName": "window_start", "AttributeType": "N"},
                              {"AttributeName": "win", "AttributeType": "S"}],
        GlobalSecondaryIndexes=[{"IndexName": "by_window", "Projection": {"ProjectionType": "ALL"},
                                 "KeySchema": [{"AttributeName": "win", "KeyType": "HASH"},
                                               {"AttributeName": "principal", "KeyType": "RANGE"}]}])


def _norm_events(recs):
    return [e for e in (normalize_event(r) for r in recs) if e]


_N = [0]


def _load(evs):
    _N[0] += 1
    table = make_table(f"t{_N[0]}")
    for e in evs:
        apply_event(table, e)
    return {(i["principal"], int(i["window_start"])): i for i in table.scan()["Items"]}


@mock_aws
def test_counter_parity_dynamodb_vs_training():
    import random
    evs = _norm_events(synth.normal(days=1) + synth.attack(day=0))
    train_df = build_items(pd.DataFrame(evs).assign(label=None, attack_name=None))
    ordered = _load(sorted(evs, key=lambda e: e["ts"]))                      # events arrive in time order
    shuffled_evs = evs[:]
    random.Random(0).shuffle(shuffled_evs)
    shuffled = _load(shuffled_evs)                                           # worst case: arbitrary order
    assert len(train_df) == len(ordered) == len(shuffled)
    max_span_err = 0
    for _, w in train_df.iterrows():
        for stored, exact in ((ordered, True), (shuffled, False)):
            s = stored[(w.principal, int(w.window_start))]
            for c in C.COUNTERS:                                             # counters never depend on order
                assert int(s.get(c, 0)) == int(w[c]), (w.principal, w.window_start, c, s.get(c, 0), w[c])
            assert w.ptype == s["ptype"] and len(s.get("buckets", [])) == w.unique_buckets
            assert min(len(s.get("keys", [])), C.UNIQUE_KEYS_CAP) == min(int(w.unique_keys), C.UNIQUE_KEYS_CAP)
            if exact:
                assert int(s["first_ts"]) == int(w.first_ts) and int(s["last_ts"]) == int(w.last_ts)
            else:
                max_span_err = max(max_span_err, abs((int(s["last_ts"]) - int(s["first_ts"])) - (int(w.last_ts) - int(w.first_ts))))
    big = [v for v in ordered.values() if int(v.get("delete_count", 0)) == 400]
    assert big and len(big[0]["keys"]) <= 2 * C.UNIQUE_KEYS_CAP
    print(f"counter parity OK on {len(ordered)} windows (exact when ordered; counters exact even when shuffled; "
          f"worst span error when shuffled = {max_span_err}s); 400-key DeleteObjects capped at {len(big[0]['keys'])}")


def test_handler_end_to_end_stage1_only():
    """Stage 1 only (no stage 2). Both attackers must be alerted. Whether the later delete notifies again depends only on
    whether the SSE-C burst already reached high (10-minute cooldown), so 2 or 3 notifications are both correct; _e2e
    checks in DynamoDB that every one of the three attack windows was flagged."""
    def check(n, bodies):
        return n in (2, 3) and len({b["principal"] for b in bodies}) == 2
    _e2e(None, check)


def test_handler_end_to_end_two_stage():
    """Stage 2 flags the SSE-C burst as HIGH (models agree), so the later delete in the same incident is suppressed by
    the cooldown: fewer, stronger notifications."""
    def check(n, bodies):
        by = {b["principal"]: b for b in bodies}
        return n == 2 and any("S2 attack likelihood" in " ".join(b["reasons"]) for b in bodies) and len(by) == 2
    _e2e("logistic", check)


@mock_aws
def _e2e(stage2, expect):
    import tempfile
    from lambda_fn import ml_scoring_handler as H
    normal_evs = _norm_events(synth.normal(days=4))
    arrays, manifest = train(build_items(pd.DataFrame(normal_evs).assign(label=None, attack_name=None)), "t1", stage2=stage2)
    d = tempfile.mkdtemp()
    pin = write_artifact(d, arrays, manifest)
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="models")
    for n in ("manifest.json", "model.npz"):
        s3.put_object(Bucket="models", Key=f"models/t1/{n}", Body=open(f"{d}/{n}", "rb").read())
    sns, sqs = boto3.client("sns", region_name=REGION), boto3.client("sqs", region_name=REGION)
    topic = sns.create_topic(Name="alerts")["TopicArn"]
    q = sqs.create_queue(QueueName="q")["QueueUrl"]
    sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"])
    table = make_table()
    for e in _norm_events(synth.attack(day=4)):            # the existing Lambda's write path
        apply_event(table, e)
    os.environ.update(MODEL_BUCKET="models", MODEL_VERSION="t1", EXPECTED_MANIFEST_SHA256=pin, ACTIVITY_TABLE="activity",
                      SNS_TOPIC_ARN=topic, SETTLE_SECONDS="0", LOOKBACK_WINDOWS="12")
    H._ART = None
    now = int((synth.T0 + pd.Timedelta(days=4, hours=3, minutes=12)).timestamp())
    r1 = H.lambda_handler({"now_epoch": now}, None)
    msgs = sqs.receive_message(QueueUrl=q, MaxNumberOfMessages=10).get("Messages", [])
    bodies = [json.loads(json.loads(m["Body"])["Message"]) for m in msgs]
    print("run1:", r1, [(b["risk"], round(b["score"], 3), b["reasons"][:2]) for b in bodies])
    assert r1["alerts"] == len(bodies) and expect(len(bodies), bodies), (r1, len(bodies))
    stored = [i for i in table.scan()["Items"] if i.get("ml_scored")]
    assert len(stored) == 3 and all(i["ml_risk"] in ("medium", "high") for i in stored), [(i["principal"], i["ml_risk"]) for i in stored]
    assert any("sse_c_count" in " ".join(b["reasons"]) for b in bodies)
    assert {b["risk"] for b in bodies} <= {"medium", "high"} and any(b["principal"] == "anonymous" for b in bodies)
    r2 = H.lambda_handler({"now_epoch": now}, None)                              # idempotent re-run
    assert r2["scored"] == 0 and r2["alerts"] == 0
    assert not sqs.receive_message(QueueUrl=q).get("Messages")
    os.environ["EXPECTED_MANIFEST_SHA256"] = "0" * 64                            # wrong pin must refuse to load
    H._ART = None
    try:
        H.lambda_handler({"now_epoch": now}, None); raise AssertionError("loaded a model with the wrong pin")
    except ValueError:
        pass
    print("handler e2e OK: alerts published once, idempotent, wrong pin refused")


if __name__ == "__main__":
    test_counter_parity_dynamodb_vs_training()
    test_handler_end_to_end_stage1_only()
    test_handler_end_to_end_two_stage()
