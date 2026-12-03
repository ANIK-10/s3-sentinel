"""ML Scoring Lambda (numpy + boto3 only). Triggered every minute by EventBridge Scheduler.

Scores each principal's CLOSED 1-minute window once, applies the Risk Decision, publishes to SNS.
Existing rule-based alerts stay independent: by default this Lambda alerts only when the ML flags a window
(INCLUDE_RULE_ONLY=0), so rule alerts from the existing Lambda are not duplicated.
"""
import json, logging, os, time
from sentinel_core import contract as C
from sentinel_core.features import build_vector
from sentinel_core.model_io import load_artifact
from sentinel_core.risk import RANK, decide, is_log_delivery, ml_reasons, new_critical, rule_hits

log = logging.getLogger()
log.setLevel(logging.INFO)
_ART = None


def cfg():
    e = os.environ.get
    pct = lambda k: float(e(k)) if e(k) not in (None, "", "model") else None                    # unset: the budget recommended by the model
    return dict(budget=pct("BUDGET_PCT"), s2_budget=pct("S2_BUDGET_PCT") or pct("BUDGET_PCT"), settle=int(e("SETTLE_SECONDS", "120")),
                lookback=int(e("LOOKBACK_WINDOWS", "3")), cooldown=int(e("COOLDOWN_SECONDS", "600")),
                include_rule_only=e("INCLUDE_RULE_ONLY", "0") == "1", min_risk=e("ALERT_MIN_RISK", "medium"))


def load_model_from_s3(s3=None):
    global _ART
    if _ART:
        return _ART
    import boto3
    s3 = s3 or boto3.client("s3")
    e = os.environ
    pre = f"{e.get('MODEL_PREFIX', 'models').strip('/')}/{e['MODEL_VERSION']}"
    get = lambda n: s3.get_object(Bucket=e["MODEL_BUCKET"], Key=f"{pre}/{n}")["Body"].read()
    pinned = e.get("EXPECTED_MANIFEST_SHA256")
    if not pinned and e.get("REQUIRE_PINNED_HASH", "1") == "1":
        raise RuntimeError("EXPECTED_MANIFEST_SHA256 must be set (or REQUIRE_PINNED_HASH=0 for dev only)")
    _ART = load_artifact(get("manifest.json"), get("model.npz"), pinned)
    log.info(json.dumps({"event": "model_loaded", "version": _ART.version}))
    return _ART


def score_window(store, art, ws, c, publish):
    """Score every not-yet-scored principal in window ws. Returns result dicts (also for tests/replays)."""
    out = []
    horizon = art.horizon_minutes * C.WINDOW_SECONDS
    thr = art.threshold(c["budget"] or art.budget("if"))
    for item in store.items_in_window(ws):
        if item.get("ml_scored") or (art.horizon_minutes > max(C.CONTEXT_MINUTES) and is_log_delivery(item)):
            continue
        hist = store.history(item["principal"], ws - horizon, ws - C.WINDOW_SECONDS)
        x = build_vector(item, hist, art.baselines, art.feats)
        score = float(art.forest.score(x)[0])
        if_alert = score >= thr
        s2_prob, s2_alert = None, False
        if art.stage2 is not None:                      # supervised attack likelihood (optional; absent in v1 artifacts)
            s2_prob = float(art.stage2.proba(x, score)[0])
            s2_alert = s2_prob >= art.s2_threshold(c["s2_budget"] or art.budget("s2"))
        ml_alert = if_alert or s2_alert
        rules = rule_hits(item, art)
        prior = sum(1 for h in hist if h["window_start"] >= ws - 3 * C.WINDOW_SECONDS and h.get("ml_alert"))
        d = decide(ml_alert, rules, prior, c["include_rule_only"], models_agree=if_alert and s2_alert)
        recent = max([RANK.get(h.get("ml_risk", "none"), 0) for h in hist if h.get("ml_alerted") and
                      h["window_start"] >= ws - c["cooldown"]] or [0])
        fresh = new_critical(item, hist, ws - c["cooldown"])            # a new kind of risky change is never silenced by the cooldown
        publish_it = d["alert"] and RANK[d["risk"]] >= RANK[c["min_risk"]] and (RANK[d["risk"]] > recent or bool(fresh))
        res = {"principal": item["principal"], "window_start": ws, "score": score, "threshold": thr,
               "ml_alert": ml_alert, "if_alert": if_alert, "s2_prob": s2_prob, "s2_alert": s2_alert, "risk": d["risk"], "alerted": publish_it, "model_version": art.version,
               "reasons": (rules + (ml_reasons(x, item, art) if ml_alert else []) +
                           ([f"S2 attack likelihood {s2_prob:.2f}"] if s2_alert else [])),
               "counters": {k: item.get(k, 0) for k in C.COUNTERS}}
        if publish_it:
            publish(res)                        # at-least-once: publish first, then mark (concurrency is 1)
        store.save_result(item, res)
        out.append(res)
    return out


def lambda_handler(event, context):
    import boto3
    c, now = cfg(), int((event or {}).get("now_epoch") or time.time())
    art = load_model_from_s3()
    ddb = boto3.resource("dynamodb").Table(os.environ["ACTIVITY_TABLE"])
    from lambda_fn.store import DynamoStore
    store = DynamoStore(ddb, os.environ.get("WINDOW_INDEX", "by_window"))
    sns, topic = boto3.client("sns"), os.environ["SNS_TOPIC_ARN"]

    def publish(r):
        when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r["window_start"]))
        sns.publish(TopicArn=topic, Subject=f"S3 Sentinel {r['risk'].upper()}: {r['principal']}"[:100],
                    Message=json.dumps({**r, "window_start_utc": when}, indent=1, default=str))

    last = (now - c["settle"] - C.WINDOW_SECONDS) // C.WINDOW_SECONDS * C.WINDOW_SECONDS
    results = []
    for k in range(c["lookback"] - 1, -1, -1):                       # catch up if an invocation was missed
        results += score_window(store, art, last - k * C.WINDOW_SECONDS, c, publish)
    log.info(json.dumps({"event": "scored", "windows": c["lookback"], "principals": len(results),
                         "alerts": sum(r["alerted"] for r in results), "model": art.version}))
    return {"scored": len(results), "alerts": sum(r["alerted"] for r in results)}
