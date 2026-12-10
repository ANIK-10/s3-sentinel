"""Response Lambda (boto3 only). Subscribed to the alert topic: for every alert the ML Scoring Lambda publishes, it works out the
containment actions (sentinel_response.playbook) and, depending on RESPONSE_MODE:
  suggest  (default) publishes the actions with the AWS CLI commands that carry them out and undo them; changes nothing
  approve  stores each action with a single-use approval link (this function's URL, valid APPROVAL_MINUTES) and publishes the links
  auto     carries out what the guardrails allow, at most MAX_AUTO_PER_HOUR actions an hour, and publishes what it did and how to undo it;
           what the guardrails hold back gets an approval link
The same action on the same target is handled once an hour, however many alerts repeat it.
Every action is written to the response table before anything happens (the audit trail, with the exact undo calls).

Bucket fixes need to know which bucket: they come from the identity's management events (CloudTrail LookupEvents: policy, lifecycle,
versioning and public-access changes). Restoring files is never automatic: scripts/respond.py does it, run by a person.
The approval link opens a page with a button; only the button (a POST) approves, so e-mail scanners that open links approve nothing."""
import base64
import hashlib
import hmac
import html
import json
import logging
import os
import secrets
import time
from urllib.parse import parse_qs
from sentinel_core.identity import classify
from sentinel_response import playbook as P
from sentinel_response.execute import Executor

log = logging.getLogger()
log.setLevel(logging.INFO)
_URL, _SELF = None, None


def cfg():
    e = os.environ.get
    mode = e("RESPONSE_MODE", "suggest")
    return dict(mode=mode if mode in P.MODES else "suggest", table=e("RESPONSE_TABLE"), topic=e("SNS_TOPIC_ARN"),
                protected=[x.strip() for x in e("PROTECTED_PRINCIPALS", "").split(",") if x.strip()],
                allow_roles=e("ALLOW_ROLE_BLOCKING", "false").lower() == "true", per_hour=int(e("MAX_AUTO_PER_HOUR", "10")),
                minutes=int(e("APPROVAL_MINUTES", "30")), lookback=int(e("LOOKBACK_SECONDS", "900")))


def lookup_records(ct, principal, start, end, pages=10):
    """This identity's S3 management events (bucket settings) between start and end, as CloudTrail records."""
    out = []
    it = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": "s3.amazonaws.com"}], StartTime=start, EndTime=end,
        PaginationConfig={"MaxItems": 50 * pages, "PageSize": 50})
    for page in it:
        for ev in page.get("Events") or ():
            try:
                r = json.loads(ev.get("CloudTrailEvent") or "{}")
            except ValueError:
                continue
            if classify(r.get("userIdentity") if isinstance(r.get("userIdentity"), dict) else {})[1] == principal:
                out.append(r)
    return out


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _within_rate(table, per_hour, now):
    """Count one automatic action in this hour; False when the hour's allowance is used up (atomic)."""
    from botocore.exceptions import ClientError
    try:
        table.update_item(Key={"pk": "rate#" + time.strftime("%Y%m%d%H", time.gmtime(now))}, UpdateExpression="ADD n :one SET expires_at = :exp",
                          ConditionExpression="attribute_not_exists(n) OR n < :max",
                          ExpressionAttributeValues={":one": 1, ":max": per_hour, ":exp": now + 2 * 86400})
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def _first_time(table, a, now):
    """False if the same action on the same target was already handled in the last hour (alerts repeat while an attack goes on)."""
    from botocore.exceptions import ClientError
    key = hashlib.sha256(json.dumps([a["id"], a["target"], a["calls"]], sort_keys=True).encode()).hexdigest()[:32]
    try:
        table.put_item(Item={"pk": "seen#" + key, "expires_at": now + 3600}, ConditionExpression="attribute_not_exists(pk)")
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def handle_alert(alert, c, table, clients, publish, url, now=None, records=()):
    now = int(now or time.time())
    actions = P.guard(P.contain(alert, records, now), alert, c["mode"], c["protected"], c["allow_roles"])
    run = Executor(clients, dry_run=False)
    lines = []
    for a in actions:
        if a["calls"] and a["status"] in ("run", "waiting") and not _first_time(table, a, now):
            a["status"], a["note"] = "repeat", "already handled for an earlier alert in the last hour"
            lines.append(_describe(a, "-", None))
            continue
        if a["status"] == "run" and not _within_rate(table, c["per_hour"], now):
            a["status"], a["note"] = "waiting", "the hourly limit of automatic actions is used up"
        aid = secrets.token_hex(8)
        item = {"pk": "action#" + aid, "created": now, "status": a["status"], "alert": json.dumps(alert, default=str)[:30000],
                "action": json.dumps(a), "expires_at": now + 30 * 86400}
        link = None
        if a["status"] == "waiting" and url:
            token = secrets.token_urlsafe(24)
            item.update(token_hash=_hash(token), approve_until=now + 60 * c["minutes"])
            link = f"{url.rstrip('/')}/?id={aid}&t={token}"
        table.put_item(Item=item)                                  # the audit trail comes first
        if a["status"] == "run":
            res = run.run(a)
            a["status"], a["error"] = ("done" if res["ok"] else "failed"), res["error"]
            table.update_item(Key={"pk": "action#" + aid}, UpdateExpression="SET #s = :s, #r = :r, #u = :u",
                              ExpressionAttributeNames={"#s": "status", "#r": "result", "#u": "undo"},
                              ExpressionAttributeValues={":s": a["status"], ":r": json.dumps(res, default=str), ":u": json.dumps(res["undo"])})
            if not a["undo_cli"]:
                a["undo_cli"] = [f"undo {u['op']} {json.dumps(u['params'], default=str)}" for u in res["undo"]]
        lines.append(_describe(a, aid, link))
    if lines:
        who = alert.get("principal", "?")
        when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(int(alert.get('window_start') or now)))
        head = [f"Alert: {alert.get('risk', '?')} risk for {who} at {when}", f"Response mode: {c['mode']}", ""]
        publish(f"S3 Sentinel RESPONSE ({c['mode']}): {who}"[:100], "\n".join(head + ["\n\n".join(lines)]))
    return actions


def _describe(a, aid, link):
    out = [f"[{a['status'].upper()}] {a['title']}  (id {aid})", f"  Why: {a['why']}"]
    if a.get("impact"):
        out.append(f"  Impact: {a['impact']}")
    if a.get("note"):
        out.append(f"  Note: {a['note']}")
    if a.get("error"):
        out.append(f"  Error: {a['error']}")
    if a.get("manual"):
        out.append(f"  To do by hand: {a['manual']}")
    if link:
        out.append(f"  Approve: {link}")
    if a["status"] in ("suggested", "waiting") and a.get("cli"):
        out += ["  Run it yourself:"] + [f"    {x}" for x in a["cli"]]
    if a.get("undo_cli") and a["status"] in ("done", "suggested", "waiting"):
        out += ["  Undo:"] + [f"    {x}" for x in a["undo_cli"]]
    return "\n".join(out)


# ---- the approval page ----
PAGE = ("<!DOCTYPE html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
        "<title>S3 Sentinel</title><body><h1>S3 Sentinel</h1>{body}</body></html>")
HEADERS = {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
           "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"}


def _page(code, body):
    return {"statusCode": code, "headers": HEADERS, "body": PAGE.format(body=body)}


def handle_http(event, table, clients, now=None):
    now = int(now or time.time())
    http = event["requestContext"]["http"]
    if http.get("method") == "POST":
        raw = event.get("body") or ""
        q = parse_qs(base64.b64decode(raw).decode() if event.get("isBase64Encoded") else raw)
    else:
        q = {k: [v] for k, v in (event.get("queryStringParameters") or {}).items()}
    aid, token = (q.get("id") or [""])[0], (q.get("t") or [""])[0]
    if not (aid.isalnum() and len(aid) == 16 and token):
        return _page(400, "<p>This link is not complete.</p>")
    item = table.get_item(Key={"pk": "action#" + aid}).get("Item")
    if not item or not hmac.compare_digest(str(item.get("token_hash", "")), _hash(token)):
        return _page(403, "<p>This link is not valid.</p>")
    a = json.loads(item["action"])
    if item.get("status") != "waiting":
        return _page(409, f"<p>{html.escape(a['title'])}: already {html.escape(str(item.get('status')))}.</p>")
    if now > int(item.get("approve_until", 0)):
        return _page(410, "<p>This link has expired. The action was not carried out.</p>")
    e = html.escape
    if http.get("method") != "POST":
        return _page(200, f"<h2>{e(a['title'])}</h2><p>{e(a['why'])}</p><p><b>Impact:</b> {e(a.get('impact') or 'none expected')}</p>"
                          f"<p><b>Target:</b> {e(a['target'])}</p><form method=post><input type=hidden name=id value='{e(aid)}'>"
                          f"<input type=hidden name=t value='{e(token)}'><button type=submit>Approve and run</button></form>")
    from botocore.exceptions import ClientError
    try:                                                          # only one approval can run it
        table.update_item(Key={"pk": "action#" + aid}, UpdateExpression="SET #s = :run", ConditionExpression="#s = :w",
                          ExpressionAttributeNames={"#s": "status"}, ExpressionAttributeValues={":run": "running", ":w": "waiting"})
    except ClientError as err:
        if err.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return _page(409, "<p>Already approved.</p>")
        raise
    res = Executor(clients, dry_run=False).run(a)
    status = "done" if res["ok"] else "failed"
    table.update_item(Key={"pk": "action#" + aid}, UpdateExpression="SET #s = :s, #r = :r, #u = :u, approved_at = :t",
                      ExpressionAttributeNames={"#s": "status", "#r": "result", "#u": "undo"},
                      ExpressionAttributeValues={":s": status, ":r": json.dumps(res, default=str), ":u": json.dumps(res["undo"]), ":t": now})
    undo = "".join(f"<li><code>{e(x)}</code></li>" for x in a.get("undo_cli") or ())
    return _page(200 if res["ok"] else 500, f"<h2>{e(a['title'])}: {status}</h2>" + (f"<p>{e(res['error'])}</p>" if res["error"] else "") +
                 (f"<p>To undo:</p><ul>{undo}</ul>" if undo and res["ok"] else ""))


def lambda_handler(event, context):
    import boto3
    global _URL, _SELF
    c = cfg()
    table = boto3.resource("dynamodb").Table(c["table"])
    clients = {"iam": boto3.client("iam"), "s3": boto3.client("s3")}
    if "requestContext" in (event or {}) and "http" in event["requestContext"]:
        return handle_http(event, table, clients)
    if _SELF is None:                                             # never block the identity this function runs as
        _SELF = "/".join(boto3.client("sts").get_caller_identity()["Arn"].split("/")[:2])
    c["protected"].append(_SELF)
    if c["mode"] != "suggest" and _URL is None:
        try:
            _URL = boto3.client("lambda").get_function_url_config(FunctionName=context.function_name)["FunctionUrl"]
        except Exception:
            log.exception("no function URL: approval links cannot be made")
            _URL = ""
    sns, ct = boto3.client("sns"), boto3.client("cloudtrail")
    publish = lambda subject, msg: sns.publish(TopicArn=c["topic"], Subject=subject, Message=msg)
    done = 0
    for rec in (event or {}).get("Records") or ():
        try:
            alert = json.loads(rec["Sns"]["Message"])
        except (KeyError, ValueError):
            continue
        if not isinstance(alert, dict) or not alert.get("principal") or not alert.get("model_version"):
            continue                                              # not an alert of the ML Scoring Lambda
        ws = int(alert.get("window_start") or time.time())
        records = []
        try:
            records = lookup_records(ct, alert["principal"], ws - c["lookback"], ws + 180)
        except Exception:
            log.exception("CloudTrail lookup failed: bucket fixes become manual steps")
        acts = handle_alert(alert, c, table, clients, publish, _URL, records=records)
        log.info(json.dumps({"event": "response", "principal": alert["principal"], "mode": c["mode"],
                             "actions": [(a["id"], a["status"]) for a in acts]}))
        done += len(acts)
    return {"actions": done}
