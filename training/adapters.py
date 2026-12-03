"""OFFLINE ONLY. Turn other log shapes into CloudTrail records, so any future export can be trained on.

Supported: CloudTrail JSON / JSONL / gz / zip, Logstash exports (@timestamp), JSON wrapped in a log shipper's
message/_raw/_source/detail field, CSV (Athena or honeypot style), and S3 server access logs."""
import ast, csv, io, json, re
from datetime import datetime

WRAPPERS = ("detail", "_source", "cloudtrail", "result", "message", "_raw")
CANON = {k.lower(): k for k in ("eventTime", "eventSource", "eventName", "userIdentity", "requestParameters",
         "additionalEventData", "eventID", "requestID", "errorCode", "eventCategory", "managementEvent")}
CSV_NAMES = {"event name": "eventName", "event datetime": "eventTime", "user id": "userIdentity",
             "request parameters": "requestParameters", "event id": "eventID", "request id": "requestID"}


def parse_obj(v):
    """dict from a JSON or Python-repr string (never eval); anything else is returned unchanged."""
    if not isinstance(v, str) or not v.strip().startswith("{"):
        return v
    for f in (json.loads, ast.literal_eval):
        try:
            return f(v.strip())
        except (ValueError, SyntaxError, MemoryError, RecursionError):
            pass
    return v


def adapt(r, depth=0):
    """One parsed JSON object -> CloudTrail record, or None."""
    if not isinstance(r, dict):
        return None
    if "eventName" not in r and "eventSource" not in r:
        for w in WRAPPERS:
            v = parse_obj(r.get(w))
            if isinstance(v, dict) and depth < 4:
                got = adapt(v, depth + 1)
                if got:
                    return got
        low = {CANON[k.lower()]: v for k, v in r.items() if isinstance(k, str) and k.lower() in CANON}
        if "eventName" not in low:
            return None
        r = {**r, **low}
    if not r.get("eventTime") and r.get("@timestamp"):
        r = {**r, "eventTime": r["@timestamp"]}
    for k in ("userIdentity", "requestParameters", "additionalEventData"):
        if isinstance(r.get(k), str):
            r = {**r, k: parse_obj(r[k])}
    return r


def from_csv(text):
    for row in csv.DictReader(io.StringIO(text)):
        r = {CSV_NAMES.get((k or "").strip().lower(), k): v for k, v in row.items()}
        if "Event Name" in row and not r.get("eventSource"):
            r["eventSource"] = "s3.amazonaws.com"            # honeypot export: every row is an S3 call
        a = adapt(r)
        if a and a.get("eventTime"):
            yield a


# bucket-owner bucket [time] ip requester request-id operation key "request-uri" status error ...
ACCESS = re.compile(r'^(\S+) (\S+) \[([^\]]+)\] (\S+) (\S+) (\S+) (\S+) (\S+) ("(?:[^"\\]|\\.)*"|-) (\d{3}|-) (\S+)')
OPS = {"REST.GET.OBJECT": "GetObject", "REST.PUT.OBJECT": "PutObject", "REST.COPY.OBJECT": "CopyObject",
       "REST.DELETE.OBJECT": "DeleteObject", "BATCH.DELETE.OBJECT": "DeleteObject", "REST.GET.BUCKET": "ListObjects",
       "REST.HEAD.BUCKET": "HeadBucket", "REST.HEAD.OBJECT": "HeadObject",
       "REST.POST.UPLOAD": "CompleteMultipartUpload", "REST.GET.ACL": "GetBucketAcl",
       "REST.GET.BUCKETPOLICY": "GetBucketPolicy", "REST.GET.VERSIONING": "GetBucketVersioning",
       "REST.GET.LOCATION": "GetBucketLocation", "REST.PUT.BUCKETPOLICY": "PutBucketPolicy",
       "REST.PUT.VERSIONING": "PutBucketVersioning", "REST.GET.SERVICE": "ListBuckets"}


def from_access_log(line):
    """S3 server access log line -> record. Access logs do not record SSE-C or some admin calls."""
    m = ACCESS.match(line)
    if not m:
        return None
    _, bucket, t, ip, who, _, op, key, _, status, err = m.groups()
    if op not in OPS:
        return None
    if who == "-":
        ui = {"type": "AWSAccount", "principalId": "", "accountId": "ANONYMOUS_PRINCIPAL"}
    elif ":assumed-role/" in who:
        ui = {"type": "AssumedRole", "arn": who}
    elif ":user/" in who:
        ui = {"type": "IAMUser", "arn": who}
    else:
        ui = {"type": "AWSAccount", "principalId": who, "accountId": who}
    try:
        ts = datetime.strptime(t, "%d/%b/%Y:%H:%M:%S %z").isoformat()
    except ValueError:
        return None
    rec = {"eventTime": ts, "eventSource": "s3.amazonaws.com", "eventName": OPS[op], "sourceIPAddress": ip,
           "userIdentity": ui, "requestParameters": {"bucketName": bucket, "key": None if key == "-" else key}}
    rest = re.findall(r'"(?:[^"\\]|\\.)*"|\S+', line[m.end():])     # bytes, size, times, referrer, agent, version, host id, signature, cipher, AUTH TYPE
    if len(rest) > 10 and rest[10] in ("AuthHeader", "QueryString"):
        rec["additionalEventData"] = {"AuthenticationMethod": rest[10]}         # contract 1.4: presigned links
    if status == "403" or err != "-":
        rec["errorCode"] = "AccessDenied" if status == "403" else err
    return rec
