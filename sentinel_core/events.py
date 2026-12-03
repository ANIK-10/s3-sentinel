"""CloudTrail S3 record -> counters, and the DynamoDB write that the EXISTING Behaviour Detector Lambda should call.

    from sentinel_core.events import normalize_event, apply_event
    ev = normalize_event(cloudtrail_record)        # None if not an S3 data event
    if ev: apply_event(table, ev)                  # atomic counters in (principal, 1-minute window) items
"""
import hashlib
from datetime import datetime, timezone
from .identity import classify
from . import contract as C
from .control_plane import risky
from .where import place_id

PUT = {"PutObject", "CopyObject", "CompleteMultipartUpload", "PostObject"}
GET = {"GetObject"}
DEL = {"DeleteObject", "DeleteObjects"}
LIST = {"ListObjects", "ListObjectsV2", "ListObjectVersions", "ListMultipartUploads"}
RECON_EXTRA = {"ListBuckets", "HeadBucket", "GetPublicAccessBlock", "GetObjectLockConfiguration"}
ADMIN_PREFIX = ("PutBucket", "DeleteBucket", "CreateBucket", "PutObjectLockConfiguration",
                "PutPublicAccessBlock", "DeletePublicAccessBlock")


def parse_ts(s: str) -> int:
    dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def normalize_event(r: dict):
    if r.get("eventSource") != "s3.amazonaws.com" or not r.get("eventTime"):
        return None
    rp = r.get("requestParameters") if isinstance(r.get("requestParameters"), dict) else {}
    ae = r.get("additionalEventData") if isinstance(r.get("additionalEventData"), dict) else {}
    name = r.get("eventName", "")
    key, keys, n = rp.get("key"), [rp.get("key")], 1
    if name == "DeleteObjects" and isinstance(rp.get("delete"), dict):
        objs = rp["delete"].get("objects")
        if isinstance(objs, list) and objs:
            keys, n = [o.get("key") for o in objs if isinstance(o, dict)] or [key], len(objs)
    ptype, principal = classify(r.get("userIdentity") if isinstance(r.get("userIdentity"), dict) else {})
    sse_c = (ae.get("SSEApplied") == "SSE_C" or "x-amz-server-side-encryption-customer-algorithm" in rp) and name in PUT
    bucket = rp.get("bucketName")
    places = sorted({place_id(bucket, k) for k in keys if k} or {place_id(bucket)}) if bucket else []     # contract 1.4
    return {"ts": parse_ts(r["eventTime"]), "principal": principal, "ptype": ptype, "bucket": bucket, "places": places[:C.PLACES_CAP],
            "qs_count": n if ae.get("AuthenticationMethod") == "QueryString" else 0,          # presigned link (contract 1.4)
            "keys": [k for k in keys if k], "total": n,
            "put_count": n if name in PUT else 0, "get_count": n if name in GET else 0,
            "delete_count": n if name in DEL else 0,
            "delete_version_count": n if (name in DEL and rp.get("versionId")) else 0,
            "list_count": n if name in LIST else 0,
            "recon_count": n if (name.startswith("GetBucket") or name in RECON_EXTRA) else 0,
            "admin_count": n if name.startswith(ADMIN_PREFIX) else 0,
            "sse_c_count": int(bool(sse_c)), "flags": sorted(risky(r)),
            "head_count": int(name == "HeadObject"),
            "rekey_count": int(name == "CopyObject" and bool(sse_c or rp.get("x-amz-server-side-encryption"))),
            "bytes_out": _bytes(ae, "bytesTransferredOut") if name in GET else 0,
            "bytes_in": _bytes(ae, "bytesTransferredIn") if name in PUT else 0,
            "denied_count": int("AccessDenied" in str(r.get("errorCode") or ""))}


def _bytes(ae, k):
    try:
        return max(0, min(int(float(ae.get(k) or 0)), 2 ** 53))
    except (TypeError, ValueError, OverflowError):
        return 0


def _h(bucket, key):
    return hashlib.md5(f"{bucket}/{key}".encode()).hexdigest()[:12]


def update_kwargs(ev: dict, with_keys: bool = True) -> dict:
    """boto3 Table.update_item kwargs: atomic ADD counters + capped sets for unique keys/buckets."""
    ws = ev["ts"] - ev["ts"] % C.WINDOW_SECONDS
    names, vals = {}, {}

    def n(a):
        return names.setdefault(a, f"#a{len(names)}")

    def v(x):
        k = f":v{len(vals)}"; vals[k] = x; return k

    sets = [f"{n('ptype')} = {v(ev['ptype'])}", f"{n('win')} = {v(f'W#{ws}')}",
            f"{n('first_ts')} = if_not_exists({n('first_ts')}, {v(ev['ts'])})", f"{n('last_ts')} = {v(ev['ts'])}",
            f"{n('expires_at')} = if_not_exists({n('expires_at')}, {v(ws + C.TTL_SECONDS)})"]
    adds = [f"{n(c)} {v(ev[c])}" for c in C.COUNTERS if ev[c] or c == "total"]
    cond = None
    if with_keys and ev["keys"]:                      # one event adds at most CAP keys => set size <= 2*CAP
        adds.append(f"{n('keys')} {v({_h(ev['bucket'], k) for k in ev['keys'][:C.UNIQUE_KEYS_CAP]})}")
        cond = f"attribute_not_exists({n('keys')}) OR size({n('keys')}) < {v(C.UNIQUE_KEYS_CAP)}"
    if ev.get("places") and (with_keys or not ev["keys"]):        # folders: bounded by the same cap as the keys (contract 1.4)
        adds.append(f"{n('places')} {v(set(ev['places']))}")
    if ev.get("flags"):
        adds.append(f"{n('flags')} {v(set(ev['flags']))}")
    if ev["bucket"]:
        adds.append(f"{n('buckets')} {v({ev['bucket']})}")
    kw = {"Key": {"principal": ev["principal"], "window_start": ws},
          "UpdateExpression": "SET " + ", ".join(sets) + " ADD " + ", ".join(adds),
          "ExpressionAttributeNames": {b: a for a, b in names.items()}, "ExpressionAttributeValues": vals}
    if cond:
        kw["ConditionExpression"] = cond
    return kw


def apply_event(table, ev: dict):
    """Write one normalized event into DynamoDB. If the unique-key set is full, count only (item stays < 400 KB)."""
    from botocore.exceptions import ClientError
    try:
        table.update_item(**update_kwargs(ev, True))
    except ClientError as e:
        if e.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        table.update_item(**update_kwargs(ev, False))
