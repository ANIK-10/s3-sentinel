"""Synthetic CloudTrail records for tests (several roles, bulk deletes, SSE-C, anonymous)."""
import random
from datetime import datetime, timezone, timedelta

ACCT = "111122223333"
T0 = datetime(2026, 5, 1, tzinfo=timezone.utc)


def rec(ts, name, who="app", key="k", bucket="b1", sse_c=False, utype="AssumedRole", **rp):
    r = {"eventTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "eventSource": "s3.amazonaws.com", "eventName": name,
         "userIdentity": {"type": utype, "arn": f"arn:aws:sts::{ACCT}:assumed-role/{who}/s{random.randint(1, 3)}",
                          "accountId": ACCT, "principalId": "AROA:x"},
         "requestParameters": {"bucketName": bucket, **({"key": key} if key else {}), **rp}, "additionalEventData": {}}
    if sse_c:
        r["requestParameters"]["x-amz-server-side-encryption-customer-algorithm"] = "AES256"
        r["additionalEventData"]["SSEApplied"] = "SSE_C"
    return r


def normal(days=4, seed=1):
    random.seed(seed)
    out = []
    for d in range(days):
        for m in range(0, 24 * 60, 5):
            ts = T0 + timedelta(days=d, minutes=m, seconds=random.randint(0, 40))
            if random.random() < 0.8:
                out += [rec(ts, "GetObject", "web", f"o{random.randint(0, 60)}") for _ in range(random.randint(2, 12))]
                out += [rec(ts, "PutObject", "web", f"o{random.randint(0, 60)}") for _ in range(random.randint(0, 3))]
            if m % 60 == 0:
                out += [rec(ts, "GetObject", "etl", f"e{i}", "b2") for i in range(random.randint(10, 30))]
                out += [rec(ts, "DeleteObject", "etl", f"e{i}", "b2") for i in range(random.randint(0, 6))]
    return out


def attack(day=4):
    base = T0 + timedelta(days=day, hours=3)
    a = [rec(base + timedelta(seconds=i % 55), "PutObject", "web", f"o{i}", sse_c=True) for i in range(300)]
    t2 = base + timedelta(minutes=4)
    a.append(rec(t2, "DeleteObjects", "web", None,
                 delete={"objects": [{"key": f"o{i}"} for i in range(400)]}))
    anon = rec(base + timedelta(minutes=5), "GetObject", "x", "secret", utype="AWSAccount")
    anon["userIdentity"] = {"type": "AWSAccount", "principalId": "", "accountId": "999"}
    return a + [anon]
