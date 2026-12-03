"""Contract 1.4: WHERE a principal works (numpy only, shared by training and the ML Scoring Lambda).

A *place* is a bucket plus a folder: the first one or two parts of the object key, digits replaced by '#' and long hexadecimal names by
'*', so that date folders, run folders and per-user upload folders stay one place. Bucket-level calls and keys without a folder use the
bucket itself.  Places and buckets are kept as short hashes: names never leave the account's own DynamoDB table.

Learned from the account's learning period (stored in the manifest under baselines.where):
  own / own_b    per principal: the places / buckets it used, with the number of windows
  acct / acct_b  per account:   for every place / bucket anybody used, [number of principals, number of windows]
A principal's own memory counts in proportion to its history, n / (n + CONF) windows: a new identity is judged only by the account's
memory, never as 'everything is new'. A place is *cold* if the whole account used it in at most COLD_N windows."""
import hashlib
import re
import numpy as np
from . import contract as C

CONF = 20
COLD_N = 2
_HEX = re.compile(r"[0-9a-fA-F-]{16,}")


def _mask(seg: str) -> str:
    if _HEX.fullmatch(seg) and sum(ch.isdigit() for ch in seg) >= 2:
        return "*"
    return re.sub(r"\d+", "#", seg)[:64]


def folder(key) -> str:
    parts = str(key or "").split("/")
    if len(parts) < 2:
        return ""
    f = _mask(parts[0])
    return f + "/" + _mask(parts[1]) if len(parts) >= 3 else f


def _h(s: str) -> str:
    return hashlib.md5(s.encode("utf-8", "surrogatepass")).hexdigest()[:10]


def place_id(bucket, key=None) -> str:
    return _h(f"{bucket}/{folder(key)}")


def bucket_id(bucket) -> str:
    return _h(str(bucket))


def fit_where(rows, account=True, cap_own=400, cap_acct=5000) -> dict:
    """rows: the account's learning-period windows (each with optional 'places' and 'bkts' lists)."""
    own, ownb, acct, acctb = {}, {}, {}, {}
    for r in rows:
        p = r["principal"]
        for key, mine, everyone in (("places", own, acct), ("bkts", ownb, acctb)):
            for x in set(r.get(key) or ()):
                d = mine.setdefault(p, {})
                d[x] = d.get(x, 0) + 1
                e = everyone.setdefault(x, [set(), 0])
                e[0].add(p)
                e[1] += 1
    top = lambda d, cap: dict(sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))[:cap])
    flat = lambda d, cap: {x: [len(s), n] for x, (s, n) in sorted(d.items(), key=lambda kv: (-kv[1][1], kv[0]))[:cap]}
    return {"own": {p: top(v, cap_own) for p, v in own.items()}, "own_b": {p: top(v, cap_own) for p, v in ownb.items()},
            "acct": flat(acct, cap_acct) if account else {}, "acct_b": flat(acctb, cap_acct) if account else {}, "account": bool(account)}


class Where:
    def __init__(self, d: dict, n: dict):
        self.own, self.own_b = d.get("own") or {}, d.get("own_b") or {}
        self.acct, self.acct_b = d.get("acct") or {}, d.get("acct_b") or {}
        self.account, self.n = bool(d.get("account", True)), n or {}

    def window(self, item):
        """-> (share of places new to this principal, how cold they are for the account, the same for buckets), the personal
        parts already weighted by how much history the principal has."""
        p = item.get("principal")
        k = float(self.n.get(p, 0))
        conf = k / (k + CONF)
        pl, bk = list(item.get("places") or ())[:C.PLACES_CAP], list(item.get("bkts") or ())[:C.UNIQUE_BUCKETS_CAP]
        own, ownb = self.own.get(p, {}), self.own_b.get(p, {})
        cold = lambda xs, d: sum(d.get(x, (0, 0))[1] <= COLD_N for x in xs) / len(xs) if xs and self.account else 0.0
        new = conf * sum(x not in own for x in pl) / len(pl) if pl else 0.0
        newb = conf * sum(x not in ownb for x in bk) / len(bk) if bk else 0.0
        return new, cold(pl, self.acct), newb, cold(bk, self.acct_b)


def where_features(item: dict, hour: list, wh) -> dict:
    """hour: this principal's windows of the last hour, item included. Reads and deletes are what an attacker takes or destroys;
    writing into a new folder is everyday life."""
    f = dict.fromkeys(C.WHERE, 0.0)
    if wh is None:
        return f
    new, cold, newb, coldb = wh.window(item)
    f.update(where_new=new, where_cold=cold, where_new_b=newb, where_cold_b=coldb)
    tn = tc = 0.0
    for h in hour if any(h is item for h in hour) else list(hour) + [item]:
        take = float(h.get("get_count", 0) or 0) + float(h.get("delete_count", 0) or 0)
        if take:
            a, b, _, _ = (new, cold, 0, 0) if h is item else wh.window(h)
            tn, tc = tn + take * a, tc + take * b
    f["where_take_new_h1"], f["where_take_cold_h1"] = float(np.log1p(tn)), float(np.log1p(tc))
    return f
