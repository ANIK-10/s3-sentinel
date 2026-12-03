"""OFFLINE ONLY. Training examples that differ from normal activity in BEHAVIOUR and in nothing else.

Attack examples are described by what is done (operation, rate, breadth, order), then carried out
  * by an identity from the normal data, or by a brand-new one, and
  * at a moment when the account is normally active, on top of whatever that identity was doing,
so neither the date, the hour nor the user can give the answer away. Normal activity is also shown as if done by a new
identity (identity dropout): being new must never be enough to look like an attack.
"""
import numpy as np
from sentinel_core import contract as C
from sentinel_core.features import build_matrix

NEW = "new-identity"
BEHAVIOURS = ("bulk_read", "bulk_write", "encrypt_in_place", "bulk_delete", "read_then_delete", "read_write_delete",
              "look_then_read", "probe", "tamper_then_destroy", "slow_read", "slow_write", "slow_delete")


def _minute(n, rng, put=0, get=0, dele=0, lst=0, rec=0, adm=0, sse=0, ver=0, denied=0, breadth=None, buckets=1):
    w = dict.fromkeys(C.COUNTERS, 0)
    w.update(put_count=put, get_count=get, delete_count=dele, list_count=lst, recon_count=rec, admin_count=adm, sse_c_count=sse,
             delete_version_count=ver, denied_count=denied, total=put + get + dele + lst + rec + adm)
    obj = put + get + dele
    w["unique_keys"] = int(min(C.UNIQUE_KEYS_CAP, round(obj * (rng.uniform(0.6, 1.0) if breadth is None else breadth))))
    w["unique_buckets"] = int(min(buckets, max(w["total"], 1)))
    w["span"] = int(rng.integers(3, 59))
    return w


def episode(kind, rng):
    """One attack as a list of (minute offset, counters). Rates are those of a script or a hurried human."""
    slow = kind.startswith("slow")
    rate = np.exp(rng.uniform(np.log(6), np.log(25))) if slow else np.exp(rng.uniform(np.log(15), np.log(300)))
    minutes = int(rng.integers(8, 25) if slow else rng.integers(1, 9))
    nb = int(rng.integers(1, 9))
    out, t = [], 0
    for k in range(minutes):
        n, late = max(3, int(rate * rng.uniform(0.6, 1.3))), k >= max(1, minutes // 2)
        m = lambda **kw: _minute(n, rng, buckets=nb, **kw)
        if kind in ("bulk_read", "slow_read"):
            w = m(get=n, lst=int(rng.random() < 0.4) * max(1, n // 12))
        elif kind in ("bulk_write", "slow_write"):
            w = m(put=n)
        elif kind == "encrypt_in_place":
            w = m(put=n, get=n if rng.random() < 0.5 else 0, sse=n if rng.random() < 0.5 else 0, adm=int(k == 0))
        elif kind in ("bulk_delete", "slow_delete"):
            w = m(dele=n, ver=n if rng.random() < 0.4 else 0)
        elif kind == "read_then_delete":
            w = m(dele=n) if late else m(get=n)
        elif kind == "read_write_delete":
            a = max(1, n // 3)
            w = m(get=a, put=a, dele=a)
        elif kind == "look_then_read":
            w = m(get=n) if late else m(lst=max(1, n // 3), rec=max(1, n // 3))
        elif kind == "probe":
            r = max(2, n // 2)
            w = m(lst=n - r, rec=r, denied=int(n * rng.uniform(0.2, 0.9)))
        else:                                                       # tamper_then_destroy
            w = m(dele=n, adm=1) if late else m(adm=int(rng.integers(1, 10)), rec=int(rng.integers(0, 6)))
        out.append((t, w))
        t += 1 + int(rng.random() < 0.25)                           # real attacks pause
    return out


def context_of(items):
    """Index of normal activity: who was active when."""
    at = {(i["principal"], int(i["window_start"])): i for i in items}
    who = {}
    for i in items:
        if i["ptype"] != "anonymous":
            who.setdefault((i["principal"], i["ptype"]), []).append(int(i["window_start"]))
    return at, who


def _merge(a, n):
    m = dict(a)
    for c in C.COUNTERS:
        m[c] = float(a.get(c, 0) or 0) + float(n.get(c, 0) or 0)
    m["unique_keys"] = min(C.UNIQUE_KEYS_CAP, int(a["unique_keys"]) + int(n["unique_keys"]))
    m["unique_buckets"] = max(int(a["unique_buckets"]), int(n["unique_buckets"]))
    m["first_ts"], m["last_ts"] = min(a["first_ts"], n["first_ts"]), max(a["last_ts"], n["last_ts"])
    for k in ("places", "bkts"):                                     # contract 1.4: where both of them worked
        if k in a or k in n:
            m[k] = sorted(set(a.get(k) or ()) | set(n.get(k) or ()))
    return m


def placed(windows, principal, ptype, start, at, keep_normal=True):
    """Attack windows moved to `principal` at `start`, added to that principal's own activity and preceded by its context.
    windows: items with window_start. Returns items; label 1 marks attack windows."""
    sh = int(start) - min(int(w["window_start"]) for w in windows)
    atk = {}
    for w in windows:
        t = int(w["window_start"]) + sh
        a = dict(w, window_start=t, first_ts=w["first_ts"] + sh, last_ts=w["last_ts"] + sh, principal=principal, ptype=ptype, label=1)
        n = at.get((principal, t)) if keep_normal else None
        atk[t] = _merge(a, n) if n else a
    ctx = []
    if keep_normal:
        lo = int(start) - max(C.CONTEXT_MINUTES) * C.WINDOW_SECONDS
        for t in range(lo, max(atk) + 1, C.WINDOW_SECONDS):
            if t not in atk and (principal, t) in at:
                ctx.append(dict(at[(principal, t)], label=0))
    return ctx + [atk[t] for t in sorted(atk)]


def to_items(ep):
    return [dict({k: v for k, v in w.items() if k != "span"}, window_start=60 * t, first_ts=60 * t, last_ts=60 * t + w["span"])
            for t, w in ep]


def attack_rows(sequences, items, bl, feats, seed, copies=1, new_share=0.25, min_total=1):
    """Feature rows of attack sequences (lists of items) relocated onto known identities at normal times; a share is
    done by a new identity. Returns (X, names)."""
    rng = np.random.default_rng(seed)
    at, who = context_of(items)
    known = sorted(k for k, v in who.items() if len(v) >= 20) or sorted(who)
    ptypes = sorted({pt for _, pt in who})
    X, names = [], []
    for name, seq in sequences:
        for _ in range(copies):
            (p, pt) = known[int(rng.integers(len(known)))]
            start = int(rng.choice(who[(p, pt)]))
            if rng.random() < new_share:
                it = placed(seq, NEW, str(rng.choice(ptypes)), start, at, keep_normal=False)
            else:
                it = placed(seq, p, pt, start, at)
            M = build_matrix(it, bl, feats)
            for i, x in zip(it, M):
                if i.get("label") == 1 and i["total"] >= min_total:
                    X.append(x)
                    names.append(name)
    return (np.array(X) if X else np.zeros((0, len(feats)))), names


def behaviour_sequences(seed, per_behaviour, kinds=BEHAVIOURS):
    rng = np.random.default_rng(seed)
    return [(k, to_items(episode(k, rng))) for k in kinds for _ in range(per_behaviour)]


def as_new_identity(items, seed=0):
    """The same normal activity done by someone with no history, of a random type (identity dropout)."""
    rng = np.random.default_rng(seed)
    types = sorted({i["ptype"] for i in items if i["ptype"] != "anonymous"}) or ["assumedrole"]
    who = {}
    for i in items:
        who.setdefault(i["principal"], (f"{NEW}-{len(who)}", str(rng.choice(types))))
    return [i if i["ptype"] == "anonymous" else dict(i, principal=who[i["principal"]][0], ptype=who[i["principal"]][1]) for i in items]
