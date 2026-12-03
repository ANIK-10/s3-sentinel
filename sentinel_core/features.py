"""ONE feature function for training and for the ML Scoring Lambda (numpy only)."""
import bisect
import numpy as np
from . import contract as C
from .baselines import SEQ_COLS, Baselines, hour_of, op_mix, seq15
from .where import where_features


def _f(d, k):
    v = d.get(k, 0)
    return 0.0 if v is None else float(v)


def build_vector(item: dict, history: list, bl: Baselines, feats=None) -> np.ndarray:
    """item: the closed (principal, window) with COUNTERS, ptype, unique_keys/unique_buckets (counts), first_ts,
    last_ts, window_start. history: earlier items of the SAME principal (any order; entries not older than 15 min
    and not equal to this window are used).
    feats: the feature names to emit, in order (default: the current contract). An Artifact passes its OWN list,
    so a model trained on an older contract keeps getting exactly the vector it was trained on."""
    t = int(item["window_start"])
    g = lambda k: _f(item, k)
    total, put, get, dele = g("total"), g("put_count"), g("get_count"), g("delete_count")
    tt = max(total, 1.0)
    span = max(g("last_ts") - g("first_ts") + 1.0, 1.0) if "last_ts" in item and "first_ts" in item else 1.0
    f = {"log_total": np.log1p(total), "log_rate": np.log1p(total / span), "log_put": np.log1p(put),
         "log_get": np.log1p(get), "log_delete": np.log1p(dele),
         "log_delete_version": np.log1p(g("delete_version_count")), "log_list": np.log1p(g("list_count")),
         "log_recon": np.log1p(g("recon_count")),
         "log_unique_keys": np.log1p(min(g("unique_keys"), C.UNIQUE_KEYS_CAP)),
         "log_unique_buckets": np.log1p(min(g("unique_buckets"), C.UNIQUE_BUCKETS_CAP)),
         "put_ratio": put / tt, "get_ratio": get / tt, "delete_ratio": dele / tt,
         "recon_ratio": g("recon_count") / tt, "denied_ratio": g("denied_count") / tt,
         "sse_c_ratio": min(g("sse_c_count") / max(put, 1.0), 1.0),
         "has_admin_calls": float(g("admin_count") > 0)}
    for p in C.PTYPES:
        f[f"is_{p}"] = float(item.get("ptype") == p)
    past = [h for h in history if int(h["window_start"]) < t]       # same principal, strictly earlier windows
    for N in C.CONTEXT_MINUTES:
        lo = t - N * C.WINDOW_SECONDS
        rows = [h for h in past if int(h["window_start"]) > lo] + [item]
        for c in ("total", "put_count", "get_count", "delete_count"):
            f[f"log_{c}_t{N}"] = np.log1p(sum(_f(r, c) for r in rows))
    # --- contract 1.1: when it happened, how spread out it was, and how unusual this hour is for this principal ---
    hour = hour_of(t)
    dow = ((t // 86400) + 3) % 7                                    # epoch day 0 = 1970-01-01 = Thursday -> 3
    f["hour_sin"] = float(np.sin(2 * np.pi * hour / 24.0))
    f["hour_cos"] = float(np.cos(2 * np.pi * hour / 24.0))
    f["dow_sin"] = float(np.sin(2 * np.pi * dow / 7.0))
    f["dow_cos"] = float(np.cos(2 * np.pi * dow / 7.0))
    f["is_off_hours"] = float(not (C.OFF_HOURS[0] <= hour < C.OFF_HOURS[1]))
    f["is_weekend"] = float(dow >= 5)
    # scan vs re-read: exfil touches many DISTINCT objects, normal app traffic re-reads the same hot keys
    f["key_diversity"] = min(g("unique_keys"), C.UNIQUE_KEYS_CAP) / tt
    f["bucket_diversity"] = min(g("unique_buckets"), C.UNIQUE_BUCKETS_CAP) / tt
    f["log_denied"] = np.log1p(g("denied_count"))                   # absolute probing volume, not just the ratio
    f["log_active_windows_t15"] = np.log1p(float(len([h for h in past
                                                     if int(h["window_start"]) > t - 15 * C.WINDOW_SECONDS])))
    f["own_hour_rarity"] = bl.hour_rarity(item.get("principal"), hour)

    med, mad, own = bl.lookup(item.get("principal"), item.get("ptype"))
    x = np.log1p(np.array([total, put, get, dele]))
    z = np.clip((x - med) / (1.4826 * mad + 0.35), -12, 12)
    f.update(z_total=z[0], z_put=z[1], z_get=z[2], z_delete=z[3], own_baseline=float(own))
    f.update(_behaviour(item, [h for h in past if int(h["window_start"]) > t - 15 * C.WINDOW_SECONDS], bl, med, mad))
    if feats is None or not _NEW.isdisjoint(feats):
        f.update(_recent(item, past, t, bl))
    if feats is None or not _WHERE.isdisjoint(feats):                 # contract 1.4
        hour = [h for h in past if int(h["window_start"]) > t - C.HOUR_MINUTES * C.WINDOW_SECONDS] + [item]
        f.update(where_features(item, hour, bl.w))
    return np.array([f[k] for k in (feats or C.FEATURES)], dtype=np.float64)


_NEW = frozenset(C.H1 + C.CHANGE + C.MATTER + C.TOP + C.OVER)
_WHERE = frozenset(C.WHERE)


def _recent(item, past, t, bl):
    """Contract 1.3: how far beyond anything it has done before, over a minute, 15 minutes and an hour; risky changes followed by
    action; and how much was touched in absolute terms."""
    f = dict.fromkeys(C.H1 + C.CHANGE + C.MATTER + C.TOP + C.OVER, 0.0)
    get, put = _f(item, "get_count"), _f(item, "put_count")
    f["rekey_ratio"] = min(_f(item, "rekey_count") / max(put, 1.0), 1.0)
    f["bytes_per_get"] = np.log1p(_f(item, "bytes_out") / get) if get > 0 else 0.0
    last15 = [h for h in past if int(h["window_start"]) > t - 15 * C.WINDOW_SECONDS] + [item]
    fl = {x for h in last15 for x in (h.get("flags") or ())}
    f["flags_t15"] = float(len(fl))
    f["flag_then_act"] = np.log1p(get + put + _f(item, "delete_count")) if fl else 0.0
    rows = [h for h in past if int(h["window_start"]) > t - C.HOUR_MINUTES * C.WINDOW_SECONDS] + [item]
    f["log_h1_obj"] = np.log1p(sum(_f(h, "get_count") + _f(h, "put_count") + _f(h, "delete_count") for h in rows))
    f["log_h1_keys"] = np.log1p(sum(min(_f(h, "unique_keys"), C.UNIQUE_KEYS_CAP) for h in rows))
    f["log_h1_bytes"] = np.log1p(sum(_f(h, "bytes_out") for h in rows))
    r = bl.recent(item.get("principal"))
    if r:
        q = seq15([_f(item, c) for c in SEQ_COLS], [sum(_f(h, c) for h in last15) for c in SEQ_COLS])
        for name, v, top in zip(C.OVER, q, r.get("seq") or ()):
            f[name] = float(np.clip(v - top, -8, 8))
        for name, c, top in zip(C.TOP, C.TOPCOLS, r.get("top") or ()):
            x = min(_f(item, c), C.UNIQUE_KEYS_CAP) if c == "unique_keys" else _f(item, c)
            f[name] = float(np.clip(np.log1p(x) - top, -8, 8))
        for k, (name, c) in enumerate(zip(C.H1, C.H1COLS + [None])):
            s = float(len(rows)) if c is None else sum(min(_f(h, c), C.UNIQUE_KEYS_CAP) if c == "unique_keys" else _f(h, c) for h in rows)
            # distance above the busiest normal hours, in units of this principal's own spread
            f[name] = float(np.clip((np.log1p(s) - r["h_top"][k]) / (1.4826 * r["h_mad"][k] + 0.35), -12, 12))
    return f


def _behaviour(item, past, bl, med, mad):
    """Contract 1.2. past: this principal's earlier windows of the last 15 minutes. Uses order and volume, never the clock."""
    f = dict.fromkeys(C.HABIT + C.REL + C.SEQ, 0.0)
    rows = past + [item]
    s = {c: sum(_f(r, c) for r in rows) for c in C.OPS}
    now = {c: _f(item, c) for c in C.OPS}
    f["seq_read_write"] = np.log1p(min(s["get_count"], s["put_count"]))
    f["seq_read_delete"] = np.log1p(min(s["get_count"], s["delete_count"]))
    f["seq_look_then_act"] = np.log1p(min(s["list_count"] + s["recon_count"],
                                          now["get_count"] + now["put_count"] + now["delete_count"]))
    f["seq_admin_then_act"] = np.log1p(now["put_count"] + now["delete_count"]) if s["admin_count"] > 0 else 0.0
    z = [(np.log1p(_f(r, "total")) - med[0]) / (1.4826 * mad[0] + 0.35) for r in rows]
    f["pressure_t15"] = np.log1p(sum(min(max(v, 0.0), 12.0) for v in z))
    h = bl.habit(item.get("principal"), item.get("ptype"))
    if h:
        for o, share in zip(C.OPS, h["share"]):
            f["nov_" + o.split("_")[0]] = 1.0 - share if now[o] > 0 else 0.0
        f["mix_shift"] = 0.5 * float(np.abs(op_mix(item) - np.array(h["mix"])).sum())
        f["mix_shift_vol"] = f["mix_shift"] * np.log1p(_f(item, "total"))
        for name, c, m, d in zip(C.REL, C.XCOLS, h["med"], h["mad"]):
            f[name] = float(np.clip((np.log1p(_f(item, c)) - m) / (1.4826 * d + 0.35), -12, 12))
    return f


def build_matrix(items: list, bl: Baselines, feats=None) -> np.ndarray:
    """Training path: replay items (all principals) through the SAME function the Lambda uses."""
    feats = list(feats or C.FEATURES)
    by, order = {}, {}
    for i, it in enumerate(items):
        by.setdefault(it["principal"], []).append(i)
    X = np.zeros((len(items), len(feats)))
    horizon = (C.HOUR_MINUTES if not set(C.H1 + C.MATTER + C.WHERE).isdisjoint(feats) else max(C.CONTEXT_MINUTES)) * C.WINDOW_SECONDS
    for p, idx in by.items():
        idx.sort(key=lambda i: items[i]["window_start"])
        ws = [int(items[i]["window_start"]) for i in idx]
        for j, i in enumerate(idx):
            lo = bisect.bisect_right(ws, ws[j] - horizon)
            hist = [items[k] for k in idx[lo:j]]
            X[i] = build_vector(items[i], hist, bl, feats)
    return X


def raw_value(item: dict, name: str) -> float:
    g = lambda k: _f(item, k)
    if name == "key_diversity":
        return min(g("unique_keys"), C.UNIQUE_KEYS_CAP) / max(g("total"), 1.0)
    if name == "bucket_diversity":
        return min(g("unique_buckets"), C.UNIQUE_BUCKETS_CAP) / max(g("total"), 1.0)
    if name == "sse_c_ratio":
        return min(g("sse_c_count") / max(g("put_count"), 1.0), 1.0)
    if name.endswith("_ratio"):
        return g(name.replace("_ratio", "_count")) / max(g("total"), 1.0)
    return g(name)
