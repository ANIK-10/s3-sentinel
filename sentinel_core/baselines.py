"""Per-principal robust baselines (median / MAD of log1p counts), fitted offline, shipped in the manifest."""
import bisect
import numpy as np
from .where import Where
from .contract import BCOLS, H1COLS, HOUR_MIN_WINDOWS, HOUR_MINUTES, MIX, OPS, TOPCOLS, UNIQUE_KEYS_CAP, WINDOW_SECONDS, XCOLS


def hour_of(window_start) -> int:
    return (int(window_start) // 3600) % 24


def fit_baselines(rows, min_principal=20, min_ptype=5, min_hours=HOUR_MIN_WINDOWS):
    if not rows:
        raise ValueError("no windows")
    L = np.log1p(np.array([[float(r[c]) for c in BCOLS] for r in rows]))

    def stats(a):
        med = np.median(a, 0)
        return [float(x) for x in med] + [float(x) for x in np.median(np.abs(a - med), 0)]

    def table(key, minimum):
        groups = {}
        for i, r in enumerate(rows):
            groups.setdefault(r[key], []).append(i)
        return {k: stats(L[ix]) for k, ix in groups.items() if len(ix) >= minimum}

    hours = {}                                  # per-principal hour-of-day histogram (24 counts)
    for r in rows:
        hours.setdefault(r["principal"], [0] * 24)[hour_of(r["window_start"])] += 1
    hours = {p: c for p, c in hours.items() if sum(c) >= min_hours}

    return {"principal": table("principal", min_principal), "ptype": table("ptype", min_ptype),
            "global": stats(L), "hours": hours, "habits": fit_habits(rows, min_principal, min_ptype),
            "recent": fit_recent(rows, min_principal)}


def hour_sums(rows):
    """(len(rows), len(H1COLS) + 1): totals over the hour that ends with each window, and how many windows were active in it."""
    out, by = np.zeros((len(rows), len(H1COLS) + 1)), {}
    for i, r in enumerate(rows):
        by.setdefault(r["principal"], []).append(i)
    for idx in by.values():
        idx.sort(key=lambda i: rows[i]["window_start"])
        ws = [int(rows[i]["window_start"]) for i in idx]
        a = np.array([[min(_num(rows[i], c), UNIQUE_KEYS_CAP) if c == "unique_keys" else _num(rows[i], c) for c in H1COLS] + [1.0] for i in idx])
        cum = np.vstack([np.zeros(a.shape[1]), np.cumsum(a, 0)])
        for j, i in enumerate(idx):
            out[i] = cum[j + 1] - cum[bisect.bisect_right(ws, ws[j] - HOUR_MINUTES * WINDOW_SECONDS)]
    return out


SEQ_COLS = ["get_count", "put_count", "delete_count", "list_count", "recon_count"]


def seq15(now, s):
    """Sequence strengths from this window's counts and the 15-minute sums (both in SEQ_COLS order)."""
    obj = now[0] + now[1] + now[2]
    return [np.log1p(min(s[0], s[1])), np.log1p(min(s[0], s[2])), np.log1p(min(s[3] + s[4], obj)), np.log1p(s[0] + s[1] + s[2])]


def seq_rows(rows):
    out, by = np.zeros((len(rows), 4)), {}
    for i, r in enumerate(rows):
        by.setdefault(r["principal"], []).append(i)
    for idx in by.values():
        idx.sort(key=lambda i: rows[i]["window_start"])
        ws = [int(rows[i]["window_start"]) for i in idx]
        a = np.array([[_num(rows[i], c) for c in SEQ_COLS] for i in idx])
        cum = np.vstack([np.zeros(a.shape[1]), np.cumsum(a, 0)])
        lo = np.array([bisect.bisect_right(ws, w - 15 * WINDOW_SECONDS) for w in ws])
        s = cum[np.arange(len(idx)) + 1] - cum[lo]
        out[idx] = np.log1p(np.stack([np.minimum(s[:, 0], s[:, 1]), np.minimum(s[:, 0], s[:, 2]),
                                      np.minimum(s[:, 3] + s[:, 4], a[:, 0] + a[:, 1] + a[:, 2]), s[:, 0] + s[:, 1] + s[:, 2]], 1))
    return out


def fit_recent(rows, min_principal):
    """Contract 1.3. Per principal: its usual and its busiest hour, the most it ever does in one minute (99th percentile of each
    counter) and its strongest normal sequences (read then write, read then delete, look then act)."""
    H = np.log1p(hour_sums(rows))
    V = np.log1p(np.array([[min(_num(r, c), UNIQUE_KEYS_CAP) if c == "unique_keys" else _num(r, c) for c in TOPCOLS] for r in rows]))
    Q = seq_rows(rows)
    by = {}
    for i, r in enumerate(rows):
        by.setdefault(r["principal"], []).append(i)

    def one(ix):
        m = np.median(H[ix], 0)
        return {"h_med": [float(v) for v in m], "h_mad": [float(v) for v in np.median(np.abs(H[ix] - m), 0)],
                "h_top": [float(v) for v in np.quantile(H[ix], 0.99, axis=0)],
                "top": [float(v) for v in np.quantile(V[ix], 0.99, axis=0)], "seq": [float(v) for v in np.quantile(Q[ix], 0.99, axis=0)], "n": len(ix)}
    return {"principal": {p: one(ix) for p, ix in by.items() if len(ix) >= min_principal}, "global": one(list(range(len(rows))))}


def _num(r, c):
    v = r.get(c, 0)
    return 0.0 if v is None else float(v)


def op_mix(r):
    """Share of each kind of call in one window (last entry: everything else). Sums to 1."""
    t = max(_num(r, "total"), sum(_num(r, c) for c in MIX), 1.0)
    m = [_num(r, c) / t for c in MIX]
    return np.array(m + [1.0 - sum(m)])


def fit_habits(rows, min_principal, min_ptype):
    """What each principal normally does: how often it uses each operation, its usual mix, its usual breadth."""
    op = np.array([[_num(r, c) > 0 for c in OPS] for r in rows], float)
    mx = np.array([op_mix(r) for r in rows])
    xl = np.log1p(np.array([[_num(r, c) for c in XCOLS] for r in rows]))

    def one(ix):
        med = np.median(xl[ix], 0)
        return {"share": [float(x) for x in (op[ix].sum(0) + 0.5) / (len(ix) + 1.0)],
                "mix": [float(x) for x in mx[ix].mean(0)], "med": [float(x) for x in med],
                "mad": [float(x) for x in np.median(np.abs(xl[ix] - med), 0)]}

    def table(key, minimum):
        g = {}
        for i, r in enumerate(rows):
            g.setdefault(r[key], []).append(i)
        return {k: one(ix) for k, ix in g.items() if len(ix) >= minimum}

    return {"principal": table("principal", min_principal), "ptype": table("ptype", min_ptype), "global": one(list(range(len(rows))))}


class Baselines:
    def __init__(self, d):
        self.p, self.t, self.g = d["principal"], d["ptype"], d["global"]
        self.n = d.get("n") or {}               # how many windows each principal was learned from (1.3)
        self.h = d.get("hours", {})             # absent in contract-1.0 manifests -> rarity is neutral
        self.r = d.get("recent")               # absent before contract 1.3 -> these features are neutral
        self.b = d.get("habits")                # absent before contract 1.2 -> habit features are neutral
        self.w = Where(d["where"], self.n) if d.get("where") else None     # absent before contract 1.4 -> where features are neutral

    def habit(self, principal, ptype):
        """This principal's habits; a principal without enough history is judged by its type, then by everyone."""
        if not self.b:
            return None
        return self.b["principal"].get(principal) or self.b["ptype"].get(ptype) or self.b["global"]

    def recent(self, principal):
        return (self.r["principal"].get(principal) or self.r["global"]) if self.r else None

    def lookup(self, principal, ptype):
        own = self.p.get(principal)
        row = own or self.t.get(ptype) or self.g
        return np.array(row[:4]), np.array(row[4:]), own is not None

    def hour_rarity(self, principal, hour: int) -> float:
        """0.0 = this hour is at least as busy as this principal's average hour, 1.0 = never seen active then.
        Returns 0.0 (neutral) when the principal has no trusted hour profile."""
        c = self.h.get(principal)
        if not c:
            return 0.0
        total = float(sum(c))
        if total <= 0:
            return 0.0
        share = (float(c[int(hour)]) + 0.5) / (total + 12.0)        # Laplace-smoothed share of this hour
        return float(np.clip(1.0 - share * 24.0, 0.0, 1.0))         # share == 1/24 (uniform) -> 0.0
