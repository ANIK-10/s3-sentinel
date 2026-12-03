"""OFFLINE ONLY. Virtual AWS accounts: many kinds of people, applications and AWS services using S3 normally, for weeks, plus
attacks carried out by some of them.  Used to train ONE model that works on accounts it has never seen.

Every number is drawn from wide ranges (domain randomisation), so the model cannot memorise any particular account.  Normal
life is deliberately untidy: bulk jobs, nightly backups, clean-ups, deployments, one-off migrations, new projects, holidays.
Nothing here is evidence of detection quality: that comes from real logs and real tools (docs/EVALUATION_PROTOCOL.md)."""
import numpy as np
from sentinel_core import contract as C

DAY = 1440
PERSONAS = {}                       # name -> (ptype, weight, function(rng, days) -> (minutes, dict of counters))
EXTRA = ("unique_keys", "unique_buckets")


def persona(name, ptype, weight):
    def reg(f):
        PERSONAS[name] = (ptype, weight, f)
        return f
    return reg


def lu(rng, a, b):
    return float(np.exp(rng.uniform(np.log(a), np.log(b))))


def blank(n):
    return {c: np.zeros(n) for c in list(C.COUNTERS) + list(EXTRA)}


def finish(m, c, rng, size, hot=None, buckets=1):
    """Fill totals, distinct objects and bytes. size: typical object size; hot: share of repeated objects."""
    n = len(m)
    obj = c["get_count"] + c["put_count"] + c["delete_count"]
    c["total"] = obj + c["list_count"] + c["recon_count"] + c["admin_count"] + c["head_count"]
    share = 1.0 - (rng.uniform(0.0, 0.6) if hot is None else hot)
    c["unique_keys"] = np.minimum(np.maximum(np.round(np.maximum(obj, c["head_count"]) * np.clip(rng.normal(share, 0.08, n), 0.02, 1)), obj > 0), C.UNIQUE_KEYS_CAP)
    c["unique_buckets"] = np.minimum(np.maximum(1, rng.binomial(max(buckets, 1), 0.5, n)), np.maximum(c["total"], 1))
    c["bytes_out"] = np.round(c["get_count"] * size * rng.lognormal(0, 0.5, n))
    c["bytes_in"] = np.round(c["put_count"] * size * rng.lognormal(0, 0.5, n))
    keep = c["total"] > 0
    return m[keep], {k: v[keep] for k, v in c.items()}


def merge_minutes(parts):
    """Several (minutes, counters) of one principal -> one, summed per minute."""
    parts = [p for p in parts if len(p[0])]
    if not parts:
        return np.zeros(0, int), blank(0)
    m = np.concatenate([p[0] for p in parts])
    u, inv = np.unique(m, return_inverse=True)
    out = {}
    for k in parts[0][1]:
        v = np.concatenate([p[1][k] for p in parts])
        if k == "unique_buckets":
            o = np.zeros(len(u)); np.maximum.at(o, inv, v)
        else:
            o = np.bincount(inv, v, len(u))
        out[k] = o
    out["unique_keys"] = np.minimum(out["unique_keys"], C.UNIQUE_KEYS_CAP)
    return u, out


def work_minutes(rng, days, per_day, length, tz, workdays=True, p_off=0.0):
    """Start minutes and lengths of human sessions."""
    out = []
    for d in range(days):
        if workdays and d % 7 >= 5 and rng.random() > p_off:
            continue
        if rng.random() < 0.05:
            continue                                                  # day off
        for _ in range(rng.poisson(per_day)):
            s = d * DAY + int(np.clip(rng.normal(13.0, 2.6), 5, 23) * 60) + tz
            out.append((s, 1 + int(rng.exponential(length))))
    return out


def sessions(rng, starts, fill):
    parts = []
    for s, n in starts:
        m = np.arange(s, s + n)
        c = blank(n)
        fill(c, n)
        parts.append((m, c))
    return parts


def pois(rng, lam, n):
    return rng.poisson(np.maximum(lam * rng.gamma(2.0, 0.5, n), 0)).astype(float)


@persona("log_writer", "service", 1.6)
def _(rng, days):
    every, k, acl = int(rng.integers(1, 12)), lu(rng, 0.6, 30), rng.random() < 0.6
    m = np.arange(int(rng.integers(0, every)), days * DAY, every)
    m = m[rng.random(len(m)) < rng.uniform(0.4, 1.0)]
    c = blank(len(m))
    c["put_count"] = pois(rng, k, len(m))
    c["recon_count"] = (rng.random(len(m)) < rng.uniform(0.2, 0.9)) * rng.integers(1, 4, len(m)) * 1.0 if acl else c["recon_count"]
    return finish(m, c, rng, lu(rng, 1e3, 1e6), 0.0)


@persona("web_app", "assumedrole", 1.5)
def _(rng, days):
    lam, put, dele = lu(rng, 0.2, 120), lu(rng, 0.02, 0.5), lu(rng, 0.005, 0.2) * (rng.random() < 0.5)
    m = np.arange(days * DAY)
    shape = 0.35 + 0.65 * np.clip(np.sin((m % DAY - rng.integers(0, DAY)) / DAY * 2 * np.pi), 0, 1)
    c = blank(len(m))
    c["get_count"] = pois(rng, lam * shape, len(m))
    c["put_count"], c["delete_count"] = pois(rng, lam * put * shape, len(m)), pois(rng, lam * dele * shape, len(m))
    c["head_count"] = pois(rng, lam * shape * rng.choice([0, 0, 0.3, 1.0]), len(m))
    return finish(m, c, rng, lu(rng, 1e3, 5e6))


def batch(rng, days, every_min, n_obj, rate, mix, jitter=20, size=None, lists=True, skip=0.03, buckets=1):
    parts = []
    for s in range(int(rng.integers(0, every_min)), days * DAY, every_min):
        if rng.random() < skip:
            continue
        n = max(1, int(n_obj * rng.lognormal(0, 0.5)))
        mins = max(1, int(np.ceil(n / rate)))
        m = s + int(rng.integers(0, jitter + 1)) + np.arange(mins)
        c = blank(mins)
        load = np.full(mins, n / mins) * rng.uniform(0.6, 1.4, mins)
        for k, w in mix.items():
            c[k] = np.round(load * w)
        if lists:
            c["list_count"] = np.maximum(c["list_count"], np.ceil(load / 900))
        parts.append((m, c))
    m, c = merge_minutes(parts)
    return finish(m, c, rng, size or lu(rng, 1e3, 5e7), 0.0, buckets)


@persona("etl", "assumedrole", 1.4)
def _(rng, days):
    mix = {"get_count": 1.0, "put_count": rng.uniform(0.05, 0.8), "delete_count": rng.choice([0, 0, 0.1, 0.5]), "head_count": rng.choice([0, 0.2, 1])}
    return batch(rng, days, int(rng.choice([60, 180, 360, DAY])), lu(rng, 20, 4000), lu(rng, 60, 2500), mix, buckets=2)


@persona("backup", "assumedrole", 0.9)
def _(rng, days):
    kind = rng.choice(["get_count", "put_count"])
    return batch(rng, days, int(rng.choice([DAY, DAY, 7 * DAY])), lu(rng, 200, 20000), lu(rng, 200, 2500),
                 {kind: 1.0, "head_count": rng.choice([0, 0.5])}, buckets=int(rng.integers(1, 6)))


@persona("cleaner", "assumedrole", 0.8)
def _(rng, days):
    return batch(rng, days, int(rng.choice([360, DAY])), lu(rng, 30, 5000), lu(rng, 60, 1500),
                 {"delete_count": 1.0, "delete_version_count": rng.choice([0, 1.0])})


@persona("deploy", "assumedrole", 1.0)
def _(rng, days):
    st, n, dl = work_minutes(rng, days, lu(rng, 0.3, 6), 2, int(rng.integers(0, DAY))), lu(rng, 10, 600), rng.choice([0, 0.1, 0.6])

    def fill(c, k):
        c["put_count"] = np.round(pois(rng, n, k))
        c["delete_count"] = np.round(c["put_count"] * dl * rng.random(k))
        c["head_count"], c["list_count"] = np.round(c["put_count"] * rng.choice([0, 1])), 1.0 + rng.integers(0, 4, k)
    m, c = merge_minutes(sessions(rng, st, fill))
    return finish(m, c, rng, lu(rng, 1e3, 1e6), 0.0)


@persona("analyst", "iamuser", 1.8)
def _(rng, days):
    g, bulk = lu(rng, 0.5, 12), rng.uniform(0, 0.12)
    st = work_minutes(rng, days, lu(rng, 0.4, 4), rng.uniform(3, 30), int(rng.integers(0, DAY)), p_off=rng.choice([0, 0.1, 0.5]))

    def fill(c, k):
        on = rng.random(k) < 0.55
        c["get_count"] = pois(rng, g, k) * on
        c["list_count"], c["head_count"] = (rng.random(k) < 0.4) * rng.integers(1, 5, k) * 1.0, pois(rng, g * rng.choice([0, 0.7]), k) * on
        c["put_count"] = pois(rng, g * 0.15, k) * (rng.random(k) < 0.2)
        c["delete_count"] = pois(rng, 1.0, k) * (rng.random(k) < 0.04)
        c["recon_count"] = pois(rng, 2, k) * (rng.random(k) < 0.15)
        if rng.random() < bulk:                                          # now and then a whole folder, honestly
            c["get_count"][int(rng.integers(0, k))] += round(lu(rng, 20, 400))
    m, c = merge_minutes(sessions(rng, st, fill))
    return finish(m, c, rng, lu(rng, 1e4, 2e7), buckets=2)


@persona("data_scientist", "assumedrole", 1.0)
def _(rng, days):
    st, n = work_minutes(rng, days, lu(rng, 0.5, 5), rng.uniform(2, 20), int(rng.integers(0, DAY)), p_off=0.3), lu(rng, 20, 1500)

    def fill(c, k):
        on = rng.random(k) < rng.uniform(0.2, 0.7)
        c["get_count"], c["head_count"] = pois(rng, n, k) * on, pois(rng, n * rng.choice([0, 0.5]), k) * on
        c["list_count"], c["put_count"] = pois(rng, 2, k), pois(rng, n * 0.05, k) * on
        c["delete_count"] = pois(rng, n * 0.03, k) * (rng.random(k) < 0.1)
    m, c = merge_minutes(sessions(rng, st, fill))
    return finish(m, c, rng, lu(rng, 1e5, 5e7))


@persona("admin", "iamuser", 1.1)
def _(rng, days):
    st = work_minutes(rng, days, lu(rng, 0.2, 2.5), rng.uniform(2, 15), int(rng.integers(0, DAY)), p_off=0.2)

    def fill(c, k):
        c["recon_count"] = pois(rng, lu(rng, 2, 40), k) * (rng.random(k) < 0.7)
        c["list_count"] = pois(rng, 2, k)
        c["admin_count"] = 1.0 * (rng.random(k) < 0.07)
        c["get_count"], c["put_count"] = pois(rng, 2, k) * (rng.random(k) < 0.3), pois(rng, 1, k) * (rng.random(k) < 0.2)
        c["delete_count"], c["denied_count"] = pois(rng, 2, k) * (rng.random(k) < 0.07), 1.0 * (rng.random(k) < 0.04)
    m, c = merge_minutes(sessions(rng, st, fill))
    return finish(m, c, rng, lu(rng, 1e3, 1e6), buckets=6)


@persona("infra_code", "assumedrole", 0.9)
def _(rng, days):
    st, n = work_minutes(rng, days, lu(rng, 0.1, 3), 2, int(rng.integers(0, DAY))), lu(rng, 20, 300)

    def fill(c, k):
        c["recon_count"], c["admin_count"] = pois(rng, n, k), pois(rng, 2, k) * (rng.random(k) < 0.4)
        c["get_count"] = c["put_count"] = 1.0 + rng.integers(0, 2, k)
        c["list_count"] = 1.0 * rng.integers(0, 3, k)
    m, c = merge_minutes(sessions(rng, st, fill))
    return finish(m, c, rng, 1e5, buckets=10)


@persona("scanner", "assumedrole", 0.9)
def _(rng, days):
    return batch(rng, days, int(rng.choice([60, 360, DAY])), lu(rng, 20, 1500), lu(rng, 60, 1000),
                 {"recon_count": 1.0, "denied_count": rng.choice([0, 0, 0.1]), "list_count": 0.05}, lists=False, buckets=20)


@persona("stream", "assumedrole", 0.9)
def _(rng, days):
    lam, every = lu(rng, 1, 60), int(rng.integers(1, 6))
    m = np.arange(0, days * DAY, every)
    c = blank(len(m))
    c["put_count"], c["delete_count"] = pois(rng, lam, len(m)), pois(rng, lam * rng.choice([0.2, 0.9]), len(m))
    c["list_count"], c["head_count"], c["get_count"] = pois(rng, 2, len(m)), pois(rng, lam * rng.choice([0, 0.5]), len(m)), pois(rng, lam * 0.1, len(m))
    return finish(m, c, rng, lu(rng, 1e3, 1e6))


@persona("partner", "external", 0.6)
def _(rng, days):
    return batch(rng, days, int(rng.choice([180, DAY])), lu(rng, 2, 200), lu(rng, 10, 300), {rng.choice(["get_count", "put_count"]): 1.0})


@persona("cdn", "service", 0.6)
def _(rng, days):
    m = np.arange(days * DAY)
    c = blank(len(m))
    c["get_count"] = pois(rng, lu(rng, 0.3, 80) * (0.3 + 0.7 * np.clip(np.sin(m / DAY * 2 * np.pi), 0, 1)), len(m))
    return finish(m, c, rng, lu(rng, 1e3, 1e6), rng.uniform(0.3, 0.9))


@persona("rare_user", "iamuser", 1.0)
def _(rng, days):
    st = work_minutes(rng, days, 0.12, 6, int(rng.integers(0, DAY)))

    def fill(c, k):
        c["get_count"], c["list_count"], c["put_count"] = pois(rng, 3, k), pois(rng, 1, k), pois(rng, 1, k) * (rng.random(k) < 0.3)
    m, c = merge_minutes(sessions(rng, st, fill))
    return finish(m, c, rng, lu(rng, 1e4, 1e7))


@persona("random_human", "iamuser", 3.0)
def _(rng, days):
    """Anyone: random habits, heavy-tailed bursts."""
    mix = rng.dirichlet(np.array([1.2, 0.5, 0.15, 0.5, 0.3, 0.5]))
    lam, sig, duty = lu(rng, 0.5, 150), rng.uniform(0.3, 1.9), rng.uniform(0.1, 0.9)
    st = work_minutes(rng, days, lu(rng, 0.2, 6), rng.uniform(1, 40), int(rng.integers(0, DAY)), p_off=rng.random() * 0.6)

    def fill(c, k):
        load = lam * rng.lognormal(0, sig, k) * (rng.random(k) < duty)
        load = np.minimum(load, 3000)
        use = rng.random((6, k)) < np.clip(mix[:, None] * 2.5, 0.05, 1)
        for j, a in enumerate(("get_count", "put_count", "delete_count", "list_count", "recon_count", "head_count")):
            c[a] = np.round(load * mix[j] * use[j])
        c["list_count"] = np.ceil(c["list_count"] / 8)
        c["denied_count"] = np.round(c["recon_count"] * rng.choice([0, 0, 0.05, 0.3]))
    m, c = merge_minutes(sessions(rng, st, fill))
    return finish(m, c, rng, lu(rng, 1e3, 5e7), buckets=int(rng.integers(1, 8)))


@persona("random_app", "assumedrole", 3.0)
def _(rng, days):
    """Any application: random schedule, load and mix of calls."""
    mix = rng.dirichlet(np.array([1.0, 0.8, 0.35, 0.25, 0.3, 0.4]))
    lam, sig = lu(rng, 0.5, 1200), rng.uniform(0.2, 1.6)
    every, run = int(np.exp(rng.uniform(0, np.log(2 * DAY)))), 1 + int(rng.exponential(rng.uniform(1, 30)))
    parts = []
    for s in range(int(rng.integers(0, every)), days * DAY, max(every, 1)):
        n = min(max(1, int(run * rng.lognormal(0, 0.5))), every)
        if rng.random() < 0.05:
            continue
        load = np.minimum(lam * rng.lognormal(0, sig, n) * rng.lognormal(0, 0.4), 5000)
        c = blank(n)
        for j, a in enumerate(("get_count", "put_count", "delete_count", "list_count", "recon_count", "head_count")):
            c[a] = np.round(load * mix[j])
        c["list_count"] = np.ceil(c["list_count"] / 8)
        parts.append((s + int(rng.integers(0, max(1, min(every, 30)))) + np.arange(n), c))
        if len(parts) > 6000:
            break
    m, c = merge_minutes(parts)
    return finish(m, c, rng, lu(rng, 1e3, 5e7), buckets=int(rng.integers(1, 8)))


def account(seed, days=None, personas=None, n=None):
    """One virtual account -> (list of items sorted by time, minute at which the learning period ends)."""
    rng = np.random.default_rng(seed)
    days = days or int(rng.integers(8, 22))
    names = list(personas or PERSONAS)
    w = np.array([PERSONAS[k][1] for k in names])
    n = n or int(rng.integers(2, 13))
    split = int(days * DAY * rng.uniform(0.5, 0.7))
    items, base = [], 1_700_000_000 // 60 + int(rng.integers(0, 50_000))
    for i, k in enumerate(rng.choice(names, n, p=w / w.sum())):
        ptype, _, f = PERSONAS[k]
        m, c = f(rng, days)
        if not len(m):
            continue
        u = rng.random()
        if u < 0.25:                                                     # joined during the period, some only after learning ended
            sel = m >= int(rng.uniform(0.1, 0.95) * days * DAY)
            m, c = m[sel], {a: b[sel] for a, b in c.items()}
        elif u < 0.33:
            sel = m <= int(rng.uniform(0.5, 0.95) * days * DAY)
            m, c = m[sel], {a: b[sel] for a, b in c.items()}
        if rng.random() < 0.3 and len(m):                                # business grows, projects start
            g, late = lu(rng, 1.1, 2.2), m >= split
            for a in C.COUNTERS:
                c[a] = np.where(late, np.round(c[a] * g), c[a])
        p = f"{ptype}/{k}-{seed}-{i}"
        order = np.argsort(m)
        cols = {a: b[order] for a, b in c.items()}
        mm = m[order]
        for j in range(len(mm)):
            t = (base + int(mm[j])) * 60
            it = {a: int(cols[a][j]) for a in cols}
            it.update(principal=p, ptype=ptype, persona=k, window_start=t, first_ts=t + 1, last_ts=t + 1 + min(55, it["total"]), label=0, flags=[])
            items.append(it)
    items.sort(key=lambda r: (r["window_start"], r["principal"]))
    return items, (base + split) * 60


ATTACKS = ("bulk_read", "bulk_write", "encrypt_in_place", "rekey_copy", "bulk_delete", "read_then_delete", "read_write_delete", "look_then_read",
           "probe", "enumerate", "head_scan_read", "tamper_then_destroy", "open_then_read", "slow_read", "slow_delete", "drip_read", "version_wipe")
ATTACKS14 = ATTACKS + ("link_harvest", "burst_read")             # contract 1.4: downloads through presigned links, patient bursts


def attack(kind, rng):
    """One attack -> items starting at minute 0 (no principal). Rates are those of a script or a hurried human."""
    slow, drip = kind.startswith("slow"), kind.startswith("drip")
    rate = lu(rng, 5, 20) if drip else lu(rng, 8, 40) if slow else lu(rng, 60 if kind == "bulk_write" else 15, 1500)
    minutes = int(rng.integers(30, 110) if drip else rng.integers(8, 35) if slow else 1 + min(rng.geometric(0.28), 14))
    if kind == "burst_read":                                         # a handful of objects, a pause, again, for a few minutes
        rate, minutes = lu(rng, 6, 25), int(rng.integers(4, 9))
    size, hot = lu(rng, 1e3, 2e7), rng.uniform(0, 0.3)
    nb, t, out = int(rng.integers(1, 9)), 0, []
    for k in range(minutes):
        n, late = max(3, int(rate * rng.uniform(0.5, 1.3))), k >= max(1, minutes // 2)
        w = dict.fromkeys(list(C.COUNTERS) + list(EXTRA), 0)
        fl = []
        if kind in ("bulk_read", "slow_read", "drip_read", "burst_read", "link_harvest"):
            w["get_count"], w["list_count"] = n, int(rng.random() < 0.5) * (1 + n // 900)
            w["head_count"] = int(n * rng.choice([0, 0, 1]))
            w["qs_count"] = n if kind == "link_harvest" else 0
        elif kind == "bulk_write":
            w["put_count"] = n
        elif kind == "encrypt_in_place":
            w["put_count"], w["get_count"] = n, n * int(rng.random() < 0.5)
            w["sse_c_count"] = n * int(rng.random() < 0.4)
        elif kind == "rekey_copy":
            w["put_count"] = w["rekey_count"] = n
            w["sse_c_count"], w["list_count"] = n * int(rng.random() < 0.4), 1 + n // 900
        elif kind in ("bulk_delete", "slow_delete"):
            w["delete_count"], w["list_count"] = n, int(rng.random() < 0.6) * (1 + n // 900)
        elif kind == "version_wipe":
            w["delete_count"] = w["delete_version_count"] = n
            w["list_count"] = 1 + n // 900
        elif kind == "read_then_delete":
            w["delete_count" if late else "get_count"] = n
        elif kind == "read_write_delete":
            w["get_count"] = w["put_count"] = w["delete_count"] = max(1, n // 3)
        elif kind == "look_then_read":
            if late:
                w["get_count"] = n
            else:
                w["list_count"], w["recon_count"] = max(1, n // 4), max(1, min(n, 200) // 3)
        elif kind == "head_scan_read":
            if late:
                w["get_count"] = n
            else:
                w["head_count"], w["list_count"] = n, 1 + n // 900
        elif kind == "probe":
            n = min(n, 250)
            w["recon_count"] = max(2, n // 2)
            w["list_count"] = n - w["recon_count"]
            w["denied_count"] = int(n * rng.uniform(0.1, 0.95))
        elif kind == "enumerate":
            n = min(n, 400)
            w["recon_count"], w["list_count"] = max(3, int(n * rng.uniform(0.6, 0.97))), int(n * 0.1)
            w["denied_count"] = int(n * rng.choice([0, 0, 0.05]))
        elif kind == "tamper_then_destroy":
            if late or minutes == 1:
                w["delete_count"] = n
            if k == 0:
                w["admin_count"], fl = int(rng.integers(1, 6)), [str(rng.choice(["versioning_off", "fast_expiry", "policy_removed", "logging_off"]))]
        else:                                                            # open_then_read
            if late:
                w["get_count"] = n
            if k == 0:
                w["admin_count"], fl = int(rng.integers(1, 4)), [str(rng.choice(["external_policy", "public_policy", "block_public_off", "public_acl"]))]
        obj = w["get_count"] + w["put_count"] + w["delete_count"]
        w["total"] = obj + w["list_count"] + w["recon_count"] + w["admin_count"] + w["head_count"]
        if not w["total"]:
            w["list_count"] = w["total"] = 1
        w["unique_keys"] = int(min(C.UNIQUE_KEYS_CAP, round(max(obj, w["head_count"]) * (1 - hot))))
        w["unique_buckets"] = int(min(nb, w["total"]))
        w["bytes_out"], w["bytes_in"] = int(w["get_count"] * size), int(w["put_count"] * size)
        w.update(window_start=60 * t, first_ts=60 * t + 1, last_ts=60 * t + 1 + int(min(55, w["total"])), flags=fl)
        out.append(w)
        t += 1 + int(rng.random() < (0.35 if slow or drip else 0.2))
    return out


# ---- contract 1.4: where each principal works ------------------------------------------------------------------------------
# home folders per persona: (low, high) number of places, or a share of the whole account (float pair < 1); 'roots': bucket-level work
HOME = {"log_writer": (1, 2), "web_app": (1, 6), "etl": (2, 8), "backup": (0.3, 1.0), "cleaner": (1, 6), "deploy": (1, 5), "analyst": (2, 15),
        "data_scientist": (2, 20), "admin": (0.3, 1.0), "infra_code": (0.5, 1.0), "scanner": (0.8, 1.0), "stream": (1, 3), "partner": (1, 2),
        "cdn": (1, 8), "rare_user": (1, 4), "random_human": (1, 20), "random_app": (1, 12)}
ROOTS = {"admin", "infra_code", "scanner"}
EXPLORE = {"analyst": 0.06, "data_scientist": 0.05, "random_human": 0.05, "admin": 0.03, "rare_user": 0.03, "random_app": 0.01}
PRESIGNED = {"web_app": 0.35, "random_app": 0.1, "analyst": 0.15, "cdn": 0.1}     # share of such principals that serve downloads through links


class Layout:
    """Buckets and folders of one virtual account, who uses what, and what lies dormant. Place ids are strings 'b<bucket>/<folder>';
    'b<bucket>/' is the bucket itself."""
    def __init__(self, seed):
        rng = self.rng = np.random.default_rng([seed, 1414])
        self.nb = int(lu(rng, 2, 40))
        self.places = [f"b{b}/f{f}" for b in range(self.nb) for f in range(1 + int(lu(rng, 1, 40)))]
        rng.shuffle(self.places)
        dormant = rng.random(len(self.places)) < rng.uniform(0.1, 0.4)
        self.dormant = [p for p, d in zip(self.places, dormant) if d]
        self.active = [p for p, d in zip(self.places, dormant) if not d] or self.places[:1]
        w = 1.0 / np.arange(1, len(self.active) + 1) ** rng.uniform(0.6, 1.4)
        self.pop = w / w.sum()
        self.home, self.hot, self.later = {}, {}, {}
        self.fresh = 0

    def new_place(self):
        self.fresh += 1
        return f"b{int(self.rng.integers(self.nb))}/new{self.fresh}"

    def assign(self, principal, persona, split):
        rng, lo_hi = self.rng, HOME.get(persona, (1, 6))
        if persona in ROOTS:
            n = max(1, int(round(rng.uniform(*lo_hi) * self.nb)))
            home = [f"b{b}/" for b in rng.choice(self.nb, n, replace=False)]
            if persona == "admin":
                home += list(rng.choice(self.active, min(len(self.active), int(rng.integers(1, 6))), replace=False, p=self.pop))
        else:
            n = int(round(rng.uniform(*lo_hi) * len(self.active))) if lo_hi[1] <= 1.0 else int(rng.integers(lo_hi[0], lo_hi[1] + 1))
            n = int(np.clip(n, 1, len(self.active)))
            home = list(rng.choice(self.active, n, replace=False, p=self.pop))
        self.home[principal] = home
        self.hot[principal] = rng.dirichlet(np.full(len(home), 0.6))
        # a new project after the learning period: new folders used from then on, often
        self.later[principal] = [self.new_place() for _ in range(int(rng.integers(1, 4)))] if rng.random() < 0.3 else []

    def pick(self, principal, persona, item, split):
        rng = self.rng
        home, hot = self.home[principal], self.hot[principal]
        obj = item["get_count"] + item["put_count"] + item["delete_count"] + item["head_count"]
        k = int(min(len(home), 1 + rng.poisson(0.4 if obj else 1.0)))
        out = set(rng.choice(home, k, replace=False, p=hot))
        late = self.later[principal]
        if late and item["window_start"] >= split and rng.random() < 0.5:
            out = {str(rng.choice(late))} | (out if rng.random() < 0.5 else set())
        if rng.random() < EXPLORE.get(persona, 0.01):                  # honest exploration: someone else's folder, old data, a new folder
            u = rng.random()
            out.add(str(rng.choice(self.active)) if u < 0.6 or not self.dormant else str(rng.choice(self.dormant)) if u < 0.85 else self.new_place())
        if not obj:                                                     # only listing or inspection: the buckets themselves
            out = {p.split("/")[0] + "/" for p in out}
        return sorted(out)


def add_where(items, split, seed):
    """Give every window of a virtual account its places, buckets and presigned requests (contract 1.4). Uses its own random
    numbers, so the counters of the account stay exactly those of account()."""
    lay = Layout(seed)
    rng = lay.rng
    links = {}
    for it in items:
        p = it["principal"]
        if p not in lay.home:
            lay.assign(p, it["persona"], split)
            links[p] = rng.uniform(0.3, 1.0) if rng.random() < PRESIGNED.get(it["persona"], 0.0) else 0.0
        pl = lay.pick(p, it["persona"], it, split)
        it["places"], it["bkts"] = pl, sorted({x.split("/")[0] for x in pl})
        it["qs_count"] = int(rng.binomial(int(it["get_count"]), links[p])) if links[p] and it["get_count"] else 0
    return lay


def aim(seq, lay, victim, new, kind, rng):
    """Where an attack goes: by a known user at its own folders (40 %), someone else's (35 %) or dormant ones (25 %); by an intruder at
    popular (40 %), other (35 %) or dormant (25 %) ones. Guessing and enumerating hit buckets, some of which do not exist."""
    u = rng.random()
    if kind in ("probe", "enumerate"):
        roots = [f"b{b}/" for b in range(lay.nb)]
        guess = [f"guess{int(rng.integers(10 ** 6))}/" for _ in range(int(rng.integers(5, 40)))] if kind == "probe" else []
        pool = list(rng.choice(roots, min(len(roots), int(rng.integers(2, 30))), replace=False)) + guess
    else:
        own = [] if new else [x for x in lay.home.get(victim, []) if not x.endswith("/")]
        if own and u < 0.4:
            pool = own
        elif new and u < 0.4:
            pool = lay.active[:max(1, len(lay.active) // 5)]                # popular data
        elif u < 0.75 or not lay.dormant:
            mine = set(lay.home.get(victim, []))
            pool = [x for x in lay.active if x not in mine] or lay.active
        else:
            pool = lay.dormant
        pool = list(rng.choice(pool, min(len(pool), int(rng.integers(1, 7))), replace=False))
    for w in seq:
        k = int(min(len(pool), 1 + rng.poisson(0.7)))
        pl = sorted(set(rng.choice(pool, k, replace=False)))
        if not (w["get_count"] + w["put_count"] + w["delete_count"] + w["head_count"]):
            pl = sorted({x.split("/")[0] + "/" for x in pl})
        w["places"], w["bkts"] = pl, sorted({x.split("/")[0] for x in pl})
        w["qs_count"] = int(w.get("qs_count", 0))
    return seq
