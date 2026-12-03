"""OFFLINE ONLY. Attack simulator: injects realistic S3-ransomware / exfiltration patterns into benign windows.

Why: public data has almost no labelled S3 ransomware. This turns ANY benign CloudTrail export (yours, flaws.cloud,
ArielCyber ...) into a labelled set of thousands of attack windows, so precision / recall / false-positive rate are
measured on far more than a few dozen attacks.

Works on window "items" (the same dicts / DataFrame rows the Lambda stores), so the injected windows go through the
SAME feature code as production. Attack size is calibrated to each environment (multiples of its own busiest
normal windows), so it is neither trivially loud nor invisibly quiet.

    from training.simulator import simulate
    items_aug, episodes = simulate(items, seed=1, episodes_per_scenario=30)
    # every item has: label (1 attack window, 0 benign, -1 'grey' = benign window right after an attack), attack_name
"""
import numpy as np
from sentinel_core import contract as C

CAP = C.UNIQUE_KEYS_CAP
GREY_SECONDS = max(C.CONTEXT_MINUTES) * C.WINDOW_SECONDS      # windows whose context an attack pollutes

# name -> short description (also used in reports)
SCENARIOS = {
    "sse_c_overwrite":   "Codefinger-style: PutObject with the attacker's own SSE-C key (sse_c_count == put_count)",
    "kms_reencrypt":     "bucket encryption changed + CopyObject in place (re-encrypt with attacker KMS key)",
    "get_put_delete":    "classic: download, upload encrypted copy, delete the original, spread over minutes",
    "mass_delete":       "bulk DeleteObjects, often permanent (version ids), sometimes after suspending versioning",
    "exfil_then_delete": "large GetObject exfiltration followed by mass delete",
    "recon_probe":       "enumeration: ListBucket / GetBucket* with many AccessDenied",
    "anonymous_exfil":   "unauthenticated principal reading a public bucket in bulk",
    "low_and_slow_sse_c":  "SSE-C encryption at only 1.5-3x the principal's busiest normal minute, over 10-30 minutes",
    "low_and_slow_copy":   "STEALTH: in-place CopyObject re-encryption at 1.2-2.5x the principal's busiest minute, no SSE-C marker",
    "low_and_slow_delete": "STEALTH: steady DeleteObject at 1.2-2.5x the principal's busiest minute over 10-30 minutes",
    "sub_baseline_copy":   "HARD: in-place CopyObject re-encryption that stays INSIDE normal volume for 15-40 minutes",
    "sub_baseline_delete": "HARD: steady DeleteObject that stays INSIDE normal volume for 15-40 minutes",
}
HARD = ("sub_baseline_copy", "sub_baseline_delete")      # no volume tell: a floor on what any volume-based detector can do


def _calibration(items):
    """Environment scale: how big is a 'big' normal window (global and per principal)?"""
    tot = np.array([float(i["total"]) for i in items])
    glob = float(np.quantile(tot, 0.99)) if len(tot) else 10.0
    per = {}
    for i in items:
        per.setdefault(i["principal"], []).append(float(i["total"]))
    own = {p: float(np.quantile(v, 0.99)) for p, v in per.items() if len(v) >= 10}
    return max(glob, 5.0), own


def _size(rng, glob, lo=1.0, hi=12.0, floor=30):
    """Log-uniform magnitude between lo x and hi x the environment's busiest normal window (>= floor events)."""
    return int(max(floor, np.exp(rng.uniform(np.log(lo * glob), np.log(hi * glob)))))


def _counters(scn, n, k, dur, rng):
    """Counters added in minute k (0-based) of an episode of `dur` minutes whose per-minute size is n."""
    z = {c: 0 for c in C.COUNTERS}
    uk, nb = min(n, CAP), int(rng.integers(1, 3))
    if scn in ("sse_c_overwrite", "low_and_slow_sse_c"):
        z.update(total=n, put_count=n, sse_c_count=n)
    elif scn in ("low_and_slow_copy", "sub_baseline_copy"):
        z.update(total=n, put_count=n)
    elif scn in ("low_and_slow_delete", "sub_baseline_delete"):
        z.update(total=n, delete_count=n)
    elif scn == "kms_reencrypt":
        z.update(total=n, put_count=n, admin_count=1 if k == 0 else 0)
    elif scn == "get_put_delete":
        a = max(n // 3, 1)
        z.update(total=3 * a, get_count=a, put_count=a, delete_count=a, sse_c_count=a if rng.random() < 0.5 else 0)
    elif scn == "mass_delete":
        perm = rng.random() < 0.5
        z.update(total=n, delete_count=n, delete_version_count=n if perm else 0,
                 admin_count=int(rng.integers(1, 3)) if k == 0 and rng.random() < 0.5 else 0)
    elif scn == "exfil_then_delete":
        half = dur // 2
        if k < max(half, 1):
            z.update(total=n + n // 10, get_count=n, list_count=n // 10)
        else:
            z.update(total=n, delete_count=n)
    elif scn == "recon_probe":
        z.update(total=n, list_count=n // 2, recon_count=n - n // 2, denied_count=int(n * rng.uniform(0.3, 0.9)))
    elif scn == "anonymous_exfil":
        z.update(total=n + n // 20, get_count=n, list_count=n // 20)
    return z, uk, nb


def _span(n, rng, slow=False):
    """Seconds of the minute the events occupy: bursts are dense, 'low and slow' traffic is spread over the minute."""
    if slow:
        return int(rng.integers(40, 60))
    rate = rng.uniform(15, 120)                      # events per second
    return int(min(59, max(1, n / rate)))


def simulate(items, seed=0, episodes_per_scenario=30, scenarios=None, new_principal_share=0.0,
             time_range=None):
    """Return (items_aug, episodes). `items` is a list of dicts or a DataFrame of BENIGN windows (not modified).

    new_principal_share: share of episodes run by a brand-new principal. Default 0: an unseen principal is a giveaway
        (own_baseline == 0) that a model would learn as a shortcut, and real attackers usually ride a stolen,
        already-known identity. Set > 0 only to stress-test 'new role appears' handling.
    Start times are uniform over the whole range, INCLUDING days and hours with no normal activity. Never use the result
    to judge time-of-day / day-of-week features: they would be rewarded for spotting an empty calendar slot.
    time_range: (start_ts, end_ts) restricts where attacks may start (e.g. only the held-out test period).
    episodes: list of dicts {id, scenario, principal, start, windows, new_principal, size}."""
    if hasattr(items, "to_dict"):
        items = items.to_dict("records")
    rng = np.random.default_rng(seed)
    base = [dict(i, label=0, attack_name="", episode=-1) for i in items]
    idx = {(i["principal"], int(i["window_start"])): n for n, i in enumerate(base)}
    glob, own = _calibration(base)
    ts = np.array([i["window_start"] for i in base])
    lo, hi = time_range or (int(ts.min()), int(ts.max()))
    cand = [p for p in {i["principal"] for i in base} if own.get(p)] or sorted({i["principal"] for i in base})
    cand = sorted(cand)
    busy, episodes, extra, eid = set(), [], [], 0
    for scn in (scenarios or list(SCENARIOS)):
        made, tries = 0, 0
        while made < episodes_per_scenario and tries < episodes_per_scenario * 40:
            tries += 1
            dur = {"sse_c_overwrite": int(rng.integers(1, 7)), "kms_reencrypt": int(rng.integers(2, 11)),
                   "get_put_delete": int(rng.integers(3, 11)), "mass_delete": int(rng.integers(1, 6)),
                   "exfil_then_delete": int(rng.integers(4, 13)), "recon_probe": int(rng.integers(2, 9)),
                   "anonymous_exfil": int(rng.integers(2, 9)), "low_and_slow_sse_c": int(rng.integers(10, 31)),
                   "low_and_slow_copy": int(rng.integers(10, 31)), "low_and_slow_delete": int(rng.integers(10, 31)),
                   "sub_baseline_copy": int(rng.integers(15, 41)), "sub_baseline_delete": int(rng.integers(15, 41))}[scn]
            start = int(rng.integers(lo, max(hi - dur * C.WINDOW_SECONDS, lo + 1)))
            start -= start % C.WINDOW_SECONDS
            new = scn == "anonymous_exfil" or rng.random() < new_principal_share
            if scn == "anonymous_exfil":
                principal, ptype = "anonymous", "anonymous"
            elif new:
                principal, ptype = f"role/compromised-{eid}", str(rng.choice(["assumedrole", "iamuser", "external"]))
            else:
                principal = str(rng.choice(cand))
                ptype = next((i["ptype"] for i in base if i["principal"] == principal), "assumedrole")
            wins = [start + k * C.WINDOW_SECONDS for k in range(dur)]
            if any((principal, w) in busy for w in wins):
                continue
            if scn.startswith("sub_baseline"):
                n = int(max(5, rng.uniform(0.5, 1.0) * own.get(principal, glob)))
            elif scn.startswith("low_and_slow"):
                lo_m, hi_m = (1.5, 3.0) if scn.endswith("sse_c") else (1.2, 2.5)
                n = int(max(20, rng.uniform(lo_m, hi_m) * own.get(principal, glob)))
            else:
                n = _size(rng, glob, floor=30 if scn != "recon_probe" else 40)
            span = _span(n, rng, slow=scn.startswith(("low_and_slow", "sub_baseline")))
            for k, w in enumerate(wins):
                busy.add((principal, w))
                nn = int(n * rng.uniform(0.6, 1.2)) if dur > 1 else n
                add, uk, nb = _counters(scn, max(nn, 1), k, dur, rng)
                key = (principal, w)
                if key in idx:                                  # compromised credential also doing its normal job
                    it = base[idx[key]]
                    for c in C.COUNTERS:
                        it[c] = float(it.get(c, 0) or 0) + add[c]
                    it["unique_keys"] = min(CAP, int(it.get("unique_keys", 0)) + uk)
                    it["unique_buckets"] = min(C.UNIQUE_BUCKETS_CAP, max(int(it.get("unique_buckets", 0)), nb))
                    it["first_ts"] = min(float(it.get("first_ts", w)), w)
                    it["last_ts"] = max(float(it.get("last_ts", w)), w + span)
                    it["label"], it["attack_name"], it["episode"] = 1, scn, eid
                else:
                    it = {"principal": principal, "ptype": ptype, "window_start": w, "first_ts": w + 1,
                          "last_ts": w + 1 + span, "unique_keys": uk, "unique_buckets": nb, "label": 1,
                          "attack_name": scn, "episode": eid, **add}
                    extra.append(it)
            episodes.append({"id": eid, "scenario": scn, "principal": principal, "start": wins[0], "windows": dur,
                             "new_principal": bool(new or scn == "anonymous_exfil"), "size": n})
            eid += 1
            made += 1
    out = base + extra
    # grey zone: benign windows of an attacked principal within the context horizon after the attack started
    by_p = {}
    for e in episodes:
        by_p.setdefault(e["principal"], []).append((e["start"], e["start"] + e["windows"] * C.WINDOW_SECONDS + GREY_SECONDS))
    for it in out:
        if it["label"] == 0 and it["principal"] in by_p:
            if any(a <= it["window_start"] < b for a, b in by_p[it["principal"]]):
                it["label"] = -1
    out.sort(key=lambda i: (int(i["window_start"]), i["principal"]))
    return out, episodes
