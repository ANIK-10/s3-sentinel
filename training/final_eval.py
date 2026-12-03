"""OFFLINE. The final tests of docs/EVALUATION_PROTOCOL.md, each scored once by this script, written before any result was seen.

  python training/final_eval.py --model artifacts/universal --raw raw --out reports_universal
"""
import argparse, collections, glob, gzip, json, os, sys, zipfile
import numpy as np
import pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel_core import contract as C
from sentinel_core.control_plane import CRITICAL, risky
from sentinel_core.events import normalize_event, parse_ts
from sentinel_core.model_io import Artifact, load_artifact
from sentinel_core.risk import is_log_delivery
from training import universal as U
from training.adapters import from_access_log
from training.evalkit import score_items
from training.windows import build_items

DAY = 86400


def frame(records, attack=lambda r: False):
    """CloudTrail records -> window items; duplicates (same eventID) counted once."""
    rows, seen = [], set()
    for r in records:
        if r.get("eventID") and r["eventID"] in seen:
            continue
        seen.add(r.get("eventID"))
        e = normalize_event(r)
        if e:
            e["label"], e["attack_name"] = bool(attack(r)), None
            rows.append(e)
    return build_items(pd.DataFrame(rows), ignore_service_labels=False).to_dict("records") if rows else []


def zip_records(path, part):
    with zipfile.ZipFile(path) as z:
        for n in sorted(z.namelist()):
            if part in n and n.endswith((".json", ".json.gz")):
                b = z.read(n)
                d = json.loads(gzip.decompress(b) if n.endswith(".gz") else b)
                yield from (d["Records"] if isinstance(d, dict) and "Records" in d else [d])


def summary(art, hist, items):
    """Score items (after their history) like the Lambda. Windows of AWS log delivery are never scored, so never counted."""
    s, _ = score_items(art, hist + items)
    t0 = min(i["window_start"] for i in items)
    it = {(i["principal"], int(i["window_start"])): i for i in hist + items}
    s = s[s.window_start >= t0].copy()
    s["delivery"] = [is_log_delivery(it[(p, int(w))]) for p, w in zip(s.principal, s.window_start)]
    s["ptype"] = [it[(p, int(w))]["ptype"] for p, w in zip(s.principal, s.window_start)]
    return s


def brief(s):
    return [dict(principal=r.principal[-40:], at=pd.Timestamp(int(r.window_start), unit="s").isoformat(), risk=r.risk, ml=bool(r.ml_alert), rule=bool(r.rule_alert),
                 p=round(float(r.s2_prob), 3)) for r in s.itertuples()]


def f1_panther(raw):
    import yaml
    out = {}
    with zipfile.ZipFile(f"{raw}/_dl/panther.zip") as z:
        for n in sorted(x for x in z.namelist() if "rules/aws_cloudtrail_rules/" in x and "s3" in x.lower() and x.endswith(".yml")):
            d, rows = yaml.safe_load(z.read(n)), []
            for t in d.get("Tests") or ():
                log = t.get("Log") or {}
                fl = risky(log) if log.get("eventSource") else set()
                rows.append(dict(name=t["Name"], expected=bool(t["ExpectedResult"]), flags=sorted(fl)))
            out[n.split("/")[-1][:-4]] = rows
    return out


def f2_invictus(raw, art):
    rec = list(zip_records(f"{raw}/_dl/invictus.zip", "CloudTrail/"))
    tool = lambda r: "stratus-red-team_" in str(r.get("userAgent"))
    steps = [r for r in rec if r.get("eventSource") == "s3.amazonaws.com" and tool(r) and r["eventName"].startswith("PutBucket")]
    items = frame(rec, lambda r: tool(r) and r["eventName"].startswith("PutBucket"))
    s = summary(art, [], items)
    s = s[~s.delivery]
    flag = {(p, w): f for p, w, f in zip(s.principal, s.window_start, s.flagged)}
    det = []
    for r in steps:
        e = normalize_event(r)
        det.append(dict(call=r["eventName"], at=r["eventTime"], flags=e["flags"], flagged=bool(flag.get((e["principal"], e["ts"] - e["ts"] % 60)))))
    norm = s[s.label == 0]
    return dict(attack_steps=det, normal_windows=len(norm), normal_flagged=int(norm.flagged.sum()), flagged=brief(norm[norm.flagged]))


def f3_bots(raw, art, arrays):
    with gzip.open(f"{raw}/botsv3/cloudtrail_s3.json.gz", "rt", encoding="utf8") as f:
        rec = json.load(f)["Records"]
    with open(f"{raw}/botsv3/access.log", encoding="utf8") as f:             # object-level calls are only in the access logs
        obj = [r for r in map(from_access_log, f) if r and r["eventName"] in ("GetObject", "PutObject", "DeleteObject", "CopyObject", "HeadObject")]
    for r in obj:
        r["recipientAccountId"] = "622676721278"
    opened = "2018-08-20T13:01"                                              # published BOTSv3 answer: bstoll opens the bucket
    items = frame(rec + obj, lambda r: r["eventName"] == "PutBucketAcl" and r["eventTime"].startswith(opened))
    cut = parse_ts("2018-08-20T12:00:00Z")
    past, test = [i for i in items if i["window_start"] < cut], [i for i in items if i["window_start"] >= cut]
    own = Artifact.from_arrays(U.personalise(art.m, arrays, past, "botsv3", anonymous="alert"), arrays)
    s = summary(own, past, test)
    s = s[~s.delivery]
    anon, a, n = s[s.ptype == "anonymous"], s[s.label == 1], s[(s.label == 0) & (s.ptype != "anonymous")]
    return dict(learned_windows=len(past), attack_windows=len(a), attack_flagged=int(a.flagged.sum()), attack=brief(a), anonymous_windows=len(anon),
                anonymous_flagged=int(anon.flagged.sum()), normal_windows=len(n), normal_flagged=int(n.flagged.sum()), flagged=brief(n[n.flagged])[:20])


def f4_sans(raw, art, arrays):
    items = frame(zip_records(f"{raw}/_dl/suzaku.zip", "SANS-504"))
    cut = parse_ts("2021-07-30T16:00:00Z")
    past, test = [i for i in items if i["window_start"] < cut], [i for i in items if i["window_start"] >= cut]
    own = Artifact.from_arrays(U.personalise(art.m, arrays, past, "sans"), arrays)
    s = summary(own, past, test)
    sync = s.principal.str.endswith("user/FalsimentisRoot") & (s.label == 0)  # the owner's bulk download of the logs: neither catch nor false alarm
    n = s[~sync]
    # the same windows WITHOUT the log-delivery exemption, to show what the model itself thinks of them
    raw_ml = (n.if_score >= own.threshold(own.budget("if"))) | (n.s2_prob >= own.s2_threshold(own.budget("s2")))
    return dict(learned_windows=len(past), windows=len(n), delivery_windows=int(n.delivery.sum()), scored_windows=int((~n.delivery).sum()),
                flagged=int(n.flagged.sum()), flagged_list=brief(n[n.flagged])[:20], model_alone_on_delivery=int((raw_ml & n.delivery).sum()),
                owner_bulk_download=dict(windows=int(sync.sum()), flagged=int(s[sync].flagged.sum())))


def load_run(path):
    with open(path, encoding="utf8") as f:
        return [json.loads(l) for l in f if l.strip()]


SCHEDULE = {"deploy": (2, "deploy"), "analyst": (5, "analyst"), "etl": (24, "etl"), "backup": (1, "backup"), "webapp": (200, "webapp"), "admin": (1, "admin"), "cleanup": (2, "cleanup")}


def shift(run, t0, arn):
    out = []
    for r in run:
        t = int(t0 + r["t"] - run[0]["t"])
        x = dict(r, eventTime=pd.Timestamp(t, unit="s", tz="UTC").strftime("%Y-%m-%dT%H:%M:%SZ"), userIdentity={"type": "IAMUser", "arn": arn, "accountId": "111122223333"})
        x.pop("eventID", None)
        out.append(x)
    return out


def f5_lab(raw, art, arrays, seed=0, days=10, learn=8):
    runs = collections.defaultdict(list)
    for p in sorted(glob.glob(f"{raw}/redteam_lab/*.jsonl")):
        kind, name = os.path.basename(p).split(".")[:2]
        r = load_run(p)
        if r:
            runs[(kind, name)].append(r)
    rng, base, rec, arn = np.random.default_rng(seed), 1_780_000_020 - 1_780_000_020 % DAY, [], lambda n: f"arn:aws:iam::111122223333:user/{n}"
    for n, (per_day, _) in SCHEDULE.items():
        for d in range(days):
            for _ in range(max(1, rng.poisson(per_day))):
                h = rng.normal(13, 2.5) * 3600 if n in ("analyst", "admin", "deploy") else rng.uniform(0, DAY)
                rec += shift(runs[("normal", n)][int(rng.integers(len(runs[("normal", n)])))], base + d * DAY + float(np.clip(h, 0, DAY - 600)), arn(n))
    items = frame(rec)
    cut = base + learn * DAY
    past, test = [i for i in items if i["window_start"] < cut], [i for i in items if i["window_start"] >= cut]
    own = Artifact.from_arrays(U.personalise(art.m, arrays, past, "lab"), arrays)
    s = summary(own, past[-4000:], test)
    out = dict(learned_windows=len(past), normal_windows=len(s), normal_flagged=int(s.flagged.sum()), by_user={k: [int(g.flagged.sum()), len(g)] for k, g in s.groupby("principal")})
    ix, res = U.Index(past + test), collections.defaultdict(lambda: {"known": [0, 0], "new": [0, 0], "delay": [], "missed": []})
    users = sorted({i["principal"] for i in test})
    for (kind, n), rr in sorted(runs.items()):
        if kind != "attack":
            continue
        for k, r in enumerate(rr):
            for who in list(rng.choice(users, 3, replace=False)) + [arn("intruder")]:
                t0 = int(cut + rng.uniform(0.1, 1.9) * DAY)
                seq = frame(shift(r, t0, str(who)))
                if not seq:
                    continue
                seq = sorted(seq, key=lambda i: i["window_start"])
                for w in seq:
                    w["flags"] = list(w.get("flags") or [])
                _, ctx = U.place(seq, str(who), "iamuser", seq[0]["window_start"], ix, who in users)
                z, _ = score_items(own, ctx)
                z = z[z.label == 1]
                hit = z[z.flagged]
                delay = (int(hit.window_start.min()) + 60 - seq[0]["window_start"]) / 60 if len(hit) else None
                g = res[n]["known" if who in users else "new"]
                ok = delay is not None and delay <= 5
                g[0] += ok
                g[1] += 1
                if ok:
                    res[n]["delay"].append(delay)
                else:
                    res[n]["missed"].append([str(who)[-12:], len(r), None if delay is None else delay])
    out["attacks"] = {n: dict(known=v["known"], new=v["new"], median_minutes=float(np.median(v["delay"])) if v["delay"] else None, missed=v["missed"][:6]) for n, v in res.items()}
    for g in ("known", "new"):
        out["total_" + g] = [sum(v[g][0] for v in res.values()), sum(v[g][1] for v in res.values())]
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="artifacts/universal")
    ap.add_argument("--raw", default="raw")
    ap.add_argument("--out", default="reports_universal")
    ap.add_argument("--only", nargs="+", default=["F1", "F2", "F3", "F4", "F5"])
    a = ap.parse_args(argv)
    with open(f"{a.model}/manifest.json", "rb") as f, open(f"{a.model}/model.npz", "rb") as g:
        art = load_artifact(f.read(), g.read())
    with np.load(f"{a.model}/model.npz", allow_pickle=False) as z:
        arrays = {k: z[k] for k in z.files}
    res = {}
    for k, fn in (("F1", lambda: f1_panther(a.raw)), ("F2", lambda: f2_invictus(a.raw, art)), ("F3", lambda: f3_bots(a.raw, art, arrays)),
                  ("F4", lambda: f4_sans(a.raw, art, arrays)), ("F5", lambda: f5_lab(a.raw, art, arrays))):
        if k in a.only:
            try:
                res[k] = fn()
            except Exception as e:                                           # one broken test must not hide the others
                res[k] = {"error": repr(e)}
            print(k, json.dumps(res[k], default=str)[:3000], flush=True)
    os.makedirs(a.out, exist_ok=True)
    with open(f"{a.out}/final_{'_'.join(a.only)}.json", "w", encoding="utf8") as f:
        json.dump(res, f, indent=1, default=str)


if __name__ == "__main__":
    main()
