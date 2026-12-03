"""OFFLINE. Score models on a red-team lab WITHOUT replay leakage (docs/EVALUATION_PROTOCOL.md).

  python training/lab_eval.py --model artifacts/universal --lab raw/redteam_lab_f6 --out reports_universal/f6.json

Every seed splits each everyday user's recordings into disjoint learning and test sets, builds a calendar from each, learns on the
first and scores the second.  Attack recordings are never in the learning period.  Every arm sees exactly the same data."""
import argparse, collections, glob, json, os, re, sys, time
import numpy as np
import pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel_core.model_io import Artifact, load_artifact
from training import universal as U
from training.evalkit import score_items
from training.final_eval import DAY, frame, load_run, shift, summary

BASE = 1_780_000_020 - 1_780_000_020 % DAY
OFFICE = ("analyst", "admin", "deploy")                  # default: these work at office hours, the others around the clock
SCHEDULE = {"deploy": 2, "analyst": 5, "etl": 24, "backup": 1, "webapp": 200, "admin": 1, "cleanup": 2}
ARN = "arn:aws:iam::111122223333:user/{}".format
TAG = re.compile(r"-r\d+$")                               # per-recording suffix of laboratory bucket names
# contract 1.4 (where): how laboratory attacks are aimed. "own": the victim's own buckets, "other": another user's, "fresh": the
# recording's own buckets that nobody else uses. Development labs draw at random; F7 uses a fixed cycle (docs/EVALUATION_PROTOCOL.md).
AIM_USER, AIM_INTRUDER = (("own", 0.4), ("other", 0.35), ("fresh", 0.25)), (("other", 0.6), ("fresh", 0.4))
CYCLE_USER, CYCLE_INTRUDER = ("own", "other", "own", "fresh", "own", "other"), ("other", "fresh")


def prefix(key):
    """The raw folder part of a key, as sentinel_core.where.folder sees it before masking: 'a/b/c.csv' -> 'a/b/', 'a/c.csv' -> 'a/', 'c.csv' -> ''."""
    parts = str(key or "").split("/")
    return "" if len(parts) < 2 else parts[0] + "/" + (parts[1] + "/" if len(parts) >= 3 else "")


def logical(run, mapping=None):
    """Bucket names without the per-recording suffix, so a user's buckets stay the same across recordings. mapping: (bucket, folder) ->
    (new bucket, new folder); a key keeps its file name and moves into the new folder."""
    out = []
    for r in run:
        rp = r.get("requestParameters")
        if isinstance(rp, dict) and rp.get("bucketName"):
            b, k = TAG.sub("", str(rp["bucketName"])), rp.get("key")
            nb, nf = (mapping or {}).get((b, prefix(k)), (mapping or {}).get((b, None), (b, None)))
            q = dict(rp, bucketName=nb)
            if k and nf is not None:
                q["key"] = nf + str(k)[len(prefix(k)):]
            r = dict(r, requestParameters=q)
        out.append(r)
    return out


def _place(r):
    rp = r.get("requestParameters")
    return (TAG.sub("", str(rp["bucketName"])), prefix(rp.get("key"))) if isinstance(rp, dict) and rp.get("bucketName") else None


def homes(runs, pick):
    """name -> that user's (bucket, folder) pairs in its learning recordings, most used first (folder '' = bucket level or no folder)."""
    out = {}
    for n, ids in pick.items():
        c = collections.Counter(x for i in ids for x in map(_place, runs[("normal", n)][int(i)]) if x)
        out[n] = [x for x, _ in c.most_common()]
    return out


def aimed(run, victim, mode, home, rng):
    """An attack recording re-aimed. own: into the victim's own folders (where-memory cannot help); other: into folders another user
    works in and the victim never does; fresh: the recording's own buckets, which nobody else uses. Bucket-level calls follow their bucket."""
    used = list(dict.fromkeys(x for x in map(_place, run) if x))
    mine = [x for x in home.get(victim, []) if x[1]] or home.get(victim, [])
    if mode == "own" and mine:
        target = mine
    elif mode == "other":
        target = sorted({x for u, v in home.items() if u != victim for x in v if x[1]} - set(home.get(victim, [])))
        if target:
            target = [target[int(rng.integers(len(target)))] for _ in range(len(used))]
    else:
        target = []
    if not target:
        return logical(run)
    obj = [x for x in used if x[1]] or used
    m = {x: target[k % len(target)] for k, x in enumerate(obj)}
    for b, f in used:                                       # bucket-level calls and root keys go to the bucket of their first folder
        if (b, f) not in m:
            m[(b, f)] = next((v[0], "") for (bb, _), v in m.items() if bb == b) if any(bb == b for bb, _ in m) else (target[0][0], "")
    m.update({(b, None): (v[0], None) for (b, f), v in list(m.items())})
    return logical(run, m)


def load_lab(path):
    runs = collections.defaultdict(list)
    for p in sorted(glob.glob(f"{path}/*.jsonl")):
        kind, name = os.path.basename(p).split(".")[:2]
        r = load_run(p)
        if r:
            runs[(kind, name)].append(r)
    meta = os.path.join(path, "schedule.json")
    if os.path.exists(meta):
        with open(meta, encoding="utf8") as f:
            m = json.load(f)
        return runs, m["per_day"], tuple(m["office"])
    return runs, SCHEDULE, OFFICE


def calendar(runs, pick, per_day, office, rng, first, days, where=False, start=None):
    """start: name -> first day on which that user exists (a newcomer; schedule.json 'start')."""
    rec = []
    for n, rate in per_day.items():
        ids = pick[n]
        for d in range(max(first, (start or {}).get(n, 0)), first + days):
            k = rng.poisson(rate) if rate >= 1 else int(rng.random() < rate)
            for _ in range(k):
                h = rng.normal(13, 2.5) * 3600 if n in office else rng.uniform(0, DAY)
                run = runs[("normal", n)][int(ids[int(rng.integers(len(ids)))])]
                rec += shift(logical(run) if where else run, BASE + d * DAY + float(np.clip(h, 0, DAY - 900)), ARN(n))
    return frame(rec)


# ---- arms: learning-period items -> Artifact ---------------------------------------------------------------------------------
def arm_universal(art, arrays):
    return lambda past: Artifact.from_arrays(U.personalise(art.m, arrays, past, "lab"), arrays)


def arm_own(past):
    """The old recipe: a model trained from scratch on this account's own learning period (as artifacts/trained/ariel)."""
    from training.train_offline import train
    a, m = train(pd.DataFrame(past), "own", stage2="forest", anonymous="alert")
    return Artifact.from_arrays(m, a)


def arm_rules(past):
    """Rules alone: the models can never alert."""
    from training.train_offline import train
    a, m = train(pd.DataFrame(past), "rules", stage2=None, anonymous="alert")
    return Artifact.from_arrays(dict(m, thresholds={k: 1e9 for k in m["thresholds"]}), a)


def one_seed(runs, per_day, office, arms, seed, learn=8, test=2, users_per_attack=3, where=False, cycle=False, start=None):
    """where: stable bucket names and re-aimed attacks (contract 1.4); cycle: the fixed aiming cycle of F7 instead of random draws."""
    rng = np.random.default_rng([seed, 77])
    a, b = {}, {}
    for n in per_day:
        k = len(runs[("normal", n)])
        ids = rng.permutation(k)
        cut = max(1, int(round(k * 0.65)))
        a[n], b[n] = ids[:cut], ids[cut:]
        assert len(b[n]) and not set(map(int, a[n])) & set(map(int, b[n])), "learning and test recordings must be disjoint"
    past, fut = calendar(runs, a, per_day, office, rng, 0, learn, where, start), calendar(runs, b, per_day, office, rng, learn, test, where, start)
    home, rng_aim, turn = homes(runs, a), np.random.default_rng([seed, 88]), collections.Counter()
    ix, users = U.Index(past + fut), sorted({i["principal"] for i in fut})
    learned = {i["principal"] for i in past}
    jobs = []
    for (kind, n), rr in sorted(runs.items()):
        if kind != "attack":
            continue
        for r in rr:
            for who in [str(w) for w in rng.choice(users, min(users_per_attack, len(users)), replace=False)] + [ARN("intruder")]:
                mode, run = None, r
                if where:
                    side = "user" if who in users else "intruder"
                    if cycle:
                        c = CYCLE_USER if side == "user" else CYCLE_INTRUDER
                        mode = c[turn[side] % len(c)]
                        turn[side] += 1
                    else:
                        opts = AIM_USER if side == "user" else AIM_INTRUDER
                        mode = str(rng_aim.choice([m for m, _ in opts], p=[p for _, p in opts]))
                    run = aimed(r, who.split("/")[-1], mode, home, rng_aim)
                seq = sorted(frame(shift(run, int(BASE + (learn + rng.uniform(0.1, test - 0.1)) * DAY), who)), key=lambda i: i["window_start"])
                if seq:
                    for w in seq:
                        w["flags"] = list(w.get("flags") or [])
                    jobs.append((n, who, seq, U.place(seq, who, "iamuser", seq[0]["window_start"], ix, who in users)[1], mode))
    out = {"learned_windows": len(past), "normal_windows": len(fut), "users": len(users), "users_learned": len(learned), "arms": {}}
    for name, make in arms.items():
        t = time.time()
        art = make(past)
        s = summary(art, past[-4000:], fut)
        by = {p.split("/")[-1]: [int(g.flagged.sum()), len(g)] for p, g in s.groupby("principal")}
        res = collections.defaultdict(lambda: {"known": [0, 0], "new": [0, 0], "ever": 0, "delay": []})
        modes = collections.defaultdict(lambda: [0, 0])
        for n, who, seq, ctx, mode in jobs:
            z, _ = score_items(art, ctx)
            z = z[z.label == 1]
            hit = z[z.flagged]
            d = (int(hit.window_start.min()) + 60 - seq[0]["window_start"]) / 60 if len(hit) else None
            g = res[n]["known" if who in learned else "new"]
            g[0] += d is not None and d <= 5
            g[1] += 1
            res[n]["ever"] += d is not None
            if mode:
                k = modes[("user:" if who in learned else "intruder:") + mode]
                k[0] += d is not None and d <= 5
                k[1] += 1
            if d is not None:
                res[n]["delay"].append(d)
        out["arms"][name] = {"flagged": int(s.flagged.sum()), "windows": len(s), "by_user": by,
                             "attacks": {n: {k: v for k, v in r.items() if k != "delay"} | {"median_minutes": float(np.median(r["delay"])) if r["delay"] else None}
                                         for n, r in res.items()}, "seconds": round(time.time() - t)}
        if where:
            out["arms"][name]["by_aim"] = dict(modes)
    return out


def total(res, name, separate=()):
    """Sums and means over seeds of one arm. separate: users whose normal work is reported but not counted as false alarms (a rarely
    active account's one-off bulk job deserves one alert: training/universal.py, 'policy'); they are named in the lab's schedule.json."""
    A = [r["arms"][name] for r in res]
    apart = {u: [sum(a["by_user"].get(u, [0, 0])[j] for a in A) for j in (0, 1)] for u in separate}
    A = [dict(a, by_user={u: v for u, v in a["by_user"].items() if u not in separate}) for a in A]
    rate = lambda g: [sum(v[g][0] for v in a["attacks"].values()) / max(sum(v[g][1] for v in a["attacks"].values()), 1) for a in A]
    both = [sum(v["known"][0] + v["new"][0] for v in a["attacks"].values()) / sum(v["known"][1] + v["new"][1] for v in a["attacks"].values()) for a in A]
    pooled = [sum(f for f, _ in a["by_user"].values()) / max(sum(n for _, n in a["by_user"].values()), 1) for a in A]
    peruser = [float(np.mean([f / n for f, n in a["by_user"].values()])) for a in A]
    span = lambda v: {"mean": round(float(np.mean(v)), 4), "min": round(min(v), 4), "max": round(max(v), 4)}
    kinds = sorted({k for a in A for k in a["attacks"]})
    people = sorted({u for a in A for u in a["by_user"]})
    return {"false_alarms_pooled": span(pooled), "false_alarms_mean_of_users": span(peruser), "attack_runs": span(both), "attack_runs_learned_users": span(rate("known")),
            "attack_runs_new_identity": span(rate("new")),
            "by_attack": {k: [sum(a["attacks"][k]["known"][0] + a["attacks"][k]["new"][0] for a in A if k in a["attacks"]),
                              sum(a["attacks"][k]["known"][1] + a["attacks"][k]["new"][1] for a in A if k in a["attacks"])] for k in kinds},
            "by_attack_new_identity": {k: [sum(a["attacks"][k]["new"][j] for a in A if k in a["attacks"]) for j in (0, 1)] for k in kinds},
            "by_user": {u: [sum(a["by_user"].get(u, [0, 0])[j] for a in A) for j in (0, 1)] for u in people}, "reported_separately": apart,
            **({"by_aim": {m: [sum(a["by_aim"].get(m, [0, 0])[j] for a in A) for j in (0, 1)] for m in sorted({m for a in A for m in a["by_aim"]})}}
               if all("by_aim" in a for a in A) else {})}


def evaluate(path, arms, seeds, where=False, cycle=False):
    runs, per_day, office = load_lab(path)
    res, separate, start = [], (), None
    if os.path.exists(os.path.join(path, "schedule.json")):
        with open(os.path.join(path, "schedule.json"), encoding="utf8") as f:
            meta = json.load(f)
        separate, start = tuple(meta.get("separate", ())), meta.get("start")
    for s in seeds:
        res.append(one_seed(runs, per_day, office, arms, s, where=where, cycle=cycle, start=start))
        print(f"seed {s}: learned {res[-1]['learned_windows']} windows, scored {res[-1]['normal_windows']};",
              {n: f"{r['flagged']}/{r['windows']} in {r['seconds']}s" for n, r in res[-1]["arms"].items()}, flush=True)
    return {"lab": path, "seeds": list(seeds), "recordings": {f"{k}.{n}": len(v) for (k, n), v in sorted(runs.items())},
            "total": {n: total(res, n, separate) for n in arms}, "per_seed": res}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="artifacts/universal_v2")
    ap.add_argument("--lab", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--v1", default="artifacts/universal_v1", help="earlier universal model, for comparison")
    ap.add_argument("--models", help="name=folder,name=folder: the universal arms (replaces --model and --v1), e.g. v3=artifacts/universal_v3,v2=artifacts/universal_v2")
    ap.add_argument("--where", action="store_true", help="contract 1.4: stable bucket names and aimed attacks")
    ap.add_argument("--cycle", action="store_true", help="aim attacks by the fixed cycle of F7 instead of random draws")
    a = ap.parse_args(argv)

    def universal(d):
        with open(f"{d}/manifest.json", "rb") as f, open(f"{d}/model.npz", "rb") as g:
            art = load_artifact(f.read(), g.read())
        with np.load(f"{d}/model.npz", allow_pickle=False) as z:
            return arm_universal(art, {k: z[k] for k in z.files})
    uni = dict(x.split("=", 1) for x in a.models.split(",")) if a.models else {"v2": a.model, "v1": a.v1}
    r = evaluate(a.lab, {**{n: universal(d) for n, d in uni.items()}, "old_recipe": arm_own, "rules_only": arm_rules}, range(a.seeds), a.where, a.cycle)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf8") as f:
        json.dump(r, f, indent=1)
    print(json.dumps(r["total"], indent=1))


if __name__ == "__main__":
    main()
