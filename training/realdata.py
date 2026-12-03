"""OFFLINE. Every local dataset as training material for the universal model, and the leave-one-group-out study of
docs/EVALUATION_PROTOCOL.md ('Training on every dataset').

  python training/realdata.py study --cache SCRATCH_DIR --out reports_universal/alldata_study.json

A real or laboratory account gives training rows exactly like a virtual account (training/universal.py, account_rows): habits are learned
from its earlier, attack-free windows and features are computed on its later windows. Attack rows come from (a) its own labelled
attacks, (b) the laboratory's attack recordings placed on its users and on an intruder, and (c) every other group's real attacks placed on
its users and on a new identity. Each attack row remembers the group its attack came from, so a group can be left out completely."""
import argparse, collections, json, os, pickle, sys, time
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel_core import contract as C
from sentinel_core.baselines import Baselines
from sentinel_core.control_plane import risky
from sentinel_core.features import build_vector
from sentinel_core.model_io import Artifact, write_artifact
from sentinel_core.risk import is_log_delivery
from training import final_eval as E, lab_eval as L, pipeline as P, universal as U
from training.behaviours import NEW
from training.evalkit import score_items

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "raw")
SMALL = ("ec2_proxy_exfil", "splunk_exfil", "splunk_kms_reencrypt", "splunk_bucket_delete", "splunk_datasync_exfil",
         "splunk_bucket_versioning", "splunk_public_bucket", "splunk_lifecycle", "honeybucket")
LABS = {"lab_f5": "redteam_lab", "lab_dev": "redteam_lab_dev", "lab_f6": "redteam_lab_f6"}
GROUPS = ("ariel", "botsv3", "sans", "invictus", "small") + tuple(LABS)
TRAIN_SEEDS = range(100, 104)            # laboratory calendars used for training; scoring uses seeds 0, 1, 2
EVAL_SEEDS = range(3)


def _cfg():
    with open(os.path.join(ROOT, "configs", "pipeline.json"), encoding="utf8") as f:
        return {d["name"]: d for d in json.load(f)["datasets"]}


def tidy(items):
    """-> list of window dicts sorted by time, with a flags list and an integer label."""
    items = items.to_dict("records") if hasattr(items, "to_dict") else items
    out = []
    for i in items:
        i = dict(i)
        f = i.get("flags")
        i["flags"] = list(f) if isinstance(f, (list, tuple, set, np.ndarray)) else []
        i["label"] = int(i.get("label", 0) or 0)
        out.append(i)
    return sorted(out, key=lambda i: (int(i["window_start"]), i["principal"]))


def seqs_of(items, min_total=5):
    """Labelled attack windows -> runs per principal (a gap of more than an hour starts a new run). Tiny windows are dropped.
    Anonymous windows are left out: placed on a user they would mean something else."""
    by = collections.defaultdict(list)
    for i in items:
        if i["label"] == 1 and i.get("ptype") != "anonymous":
            by[i["principal"]].append(i)
    out = []
    for v in by.values():
        run = [v[0]]
        for a, b in zip(v, v[1:]):
            if int(b["window_start"]) - int(a["window_start"]) > 3600:
                out.append(run); run = []
            run.append(b)
        out.append(run)
    return [s for s in ([w for w in r if w["total"] >= min_total] for r in out) if s]


# ---- groups: accounts (past, later, laboratory jobs) and attack sequences ------------------------------------------------------
def load_ariel():
    c = _cfg()
    A, T = tidy(P.load(c["ariel"])[0]), tidy(P.load(c["ariel_test"])[0])
    accs = []
    for name, it, skip in (("ariel", A, lambda i: False), ("ariel_test", T, lambda i: i["principal"].endswith("user/user1"))):
        norm = [i for i in it if i["label"] == 0]
        cut = int(norm[len(norm) // 2]["window_start"])
        accs.append(dict(name=name, group="ariel", past=[i for i in it if int(i["window_start"]) < cut], fut=[i for i in it if int(i["window_start"]) >= cut], skip=skip))
    return accs, seqs_of(A) + seqs_of(T), dict(A=A, T=T)


def load_botsv3():
    import gzip
    from training.adapters import from_access_log
    with gzip.open(f"{RAW}/botsv3/cloudtrail_s3.json.gz", "rt", encoding="utf8") as f:
        rec = json.load(f)["Records"]
    with open(f"{RAW}/botsv3/access.log", encoding="utf8") as f:
        obj = [r for r in map(from_access_log, f) if r and r["eventName"] in ("GetObject", "PutObject", "DeleteObject", "CopyObject", "HeadObject")]
    for r in obj:
        r["recipientAccountId"] = "622676721278"
    it = tidy(E.frame(rec + obj, lambda r: r["eventName"] == "PutBucketAcl" and r["eventTime"].startswith("2018-08-20T13:01")))
    cut = E.parse_ts("2018-08-20T12:00:00Z")
    acc = dict(name="botsv3", group="botsv3", past=[i for i in it if i["window_start"] < cut], fut=[i for i in it if i["window_start"] >= cut],
               skip=lambda i: i.get("ptype") == "anonymous")                 # anonymous reads after the bucket was opened: neither
    return [acc], seqs_of(it, 0), {}


def load_sans():
    it = tidy(E.frame(E.zip_records(f"{RAW}/_dl/suzaku.zip", "SANS-504")))
    cut = E.parse_ts("2021-07-30T16:00:00Z")
    acc = dict(name="sans", group="sans", past=[i for i in it if i["window_start"] < cut], fut=[i for i in it if i["window_start"] >= cut],
               skip=lambda i: i["principal"].endswith("user/FalsimentisRoot"))  # the owner's bulk download of the logs: neither
    return [acc], [], {}


def load_invictus():
    rec = list(E.zip_records(f"{RAW}/_dl/invictus.zip", "CloudTrail/"))
    # only the two real attack steps are attacks; Terraform's set-up carries the tool's user agent too (protocol log, F2)
    real = lambda r: ("stratus-red-team_" in str(r.get("userAgent")) and r.get("eventName") in ("PutBucketLifecycle", "PutBucketLifecycleConfiguration", "PutBucketPolicy")
                      and bool(risky(r)))
    it = tidy(E.frame(rec, real))
    cut = int(it[int(len(it) * 0.4)]["window_start"])
    acc = dict(name="invictus", group="invictus", past=[i for i in it if i["window_start"] < cut], fut=[i for i in it if i["window_start"] >= cut], skip=lambda i: False)
    return [acc], seqs_of(it, 0), {}


def load_small():
    c, out, sets = _cfg(), [], {}
    for n in SMALL:
        it = tidy(P.load(c[n])[0])
        sets[n] = it
        out += seqs_of(it, 0 if n != "honeybucket" else 5)
    return [], out, {"sets": sets}


def lab_seed(runs, per_day, office, seed, learn=8, test=2, users_per_attack=3, where=False):
    """The calendar of training/lab_eval.py one_seed, without scoring: (past, later, jobs). where: stable bucket names and attacks
    aimed at the victim's own, another user's or fresh buckets, drawn as in development (lab_eval.AIM_USER, AIM_INTRUDER)."""
    rng = np.random.default_rng([seed, 77])
    a, b = {}, {}
    for n in per_day:
        ids = rng.permutation(len(runs[("normal", n)]))
        cut = max(1, int(round(len(ids) * 0.65)))
        a[n], b[n] = ids[:cut], ids[cut:]
    past, fut = L.calendar(runs, a, per_day, office, rng, 0, learn, where), L.calendar(runs, b, per_day, office, rng, learn, test, where)
    ix, users = U.Index(past + fut), sorted({i["principal"] for i in fut})
    home, rng_aim = L.homes(runs, a), np.random.default_rng([seed, 88])
    jobs = []
    for (kind, n), rr in sorted(runs.items()):
        if kind != "attack":
            continue
        for r in rr:
            for who in [str(w) for w in rng.choice(users, min(users_per_attack, len(users)), replace=False)] + [L.ARN("intruder")]:
                run = r
                if where:
                    opts = L.AIM_USER if who in users else L.AIM_INTRUDER
                    run = L.aimed(r, who.split("/")[-1], str(rng_aim.choice([m for m, _ in opts], p=[p for _, p in opts])), home, rng_aim)
                seq = tidy(E.frame(E.shift(run, int(L.BASE + (learn + rng.uniform(0.1, test - 0.1)) * E.DAY), who)))
                if seq:
                    jobs.append((n, "known" if who in users else "new", tidy(U.place(seq, who, "iamuser", seq[0]["window_start"], ix, who in users)[1])))
    return tidy(past), tidy(fut), jobs


def load_lab(group, seeds=TRAIN_SEEDS, where=False):
    path = os.path.join(RAW, LABS[group])
    runs, per_day, office = L.load_lab(path)
    sep = ()
    if os.path.exists(os.path.join(path, "schedule.json")):
        with open(os.path.join(path, "schedule.json"), encoding="utf8") as f:
            sep = tuple(json.load(f).get("separate", ()))
    accs = []
    for s in seeds:
        past, fut, jobs = lab_seed(runs, per_day, office, s, where=where)
        accs.append(dict(name=f"{group}-{s}", group=group, past=past, fut=fut, jobs=jobs, skip=lambda i, sep=sep: i["principal"].split("/")[-1] in sep))
    seqs = [tidy(E.frame(E.shift(L.logical(r) if where else r, L.BASE, L.ARN("template")))) for (kind, n), rr in sorted(runs.items()) if kind == "attack" for r in rr]
    return accs, [s for s in seqs if s], {"lab": (runs, per_day, office, sep), "where": where}


LOADERS = dict(ariel=load_ariel, botsv3=load_botsv3, sans=load_sans, invictus=load_invictus, small=load_small,
               **{g: (lambda g=g, where=False: load_lab(g, where=where)) for g in LABS})


def load_all(groups=GROUPS, where=False):
    """where: laboratory groups with stable bucket names and aimed attacks (contract 1.4). Real groups always carry their folders."""
    out = {}
    for g in groups:
        t = time.time()
        accs, seqs, extra = LOADERS[g](where=where) if g in LABS else LOADERS[g]()
        out[g] = dict(accounts=accs, seqs=seqs, extra=extra)
        print(f"  {g}: {len(accs)} accounts, {len(seqs)} attack sequences ({time.time() - t:.0f}s)", flush=True)
    return out


# ---- training rows -----------------------------------------------------------------------------------------------------------
def rows_real(acc, seqs, feats, pop, seed, per_principal=90):
    """seqs: list of (group, sequence). -> rows like universal.account_rows, plus 'src' (group of each attack row) and 'group'."""
    rng = np.random.default_rng([seed, 9])
    past = [i for i in acc["past"] if i["label"] == 0]
    if len(past) < 30:
        return None
    fut, skip = acc["fut"], acc["skip"]
    ix = U.Index(past + fut)
    bl = Baselines(U.learn(past, pop))
    pos = {f: n for n, f in enumerate(feats)}
    by = collections.defaultdict(list)
    for i in fut:
        if i["label"] == 0 and not skip(i) and not is_log_delivery(i):
            by[i["principal"]].append(i)
    neg, wn = [], []
    for p, f in by.items():
        tot = np.array([i["total"] for i in f])
        top = np.argsort(-tot, kind="stable")[:per_principal // 3]
        rest = np.setdiff1d(np.arange(len(f)), top)
        pick = rng.choice(rest, min(len(rest), per_principal - len(top)), replace=False) if len(rest) else rest
        for k, wt in [(int(k), 1.0) for k in top] + [(int(k), len(rest) / max(len(pick), 1)) for k in pick]:
            neg.append(f[k]); wn.append(wt / len(f))
    if not neg:
        return None
    Xn = U.vectors(neg, ix.history, bl, feats)
    first = np.array([bl.n.get(it["principal"], 0) < U.COLD and not U.within_habits(x, pos) for it, x in zip(neg, Xn)], bool)
    drop = [k for k in range(len(neg)) if rng.random() < 0.3]
    Xd = np.zeros((len(drop), len(feats)))
    for n, k in enumerate(drop):
        Xd[n] = build_vector(dict(neg[k], principal=NEW), U.rename(ix.history(neg[k]), NEW), bl, feats)
    quiet = np.array([U.within_habits(x, pos) for x in Xd], bool) if len(Xd) else np.zeros(0, bool)
    Xd, wd = Xd[quiet], [wn[k] for k, ok in zip(drop, quiet) if ok]
    keep = ~first
    Xa, kind, who, hard, src = [], [], [], [], []

    def take(windows, hist_of, k, w, g):
        done = 0
        for a in windows:
            done += a["get_count"] + a["put_count"] + a["delete_count"] + a["recon_count"] // 2 + a["denied_count"]
            if done < U.MATERIAL and not a.get("flags") and not a.get("sse_c_count"):
                continue                                                 # too little has happened yet: neither attack nor normal
            x = build_vector(a, hist_of(a), bl, feats)
            Xa.append(x); kind.append(k); who.append(w); src.append(g); hard.append(bool(U.within_habits(x, pos)))

    nat = collections.defaultdict(list)
    for i in fut:
        if i["label"] == 1:
            nat[i["principal"]].append(i)
    for p, v in nat.items():                                             # (a) the account's own labelled attacks, in their real context
        take(v, ix.history, acc["group"], "natural", acc["group"])
    for k, w, ctx in acc.get("jobs", ()):                                # (b) laboratory attack recordings on its users and an intruder
        cx = U.Index(ctx)
        take([i for i in ctx if i["label"] == 1], cx.history, k, w, acc["group"])
    learned = sorted(p for p in by if bl.n.get(p, 0) >= U.COLD)
    for g, seq in seqs:                                                  # (c) other real attacks, by a learned user and by a new identity
        seq = [dict(w, flags=list(w.get("flags") or [])) for w in seq]
        for new in (False, True):
            if not new and not learned:
                continue
            p = NEW if new else learned[int(rng.integers(len(learned)))]
            f = fut if new else by[p]
            start = int(f[int(rng.integers(len(f)))]["window_start"])
            ptype = "iamuser" if new else by[p][0]["ptype"]
            atk, ctx = U.place(seq, p, ptype, start, ix, not new)
            take(atk, U.Index(ctx).history, g, "new" if new else "known", g)
    nx = len(feats)
    return dict(Xn=np.vstack([Xn[keep], Xd]), wn=np.r_[np.array(wn)[keep], wd], pn=["real"] * (int(keep.sum()) + len(wd)), first=int(first.sum()),
                Xa=np.array(Xa).reshape(len(Xa), nx), kind=kind, by=who, hard=np.array(hard, bool), src=np.array(src, dtype=object),
                group=acc["group"], name=acc["name"])


def real_rows(data, feats, pop):
    allseqs = [(g, s) for g, d in data.items() for s in d["seqs"]]
    out = []
    for g, d in data.items():
        for n, acc in enumerate(d["accounts"]):
            t = time.time()
            r = rows_real(acc, allseqs, feats, pop, seed=1000 * GROUPS.index(g) + n)
            if r:
                out.append(r)
                print(f"  rows {acc['name']}: normal {len(r['Xn'])}, attack {len(r['Xa'])} ({time.time() - t:.0f}s)", flush=True)
    return out


def without(rows, group):
    """Real rows with a group left out completely: its accounts, and every attack row that came from it."""
    out = []
    for r in rows:
        if r["group"] == group:
            continue
        k = r["src"] != group
        out.append(dict(r, Xa=r["Xa"][k], hard=r["hard"][k], src=r["src"][k], kind=[x for x, y in zip(r["kind"], k) if y], by=[x for x, y in zip(r["by"], k) if y]))
    return out


def mixed(virt, real, s):
    """Virtual and real rows, the real ones weighted to carry a share s of the normal weight and of the attack weight."""
    if not s or not real:
        return list(virt)
    soft = lambda rr: sum(int((~r["hard"]).sum()) for r in rr)
    fn = s / (1 - s) * sum(r["wn"].sum() for r in virt) / sum(r["wn"].sum() for r in real)
    fa = s / (1 - s) * soft(virt) / max(soft(real), 1)
    return list(virt) + [dict(r, wn=r["wn"] * fn, wa=np.full(len(r["Xa"]), fa)) for r in real]


# ---- scoring a group the model has not been trained on -------------------------------------------------------------------------
def _scored(s, items):
    it = {(i["principal"], int(i["window_start"])): i for i in items}
    return s[[not is_log_delivery(it[(p, int(w))]) for p, w in zip(s.principal, s.window_start)]]


def eval_ariel(a, m, x, seqs):
    A, T = x["A"], x["T"]
    B = [i for i in A if i["label"] == 0]
    b = np.minimum(np.arange(len(B)) * 3 // len(B), 2)
    R = collections.Counter()
    rng = np.random.default_rng(1)
    for k in (1, 2):
        tr, te = [i for i, j in zip(B, b) if j < k], [i for i, j in zip(B, b) if j == k]
        pm = U.personalise(m, a, tr, "x")
        art = Artifact.from_arrays(pm, a)
        hist = tr[-3000:]
        s, _ = score_items(art, hist + te)
        s = _scored(s[s.window_start >= te[0]["window_start"]], hist + te)
        R["n"] += len(s); R["fp"] += int(s.flagged.sum())
        # the same activity by identities without a history; AWS log delivery keeps its name (it is never scored, whoever it is). Fixed
        # 2026-12-02: renaming it too made its windows scored while the denominator stayed that of the original windows (rates above 100 %).
        ren = [i if i["principal"] in C.LOG_WRITERS else dict(i, principal="new/" + i["principal"]) for i in hist + te]
        s, _ = score_items(art, ren)
        s = _scored(s[s.window_start >= te[0]["window_start"]], ren)
        R["fpn"] += int(s.flagged.sum())
        ix, own = U.Index(hist + te), set(pm["baselines"]["n"])
        pt = {i["principal"]: i["ptype"] for i in te}
        for p in sorted({i["principal"] for i in te} & own):
            f = [i for i in te if i["principal"] == p]
            if len(f) < 20:
                continue
            for q in seqs:
                _, ctx = U.place([dict(w, flags=list(w.get("flags") or [])) for w in q], p, pt[p], int(f[int(rng.integers(len(f)))]["window_start"]), ix)
                z, _ = score_items(art, ctx)
                z = z[z.label == 1]; R["ak"] += len(z); R["ck"] += int(z.flagged.sum())
        for q in seqs:
            _, ctx = U.place([dict(w, flags=list(w.get("flags") or [])) for w in q], "someone/new", "iamuser", int(te[int(rng.integers(len(te)))]["window_start"]), ix, False)
            z, _ = score_items(art, ctx)
            z = z[z.label == 1]; R["an"] += len(z); R["cn"] += int(z.flagged.sum())
    art = Artifact.from_arrays(U.personalise(m, a, B, "ariel"), a)
    s, _ = score_items(art, T)
    s = s[s.label != -1]
    n = _scored(s[s.label == 0], T)
    others = n[~n.principal.str.endswith("user/user1")]
    fa = dict(later_blocks=R["fp"] / R["n"], later_blocks_new_identity=R["fpn"] / R["n"], ariel_test_without_user1=float(others.flagged.mean()))
    det = dict(learned_user=R["ck"] / max(R["ak"], 1), new_identity=R["cn"] / max(R["an"], 1), ariel_test=float(s[s.label == 1].flagged.mean()))
    return dict(fa=fa, det=det, ariel_test_flagged=int(n.flagged.sum()), ariel_test_scored=len(n))


def eval_group(g, a, m, data):
    art = Artifact.from_arrays(m, a)
    x = data[g]["extra"]
    if g == "ariel":
        return eval_ariel(a, m, x, data[g]["seqs"])
    if g == "botsv3":
        r = E.f3_bots(RAW, art, a)
        return dict(fa=dict(named_users=r["normal_flagged"] / max(r["normal_windows"], 1)), det=dict(bucket_opened=r["attack_flagged"] / max(r["attack_windows"], 1)),
                    raw={k: v for k, v in r.items() if k not in ("flagged", "attack")})
    if g == "invictus":
        r = E.f2_invictus(RAW, art)
        steps = [s for s in r["attack_steps"] if s["flags"]]
        return dict(fa=dict(terraform_and_others=r["normal_flagged"] / max(r["normal_windows"], 1)), det=dict(attack_steps=float(np.mean([s["flagged"] for s in steps])) if steps else 0.0),
                    raw=dict(steps=steps, normal_windows=r["normal_windows"], normal_flagged=r["normal_flagged"]))
    if g == "sans":
        r = E.f4_sans(RAW, art, a)
        return dict(fa=dict(scored_windows=r["flagged"] / r["scored_windows"]) if r["scored_windows"] else {}, det={},
                    raw={k: v for k, v in r.items() if k != "flagged_list"})
    if g == "small":
        A = data["ariel"]["extra"]["A"] if "ariel" in data else tidy(P.load(_cfg()["ariel"])[0])
        own = Artifact.from_arrays(U.personalise(m, a, [i for i in A if i["label"] == 0], "ariel"), a)
        per = {n: P.counts(own, it) for n, it in x["sets"].items()}
        return dict(fa={}, det=dict(mean_of_sets=float(np.mean([v["recall"] for v in per.values() if v["recall"] is not None]))),
                    raw={n: [v["attacks_caught"], v["attacks"]] for n, v in per.items()})
    runs, per_day, office, sep = x["lab"]
    res = [L.one_seed(runs, per_day, office, {"x": L.arm_universal(art, a)}, s, where=x.get("where", False)) for s in EVAL_SEEDS]
    t = L.total(res, "x", sep)
    return dict(fa=dict(pooled=t["false_alarms_pooled"]["mean"], mean_of_users=t["false_alarms_mean_of_users"]["mean"]),
                det=dict(learned_users=t["attack_runs_learned_users"]["mean"], intruder=t["attack_runs_new_identity"]["mean"]),
                raw=dict(by_attack=t["by_attack"], by_user=t["by_user"]))


def score(res):
    fa = [float(np.mean(list(r["fa"].values()))) for r in res.values() if r["fa"]]
    de = [float(np.mean(list(r["det"].values()))) for r in res.values() if r["det"]]
    return float(np.mean(fa)), float(np.mean(de))


# ---- the study -----------------------------------------------------------------------------------------------------------------
def study(cache, out, n_accounts=300, n_cal=80, bags=3, shares=(0.0, 0.15, 0.35), feats=tuple(C.BEHAVIOUR13)):
    os.makedirs(cache, exist_ok=True)

    def cached(name, f):
        p = os.path.join(cache, name)
        if os.path.exists(p):
            with open(p, "rb") as fh:
                return pickle.load(fh)
        v = f()
        with open(p, "wb") as fh:
            pickle.dump(v, fh)
        return v
    t0 = time.time()
    pop = cached("pop.pkl", U.population)
    virt = cached("virtual.pkl", lambda: U.accounts(range(1000, 1000 + n_accounts), pop, feats))
    cal = cached("calibration.pkl", lambda: U.accounts(range(500_000, 500_000 + n_cal), pop, feats))
    print(f"virtual rows ready ({time.time() - t0:.0f}s)", flush=True)
    data = load_all()
    real = cached("real.pkl", lambda: real_rows(data, list(feats), pop))
    res = {}
    if os.path.exists(out):
        with open(out, encoding="utf8") as f:
            res = json.load(f)

    def save():
        with open(out, "w", encoding="utf8") as f:
            json.dump(res, f, indent=1, default=float)
    res["data"] = {g: dict(accounts=len(d["accounts"]), sequences=len(d["seqs"]),
                           real_rows=[sum(len(r["Xn"]) for r in real if r["group"] == g), sum(len(r["Xa"]) for r in real if r["group"] == g)]) for g, d in data.items()}
    res["virtual_rows"] = [sum(len(r["Xn"]) for r in virt), sum(len(r["Xa"]) for r in virt)]
    for s in shares:
        for g in (GROUPS if s else [None]):
            key = f"s{s}" + (f" without {g}" if g else "")
            if key in res:
                continue
            t = time.time()
            rows = mixed(virt, without(real, g) if g else [], s)
            a, m = U.fit_universal(rows, cal, feats, pop, bags=bags, note=f"study: share {s}, without {g}")
            todo = [g] if g else list(GROUPS)
            res[key] = {h: eval_group(h, a, m, data) for h in todo}
            for h in todo:
                print(f"{key:24s} {h:9s} FA {res[key][h]['fa']}  DET {res[key][h]['det']}", flush=True)
            res[key]["seconds"] = round(time.time() - t)
            save()
    # leave-one-group-out scores and the pre-registered choice
    table = {}
    for s in shares:
        r = {g: res[f"s{s}"][g] if not s else res[f"s{s} without {g}"][g] for g in GROUPS}
        table[f"s{s}"] = dict(zip(("false_alarm_score", "detection_score"), score(r)))
    base = table["s0.0"]
    ok = [s for s in shares if s and table[f"s{s}"]["false_alarm_score"] <= base["false_alarm_score"] + 0.001
          and table[f"s{s}"]["detection_score"] > base["detection_score"]]
    choice = max(ok, key=lambda s: table[f"s{s}"]["detection_score"]) if ok else 0.0
    res["scores"], res["choice"] = table, choice
    save()
    print(json.dumps(table, indent=1), "\nchoice:", choice, flush=True)
    return res


def train_all(cache, out_dir, share, n_accounts=675, n_cal=120, bags=5, feats=tuple(C.BEHAVIOUR13), version="universal_v2_alldata", where=None,
              real_file="real.pkl", workers=None):
    """A universal model trained on virtual accounts AND every real and laboratory group, with the chosen share of real data.
    where: None for contract 1.3 features; True / False: contract 1.4 with / without account memory. real_file: cached real rows built with the
    same features and population (realdata.real_rows)."""
    pop = U.population()
    if where is not None:
        pop = dict(pop, where={"account": bool(where)})
    virt = U.accounts(range(1000, 1000 + n_accounts), pop, feats, workers)
    cal = U.accounts(range(500_000, 500_000 + n_cal), pop, feats, workers)
    with open(os.path.join(cache, real_file), "rb") as fh:
        real = pickle.load(fh)
    assert real and real[0]["Xn"].shape[1] == len(feats), "real rows were built with other features"
    rows = mixed(virt, real, share)
    a, m = U.fit_universal(rows, cal, feats, pop, bags=bags, version=version,
                           note=f"{len(virt)} virtual accounts + {len(real)} real and laboratory accounts ({', '.join(GROUPS)}), real share {share}")
    print(f"EXPECTED_MANIFEST_SHA256={write_artifact(out_dir, a, m)}")
    return a, m


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["study", "train"])
    ap.add_argument("--cache", required=True, help="folder for cached training rows")
    ap.add_argument("--out", required=True)
    ap.add_argument("--share", type=float, default=None)
    ap.add_argument("--contract", default="1.3", choices=["1.3", "1.4"], help="1.4: where-memory and presigned links (v3)")
    ap.add_argument("--where", default="own", choices=["own", "account"], help="1.4 only: personal memory, or personal and account memory")
    ap.add_argument("--real", default="real.pkl", help="cached real rows in --cache")
    ap.add_argument("--version", default=None)
    a = ap.parse_args(argv)
    if a.cmd == "study":
        study(a.cache, a.out)
    elif a.contract == "1.3":
        train_all(a.cache, a.out, a.share, real_file=a.real, version=a.version or "universal_v2_alldata")
    else:
        train_all(a.cache, a.out, a.share, feats=tuple(C.BEHAVIOUR14), where=a.where == "account", real_file=a.real, version=a.version or "universal_v3")

if __name__ == "__main__":
    main()
