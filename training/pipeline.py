"""OFFLINE. One command: load -> audit -> train -> test -> report, for every dataset you have now or add later.

  python training/pipeline.py                                          # everything in configs/pipeline.json
  python training/pipeline.py --only ariel flaws
  python training/pipeline.py --data my_logs/ --name mycompany         # new data, no config needed
  python training/pipeline.py --check --data my_logs/ --name mycompany # audit only, train nothing

Each dataset has a role in the config:
  normal  everyday traffic (optionally with labelled attacks inside) -> gets its own model
  attack  only attacks -> gets its own model if big enough (experimental only) and feeds stage 2 of 'combined' models
  test    labelled data that is NEVER trained on
Output: <out>/<name>/ (model.npz, manifest.json with quality verdict) and <report>/report.md + results.json.
"""
import argparse, json, os, re, sys, time
import numpy as np
import pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel_core import contract as C
from sentinel_core.model_io import Artifact, load_artifact, write_artifact
from training.behaviours import NEW, as_new_identity, behaviour_sequences, context_of, placed
from training.common import FEATURE_CHOICES, forest_seed
from training.evalkit import score_items
from training.logs import load_events
from training.quality import MIN_FIT, audit
from training.simulator import simulate
from training.train_offline import train
from training.windows import build_items

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECIPES = {"behaviour": ("behaviour", "behaviour"), "old: volume + identity": ("volume", "simulated"),
           "old: + time": ("all", "simulated")}           # name -> (features, recipe), compared in the report
IDENTITY_DROP, NEW_FPR = 0.15, 0.05     # judgement calls: see identity_check
SHIFTS = [("+%dd" % d, d * 86400) for d in range(1, 7)] + [("+%dh" % h, h * 3600) for h in (6, 12, 18)]
TOLERANCE = 0.10          # a result that moves more than this when only the clock moves is not a detection result
MIN_ATTACK_DAYS = 5       # fewer days of attacks than this: a confidence interval would be misleading


def wilson(k, n, z=1.96):
    if not n:
        return None
    p, d = k / n, 1 + z * z / n
    m, h = (p + z * z / (2 * n)) / d, z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(float(max(0, m - h)), 3), round(float(min(1, m + h)), 3)]


def load(d):
    """-> (items, stats). Attack-role data is labelled 1 throughout."""
    st = {}
    paths = [p if os.path.isabs(p) else os.path.join(ROOT, p) for p in d["paths"]]
    ev = load_events(paths, d.get("label_field"), d.get("attack_field"), stats=st)
    items = build_items(ev)
    if d["role"] == "attack":
        items["label"], items["attack_name"] = 1, d["name"]
    return items, st


def sequences(items):
    """Attack windows -> per-principal runs (gap > 1 h starts a new run), the unit used as a stage-2 positive."""
    out = []
    for _, g in items[items.label == 1].sort_values("window_start").groupby("principal"):
        run = (g.window_start.diff() > 3600).cumsum()
        out += [x.to_dict("records") for _, x in g.groupby(run)]
    return out


def same_user(s, f, y):
    """Only users with BOTH attack and normal windows: the one place where knowing the user cannot help."""
    g = pd.DataFrame({"p": s.principal.values, "f": f, "y": y}) if "principal" in s else pd.DataFrame(columns=["p", "f", "y"])
    g = g[g.p.isin(set(g.p[g.y.astype(bool)]) & set(g.p[~g.y.astype(bool)]))]
    a, b = g[g.y.astype(bool)], g[~g.y.astype(bool)]
    return {"caught": int(a.f.sum()), "attacks": len(a), "false_alarms": int(b.f.sum()), "benign": len(b)}


def counts(art, items):
    """Counts of alerts (medium/high), never ratios with a missing denominator."""
    s, _ = score_items(art, items.to_dict("records") if hasattr(items, "to_dict") else items)
    s = s[s.label != -1]                                 # grey windows (right after an attack) are neither
    f, y = s.flagged.values, s.label.values == 1
    days = int((s.window_start[y] // 86400).nunique())
    tp, fp, n, b = int((f & y).sum()), int((f & ~y).sum()), int(y.sum()), int((~y).sum())
    return {"attacks_caught": tp, "attacks": n, "recall": round(tp / n, 3) if n else None, "attack_days": days,
            "stage1_recall": round(float((s.if_alert.values & y).sum() / n), 3) if n else None,
            "recall_ci95": wilson(tp, n) if days >= MIN_ATTACK_DAYS else None,
            "false_alarms": fp, "benign": b, "fpr": round(fp / b, 4) if b else None,
            "precision": round(tp / (tp + fp), 3) if n and b and tp + fp else None,
            "same_user": same_user(s, f, y), "rule_hits_on_attacks": int((s.rule_alert.values & y).sum()),
            "by_attack": {str(k): [int(g.flagged.sum()), len(g)] for k, g in s[y].groupby("attack_name")}}


def shifted(items, seconds):
    return [dict(i, **{k: i[k] + seconds for k in ("window_start", "first_ts", "last_ts")})
            for i in (items.to_dict("records") if hasattr(items, "to_dict") else items)]


def clock_check(art, items):
    """Score the same activity with only the date / time of day moved. Returns the spread; stable = it barely moves."""
    res = {"as_recorded": counts(art, items), **{n: counts(art, shifted(items, s)) for n, s in SHIFTS}}
    r = [c["recall"] for c in res.values() if c["recall"] is not None]
    f = [c["fpr"] for c in res.values() if c["fpr"] is not None]
    out = {"recall": [min(r), max(r)] if r else None, "fpr": [min(f), max(f)] if f else None,
           "caught": {n: c["attacks_caught"] for n, c in res.items()}, "alarms": {n: c["false_alarms"] for n, c in res.items()}}
    out["stable"] = all(x is None or x[1] - x[0] <= TOLERANCE for x in (out["recall"], out["fpr"]))
    return out


def usual_time_check(art, train_items, test_items, seed=0):
    """Simulated attacks land anywhere on the calendar. Move each, unchanged, to a time the account is normally active:
    a model that recognises behaviour catches about as many; one that recognises odd times catches far fewer.
    Stage 1 is also judged on its own, because a strong stage 2 can hide a stage 1 that only reads the calendar."""
    aug, eps = simulate(test_items.to_dict("records"), seed=999, episodes_per_scenario=10)
    start, atk = train_items.window_start.values, [i for i in aug if i["label"] == 1]
    a, moved = counts(art, atk), []
    for k in range(3):                                   # average over placements, one can be lucky
        rng = np.random.default_rng(seed + k)
        off = {e["id"]: int(rng.choice(start)) - e["start"] for e in eps}
        moved.append(counts(art, [m for i in atk for m in shifted([i], off[i["episode"]])]))
    out = {}
    for key, name in (("recall", ""), ("stage1_recall", "stage1_")):
        out[name + "as_simulated"] = a[key]
        out[name + "at_usual_times"] = round(float(np.mean([m[key] for m in moved])), 3)
    out["stable"] = all(abs(out[n + "as_simulated"] - out[n + "at_usual_times"]) <= TOLERANCE for n in ("", "stage1_"))
    return out


def identity_check(art, seqs, normal, seed=0, types=None):
    """The same attacks carried out by every identity THIS MODEL HAS LEARNED (its own baseline is in the artifact) and by a
    new one, and normal activity as if done by new identities. A model that recognises people instead of behaviour catches
    an attack from one kind of user and misses it from another (either way round), or flags everything a new user does.
    Being active in the scored data is not the same as being known: the data may come from another account. Identities
    active there but not learned are reported, and never averaged in.
    A learned identity acts at its own active times, on top of its own work; one that is not active in the scored data
    (types: principal -> type, from the training data) acts at times when the account is active.
    Both limits are judgement calls:
    some loss is legitimate, because reading 50 files really is normal for a user who does it all day."""
    at, who = context_of(normal)
    active = [k for k, v in sorted(who.items()) if len(v) >= 20]
    learned = [k for k in active if k[0] in art.baselines.p]
    away = sorted((p, t) for p, t in (types or {}).items() if p in art.baselines.p and t != "anonymous" and p not in {q for q, _ in learned})
    starts = [int(i["window_start"]) for i in normal]
    strip = lambda it: [dict(i, label=-1 if i.get("label") != 1 else 1) for i in it]
    rec = lambda it: counts(art, strip(it))["recall"]
    q = [x for x in ([w for w in z if w.get("ptype") != "anonymous"] for z in seqs) if x]
    same = [w for z in q for w in z if "principal" in w]         # synthetic behaviours were never recorded by anyone

    def run(p, pt, keep):                # sequences are scored one by one: two attacks must not share a window
        rng = np.random.default_rng(seed)                        # so one identity's result cannot depend on the others
        r = [counts(art, strip(placed(z, p, pt, int(rng.choice(who[(p, pt)] if keep else starts)), at, keep))) for z in q]
        n = sum(c["attacks"] for c in r)
        return round(sum(c["attacks_caught"] for c in r) / n, 3) if n else None
    out = {"as_recorded": rec(same) if same else None, "by_identity": {}, "active_not_learned": {}}
    if q:
        out["by_identity"] = {p: run(p, pt, (p, pt) in learned) for p, pt in learned + away}
        out["active_not_learned"] = {p: run(p, pt, True) for p, pt in active if (p, pt) not in learned}
    out["known_mean"] = round(float(np.mean(list(out["by_identity"].values()))), 3) if out["by_identity"] else None
    out["new_identity"] = run(NEW, "iamuser", False) if q else None
    n0 = counts(art, [dict(i, label=0) for i in normal])["fpr"]
    n1 = counts(art, [dict(i, label=0) for i in as_new_identity(normal, seed)])["fpr"]
    out["fpr"], out["fpr_new_identity"] = n0, n1
    g = [x for x in (out["as_recorded"], out["known_mean"], out["new_identity"]) if x is not None]
    out["tested"] = not q or bool(out["by_identity"])            # attacks to place but nobody learned: no result, not a pass
    out["stable"] = out["tested"] and (not g or max(g) - min(g) <= IDENTITY_DROP) and n1 <= max(NEW_FPR, n0 + NEW_FPR)
    return out


def identity_result(c):
    return "pass" if c["stable"] else "**FAIL**" if c["tested"] else "**not tested**"


def fit(items, **kw):
    arrays, manifest = train(items, **kw)
    return arrays, manifest, Artifact.from_arrays(manifest, arrays)


def save(out, arrays, manifest):
    """Write, then reload from disk through the Lambda's own loader with the pin: proves the artifact is usable."""
    pin = write_artifact(out, arrays, manifest)
    with open(f"{out}/manifest.json", "rb") as a, open(f"{out}/model.npz", "rb") as b:
        load_artifact(a.read(), b.read(), pin)
    return pin


def time_split(items, frac=0.7):
    """Contiguous blocks for short histories would mix periods; 70/30 by time is what deployment looks like."""
    cut = np.quantile(items.window_start, frac)
    return items[items.window_start < cut], items[items.window_start >= cut]


def train_one(d, items, q, tests, attacks, out):
    """Train one model. Returns a result row."""
    name, normal = d["name"], d["role"] == "normal"
    pool = items[items.label == 0] if normal else items
    if len(pool) < MIN_FIT:
        return {"trained": False, "why": f"{len(pool)} windows; at least {MIN_FIT} are needed to fit a model"}
    s2 = d.get("stage2", "forest")
    s2 = None if s2 == "none" or not q["simulation_valid"] else s2
    kw = dict(trim=d.get("trim", 0.0), source=name, stage2=s2, anonymous=d.get("anonymous", "alert"),
              feats=FEATURE_CHOICES[d.get("features", "behaviour")], recipe=d.get("recipe", "behaviour"))
    checks, ident = {}, {}
    types = pool.groupby("principal").ptype.first().to_dict()
    row = {"trained": True, "stage2": s2 or "none"}
    if normal and len(pool) >= 2 * MIN_FIT:              # honest false-alarm rate: train on the past, test on the future
        tr, te = time_split(pool)
        half = fit(tr, version="split", **kw)[2]
        row["future_false_alarms"] = {k: v for k, v in counts(half, te).items() if k in ("false_alarms", "benign", "fpr")}
        checks["own later data"] = clock_check(half, te)
        later = te.to_dict("records")
        if q["simulation_valid"]:
            checks["simulated attacks"] = usual_time_check(half, tr, te)
            ident["synthetic behaviours, own later data"] = identity_check(half, [s for _, s in behaviour_sequences(4321, 5)], later,
                                                                            types=types)
        else:
            ident["own later data"] = identity_check(half, [], later, types=types)
    real = None
    if d.get("use_attacks") and s2:
        own = sequences(items) if normal else []
        real = own + [s for n, a in attacks.items() for s in sequences(a)]
        row["leave_one_source_out"] = {}                 # each attack source scored by a model that never saw it
        for n, a in attacks.items():
            rest = own + [s for m, b in attacks.items() if m != n for s in sequences(b)]
            row["leave_one_source_out"][n] = counts(fit(pool, version="loso", real_attacks=rest, **kw)[2], a)
    kw["real_attacks"] = real
    arrays, manifest, art = fit(pool, version=d.get("version", name), **kw)
    for n, t in tests.items():
        checks[n] = clock_check(art, t)
        ident[n] = identity_check(art, sequences(t), t[t.label == 0].to_dict("records"), types=types)
    row["identity"], row["identity_stable"] = ident, all(c["stable"] for c in ident.values())
    stable = all(c["stable"] for c in checks.values())
    manifest["quality"] = dict(q, deployable=q["verdict"] == "READY" and stable and row["identity_stable"],
                               clock_stable=stable, identity_stable=row["identity_stable"],
                               trained_by="training/pipeline.py")
    row["clock"], row["clock_stable"], row["deployable"] = checks, stable, manifest["quality"]["deployable"]
    row["seeds"] = {n: [] for n in tests}                # how much of the score is luck?
    for s in range(1, d.get("seeds", 10) + 1) if tests else ():
        with forest_seed(s):
            m = fit(pool, version="seed", **dict(kw, seed=s))[2]
        for n, t in tests.items():
            c = counts(m, t)
            row["seeds"][n].append([c["attacks_caught"], c["false_alarms"], c["same_user"]["caught"], c["same_user"]["false_alarms"]])
    row["pin"] = save(os.path.join(out, name), arrays, manifest)
    row["real_attack_rows"] = (manifest.get("stage2") or {}).get("trained_on", {}).get("real_attack_rows", 0)
    row["features"], row["anonymous_rule"] = len(art.feats), "off" if manifest["anonymous_ok"] else "ON"
    row["tests"] = {n: counts(art, t) for n, t in tests.items()}
    if not row.get("leave_one_source_out"):
        row["attack_sources"] = {n: counts(art, a) for n, a in attacks.items() if n != name}
    return row


def ablate(d, items, tests, attacks, seeds):
    """Which feature set / stage 2 / real attacks actually help? Reported, never auto-selected on the test data."""
    pool, real = items[items.label == 0], sequences(items) + [s for a in attacks.values() for s in sequences(a)]
    tr, te = time_split(pool)
    rows = []
    for fs, (fk, recipe) in RECIPES.items():
        feats = FEATURE_CHOICES[fk]
        for kind, rl in ((None, False), ("forest", False), ("forest", True)):
            rs, ck, fr = [], [], []
            for seed in seeds:
                kw = dict(version="abl", stage2=kind, feats=feats, seed=seed, real_attacks=real if rl else None,
                          anonymous="alert", recipe=recipe)
                with forest_seed(seed):
                    art = fit(pool, **kw)[2]
                    fr.append(counts(fit(tr, **kw)[2], te)["fpr"])
                rs.append({n: counts(art, t) for n, t in tests.items()})
                ck.append({n: clock_check(art, t)["recall"] for n, t in tests.items()})
            for n in tests:
                r, f = [x[n]["recall"] for x in rs], [x[n]["fpr"] for x in rs]
                su = [x[n]["same_user"] for x in rs]
                rows.append({"recipe": fs, "stage2": kind or "none", "real_attacks": rl, "test": n,
                             "recall_mean": round(float(np.mean(r)), 3), "recall_min": min(r), "recall_max": max(r),
                             "same_user_caught": f"{np.mean([x['caught'] for x in su]):.1f}/{su[0]['attacks']}",
                             "same_user_false": f"{np.mean([x['false_alarms'] for x in su]):.1f}/{su[0]['benign']}",
                             "worst_clock_recall_mean": round(float(np.mean([x[n][0] for x in ck])), 3),
                             "fpr_mean": round(float(np.mean(f)), 4), "future_fpr_mean": round(float(np.mean(fr)), 4)})
            print(f"   ablation {fs} / stage2={kind} / real={rl} done", flush=True)
    return rows


def table(cols, rows):
    return "\n".join(["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)] +
                     ["| " + " | ".join(str(c) for c in r) + " |" for r in rows])


def spread(rows, k, n):
    v = [r[k] for r in rows]
    return f"{np.mean(v):.1f}/{n} ({min(v)}-{max(v)})" if v else "-"


def frac(c):
    return f"{c['attacks_caught']}/{c['attacks']}"


def markdown(res):
    md = ["# Training report", "", "Alerts are medium/high Risk Decisions at the 1% budget. Ratios are shown only when "
          "both sides exist. 'Future false alarms' = trained on the first 70% of the period, tested on the last 30%.", "",
          "## 1. Datasets", ""]
    md.append(table(["dataset", "role", "S3 events", "duplicates dropped", "windows", "days", "verdict", "why"],
                    [[n, r["quality"]["role"], r["quality"].get("s3_events"), r["quality"].get("duplicates"),
                      r["quality"]["windows"], r["quality"]["active_days"], r["quality"]["verdict"],
                      "; ".join(r["quality"]["reasons"])] if "quality" in r else
                     [n, r["role"], 0, "", 0, "", "UNUSABLE", r["error"]] for n, r in res["datasets"].items()]))
    md += ["", "## 2. Models", ""]
    T = [n for n in res["tests"]]
    rows = []
    for n, r in res["models"].items():
        if not r["trained"]:
            rows.append([n, "not trained: " + r["why"]] + [""] * (7 + 3 * len(T)))
            continue
        f = r.get("future_false_alarms")
        rows.append([n, "yes", r["features"], r["stage2"], r["anonymous_rule"], "pass" if r["clock_stable"] else "**FAIL**",
                     "pass" if r["identity_stable"] else "**FAIL**" if all(c["tested"] for c in r["identity"].values()) else "**not tested**", "yes" if r["deployable"] else "no", f"{f['false_alarms']}/{f['benign']} ({f['fpr']:.1%})" if f else "n/a"] +
                    [x for t in T for x in (spread(r["seeds"][t], 0, r["tests"][t]["attacks"]),
                                            spread(r["seeds"][t], 1, r["tests"][t]["benign"]), frac(r["tests"][t]))])
    md.append(table(["model", "trained", "features", "stage 2", "anonymous rule", "clock check", "identity check", "deployable",
                     "future false alarms"] + [x for t in T for x in (f"{t}: caught, mean of seeds (range)",
                     f"{t}: false alarms, mean (range)", f"{t}: caught by the saved model")], rows))
    for t in T:
        c = next((r["tests"][t] for r in res["models"].values() if r["trained"]), None)
        if c and not c["recall_ci95"]:
            md += ["", f"No confidence interval is given for {t}: its attacks come from only {c['attack_days']} day(s), so one "
                   "would not describe how the model does on any other day. Quote the mean and range, not the saved model alone."]
    md += ["", "## 2b. Clock check", "", "The same activity scored with only its date or time of day moved. A model that detects "
           f"behaviour gives the same answer; a spread above {TOLERANCE:.0%} fails and blocks 'deployable'.", ""]
    show = lambda x: "-" if x is None else f"{x[0]:.1%} to {x[1]:.1%}"
    md.append(table(["model", "data", "attacks caught", "false alarms", "result"],
                    [[n, k, show(c["recall"]) if "recall" in c else f"{c['as_simulated']:.1%} as simulated, "
                      f"{c['at_usual_times']:.1%} at usual times; stage 1 alone {c['stage1_as_simulated']:.1%} and "
                      f"{c['stage1_at_usual_times']:.1%}", show(c.get("fpr")), "pass" if c["stable"] else "**FAIL**"]
                     for n, r in res["models"].items() if r["trained"] for k, c in r["clock"].items()]))
    pc = lambda x: "-" if x is None else f"{x:.1%}"
    md += ["", "## 2c. Identity check", "", "The same attacks carried out by each user the model has learned (its own baseline is in the model), and "
           "by a new user; and normal activity as if done by new users. Fails if recall differs by more than "
           f"{IDENTITY_DROP:.0%} between as recorded, learned users (mean) and a new user, or if normal activity by a new user is flagged more "
           f"than {NEW_FPR:.0%} (or {NEW_FPR:.0%} above the usual rate). Users who are active in the scored data but not learned are shown for "
           "information only. A check that could not test any learned user is not a pass.", ""]
    avg = lambda d: "-" if not d else f"{np.mean(list(d.values())):.1%} ({len(d)} users: {min(d.values()):.0%}-{max(d.values()):.0%})"
    md.append(table(["model", "data", "caught as recorded", "caught, by learned users", "caught, by a new user",
                     "caught, by active users it has not learned", "false alarms", "false alarms, new users", "result"],
                    [[n, k, pc(c["as_recorded"]), avg(c["by_identity"]), pc(c["new_identity"]), avg(c["active_not_learned"]), pc(c["fpr"]),
                      pc(c["fpr_new_identity"]), identity_result(c)] for n, r in res["models"].items() if r["trained"]
                     for k, c in r["identity"].items()]))
    md += ["", "## 2d. Same user", "", "Only users who have both attack and normal windows, so recognising the user cannot help. "
           "Mean over seeds.", ""]
    md.append(table(["model", "data", "attack windows caught", "normal windows flagged"],
                    [[n, t, spread(r["seeds"][t], 2, r["tests"][t]["same_user"]["attacks"]),
                      spread(r["seeds"][t], 3, r["tests"][t]["same_user"]["benign"])]
                     for n, r in res["models"].items() if r["trained"] for t in T]))
    md += ["", "## 3. Real attack sources (windows caught)", "",
           "Models that use these sources are scored leave-one-source-out, so nothing is tested on its own training data.", ""]
    src = list(res["attack_sources"])
    md.append(table(["model"] + src, [[n] + [frac(g[s]) if s in (g := r.get("leave_one_source_out") or
              r.get("attack_sources") or {}) else "-" for s in src] for n, r in res["models"].items() if r["trained"]]))
    if res.get("ablation"):
        md += ["", "## 4. What helps", "", "Mean over seeds. Do not pick the best row and quote it: the test set is "
               "small and choosing on it would be overfitting.", ""]
        k = list(res["ablation"][0])
        md.append(table(k, [[r[c] for c in k] for r in res["ablation"]]))
    md += ["", "## 5. Pins (EXPECTED_MANIFEST_SHA256)", ""]
    md.append(table(["model", "sha256"], [[n, r["pin"]] for n, r in res["models"].items() if r["trained"]]))
    return "\n".join(md) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter, description=__doc__)
    ap.add_argument("--config", default=os.path.join(ROOT, "configs", "pipeline.json"))
    ap.add_argument("--only", nargs="+")
    ap.add_argument("--data", nargs="+", help="train on these files/folders instead of the config")
    ap.add_argument("--name", default="custom")
    ap.add_argument("--role", default="normal", choices=["normal", "attack"])
    ap.add_argument("--label-field")
    ap.add_argument("--attack-field")
    ap.add_argument("--trim", type=float, default=0.0)
    ap.add_argument("--anonymous", default="alert", choices=["alert", "auto", "allow"])
    ap.add_argument("--features", choices=sorted(FEATURE_CHOICES), help="'volume' and 'all' are for comparison only")
    ap.add_argument("--check", action="store_true", help="audit only")
    ap.add_argument("--no-ablation", action="store_true")
    ap.add_argument("--out", default=os.path.join(ROOT, "artifacts", "trained"))
    ap.add_argument("--report", default=os.path.join(ROOT, "reports_trained"))
    a = ap.parse_args(argv)
    if a.data:
        cfg = [dict(name=a.name, role=a.role, paths=[os.path.abspath(p) for p in a.data], label_field=a.label_field,
                    attack_field=a.attack_field, trim=a.trim, anonymous=a.anonymous)]
    else:
        with open(a.config, encoding="utf-8") as f:
            cfg = json.load(f)["datasets"]
    for d in cfg:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", d["name"]) or d["name"].startswith("."):
            ap.error(f"bad dataset name {d['name']!r}")      # the name becomes a folder
    for d in cfg:
        if a.features:
            d["features"] = a.features
    if a.only:
        unknown = set(a.only) - {d["name"] for d in cfg}
        if unknown:
            ap.error(f"not in the config: {sorted(unknown)}")
        cfg = [d for d in cfg if d["name"] in a.only or d["role"] == "test"]
    res, data = {"datasets": {}, "models": {}}, {}
    for d in cfg:
        try:
            items, st = load(d)
        except (ValueError, OSError) as e:
            res["datasets"][d["name"]] = {"role": d["role"], "error": str(e)}
            print(f"{d['name']:22s} UNUSABLE: {e}", flush=True)
            continue
        q = audit(items, st, d["role"] if d["role"] == "attack" else "normal")
        q["role"] = d["role"]
        if d["role"] == "test":
            q["verdict"], q["reasons"] = "TEST_ONLY", ["held out: never trained on"]
        if d.get("contaminated"):
            q["reasons"].append(d["contaminated"])
            q["verdict"] = "EXPERIMENTAL" if q["verdict"] == "READY" else q["verdict"]
        data[d["name"]] = (d, items, q)
        res["datasets"][d["name"]] = {"quality": q, "note": d.get("note", "")}
        print(f"{d['name']:22s} {q['verdict']:12s} {q['windows']} windows  {'; '.join(q['reasons'])}", flush=True)
    tests = {n: i for n, (d, i, _) in data.items() if d["role"] == "test"}
    attacks = {n: i for n, (d, i, _) in data.items() if d["role"] == "attack"}
    res["tests"], res["attack_sources"] = list(tests), list(attacks)
    if not a.check:
        for n, (d, items, q) in data.items():
            if d["role"] == "test":
                continue
            t0 = time.time()
            res["models"][n] = train_one(d, items, q, tests, attacks, a.out)
            if d.get("combined") and attacks:
                dd = dict(d, name=n + "_combined", use_attacks=True)
                res["models"][dd["name"]] = train_one(dd, items, q, tests, attacks, a.out)
            if res["models"][n].get("trained") and not res["models"][n]["identity_stable"]:
                print(f"!! {n}: IDENTITY CHECK " + ("FAILED - it recognises who is acting, not what they do" if
                      all(c["tested"] for c in res["models"][n]["identity"].values()) else
                      "NOT TESTED - no user has enough history to be learned"), flush=True)
            if res["models"][n].get("trained") and not res["models"][n]["clock_stable"]:
                print(f"!! {n}: CLOCK CHECK FAILED - its score changes when only the date or time changes", flush=True)
            print(f"-- {n}: {'trained' if res['models'][n]['trained'] else 'NOT trained'} ({time.time()-t0:.0f}s)", flush=True)
        for n, (d, items, q) in data.items():
            if d.get("ablate") and tests and not a.no_ablation:
                res["ablation"] = ablate(d, items, tests, attacks, (1, 2, 3, 4, 5))
        os.makedirs(a.report, exist_ok=True)
        with open(os.path.join(a.report, "results.json"), "w", encoding="utf-8") as f:
            json.dump(res, f, indent=1)
        with open(os.path.join(a.report, "report.md"), "w", encoding="utf-8") as f:
            f.write(markdown(res))
        print(f"report: {os.path.join(a.report, 'report.md')}")
    return res


if __name__ == "__main__":
    r = main()
    sys.exit(0 if any("quality" in d for d in r["datasets"].values()) else 2)
