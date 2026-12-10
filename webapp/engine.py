"""The local console's engine: the same code the AWS Lambdas run, on this computer only.

Analyse: learn an account's habits from its earlier windows (training/universal.py personalise), then score the later ones exactly as the
ML Scoring Lambda would (training/evalkit.py, same features, thresholds, rules and risk decision).
Live: replay the later windows minute by minute through the Lambda's own score_window (lambda_fn/ml_scoring_handler.py) with an
in-memory table in place of DynamoDB and a list in place of SNS."""
import collections, json, os, sys, threading, time
import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sentinel_core import contract as C
from sentinel_core.model_io import Artifact, load_artifact
from sentinel_core.risk import is_log_delivery, ml_reasons, rule_hits
from training import universal as U

MODELS = {
    "universal_v2": dict(name="Version 2", note="Recommended. Behaviour model trained on 675 virtual accounts, fitted to your account.", recommended=True, arm="v2"),
    "universal_v3": dict(name="Version 3", note="Also remembers which folders each user works in, and counts presigned-link downloads.", recommended=False, arm="v3"),
    "universal_v3_account": dict(name="Version 3, account memory", note="Version 3 that also remembers what the whole account uses.", recommended=False,
                                 arm="v3_account"),
}
DEMOS = {
    "lab": dict(name="Test company (laboratory F7)", note="16 everyday users and 17 recorded attacks with real tools. 8 days learned, 2 days scored.",
                kind="laboratory"),
    "ariel": dict(name="ArielCyber (real AWS account)", note="A real account with real, labelled attacks. One period learned, the test period scored.",
                  kind="real"),
    "bots": dict(name="BOTSv3 (simulated company day)", note="Splunk's company day: a bucket is opened to the public in the afternoon.", kind="staged"),
}
_lock = threading.Lock()
_models, _demos, _records = {}, {}, {}


# ---- models -------------------------------------------------------------------------------------------------------------------------
def model(key):
    if key not in MODELS:
        raise ValueError(f"unknown model {key!r}")
    with _lock:
        if key not in _models:
            d = os.path.join(ROOT, "artifacts", key)
            with open(f"{d}/manifest.json", "rb") as f, open(f"{d}/model.npz", "rb") as g:
                art = load_artifact(f.read(), g.read())
            with np.load(f"{d}/model.npz", allow_pickle=False) as z:
                _models[key] = (art.m, {k: z[k] for k in z.files})
        return _models[key]


def f7_results():
    p = os.path.join(ROOT, "reports_universal", "F7_v3.json")
    if not os.path.exists(p):
        return {}
    with open(p, encoding="utf8") as f:
        T = json.load(f)["total"]
    out = {}
    for arm, t in T.items():
        fa = sum(a for a, _ in t["by_user"].values()), sum(b for _, b in t["by_user"].values())
        out[arm] = dict(caught=t["attack_runs"]["mean"], caught_min=t["attack_runs"]["min"], caught_max=t["attack_runs"]["max"],
                        intruder=t["attack_runs_new_identity"]["mean"], false_alarms=fa[0], normal_windows=fa[1],
                        mean_of_users=t["false_alarms_mean_of_users"]["mean"], newcomer=t["reported_separately"].get("newhire"))
    return out


def models_info():
    f7 = f7_results()
    out = []
    for key, d in MODELS.items():
        path = os.path.join(ROOT, "artifacts", key, "manifest.json")
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf8") as f:
            m = json.load(f)
        t = m.get("stage2", {}).get("trained_on", {})
        out.append(dict(key=key, name=d["name"], note=d["note"], recommended=d["recommended"], contract=m.get("contract_version"),
                        features=len(m.get("features") or []), budget=(m.get("budgets") or {}).get("s2"),
                        trained_on=dict(accounts=t.get("accounts"), normal=t.get("normal_rows"), attack=t.get("attack_rows"), note=t.get("note")),
                        f7=f7.get(d["arm"])))
    return out, {k: f7[k] for k in ("old_recipe", "rules_only") if k in f7}


# ---- data ---------------------------------------------------------------------------------------------------------------------------
def _sorted(items):
    return sorted(items, key=lambda i: (int(i["window_start"]), i["principal"]))


def _demo_lab(seed=3):
    from training import final_eval as E, lab_eval as L, realdata as R
    path = os.path.join(ROOT, "raw", "redteam_lab_f7")
    runs, per_day, office = L.load_lab(path)
    with open(os.path.join(path, "schedule.json"), encoding="utf8") as f:
        start = json.load(f).get("start")
    rng = np.random.default_rng([seed, 77])
    a, b = {}, {}
    for n in per_day:
        ids = rng.permutation(len(runs[("normal", n)]))
        cut = max(1, int(round(len(ids) * 0.65)))
        a[n], b[n] = ids[:cut], ids[cut:]
    past = R.tidy(L.calendar(runs, a, per_day, office, rng, 0, 8, True, start))
    fut = R.tidy(L.calendar(runs, b, per_day, office, rng, 8, 2, True, start))
    ix, learned = U.Index(past + fut), sorted({i["principal"] for i in past} - {L.ARN("migration")})
    home, rng2 = L.homes(runs, a), np.random.default_rng([seed, 5])
    kinds = sorted(k for kind, k in runs if kind == "attack")
    slot = (2 * E.DAY - 3 * 3600) // len(kinds)
    where = {(i["principal"], int(i["window_start"])): i for i in fut}
    raw = []
    for n, k in enumerate(kinds):
        intruder = n % 3 == 2
        who = L.ARN("intruder") if intruder else learned[(n * 5) % len(learned)]
        mode = ("other", "fresh")[n % 2] if intruder else ("own", "other")[n % 2]
        run = L.aimed(runs[("attack", k)][n % len(runs[("attack", k)])], who.split("/")[-1], mode, home, rng2)
        rec = E.shift(run, int(L.BASE + 8 * E.DAY + 3600 + n * slot), who)
        seq = R.tidy(E.frame(rec))
        if not seq:
            continue
        raw += rec
        atk, _ = U.place(seq, who, "iamuser", seq[0]["window_start"], ix, who in learned)
        for w in atk:
            where[(w["principal"], int(w["window_start"]))] = dict(w, attack_name=k, aim=mode)
    _records["lab"] = raw
    return past, _sorted(where.values())


def _demo_ariel():
    from training import realdata as R
    x = R.load_ariel()[2]
    return [i for i in x["A"] if i["label"] == 0], x["T"]


def _demo_bots():
    from training import realdata as R
    acc = R.load_botsv3()[0][0]
    fut = [dict(i, label=-1) if i.get("ptype") == "anonymous" else i for i in acc["fut"]]     # the public reads after the bucket was opened
    return acc["past"], fut


def demo(key):
    if key not in DEMOS:
        raise ValueError(f"unknown demo {key!r}")
    with _lock:
        if key not in _demos:
            _demos[key] = {"lab": _demo_lab, "ariel": _demo_ariel, "bots": _demo_bots}[key]()
        return _demos[key]


def records(key):
    """The CloudTrail records behind a demo's attacks, where it keeps them (the laboratory does; the others have counters only)."""
    demo(key)
    return _records.get(key, [])


def demos_info():
    out = []
    for key, d in DEMOS.items():
        ok = {"lab": os.path.isdir(os.path.join(ROOT, "raw", "redteam_lab_f7")), "ariel": os.path.exists(os.path.join(ROOT, "raw", "merged_cloudtrail.json")),
              "bots": os.path.exists(os.path.join(ROOT, "raw", "botsv3", "cloudtrail_s3.json.gz"))}[key]
        if ok:
            out.append(dict(key=key, **d))
    return out


def uploaded(folder, learn_fraction=0.7):
    """CloudTrail or S3 access logs in any supported shape -> (earlier windows, later windows, data audit)."""
    from training import realdata as R
    from training.logs import load_events
    from training.quality import audit
    from training.windows import build_items
    st = {}
    df = build_items(load_events([folder], stats=st))
    q = audit(df, st)
    items = R.tidy(df)
    ws = np.array([int(i["window_start"]) for i in items])
    cut = int(np.sort(ws)[min(len(ws) - 1, int(len(ws) * float(learn_fraction)))])        # the first part of the activity, as training/personal.py does
    past, fut = [i for i in items if i["window_start"] < cut], [i for i in items if i["window_start"] >= cut]
    if not fut:
        raise ValueError("nothing left to score after the learning period")
    return past, fut, dict(console_check(q, past), s3_events=st.get("s3_events"), duplicates=st.get("duplicates"),
                           active_days=q.get("active_days"), principals=q.get("principals"))


QUICK_MINUTES = 60          # the console's data check: about an hour of activity to learn from


def console_check(q, past):
    """The console's own data check. training/quality.py (frozen, used by training/personal.py before a model is deployed) wants
    2,000 normal minutes over 14 days and all 7 weekdays; the console wants about an hour, and only notes how few days it saw.
    q: training/quality.py audit of the upload (for what the logs never contain); past: the learning period's windows."""
    learn = [i for i in past if int(i.get("label", 0) or 0) == 0]
    days = {int(i["window_start"]) // 86400 for i in learn}
    weekdays = {(d + 3) % 7 for d in days}
    why = []
    if len(learn) < QUICK_MINUTES:
        why.append(f"learned from only {len(learn)} minute{'s' * (len(learn) != 1)} of activity (want {QUICK_MINUTES}+, about an hour)")
    if q.get("blind_to"):
        why.append("normal data never contains " + ", ".join(q["blind_to"]) + " (S3 data events off?)")
    notes = []
    if learn and (len(days) < 14 or len(weekdays) < 7):
        notes.append(f"the learning period covers {len(days)} day{'s' * (len(days) != 1)} and {len(weekdays)} of 7 weekdays, "
                     "so weekly habits (weekends, Monday mornings) are not learned yet")
    return dict(verdict="READY" if not why else "EXPERIMENTAL" if learn else "TOO_SMALL", reasons=why, notes=notes,
                minimum_minutes=QUICK_MINUTES)


# ---- analysis -----------------------------------------------------------------------------------------------------------------------
MIN_LEARN = 1               # Analyse logs learns from as little as one minute of activity
FROZEN_MIN = 30             # training/universal.py personalise refuses fewer windows; it is frozen, so below that the console fits itself


def _personalise_small(m0, items):
    """training/universal.py personalise, step for step, without its 30-window floor (none of its steps needs it). With this little
    history it keeps the universal alert thresholds, exactly as personalise does below 300 out-of-sample windows.
    tests/test_webapp.py checks that both give the same manifest where both run."""
    items = sorted((i for i in items if i.get("label", 0) != 1), key=lambda i: i["window_start"])
    m = dict(m0, model_version="local", personalised=True)
    m["baselines"] = U.learn(items, m0["population"])
    m["rule_limits"] = {c: float(max(f, max(float(i.get(c, 0) or 0) for i in items))) for c, f in C.RULE_FLOORS.items()}
    m["anonymous_ok"] = False                                          # personalise's default: anonymous access always alerts
    seen = {}
    for i in items:
        for f in i.get("flags") or ():
            seen.setdefault(f, {}).setdefault(i["principal"], set()).add(int(i["window_start"]) // 86400)
    m["flags_normal"] = {f: sorted(p for p, d in v.items() if len(d) >= 3) for f, v in seen.items() if f in U.FLAGS}
    m["raw_med"] = {r: float(np.median([U.raw_value(i, r) for i in items])) for r in set(C.RAW_LABEL.values())}
    held = len(items) - int(len(items) * 0.7)
    m["training"] = dict(m0["training"], source="unspecified", windows=len(items), principals=len({i["principal"] for i in items}),
                         first_window=int(items[0]["window_start"]), last_window=int(items[-1]["window_start"]),
                         calibration=f"{held} out-of-sample windows: too few to calibrate, universal thresholds kept")
    m["quality"] = {"verdict": "UNCHECKED", "deployable": False}
    return m


def fit(model_key, past):
    m0, arrays = model(model_key)
    learn = [i for i in past if int(i.get("label", 0) or 0) == 0]
    if len(learn) < MIN_LEARN:
        raise ValueError("nothing to learn from: the learning period has no activity in it (at least 1 minute is needed). "
                         "Choose a longer learning period, or upload logs that cover more than one minute.")
    m = U.personalise(m0, arrays, learn, "local") if len(learn) >= FROZEN_MIN else _personalise_small(m0, learn)
    return Artifact.from_arrays(m, arrays)


def _counters(i):
    return {c: int(float(i.get(c, 0) or 0)) for c in C.COUNTERS if float(i.get(c, 0) or 0)}


def episodes(rows):
    """Labelled attack windows -> runs (principal, attack name; a gap of more than 15 minutes starts a new run)."""
    by = collections.defaultdict(list)
    for r in rows:
        by[(r["principal"], r.get("attack_name") or "attack")].append(r)
    out = []
    for (p, name), v in by.items():
        v.sort(key=lambda r: r["t"])
        run = [v[0]]
        for a, b in zip(v, v[1:]):
            if b["t"] - a["t"] > 900:
                out.append((p, name, run))
                run = []
            run.append(b)
        out.append((p, name, run))
    res = []
    for p, name, run in out:
        t0 = run[0]["t"]
        hit = [r["t"] for r in run if r["flagged"]]
        res.append(dict(principal=p, attack=name, start=t0, windows=len(run), flagged=len(hit), aim=run[0].get("aim"),
                        within_5_min=bool(hit) and (min(hit) + 60 - t0) / 60 <= 5, delay_min=round((min(hit) + 60 - t0) / 60, 1) if hit else None))
    return sorted(res, key=lambda e: e["start"])


def analyse(model_key, past, fut, progress=lambda f, msg: None, source=None):
    from training.evalkit import score_items
    progress(0.15, "Learning the habits of every user in the learning period")
    art = fit(model_key, past)
    t0 = min(int(i["window_start"]) for i in fut)
    hist = [i for i in past if int(i["window_start"]) < t0][-6000:]
    progress(0.45, f"Scoring {len(fut):,} windows the way the Lambda does")
    s, X = score_items(art, hist + fut)
    order = _sorted(hist + fut)
    progress(0.8, "Explaining the alerts")
    learned = set((art.m.get("baselines") or {}).get("n") or {})
    rows = []
    for k, (it, r) in enumerate(zip(order, s.itertuples())):
        if int(it["window_start"]) < t0 or is_log_delivery(it):
            continue
        flagged = bool(r.flagged)
        reasons = []
        if flagged:
            reasons = rule_hits(it, art) + (ml_reasons(X[k], it, art) if r.ml_alert else []) + ([f"attack likelihood {r.s2_prob:.2f}"] if r.s2_alert else [])
        rows.append(dict(t=int(it["window_start"]), principal=it["principal"], ptype=it.get("ptype"), risk=r.risk, flagged=flagged, label=int(it.get("label", 0) or 0),
                         attack_name=it.get("attack_name") or None, aim=it.get("aim"), s2=round(float(r.s2_prob), 4), reasons=reasons, counters=_counters(it)))
    return summarise(model_key, art, past, rows, source, learned)


def summarise(model_key, art, past, rows, source, learned):
    normal = [r for r in rows if r["label"] == 0]
    atk = [r for r in rows if r["label"] == 1]
    hours = collections.defaultdict(lambda: [0, 0, 0])
    for r in rows:
        h = hours[r["t"] - r["t"] % 3600]
        h[0] += 1
        h[1] += r["flagged"]
        h[2] += r["label"] == 1
    users = collections.defaultdict(lambda: dict(windows=0, flagged=0, attack=0, attack_flagged=0))
    for r in rows:
        u = users[r["principal"]]
        u["windows"] += 1
        u["flagged"] += r["flagged"] and r["label"] != 1
        u["attack"] += r["label"] == 1
        u["attack_flagged"] += r["flagged"] and r["label"] == 1
    eps = episodes(atk)
    learn = [i for i in past if int(i.get("label", 0) or 0) == 0]
    alerts = sorted((r for r in rows if r["flagged"]), key=lambda r: r["t"])
    return dict(
        model=dict(key=model_key, name=MODELS[model_key]["name"], budget=art.budget("s2")),
        data=dict(source=source, learned_windows=len(learn), learned_users=len({i["principal"] for i in learn}),
                  learned_from=int(min(i["window_start"] for i in learn)), learned_to=int(max(i["window_start"] for i in learn)),
                  scored_from=rows[0]["t"] if rows else None, scored_to=rows[-1]["t"] if rows else None),
        summary=dict(scored=len(rows), users=len(users), flagged=len(alerts), high=sum(r["risk"] == "high" for r in alerts),
                     medium=sum(r["risk"] == "medium" for r in alerts), normal=len(normal), false_alarms=sum(r["flagged"] for r in normal),
                     attack_windows=len(atk), attack_windows_flagged=sum(r["flagged"] for r in atk), attack_runs=len(eps),
                     attack_runs_caught=sum(e["within_5_min"] for e in eps), labelled=bool(atk)),
        timeline=[dict(t=t, windows=v[0], flagged=v[1], attack=v[2]) for t, v in sorted(hours.items())],
        users=sorted((dict(principal=p, learned=p in learned, **v) for p, v in users.items()), key=lambda u: (-u["flagged"] - u["attack_flagged"], -u["windows"])),
        attacks=eps, alerts=alerts[:1500], alerts_total=len(alerts))


# ---- live replay through the Lambda's own code ----------------------------------------------------------------------------------------
RESPONSE_MODES = {"suggest": "Suggest actions", "approve": "Ask me first", "auto": "Act automatically"}
SETTLE_DEFAULT = 120                        # SettleSeconds in infra/template.yaml: the console shows the default deployment


class Live:
    """The later windows arrive minute by minute; each minute is scored by lambda_fn.ml_scoring_handler.score_window against an
    in-memory table (instead of DynamoDB); what it would publish to SNS is kept in a list.

    Response (sentinel_response): every alert opens or updates an incident for its identity, with the containment actions the Response
    Lambda would take in the chosen mode, carried out against a simulated account. Once an identity is blocked, its later activity is
    refused: those minutes never reach the scorer. A block takes effect `reaction` seconds after the alert's minute began (the scorer
    waits SettleSeconds, 120 by default, for late CloudTrail events, then runs once a minute), or one minute after a person approves it."""

    def __init__(self, model_key, demo_key, speed=60, mode="suggest"):
        from lambda_fn import ml_scoring_handler as H
        from lambda_fn.store import LocalStore
        from sentinel_core.events import parse_ts
        from sentinel_core.identity import classify
        if mode not in RESPONSE_MODES:
            raise ValueError(f"unknown response mode {mode!r}")
        past, fut = demo(demo_key)
        self.H, self.model_key, self.demo_key, self.mode = H, model_key, demo_key, mode
        self.art = fit(model_key, past)
        t0 = min(int(i["window_start"]) for i in fut)
        self.store = LocalStore([i for i in past if int(i["window_start"]) < t0][-6000:])
        self.by_min = collections.defaultdict(list)
        for i in fut:
            self.by_min[int(i["window_start"])].append(i)
        self.records = collections.defaultdict(list)          # principal -> [(time, CloudTrail record)]
        for r in records(demo_key):
            self.records[classify(r.get("userIdentity") or {})[1]].append((parse_ts(r["eventTime"]), r))
        for v in self.records.values():
            v.sort(key=lambda x: x[0])
        self.first, self.last = t0, max(self.by_min)
        self.now, self.speed, self.state = t0, float(speed), "running"
        self.lock = threading.Lock()
        self.alerts, self.minutes = [], []          # published alerts; per 10 minutes: [start, windows, flagged]
        self.incidents = {}                         # principal -> incident
        self.totals = dict(windows=0, flagged=0, published=0, attack_windows=0, attack_flagged=0, refused=0, refused_attack=0)
        self.reaction = C.WINDOW_SECONDS + SETTLE_DEFAULT + C.WINDOW_SECONDS   # not SETTLE_SECONDS: tests and shells may set it
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def _blocked(self, principal, ws):
        inc = self.incidents.get(principal)
        return inc is not None and inc["blocked_at"] is not None and ws >= inc["blocked_at"]

    def run(self):
        cfg = self.H.cfg()
        label = {}
        while self.now <= self.last and self.state != "stopped":
            if self.state == "paused":
                time.sleep(0.1)
                continue
            ws = self.now
            with self.lock:
                for i in self.by_min.get(ws, ()):
                    lab = int(i.get("label", 0) or 0)
                    if self._blocked(i["principal"], ws):              # refused by the deny policy: AWS never carries these out
                        inc = self.incidents[i["principal"]]
                        inc["refused_windows"] += 1
                        inc["refused_requests"] += int(float(i.get("total", 0) or 0))
                        inc["refused_attack"] += lab == 1
                        self.totals["refused"] += 1
                        self.totals["refused_attack"] += lab == 1
                        continue
                    self.store.items[(i["principal"], ws)] = dict(i)
                    label[(i["principal"], ws)] = (lab, i.get("attack_name"))
            out = []
            res = self.H.score_window(self.store, self.art, ws, cfg, out.append)
            with self.lock:
                if not self.minutes or ws - self.minutes[-1][0] >= 600:
                    self.minutes.append([ws - ws % 600, 0, 0])
                for r in res:
                    lab, name = label.get((r["principal"], ws), (0, None))
                    flagged = r["risk"] in ("medium", "high")
                    self.totals["windows"] += 1
                    self.totals["flagged"] += flagged
                    self.totals["attack_windows"] += lab == 1
                    self.totals["attack_flagged"] += flagged and lab == 1
                    self.minutes[-1][1] += 1
                    self.minutes[-1][2] += flagged
                for r in out:
                    lab, name = label.get((r["principal"], ws), (0, None))
                    a = dict(t=ws, principal=r["principal"], risk=r["risk"], reasons=r["reasons"], s2=r.get("s2_prob"), label=lab,
                             attack_name=name, counters={k: v for k, v in r["counters"].items() if v})
                    a["incident"] = self._respond(dict(a, flags=self.store.items[(r["principal"], ws)].get("flags") or []), ws)
                    self.alerts.append(a)
                    self.totals["published"] += 1
                self.now = ws + 60
            time.sleep(1.0 / max(self.speed, 1.0))
        with self.lock:
            if self.state != "stopped":
                self.state = "finished"

    # ---- response ----
    def _respond(self, alert, ws):
        """Open or update the identity's incident; carry out what the mode allows (in the simulated account). Under self.lock."""
        from sentinel_response import playbook as P
        p = alert["principal"]
        inc = self.incidents.get(p)
        if inc is None:
            inc = self.incidents[p] = dict(n=len(self.incidents) + 1, principal=p, opened=ws, last=ws, risk=alert["risk"], alerts=0, attack=None,
                                           label=0, actions=[], blocked_at=None, blocked_by=None, refused_windows=0, refused_requests=0,
                                           refused_attack=0)
        inc["last"], inc["alerts"] = ws, inc["alerts"] + 1
        if ("none", "low", "medium", "high").index(alert["risk"]) > ("none", "low", "medium", "high").index(inc["risk"]):
            inc["risk"] = alert["risk"]
        if alert.get("label") == 1:
            inc["label"], inc["attack"] = 1, alert.get("attack_name") or inc["attack"]
        recs = [r for t, r in self.records.get(p, ()) if ws - 900 <= t < ws + 60]
        have = {(a["id"], a["target"]): a for a in inc["actions"]}
        for a in P.guard(P.contain(alert, recs, now=ws), alert, self.mode):
            old = have.get((a["id"], a["target"]))
            if old is not None and not (old["status"] == "waiting" and a["status"] == "run"):
                continue
            if a["status"] == "run":
                self._carry_out(inc, a, ws + self.reaction, "automatic")
            if old is None:
                inc["actions"].append(a)
            else:
                old.update(a)
        return inc["n"]

    def _carry_out(self, inc, a, at, by):
        a["status"], a["note"], a["done_at"] = "done", "carried out in the simulated account" + (" when you approved it" if by == "you" else ""), at
        if a["id"] in ("block_user", "revoke_sessions") and (inc["blocked_at"] is None or at < inc["blocked_at"]):
            inc["blocked_at"], inc["blocked_by"] = at, by

    def _incident(self, n):
        inc = next((v for v in self.incidents.values() if v["n"] == int(n)), None)
        if inc is None:
            raise KeyError("no such incident")
        return inc

    def approve(self, n):
        """A person approves the incident's waiting actions: they take effect at the next simulated minute."""
        with self.lock:
            inc = self._incident(n)
            at = self.now + C.WINDOW_SECONDS
            done = 0
            for a in inc["actions"]:
                if a["status"] == "waiting" and a["calls"]:
                    self._carry_out(inc, a, at, "you")
                    done += 1
            return done

    def restore(self, n):
        """The undo plan for an incident, carried out on a simulated copy of the account, and what the block saved."""
        from sentinel_response import restore as R, sim
        with self.lock:
            inc = dict(self._incident(n))
            recs = [r for t, r in self.records.get(inc["principal"], ()) if t < self.now]
        if not recs:
            return dict(available=False, reason="This replay keeps only per-minute counters for this identity, not its CloudTrail records. "
                                                "The undo plan needs the records: run scripts/respond.py plan on your trail logs.")
        got = sim.simulate(recs, inc["principal"], block_at=inc["blocked_at"])
        if not got.get("plan"):
            return dict(available=False, reason=got.get("reason") or "nothing to plan")
        free = sim.simulate(recs, inc["principal"]) if inc["blocked_at"] else got
        plan, steps = got["plan"], got["steps"]
        counts = collections.Counter(x["status"] for x in steps)
        paused = [a.get("done_at") for a in inc["actions"] if a["id"] == "pause_lifecycle" and a["status"] == "done"]
        return dict(available=True, principal=inc["principal"], as_of=self.now, blocked_at=inc["blocked_at"], plan=plan,
                    lifecycle_paused_at=min(paused) if paused else None,
                    summary=plan["summary"], deadline=plan["deadline"], config=plan["config"], exposed=plan["exposed"][:6],
                    steps=([f"Done: the attacker was blocked at {time.strftime('%H:%M UTC', time.gmtime(inc['blocked_at']))}, so nothing put back is "
                             "damaged again."] + R.steps_text(plan, steps)[1:] if inc["blocked_at"] else R.steps_text(plan, steps)), counts=dict(counts), files_before=got["files_before"], damaged=got["damaged"],
                    intact_after=got["intact_after"], refused=got["refused"], requests=got["requests"], ok=got["ok"],
                    without=dict(damaged=free["damaged"], lost=sum(1 for x in free["steps"] if x["status"] in ("lost", "not versioned")),
                                 exposed=free["plan"]["summary"]["exposed_files"]) if inc["blocked_at"] else None,
                    files=[dict(bucket=x["bucket"], key=x["key"], did=x["did"], status=x["status"], note=x["note"]) for x in steps[:40]],
                    files_total=len(steps))

    def control(self, action, speed=None):
        with self.lock:
            if action in ("pause", "resume", "stop"):
                self.state = {"pause": "paused", "resume": "running", "stop": "stopped"}[action] if self.state not in ("finished", "stopped") else self.state
            if speed:
                self.speed = float(min(max(speed, 1), 2000))

    def view(self, since=0):
        with self.lock:
            incs = sorted(self.incidents.values(), key=lambda v: v["n"])
            return dict(state=self.state, now=self.now, first=self.first, last=self.last, speed=self.speed, progress=(self.now - self.first) / max(self.last - self.first, 60),
                        totals=dict(self.totals), minutes=[list(m) for m in self.minutes], alerts=self.alerts[since:], alerts_total=len(self.alerts),
                        model=MODELS[self.model_key]["name"], demo=DEMOS[self.demo_key]["name"], mode=self.mode, mode_name=RESPONSE_MODES[self.mode],
                        reaction=self.reaction, has_records=bool(self.records),
                        incidents=[dict(v, actions=[dict(a) for a in v["actions"]]) for v in incs])


def jsonable(o):
    if isinstance(o, dict):
        return {str(k): jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [jsonable(v) for v in o]
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return None if not np.isfinite(o) else float(o)
    if isinstance(o, float) and not np.isfinite(o):
        return None
    if isinstance(o, (np.bool_,)):
        return bool(o)
    if isinstance(o, pd.Timestamp):
        return int(o.timestamp())
    return o
