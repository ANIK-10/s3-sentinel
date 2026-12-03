"""OFFLINE. Fit the universal model to ONE account and decide whether it may be deployed there.

  python training/personal.py --logs raw_aws/ --name my_account          # -> artifacts/my_account_universal, reports_my_account/universal.md

1. audit the logs   2. learn habits from the first 70% of the period, count false alarms on the last 30%   3. clock check and identity
check on that later data   4. learn from everything and write the model.  `quality.deployable` is true only if every check passes.
It measures false alarms on real traffic. It cannot measure how many real attacks would be caught: there are none in the logs."""
import argparse, json, os, re, sys
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel_core.model_io import Artifact, load_artifact, write_artifact
from sentinel_core.risk import is_log_delivery
from training import pipeline as P, universal as U
from training.behaviours import behaviour_sequences
from training.evalkit import score_items
from training.logs import load_events
from training.quality import audit
from training.windows import build_items

MAX_FALSE = 0.01                  # share of normal windows that may be flagged, pooled and as the mean of users
MIN_WINDOWS = 10                  # a user with fewer later windows is listed but has no rate of its own
MIN_LEARN = 30


def load_base(path):
    with open(f"{path}/manifest.json", "rb") as f, open(f"{path}/model.npz", "rb") as g:
        art = load_artifact(f.read(), g.read())
    with np.load(f"{path}/model.npz", allow_pickle=False) as z:
        return art, {k: z[k] for k in z.files}


def later_false_alarms(art, past, later):
    """False alarms on later windows, split into users the model has learned and users it has never seen."""
    s, _ = score_items(art, past + later)
    s = s[s.window_start >= min(i["window_start"] for i in later)].copy()
    skip = {(i["principal"], i["window_start"]) for i in later if is_log_delivery(i)}
    s = s[[(p, w) not in skip for p, w in zip(s.principal, s.window_start)]]       # AWS log delivery is never scored
    learned = set(art.baselines.n)
    by = {p: [int(g.flagged.sum()), len(g), p in learned] for p, g in s.groupby("principal")}
    rate = lambda v: round(sum(f for f, _, _ in v) / max(sum(n for _, n, _ in v), 1), 4)
    known, big = [v for v in by.values() if v[2]], [v for v in by.values() if v[1] >= MIN_WINDOWS]
    return {"windows": len(s), "flagged": int(s.flagged.sum()), "pooled": rate(by.values()), "users": len(by),
            "mean_of_users": round(float(np.mean([f / n for f, n, _ in big])), 4) if big else None,
            "learned_users": rate(known) if known else None, "unknown_users": rate([v for v in by.values() if not v[2]]) if len(known) < len(by) else None,
            "by_user": dict(sorted(by.items(), key=lambda t: -t[1][0]))}


def judge(q, f, clock, ident):
    """-> list of reasons why this model must not be deployed (empty = it may)."""
    no = []
    if q["verdict"] != "READY":
        no.append(f"data {q['verdict']}: " + "; ".join(q["reasons"]))
    if f is None:
        no.append("too little data to hold out a later period: false alarms were not measured")
    else:
        if f["pooled"] > MAX_FALSE:
            no.append(f"{f['pooled']:.1%} of later normal windows flagged (limit {MAX_FALSE:.0%})")
        if f["mean_of_users"] is None:
            no.append(f"no user has {MIN_WINDOWS} later windows: no per-user rate")
        elif f["mean_of_users"] > MAX_FALSE:
            no.append(f"users are flagged {f['mean_of_users']:.1%} of the time on average (limit {MAX_FALSE:.0%})")
        if not clock["stable"]:
            no.append("clock check failed")
        if not ident["stable"]:
            no.append("identity check " + ("failed" if ident["tested"] else "could not be run: no user has been learned"))
    return no


def personal(items, q, base, arrays, version, anonymous="alert", source="unspecified"):
    """-> (manifest, report dict). items: window DataFrame of this account; labelled attack windows are left out of the learning."""
    pool = items[items.label == 0]
    f = clock = ident = None
    if len(pool) >= 2 * MIN_LEARN:
        tr, te = P.time_split(pool)
        past, later = tr.to_dict("records"), te.to_dict("records")
        if len(past) >= MIN_LEARN and later:
            half = Artifact.from_arrays(U.personalise(base.m, arrays, past, "split", anonymous), arrays)
            f = later_false_alarms(half, past, later)
            clock = P.clock_check(half, te)
            seqs = [s for _, s in behaviour_sequences(4321, 5)] if q.get("simulation_valid") else []
            ident = P.identity_check(half, seqs, later, types=pool.groupby("principal").ptype.first().to_dict())
    no = judge(q, f, clock, ident)
    quality = dict(q, deployable=not no, not_deployable_because=no, false_alarms_later={k: v for k, v in (f or {}).items() if k != "by_user"},
                   clock_stable=bool(clock and clock["stable"]), identity_stable=bool(ident and ident["stable"]), trained_by="training/personal.py")
    m = U.personalise(base.m, arrays, pool.to_dict("records"), version, anonymous, source=source, quality=quality)
    return m, {"quality": quality, "false_alarms": f, "clock": clock, "identity": ident}


def markdown(name, m, r, pin, base_path):
    q, f, i = r["quality"], r["false_alarms"], r["identity"]
    md = [f"# Universal model fitted to {name}", "", f"**Deployable: {'yes' if q['deployable'] else 'NO'}**", ""]
    md += [f"* {x}" for x in q["not_deployable_because"]] or ["* every check passed"]
    md += ["", f"Base model `{base_path}`; {q['windows']} windows, {q['principals']} users, {q['active_days']} days; verdict on the data: {q['verdict']}.",
           f"Alert thresholds: {m['training']['calibration']}."]
    if f:
        sh = lambda x: "-" if x is None else f"{x:.2%}"
        md += ["", "## False alarms on the last 30% of the period (habits learned from the first 70%)", "",
               f"{f['flagged']} of {f['windows']} windows ({sh(f['pooled'])}); mean of users {sh(f['mean_of_users'])}; learned users {sh(f['learned_users'])}, "
               f"users never seen while learning {sh(f['unknown_users'])}.", "",
               P.table(["user", "flagged", "windows", "learned"], [[p, a, b, "yes" if c else "no"] for p, (a, b, c) in list(f["by_user"].items())[:25]]),
               "", f"Clock check: {'pass' if r['clock']['stable'] else 'FAIL'}. Identity check: {P.identity_result(i).strip('*')} (synthetic attacks: as "
               f"recorded {i['as_recorded']}, by learned users {i['known_mean']}, by a new user {i['new_identity']}; normal work by new users flagged {i['fpr_new_identity']})."]
    return "\n".join(md + ["", "Attacks caught on real traffic: unknown. The logs contain none that are labelled.", "", f"EXPECTED_MANIFEST_SHA256: `{pin}`", ""])


def main(argv=None):
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter, description=__doc__)
    ap.add_argument("--logs", nargs="+", required=True)
    ap.add_argument("--name", default="my_account")
    ap.add_argument("--base", default=os.path.join(P.ROOT, "artifacts", "universal"))
    ap.add_argument("--out")
    ap.add_argument("--report")
    ap.add_argument("--anonymous", default="alert", choices=["alert", "auto", "allow"])
    ap.add_argument("--label-field", help="only for labelled research data")
    ap.add_argument("--attack-field")
    a = ap.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", a.name) or a.name.startswith("."):
        ap.error(f"bad name {a.name!r}")
    out, rep = a.out or os.path.join(P.ROOT, "artifacts", a.name + "_universal"), a.report or os.path.join(P.ROOT, "reports_" + a.name)
    st = {}
    items = build_items(load_events(a.logs, a.label_field, a.attack_field, stats=st))
    q = audit(items, st)
    base, arrays = load_base(a.base)
    if base.m.get("personalised"):
        ap.error("--base must be a universal model, not one already fitted to an account")
    m, r = personal(items, q, base, arrays, a.name, a.anonymous, source=",".join(a.logs))
    pin = write_artifact(out, arrays, m)
    with open(f"{out}/manifest.json", "rb") as f, open(f"{out}/model.npz", "rb") as g:
        load_artifact(f.read(), g.read(), pin)                                     # through the Lambda's own loader
    os.makedirs(rep, exist_ok=True)
    with open(os.path.join(rep, "universal.md"), "w", encoding="utf-8") as f:
        f.write(markdown(a.name, m, r, pin, a.base))
    with open(os.path.join(rep, "universal.json"), "w", encoding="utf-8") as f:
        json.dump(r, f, indent=1, default=str)
    print(f"deployable: {'yes' if r['quality']['deployable'] else 'NO - ' + ' | '.join(r['quality']['not_deployable_because'])}")
    print(f"report: {os.path.join(rep, 'universal.md')}\nEXPECTED_MANIFEST_SHA256={pin}")
    return r


if __name__ == "__main__":
    main()
