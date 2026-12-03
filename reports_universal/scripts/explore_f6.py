"""EXPLORATORY, after F6 was scored. Nothing here changes v2.
A: the same ten seeds at other alert budgets, so that v2 and the old recipe can be compared at equal false alarms.
B: every regular user in turn left out of the learning period: how many normal windows of a legitimate but unknown user are flagged?
C: clock and identity check, ariel_test, small sets, F1-F4 (all development data) for v2."""
import sys, os, json, time, ctypes
import numpy as np
sys.path.insert(0, os.getcwd())
from training import lab_eval as L, universal as U, pipeline as P, final_eval as E
from sentinel_core.model_io import Artifact, load_artifact

OUT = "reports_universal"


def uni(d):
    with open(f"{d}/manifest.json", "rb") as f, open(f"{d}/model.npz", "rb") as g:
        art = load_artifact(f.read(), g.read())
    return art, dict(np.load(f"{d}/model.npz"))


def with_budget(make, **b):
    def arm(past):
        a = make(past)
        a.m = dict(a.m, budgets=dict(a.m.get("budgets") or {}, **b), default_budget_pct=b.get("all", a.m["default_budget_pct"]))
        return a
    return arm


def part_a():
    art, arr = uni("artifacts/universal_v2")
    v2 = L.arm_universal(art, arr)
    arms = {f"v2 {b}": with_budget(v2, s2=b) for b in (0.1, 0.25, 0.5, 1.0, 2.0, 5.0)}
    own = {}

    def old(b):
        def arm(past):
            k = (len(past), past[0]["window_start"], sum(i["total"] for i in past))
            if own.get("k") != k:
                own.update(k=k, a=L.arm_own(past))
            a = own["a"]
            a.m = dict(a.m, budgets={"if": b, "s2": b})
            return a
        return arm
    arms.update({f"old {b}": old(b) for b in (0.1, 0.25, 0.5, 1.0, 2.0)})
    r = L.evaluate("raw/redteam_lab_f6", arms, range(10))
    json.dump(r["total"], open(f"{OUT}/F6_exploratory_budgets.json", "w"), indent=1)
    for n, t in r["total"].items():
        print(n, "FA pooled", t["false_alarms_pooled"]["mean"], "users", t["false_alarms_mean_of_users"]["mean"], "attacks", t["attack_runs"]["mean"], "known", t["attack_runs_learned_users"]["mean"], "new", t["attack_runs_new_identity"]["mean"], flush=True)


def part_b():
    runs, per_day, office = L.load_lab("raw/redteam_lab_f6")
    arms = {"v2": L.arm_universal(*uni("artifacts/universal_v2")), "v1": L.arm_universal(*uni("artifacts/universal_v1")), "old_recipe": L.arm_own}
    res = {n: {} for n in arms}
    for seed in range(3):
        rng = np.random.default_rng([seed, 77])
        a, b = {}, {}
        for n in per_day:
            ids = rng.permutation(len(runs[("normal", n)]))
            cut = max(1, int(round(len(ids) * 0.65)))
            a[n], b[n] = ids[:cut], ids[cut:]
        past, fut = L.calendar(runs, a, per_day, office, rng, 0, 8), L.calendar(runs, b, per_day, office, rng, 8, 2)
        for u in per_day:
            if u in ("migration", "contractor"):
                continue
            p, f = [i for i in past if i["principal"] != L.ARN(u)], [i for i in fut if i["principal"] == L.ARN(u)]
            if not f:
                continue
            for n, make in arms.items():
                s = L.summary(make(p), [], f)
                c = res[n].setdefault(u, [0, 0])
                c[0] += int(s.flagged.sum())
                c[1] += len(s)
        print("seed", seed, {n: f"{sum(x for x, _ in r.values())}/{sum(y for _, y in r.values())}" for n, r in res.items()}, flush=True)
    json.dump(res, open(f"{OUT}/F6_exploratory_unknown_users.json", "w"), indent=1)
    for n, r in res.items():
        print(n, "mean of users", round(float(np.mean([x / y for x, y in r.values()])), 4), r, flush=True)


def part_c():
    art, arr = uni("artifacts/universal_v2")
    cfg = {x["name"]: x for x in json.load(open("configs/pipeline.json"))["datasets"]}
    A, T = P.load(cfg["ariel"])[0], P.load(cfg["ariel_test"])[0]
    own = Artifact.from_arrays(U.personalise(art.m, arr, A[A.label == 0].to_dict("records"), "ariel"), arr)
    x, c = P.counts(own, T), P.clock_check(own, T)
    k = P.identity_check(own, P.sequences(T), T[T.label == 0].to_dict("records"), types=A[A.label == 0].groupby("principal").ptype.first().to_dict())
    small = {n: [P.counts(own, P.load(cfg[n])[0])[q] for q in ("attacks_caught", "attacks")] for n in (
        "honeybucket", "ec2_proxy_exfil", "splunk_exfil", "splunk_kms_reencrypt", "splunk_bucket_delete", "splunk_datasync_exfil", "splunk_bucket_versioning",
        "splunk_public_bucket", "splunk_lifecycle")}
    R = {"ariel_test": {q: x[q] for q in ("attacks_caught", "attacks", "false_alarms", "benign", "same_user")}, "clock": {q: c[q] for q in ("recall", "fpr", "stable")},
         "identity": {q: k.get(q) for q in ("as_recorded", "known_mean", "by_identity", "new_identity", "fpr", "fpr_new_identity", "stable", "tested")}, "small": small,
         "F2": E.f2_invictus("raw", art), "F3": E.f3_bots("raw", art, arr), "F4": E.f4_sans("raw", art, arr)}
    json.dump(R, open(f"{OUT}/v2_development_checks.json", "w"), indent=1, default=str)
    for q in ("F2", "F3", "F4"):
        R[q] = {a: b for a, b in R[q].items() if a not in ("flagged", "flagged_list", "attack")}
    print(json.dumps(R, indent=1, default=str), flush=True)


if __name__ == "__main__":
    if os.name == "nt":                                   # keep Windows awake during the long run (Windows only)
        ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)
    {"a": part_a, "b": part_b, "c": part_c}[sys.argv[1]]()
