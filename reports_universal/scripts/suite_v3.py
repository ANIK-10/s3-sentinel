"""v3 development suite and choice (docs/EVALUATION_PROTOCOL.md, 'v3: where-memory'). Development data only.

  python reports_universal/scripts/suite_v3.py CACHE_DIR SHARE

False-alarm score: mean of eight rates, detection score: mean of seven rates (those of v2's choice), with windows in which AWS only delivers
logs never counted (the dilution found on 2026-12-01). Laboratory: stable bucket names, attacks aimed at random (lab_eval.AIM_USER, AIM_INTRUDER).
If real data is trained on (SHARE > 0), every group's rates come from a model trained without that group."""
import collections, json, os, pickle, sys, time
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
os.chdir(ROOT)
from sentinel_core import contract as C
from sentinel_core.model_io import Artifact, load_artifact
from training import final_eval as E, lab_eval as L, pipeline as P, realdata as R, universal as U
from training.evalkit import score_items

OUT = "reports_universal/v3_selection.json"
SMALL8 = R.SMALL[:-1]                                     # v2's eight small sets (the honeypot bucket is reported, not scored)
FEATS = list(C.BEHAVIOUR14)


class Data:
    def __init__(self):
        c = R._cfg()
        self.A, self.T = R.tidy(P.load(c["ariel"])[0]), R.tidy(P.load(c["ariel_test"])[0])
        self.B = [i for i in self.A if i["label"] == 0]
        seqs = R.seqs_of(self.A)
        for n in ("splunk_exfil", "ec2_proxy_exfil"):
            seqs += R.seqs_of(R.tidy(P.load(c[n])[0]))
        self.seqs = seqs                                   # v2 suite: ariel's attacks plus two small real exfiltrations
        self.small = {n: R.tidy(P.load(c[n])[0]) for n in SMALL8}
        self.lab = L.load_lab("raw/redteam_lab_dev")
        self.cloud = [i for i in self.B if "assumed-role/Cloud" in i["principal"]]


def scored(s, items):
    return R._scored(s, items)


def ariel_part(a, m, D):
    """Rates 1, 2, 5 (false alarms) and 1, 2, 3 (detection), and the two cold-start rates (3, 4)."""
    x = R.eval_ariel(a, m, {"A": D.A, "T": D.T}, D.seqs)
    art = Artifact.from_arrays(m, a)
    s, _ = score_items(art, D.cloud)
    z = Artifact.from_arrays(U.personalise(m, a, D.cloud[:40], "x"), a)
    s2, _ = score_items(z, D.cloud)
    s2 = s2[s2.window_start > D.cloud[40]["window_start"]]
    fa = dict(ariel=x["fa"]["later_blocks"], ariel_new=x["fa"]["later_blocks_new_identity"], cold=float(s.flagged.mean()), after40=float(s2.flagged.mean()),
              test=x["fa"]["ariel_test_without_user1"])
    det = dict(ariel=x["det"]["learned_user"], ariel_new=x["det"]["new_identity"], test=x["det"]["ariel_test"])
    return fa, det, dict(ariel_test_flagged=x["ariel_test_flagged"], ariel_test_scored=x["ariel_test_scored"])


def bots_part(a, m):
    r = E.f3_bots("raw", Artifact.from_arrays(m, a), a)
    return dict(bots=r["normal_flagged"] / r["normal_windows"]), dict(bots_attack=[r["attack_flagged"], r["attack_windows"]])


def small_part(a, m, D):
    own = Artifact.from_arrays(U.personalise(m, a, D.B, "ariel"), a)
    c = [P.counts(own, it) for it in D.small.values()]
    return dict(small=sum(x["attacks_caught"] for x in c) / sum(x["attacks"] for x in c))


def lab_part(a, m, D, seeds=range(3)):
    runs, per_day, office = D.lab
    art = Artifact.from_arrays(m, a)
    res = [L.one_seed(runs, per_day, office, {"x": L.arm_universal(art, a)}, s, where=True) for s in seeds]
    t = L.total(res, "x")
    return (dict(lab=t["false_alarms_mean_of_users"]["mean"]), dict(lab=t["attack_runs_learned_users"]["mean"], lab_new=t["attack_runs_new_identity"]["mean"]),
            dict(lab_pooled=t["false_alarms_pooled"]["mean"], lab_by_attack=t["by_attack"], lab_by_aim=t.get("by_aim"), lab_by_user=t["by_user"]))


def unknown_part(make, D, seed=0):
    """Every everyday user of the development lab in turn left out of the learning period: share of its normal windows flagged."""
    runs, per_day, office = D.lab
    rng = np.random.default_rng([seed, 77])
    a, b = {}, {}
    for n in per_day:
        ids = rng.permutation(len(runs[("normal", n)]))
        cut = max(1, int(round(len(ids) * 0.65)))
        a[n], b[n] = ids[:cut], ids[cut:]
    past, fut = L.calendar(runs, a, per_day, office, rng, 0, 8, True), L.calendar(runs, b, per_day, office, rng, 8, 2, True)
    out = {}
    for u in per_day:
        p, f = [i for i in past if i["principal"] != L.ARN(u)], [i for i in fut if i["principal"] == L.ARN(u)]
        if f:
            s = L.summary(make(p), [], f)
            out[u] = [int(s.flagged.sum()), len(s)]
    return dict(mean_of_users=float(np.mean([x / y for x, y in out.values()])), pooled=sum(x for x, _ in out.values()) / sum(y for _, y in out.values()), by_user=out)


def virtual_part(a, m, rows):
    art = Artifact.from_arrays(m, a)
    Xn, wn, Xa, _, _ = U.stack_rows(rows)
    flag = lambda X: (art.forest.score(X) >= art.threshold(art.budget("if"))) | (art.stage2.proba(X, art.forest.score(X)) >= art.s2_threshold(art.budget("s2")))
    fn, fa = flag(Xn), flag(Xa)
    by = np.concatenate([r["by"] for r in rows])
    return dict(virtual=float((fn * wn).sum() / wn.sum())), dict(virtual=float(fa.mean())), dict(virtual_new=float(fa[by == "new"].mean()))


def assemble(parts):
    fa, det, extra = {}, {}, {}
    for f, d, e in parts:
        fa.update(f), det.update(d), extra.update(e)
    order_fa = ("ariel", "ariel_new", "cold", "after40", "test", "bots", "lab", "virtual")
    order_det = ("ariel", "ariel_new", "test", "virtual", "lab", "lab_new", "small")
    fa, det = {k: fa[k] for k in order_fa}, {k: det[k] for k in order_det}
    return dict(fa=fa, det=det, FA=float(np.mean(list(fa.values()))), DET=float(np.mean(list(det.values()))), extra=extra)


def with_budget(m, b):
    return dict(m, budgets=dict(m.get("budgets") or {}, s2=b))


def run_suite(models, D, vtest):
    """models: dict group -> (arrays, manifest) of the model used for that group's rates (the same model everywhere when no real data)."""
    g = lambda k: models.get(k) or models[None]
    (a1, m1), (a2, m2), (a3, m3), (a4, m4), (a0, m0) = g("ariel"), g("botsv3"), g("lab_dev"), g("small"), models[None]
    fa1, det1, ex1 = ariel_part(a1, m1, D)
    fa2, ex2 = bots_part(a2, m2)
    fa3, det3, ex3 = lab_part(a3, m3, D)
    fa4, det4, ex4 = virtual_part(a0, m0, vtest)
    r = assemble([(fa1, det1, ex1), (fa2, {}, ex2), (fa3, det3, ex3), (fa4, det4, ex4), ({}, small_part(a4, m4, D), {})])
    r["unknown_users"] = unknown_part(L.arm_universal(Artifact.from_arrays(m3, a3), a3), D)
    return r


def cached(cache, name, f):
    p = os.path.join(cache, name)
    if os.path.exists(p):
        with open(p, "rb") as fh:
            return pickle.load(fh)
    v = f()
    with open(p, "wb") as fh:
        pickle.dump(v, fh)
    return v


def show(name, r):
    f = lambda d: " ".join(f"{k} {v:.3f}" for k, v in d.items())
    print(f"{name:22s} FA {r['FA']:.4f} [{f(r['fa'])}]\n{'':22s} DET {r['DET']:.3f} [{f(r['det'])}]  unknown users {r['unknown_users']['mean_of_users']:.3f} "
          f"(pooled {r['unknown_users']['pooled']:.3f})", flush=True)


def main(cache, share):
    os.makedirs(cache, exist_ok=True)
    res = json.load(open(OUT)) if os.path.exists(OUT) else {}
    save = lambda: json.dump(res, open(OUT, "w"), indent=1, default=float)
    D = Data()
    # v2 on the same suite (reference for the unknown-user guard)
    if "v2" not in res:
        d = "artifacts/universal_v2"
        art = load_artifact(open(f"{d}/manifest.json", "rb").read(), open(f"{d}/model.npz", "rb").read())
        a2 = dict(np.load(f"{d}/model.npz"))
        vt2 = cached(cache, "vtest_v2.pkl", lambda: U.accounts(range(700_000, 700_060), art.m["population"], art.m["features"]))
        res["v2"] = run_suite({None: (a2, art.m)}, D, vt2)
        save()
    show("v2 (reference)", res["v2"])
    pop = cached(cache, "pop14.pkl", U.population)
    for account in (True, False):
        p = dict(pop, where={"account": account})
        tag = "acct" if account else "own"
        if all(f"v3 {tag} b{b}" in res for b in (0.25, 0.5)):
            continue
        t = time.time()
        virt = cached(cache, f"v3_virtual_{tag}.pkl", lambda: U.accounts(range(1000, 1300), p, FEATS))
        cal = cached(cache, f"v3_cal_{tag}.pkl", lambda: U.accounts(range(500_000, 500_080), p, FEATS))
        vtest = cached(cache, f"v3_vtest_{tag}.pkl", lambda: U.accounts(range(700_000, 700_060), p, FEATS))
        models, mp = {}, os.path.join(cache, f"v3_models_{tag}.pkl")
        if os.path.exists(mp):                                   # already trained: score again only (training is deterministic)
            with open(mp, "rb") as fh:
                models = pickle.load(fh)
        elif share:
            real = cached(cache, f"v3_real_{tag}.pkl", lambda: R.real_rows(R.load_all(where=True), FEATS, p))
            for g in (None, "ariel", "botsv3", "lab_dev", "small"):
                models[g] = U.fit_universal(R.mixed(virt, R.without(real, g) if g else real, share), cal, FEATS, p, bags=3)
        else:
            models[None] = U.fit_universal(virt, cal, FEATS, p, bags=3)
        print(f"-- where memory {tag}: trained in {time.time() - t:.0f}s", flush=True)
        if not os.path.exists(mp):
            with open(mp, "wb") as fh:
                pickle.dump(models, fh)
        for b in (0.25, 0.5):
            r = run_suite({g: (a, with_budget(m, b)) for g, (a, m) in models.items()}, D, vtest)
            res[f"v3 {tag} b{b}"] = r
            show(f"v3 {tag} b{b}", r)
            save()
    # the pre-registered choice
    ref = res["v2"]["unknown_users"]["mean_of_users"]
    cands = {k: v for k, v in res.items() if k.startswith("v3 ")}
    ok = [k for k, v in cands.items() if v["FA"] <= 0.01 and v["unknown_users"]["mean_of_users"] <= ref + 0.02]
    if ok:
        choice, why = max(ok, key=lambda k: cands[k]["DET"]), "highest detection score among candidates within the false-alarm limit and the unknown-user guard"
    else:
        alt = [k for k, v in cands.items() if v["DET"] >= 0.6]
        choice, why = (min(alt, key=lambda k: cands[k]["FA"]), "no candidate within the limits: lowest false-alarm score with detection >= 60 %") if alt else (None, "no candidate qualifies")
    res["choice"] = dict(candidate=choice, why=why, share=share, unknown_user_reference=ref)
    save()
    print("choice:", res["choice"], flush=True)


if __name__ == "__main__":
    import ctypes
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)
    main(sys.argv[1], float(sys.argv[2]))
