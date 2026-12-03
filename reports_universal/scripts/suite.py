"""v2 development suite: every number of the pre-registered choice (docs/EVALUATION_PROTOCOL.md), for the 18 settings. Development data only."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rig import *
import ctypes
from training import lab_eval as L, final_eval as E

SMALL = ("ec2_proxy_exfil", "splunk_exfil", "splunk_kms_reencrypt", "splunk_bucket_delete", "splunk_datasync_exfil",
         "splunk_bucket_versioning", "splunk_public_bucket", "splunk_lifecycle")


class Data:
    def __init__(self):
        c = {x["name"]: x for x in json.load(open("configs/pipeline.json"))["datasets"]}
        self.B, self.real = ariel()
        self.A = P.load(c["ariel"])[0]
        self.T = P.load(c["ariel_test"])[0]
        self.small = {n: P.load(c[n])[0] for n in SMALL}
        self.lab = L.load_lab("raw/redteam_lab_dev")

    def cold(self, a, m):
        art = Artifact.from_arrays(m, a)
        R = [i for i in self.B.to_dict("records") if "assumed-role/Cloud" in i["principal"]]
        s, _ = score_items(art, R)
        z = Artifact.from_arrays(U.personalise(m, a, R[:40], "x"), a)
        s2, _ = score_items(z, R)
        s2 = s2[s2.window_start > R[40]["window_start"]]
        return float(s.flagged.mean()), float(s2.flagged.mean())

    def test(self, a, m):
        art = Artifact.from_arrays(U.personalise(m, a, self.A[self.A.label == 0].to_dict("records"), "ariel"), a)
        s, _ = score_items(art, self.T.to_dict("records"))
        s = s[s.label != -1]
        n, u1 = s[s.label == 0], s.principal.str.endswith("user/user1")
        sm = [P.counts(art, d) for d in self.small.values()]
        return dict(caught=float(s[s.label == 1].flagged.mean()), fp_others=float(n[~u1[n.index]].flagged.mean()), user1=int(n[u1[n.index]].flagged.sum()),
                    fp=int(n.flagged.sum()), small=sum(x["attacks_caught"] for x in sm) / sum(x["attacks"] for x in sm))

    def run(self, a, m, rows, seeds=3):
        ar, w, t = ariel_eval(a, m, self.B, self.real), worlds_eval(a, m, rows), self.test(a, m)
        c0, c40 = self.cold(a, m)
        art = Artifact.from_arrays(m, a)
        b = E.f3_bots("raw", art, a)
        runs, per_day, office = self.lab
        res = [L.one_seed(runs, per_day, office, {"x": L.arm_universal(art, a)}, s) for s in range(seeds)]
        lab = L.total(res, "x")
        fa = dict(ariel=ar["fpr"], ariel_new=ar["fpr_new"], cold=c0, after40=c40, test=t["fp_others"], bots=b["normal_flagged"] / b["normal_windows"],
                  lab=lab["false_alarms_mean_of_users"]["mean"], virtual=w["fpr"])
        de = dict(ariel=ar["known"], ariel_new=ar["new"], test=t["caught"], virtual=w["recall"], lab=lab["attack_runs_learned_users"]["mean"],
                  lab_new=lab["attack_runs_new_identity"]["mean"], small=t["small"])
        return dict(fa=fa, det=de, FA=float(np.mean(list(fa.values()))), DET=float(np.mean(list(de.values()))), user1=t["user1"], test_fp=t["fp"],
                    lab_pooled=lab["false_alarms_pooled"]["mean"], lab_user=lab["by_user"], lab_attack=lab["by_attack"], lab_attack_new=lab["by_attack_new_identity"],
                    virtual_new=w["recall_new"])


def show(name, r):
    f = lambda d: " ".join(f"{k} {v:.3f}" for k, v in d.items())
    print(f"{name:26s} FA {r['FA']:.4f} [{f(r['fa'])}]\n{'':26s} DET {r['DET']:.3f} [{f(r['det'])}] virtual-new {r['virtual_new']:.2f} user1 {r['user1']} test fp {r['test_fp']} lab pooled {r['lab_pooled']:.4f}", flush=True)


if __name__ == "__main__":
    if os.name == "nt":                                   # keep Windows awake during the long run (Windows only)
        ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)
    D, OUT, res = Data(), f"{S}/v2_suite.json", {}
    if sys.argv[1:] == ["v1"]:
        z = np.load("artifacts/universal_v1/model.npz")
        a, m = {k: z[k] for k in z.files}, json.load(open("artifacts/universal_v1/manifest.json"))
        # v1 uses 38 features: score it on virtual accounts built with its own list
        te = U.accounts(range(700000, 700060), m["population"], m["features"])
        show("v1", D.run(a, m, te))
        sys.exit()
    if os.path.exists(OUT):
        res = json.load(open(OUT))
    for q in (0.5, 0.7, 0.85):
        for al in (0.0, 2.0):
            if all(f"q{q} al{al} b{b}" in res for b in (1.0, 0.5, 0.25)):
                continue
            t = time.time()
            p = U.population(q=q, allowance=al)
            tr, cal, te = U.accounts(range(1000, 1220), p), U.accounts(range(500000, 500080), p), U.accounts(range(700000, 700060), p)
            a, m = U.fit_universal(tr, cal, C.BEHAVIOUR13, p, bags=2)
            pickle.dump((a, m), open(f"{S}/v2c_q{q}_al{al}.pkl", "wb"))
            print(f"-- q={q} allowance={al}: trained in {time.time() - t:.0f}s, rows {sum(len(r['Xn']) for r in tr)}/{sum(len(r['Xa']) for r in tr)}", flush=True)
            for b in (1.0, 0.5, 0.25):
                r = D.run(a, dict(m, budgets={"if": 0.1, "s2": b}), te)
                res[f"q{q} al{al} b{b}"] = r
                show(f"q{q} al{al} b{b}", r)
            json.dump(res, open(OUT, "w"), indent=1)
    print("done", len(res))
