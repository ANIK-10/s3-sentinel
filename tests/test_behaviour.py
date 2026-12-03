"""Trained on behaviour: what was done, never when or by whom."""
import os, sys
from types import SimpleNamespace
import numpy as np
import pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import synth
from sentinel_core import contract as C
from sentinel_core.baselines import Baselines, fit_baselines
from sentinel_core.events import normalize_event
from sentinel_core.features import build_vector
from training import behaviours as H, pipeline as P
from training.train_offline import train
from training.windows import build_items

T = 1_700_000_040 - 1_700_000_040 % 60
PARTS = ("put_count", "get_count", "delete_count", "list_count", "recon_count", "admin_count")


def it(p="role/a", t=T, ptype="assumedrole", **kw):
    d = dict.fromkeys(C.COUNTERS, 0)
    d.update(principal=p, ptype=ptype, window_start=t, first_ts=t, last_ts=t + 30, unique_keys=1, unique_buckets=1)
    d.update(kw)
    d["total"] = kw.get("total", sum(d[c] for c in PARTS))
    return d


def normal():                        # role/a only ever reads 5 objects; role/b deletes all day
    return ([it(t=T - 86400 + 60 * k, get_count=5, unique_keys=5) for k in range(60)] +
            [it("role/b", t=T - 86400 + 60 * k, delete_count=40, unique_keys=40) for k in range(60)])


def vec(item, hist=()):
    return dict(zip(C.FEATURES, build_vector(item, list(hist), Baselines(fit_baselines(normal())))))


def synth_items(days=3):
    ev = [dict(e, label=None, attack_name=None) for e in map(normalize_event, synth.normal(days)) if e]
    return build_items(pd.DataFrame(ev))


def learned(*who):                   # the only part of an artifact the identity check reads itself
    return SimpleNamespace(baselines=SimpleNamespace(p=dict.fromkeys(who)))


def flags(rule):                     # a stand-in model: rule(item) -> alert?
    return lambda art, items, *_: (pd.DataFrame([dict(principal=i["principal"], flagged=bool(rule(i)), label=i["label"], rule_alert=False,
                                                      if_alert=False, window_start=int(i["window_start"]), attack_name="")
                                                 for i in items]), None)


def reads(p="user/x", n=5):
    return [[dict(it(p, t=T + 60 * k, get_count=50), label=1) for k in range(n)]]


def test_the_same_act_is_judged_by_the_users_own_habits():
    a, b = vec(it(delete_count=40, unique_keys=40)), vec(it("role/b", delete_count=40, unique_keys=40))
    assert a["nov_delete"] > 0.98 and b["nov_delete"] < 0.02         # new for the reader, routine for the deleter
    assert a["mix_shift"] > 0.95 and b["mix_shift"] < 0.05
    assert a["z_delete"] > 5 and abs(b["z_delete"]) < 0.1 and a["z_keys"] > 3 and abs(b["z_keys"]) < 0.1
    assert abs(a["mix_shift_vol"] - a["mix_shift"] * np.log1p(40)) < 1e-9


def test_sequences_use_order_inside_fifteen_minutes_only():
    read = it(t=T - 300, get_count=50, unique_keys=50)
    old = it(t=T - 16 * 60, get_count=50, unique_keys=50)
    d = it(delete_count=50, unique_keys=50)
    assert abs(vec(d, [read])["seq_read_delete"] - np.log1p(50)) < 1e-9
    assert vec(d, [old])["seq_read_delete"] == 0 and vec(d)["seq_read_delete"] == 0
    look = vec(it(get_count=9), [it(t=T - 60, list_count=3, recon_count=2)])
    assert abs(look["seq_look_then_act"] - np.log1p(5)) < 1e-9
    assert abs(vec(d, [it(t=T - 60, admin_count=1)])["seq_admin_then_act"] - np.log1p(50)) < 1e-9
    assert vec(d, [read])["pressure_t15"] > vec(d)["pressure_t15"]


def test_behaviour_vector_never_depends_on_date_hour_or_who():
    hist = [it(t=T - 60, get_count=30, unique_keys=30)]
    bl = Baselines(fit_baselines(normal()))
    ref = build_vector(it(delete_count=30), hist, bl, C.BEHAVIOUR)
    for s in (3600, 7 * 3600, 86400, 4 * 86400, 200 * 86400):
        def mv(i):
            return dict(i, window_start=i["window_start"] + s, first_ts=i["first_ts"] + s, last_ts=i["last_ts"] + s)
        assert np.array_equal(ref, build_vector(mv(it(delete_count=30)), [mv(h) for h in hist], bl, C.BEHAVIOUR))
    assert not set(C.BEHAVIOUR) & set(C.TIME + C.IDENTITY + C.HIST)
    # two users with no history and no type profile are indistinguishable
    x, y = (build_vector(it(p, ptype=pt, get_count=30), [], bl, C.BEHAVIOUR) for p, pt in (("u1", "iamuser"), ("u2", "root")))
    assert np.array_equal(x, y)


def test_manifest_without_habits_is_neutral():
    bl = fit_baselines(normal())
    bl.pop("habits")
    f = dict(zip(C.FEATURES, build_vector(it(delete_count=40), [], Baselines(bl))))
    assert all(f[k] == 0 for k in C.HABIT + C.REL)


def test_placed_attacks_happen_at_normal_times_on_top_of_normal_work():
    items = normal()
    at, who = H.context_of(items)
    start = who[("role/a", "assumedrole")][20]
    seq = H.to_items([(0, H._minute(30, np.random.default_rng(0), dele=30))])
    out = H.placed(seq, "role/a", "assumedrole", start, at)
    atk = [o for o in out if o["label"] == 1]
    assert len(atk) == 1 and atk[0]["window_start"] == start
    assert atk[0]["delete_count"] == 30 and atk[0]["get_count"] == 5                # attack plus the user's own work
    assert len(out) == 16 and all(o["principal"] == "role/a" for o in out)         # 15 earlier windows of context
    assert at[("role/a", start)]["delete_count"] == 0                              # normal data is not modified


def test_every_behaviour_is_generated_and_deterministic():
    a, b = H.behaviour_sequences(5, 3), H.behaviour_sequences(5, 3)
    assert a == b and {k for k, _ in a} == set(H.BEHAVIOURS) and len(a) == 3 * len(H.BEHAVIOURS)
    for _, s in a:
        for w in s:
            assert w["total"] >= max(w[c] for c in PARTS) and w["unique_keys"] <= C.UNIQUE_KEYS_CAP
            assert w["sse_c_count"] <= w["put_count"] and w["delete_version_count"] <= w["delete_count"]


def test_identity_dropout_changes_who_and_nothing_else():
    a = synth_items(1).to_dict("records")
    b = H.as_new_identity(a, 3)
    who = ("principal", "ptype")
    assert not {i["principal"] for i in a} & {i["principal"] for i in b}
    assert len({i["principal"] for i in a}) == len({i["principal"] for i in b})
    assert all({k: v for k, v in x.items() if k not in who} == {k: v for k, v in y.items() if k not in who} for x, y in zip(a, b))


def test_trained_model_uses_behaviour_and_catches_it_from_known_and_new_users():
    tr, te = P.time_split(synth_items(6))
    arrays, m = train(tr, "b", stage2="forest", anonymous="alert")
    assert m["features"] == C.BEHAVIOUR and m["training"]["recipe"] == "behaviour"
    assert m["stage2"]["n_inputs"] == len(C.BEHAVIOUR) + 1
    art = P.Artifact.from_arrays(m, arrays)
    k = P.identity_check(art, [s for _, s in H.behaviour_sequences(77, 4)], te.to_dict("records"))
    assert k["stable"] and k["known_mean"] > 0.7 and k["new_identity"] > 0.7 and k["fpr_new_identity"] < 0.06, k


def test_identity_check_fails_a_model_that_only_knows_the_user(monkeypatch):
    known = {"role/a", "role/b"}

    def by_user(art, items, *_):
        return pd.DataFrame([dict(principal=i["principal"], flagged=i["principal"] not in known, label=i["label"],
                                  rule_alert=False, if_alert=False, window_start=int(i["window_start"]), attack_name="")
                             for i in items]), None
    monkeypatch.setattr(P, "score_items", by_user)
    seq = [[dict(it("user/x", t=T + 60 * k, get_count=50), label=1) for k in range(5)]]
    k = P.identity_check(learned("role/a", "role/b"), seq, normal())
    assert k["as_recorded"] == 1.0 and k["known_mean"] == 0.0 and k["fpr_new_identity"] == 1.0 and not k["stable"]


def test_same_user_ignores_users_with_only_one_kind_of_window():
    s = pd.DataFrame({"principal": ["u", "u", "u", "v", "w"]})
    r = P.same_user(s, np.array([1, 0, 1, 1, 1], bool), np.array([1, 1, 0, 1, 0], bool))
    assert r == {"caught": 1, "attacks": 2, "false_alarms": 1, "benign": 1}


def test_identity_check_also_fails_a_model_that_lets_new_users_get_away(monkeypatch):
    def known_only(art, items, *_):
        return pd.DataFrame([dict(principal=i["principal"], flagged=i["principal"] in ("role/a", "role/b") and i["label"] == 1,
                                  label=i["label"], rule_alert=False, if_alert=False, window_start=int(i["window_start"]),
                                  attack_name="") for i in items]), None
    monkeypatch.setattr(P, "score_items", known_only)
    seq = [[dict(it("user/x", t=T + 60 * k, get_count=50), label=1) for k in range(5)]]
    k = P.identity_check(learned("role/a", "role/b"), seq, normal())
    assert k["known_mean"] == 1.0 and k["new_identity"] == 0.0 and k["fpr"] == k["fpr_new_identity"] == 0 and not k["stable"]


def test_type_of_user_is_irrelevant_to_a_user_without_history():
    _, m = train(synth_items(3), "b", stage2=None, anonymous="alert")
    bl = Baselines(m["baselines"])
    v = [build_vector(it("someone/new", ptype=pt, get_count=40, unique_keys=40), [], bl, m["features"]) for pt in C.PTYPES]
    assert m["baselines"]["ptype"] == {} and m["baselines"]["habits"]["ptype"] == {} and all(np.array_equal(v[0], x) for x in v)


def test_identity_check_counts_only_users_the_model_has_learned(monkeypatch):
    """Regression: 'active in the scored data' was mistaken for 'known'. One learned user, nine active strangers, and a model that
    never flags the learned one. Averaged with the strangers it looked fine (90%); it must fail."""
    work = [it(f"role/{n}", t=T - 86400 + 60 * k, get_count=5) for n in range(10) for k in range(30)]
    monkeypatch.setattr(P, "score_items", flags(lambda i: i["principal"] != "role/0" and i["label"] == 1))
    k = P.identity_check(learned("role/0"), reads(), work)
    assert k["by_identity"] == {"role/0": 0.0} and k["known_mean"] == 0.0 and not k["stable"]
    assert len(k["active_not_learned"]) == 9 and set(k["active_not_learned"].values()) == {1.0}
    assert k["as_recorded"] == k["new_identity"] == 1.0


def test_identity_check_also_tests_learned_users_who_are_not_active_in_the_scored_data(monkeypatch):
    seen = []
    monkeypatch.setattr(P, "score_items", flags(lambda i: seen.append((i["principal"], i["ptype"])) or i["label"] == 1))
    k = P.identity_check(learned("role/a", "svc/away", "anonymous"), reads(), normal(), types={"svc/away": "service", "anonymous": "anonymous"})
    assert set(k["by_identity"]) == {"role/a", "svc/away"} and ("svc/away", "service") in seen and k["stable"]


def test_identity_check_that_could_not_test_a_learned_user_is_not_a_pass(monkeypatch):
    monkeypatch.setattr(P, "score_items", flags(lambda i: i["label"] == 1))
    k = P.identity_check(learned(), reads(), normal())
    assert k["known_mean"] is None and not k["stable"] and P.identity_result(k) == "**not tested**"
    ok = P.identity_check(learned("role/a"), reads(), normal())
    assert ok["stable"] and P.identity_result(ok) == "pass"


def test_result_for_a_new_user_does_not_depend_on_who_else_is_tested(monkeypatch):
    def times(*who):                     # when the new user's attacks were placed
        seen = []
        monkeypatch.setattr(P, "score_items", flags(lambda i: i["principal"] == H.NEW and seen.append(i["window_start"])))
        P.identity_check(learned(*who), [z for n in range(9) for z in reads(f"user/{n}", 1)], normal(),
                         types={"svc/away": "service"})
        return seen
    a, b = times("role/a"), times("role/a", "svc/away")
    assert a == b and len(set(a)) > 3


def test_identity_check_fails_a_model_that_only_distrusts_new_users(monkeypatch):
    """Catches every attack by everyone, but also flags all normal work by someone new: only the false-alarm limit can see it."""
    monkeypatch.setattr(P, "score_items", flags(lambda i: i["label"] == 1 or i["principal"] not in ("role/a", "role/b")))
    k = P.identity_check(learned("role/a", "role/b"), reads(), normal())
    assert k["as_recorded"] == k["known_mean"] == k["new_identity"] == 1.0 and k["fpr"] == 0
    assert k["fpr_new_identity"] == 1.0 and not k["stable"] and P.identity_result(k) == "**FAIL**"
