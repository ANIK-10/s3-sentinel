"""Adapters, audit and one-command pipeline: future data must load correctly or fail loudly."""
import gzip, json, os, sys, zipfile
import pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import synth
from sentinel_core import contract as C
from training import common, pipeline
from training.common import DEFAULT_FEATURES, forest_seed
from training.logs import load_events
from training.quality import audit
from training.windows import build_items

REC = {"eventTime": "2024-01-01T00:00:05Z", "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "eventID": "e1",
       "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/a"},
       "requestParameters": {"bucketName": "b", "key": "k"}}


def w(p, text):
    p.write_text(text, encoding="utf-8")
    return str(p)


def same(df):
    r = df.iloc[0]
    assert len(df) == 1 and r.get_count == 1 and r.principal == "arn:aws:iam::1:user/a" and r.bucket == "b"


def test_shapes(tmp_path):
    same(load_events(w(tmp_path / "a.json", json.dumps({"Records": [REC]}))))
    same(load_events(w(tmp_path / "b.jsonl", json.dumps(REC) + "\n")))
    logstash = {k: v for k, v in REC.items() if k != "eventTime"} | {"@timestamp": REC["eventTime"]}
    same(load_events(w(tmp_path / "c.json", json.dumps(logstash))))                 # the OTRF export shape
    same(load_events(w(tmp_path / "d.json", json.dumps({"message": json.dumps(REC)}))))
    same(load_events(w(tmp_path / "e.json", json.dumps({"detail": REC}))))          # EventBridge
    import csv, io
    s = io.StringIO()
    c = csv.DictWriter(s, [k.lower() for k in REC]); c.writeheader()                # Athena lower-cases columns
    c.writerow({k.lower(): json.dumps(v) if isinstance(v, dict) else v for k, v in REC.items()})
    same(load_events(w(tmp_path / "f.csv", s.getvalue())))
    with zipfile.ZipFile(tmp_path / "g.zip", "w") as z:
        z.writestr("x/log.json.gz", gzip.compress(json.dumps({"Records": [REC]}).encode()))
    same(load_events(str(tmp_path / "g.zip")))


def test_access_log(tmp_path):
    line = ('owner awsbucket [06/Feb/2019:00:00:38 +0000] 192.0.2.3 {who} 3E57 REST.{op} a.jpg "GET /a.jpg HTTP/1.1" '
            '{st} {err} 113 - 7 - "-" "S3Console/0.4" -')
    df = load_events(w(tmp_path / "x.log", "\n".join([
        line.format(who="arn:aws:iam::1:user/a", op="GET.OBJECT", st=200, err="-"),
        line.format(who="-", op="GET.OBJECT", st=403, err="AccessDenied"),
        line.format(who="arn:aws:sts::1:assumed-role/r/s", op="DELETE.OBJECT", st=204, err="-")])))
    assert sorted(df.ptype) == ["anonymous", "assumedrole", "iamuser"]
    assert df.get_count.sum() == 2 and df.delete_count.sum() == 1 and df.denied_count.sum() == 1


def test_duplicates_and_garbage(tmp_path):
    st = {}
    p = w(tmp_path / "a.jsonl", "\n".join([json.dumps(REC), json.dumps(REC), "not json",
                                           json.dumps(dict(REC, eventID="e2", eventTime="garbage"))]))
    assert len(load_events(p, stats=st)) == 1
    assert st["duplicates"] == 1 and st["unreadable_lines"] == 1 and st["bad_records"] == 1
    assert len(load_events(p, dedupe=False)) == 2


def test_string_false_is_not_an_attack(tmp_path):
    df = load_events(w(tmp_path / "a.json", json.dumps([dict(REC, y="False"), dict(REC, eventID="2", y="true")])), "y")
    assert list(df.label) == [False, True]


def test_hostile_csv_is_never_evaluated(tmp_path):
    bad = "{'a': __import__('os').system('echo pwned')}"
    p = w(tmp_path / "a.csv", f'eventTime,eventSource,eventName,userIdentity\n{REC["eventTime"]},s3.amazonaws.com,GetObject,"{bad}"\n')
    assert load_events(p).iloc[0].ptype == "other"          # unparsed, not executed


def _normal(days=4):
    return [r for r in synth.normal(days=days)]


def test_audit_detects_blind_data(tmp_path):
    recon = [dict(REC, eventID=str(i), eventName="GetBucketAcl", eventTime=f"2024-01-{1 + i // 1440:02d}T{i // 60 % 24:02d}:{i % 60:02d}:00Z")
             for i in range(300)]
    q = audit(build_items(load_events(w(tmp_path / "a.json", json.dumps(recon)))))
    assert q["blind_to"] == ["get_count", "put_count", "delete_count"]
    assert not q["simulation_valid"] and q["verdict"] == "EXPERIMENTAL"
    assert audit(build_items(load_events(w(tmp_path / "b.json", json.dumps(recon[:5])))))["verdict"] == "TOO_SMALL"


def test_pipeline_trains_new_data_and_keeps_anonymous_rule(tmp_path):
    anon = [dict(REC, eventID=f"n{i}", userIdentity={"type": "AWSAccount", "principalId": ""},
                 eventTime=f"2026-05-01T{i // 60:02d}:{i % 60:02d}:00Z") for i in range(30)]
    p = w(tmp_path / "logs.json", json.dumps({"Records": _normal() + anon}))
    out, rep = str(tmp_path / "art"), str(tmp_path / "rep")
    r = pipeline.main(["--data", p, "--name", "mine", "--out", out, "--report", rep])
    m = r["models"]["mine"]
    assert m["trained"] and m["anonymous_rule"] == "ON" and "future_false_alarms" in m
    man = json.load(open(os.path.join(out, "mine", "manifest.json")))
    assert man["features"] == DEFAULT_FEATURES and not set(man["features"]) & set(C.TIME + C.IDENTITY)
    assert m["identity_stable"] and m["clock_stable"] and man["quality"]["clock_stable"]
    assert man["anonymous_ok"] is False and man["quality"]["deployable"] is False     # 4 days is not enough history
    assert os.path.exists(os.path.join(rep, "report.md"))


def test_pipeline_rejects_path_names():
    with pytest.raises(SystemExit):
        pipeline.main(["--data", "x", "--name", "../../evil"])


def test_check_trains_nothing(tmp_path):
    p = w(tmp_path / "logs.json", json.dumps({"Records": _normal(1)}))
    r = pipeline.main(["--check", "--data", p, "--out", str(tmp_path / "art")])
    assert not r["models"] and not (tmp_path / "art").exists()


# ---------------- clock check: a score must not depend on the date ----------------

def _items(days):
    return build_items(load_events_from(_normal(days)))


def load_events_from(recs):
    import pandas as pd
    from sentinel_core.events import normalize_event
    return pd.DataFrame([dict(e, label=None, attack_name=None) for e in map(normalize_event, recs) if e])


def test_default_model_gives_identical_results_on_every_day():
    tr = _items(3)
    art = pipeline.fit(tr, version="t", stage2=None)[2]
    att = build_items(load_events_from(synth.attack(day=4)))
    att["label"] = 1
    c = pipeline.clock_check(art, att)
    assert art.feats == DEFAULT_FEATURES and len(set(c["caught"].values())) == 1 and c["stable"]


def test_clock_check_catches_a_model_that_only_knows_the_weekday(monkeypatch):
    """The real failure: attacks on one Saturday, training on other days, and a model that flags 'not a usual day'."""
    import pandas as pd

    def by_weekday(art, items, *_):
        items = items if isinstance(items, list) else items.to_dict("records")
        return pd.DataFrame([dict(flagged=((int(i["window_start"]) // 86400 + 3) % 7) >= 5, label=i["label"], rule_alert=False, if_alert=False,
                                  window_start=int(i["window_start"]), attack_name="x") for i in items]), None
    monkeypatch.setattr(pipeline, "score_items", by_weekday)
    sat = 2 * 86400                                                            # 1970-01-03 was a Saturday
    it = [dict(window_start=sat + 60 * k, first_ts=0, last_ts=0, label=1, principal="p") for k in range(40)]
    c = pipeline.clock_check(None, it)
    assert c["recall"] == [0.0, 1.0] and not c["stable"]


def test_usual_time_check_catches_a_model_that_only_knows_odd_hours(monkeypatch):
    tr = _items(3)
    usual = set(tr.window_start)

    def odd(art, items):
        r = sum(i["window_start"] not in usual for i in items) / len(items)
        return {"recall": 1.0, "stage1_recall": r}                 # stage 2 catches everything and hides the problem
    monkeypatch.setattr(pipeline, "counts", odd)
    monkeypatch.setattr(pipeline, "simulate", lambda i, **k: (
        [dict(window_start=10 ** 9 + 60 * e, first_ts=0, last_ts=0, label=1, episode=e) for e in range(30)],
        [dict(id=e, start=10 ** 9 + 60 * e) for e in range(30)]))
    r = pipeline.usual_time_check(None, tr, tr)
    assert r["as_simulated"] == r["at_usual_times"] == 1.0
    assert r["stage1_as_simulated"] == 1.0 and r["stage1_at_usual_times"] == 0.0 and not r["stable"]


def test_grey_windows_do_not_count_as_false_alarms():
    art = pipeline.fit(_items(3), version="t", stage2=None)[2]
    c = pipeline.counts(art, [dict(i, label=-1) for i in _items(1).to_dict("records")])
    assert c["benign"] == 0 and c["fpr"] is None


def test_no_interval_when_attacks_come_from_one_day():
    art = pipeline.fit(_items(3), version="t", stage2=None)[2]
    att = build_items(load_events_from(synth.attack(day=4)))
    att["label"] = 1
    assert pipeline.counts(art, att)["attack_days"] == 1 and pipeline.counts(art, att)["recall_ci95"] is None


def test_unstable_model_is_never_deployable(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "clock_check", lambda *a: {"recall": [0, 1], "fpr": None, "stable": False})
    monkeypatch.setattr(pipeline, "usual_time_check", lambda *a: {
        "as_simulated": 1, "at_usual_times": 1, "stage1_as_simulated": 1, "stage1_at_usual_times": 1, "stable": True})
    monkeypatch.setattr(pipeline, "audit", lambda *a, **k: dict(audit(*a, **k), verdict="READY", reasons=[]))
    p = w(tmp_path / "l.json", json.dumps({"Records": _normal(3)}))
    r = pipeline.main(["--data", p, "--out", str(tmp_path / "a"), "--report", str(tmp_path / "r")])
    q = json.load(open(tmp_path / "a" / "custom" / "manifest.json"))["quality"]
    assert q["verdict"] == "READY" and q["deployable"] is False and not r["models"]["custom"]["deployable"]
    assert "**FAIL**" in (tmp_path / "r" / "report.md").read_text(encoding="utf-8")


def test_forest_seed_is_restored_even_after_an_error():
    before = common.PARAMS["random_state"]
    with pytest.raises(RuntimeError):
        with forest_seed(5):
            assert common.PARAMS["random_state"] == 5
            raise RuntimeError
    assert common.PARAMS["random_state"] == before


def test_all_features_remain_available():
    art = pipeline.fit(_items(3), version="t", stage2=None, feats=C.FEATURES)[2]
    assert art.feats == C.FEATURES and pipeline.counts(art, _items(1))["benign"] > 0
