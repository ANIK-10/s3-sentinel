"""training/personal.py: the universal model fitted to one account, and the decision whether it may be deployed there."""
import json, os, sys
import pandas as pd
import pytest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sentinel_core.model_io import Artifact, load_artifact
from training import personal as Q, worlds as W
from training.quality import audit

BASE, ARRAYS = Q.load_base(os.path.join(ROOT, "artifacts", "universal"))
READY, OK, PASS = dict(verdict="READY", reasons=[]), dict(pooled=0.002, mean_of_users=0.004), dict(stable=True, tested=True)


@pytest.fixture(scope="module")
def account():
    return pd.DataFrame(W.account(77, days=10, personas=["analyst", "etl", "stream"], n=6)[0][-2500:])


@pytest.mark.parametrize("q, f, clock, ident, word", [
    (dict(verdict="EXPERIMENTAL", reasons=["only 5 days"]), OK, PASS, PASS, "only 5 days"),
    (READY, None, None, None, "not measured"),
    (READY, dict(OK, pooled=0.011), PASS, PASS, "later normal windows"),
    (READY, dict(OK, mean_of_users=0.02), PASS, PASS, "users are flagged"),
    (READY, dict(OK, mean_of_users=None), PASS, PASS, "no per-user rate"),
    (READY, OK, dict(stable=False), PASS, "clock check failed"),
    (READY, OK, PASS, dict(stable=False, tested=True), "identity check failed"),
    (READY, OK, PASS, dict(stable=False, tested=False), "could not be run"),
])
def test_one_failed_check_is_enough_to_forbid_deployment(q, f, clock, ident, word):
    no = Q.judge(q, f, clock, ident)
    assert len(no) == 1 and word in no[0]


def test_only_a_clean_sheet_is_deployable():
    assert Q.judge(READY, OK, PASS, PASS) == []


def test_small_data_is_fitted_but_never_deployable(account):
    m, r = Q.personal(account, audit(account), BASE, ARRAYS, "t")
    f = r["false_alarms"]
    assert m["personalised"] and m["quality"]["deployable"] is False and m["quality"]["not_deployable_because"]
    assert f["windows"] > 100 and 0 <= f["pooled"] <= 1 and sum(n for _, n, _ in f["by_user"].values()) == f["windows"]
    assert Artifact.from_arrays(m, ARRAYS).version == "t" and set(m["baselines"]["n"]) <= set(account.principal)


def test_labelled_attacks_are_not_learned(account):
    bad = account.copy()
    bad.loc[bad.index[-40:], "label"] = 1
    bad.loc[bad.index[-40:], "principal"] = "someone/evil"
    m, _ = Q.personal(bad, audit(bad), BASE, ARRAYS, "t")
    assert "someone/evil" not in m["baselines"]["n"]


def split(account):
    past, later = account.iloc[:-400].to_dict("records"), account.iloc[-400:].to_dict("records")
    later = [i for i in later if i["window_start"] > past[-1]["window_start"]]
    return Artifact.from_arrays(Q.U.personalise(BASE.m, ARRAYS, past, "t"), ARRAYS), past, later


ZERO = dict(get_count=0, delete_count=0, admin_count=0, rekey_count=0, sse_c_count=0, put_count=0, list_count=0, recon_count=0, head_count=0, flags=[])


def test_log_delivery_cannot_dilute_the_false_alarm_rate(account):
    art, past, later = split(account)
    logs = [dict(later[0], **dict(ZERO, put_count=1, total=1, principal="service:cloudtrail.amazonaws.com", ptype="service", window_start=later[0]["window_start"] + 60 * k))
            for k in range(3000)]
    a, b = Q.later_false_alarms(art, past, later), Q.later_false_alarms(art, past, later + logs)
    assert a["windows"] == b["windows"] == len(later) and a["pooled"] == b["pooled"] and a["by_user"] == b["by_user"]


def test_users_without_history_are_counted_apart(account):
    art, past, later = split(account)
    new = [dict(later[0], **dict(ZERO, get_count=1, total=1, unique_keys=1, bytes_out=10, principal="someone/new", window_start=later[-1]["window_start"] + 60 * k)) for k in range(3)]
    r = Q.later_false_alarms(art, past, later + new)
    assert r["unknown_users"] is not None and r["by_user"]["someone/new"] == [0, 3, False]


def cloudtrail(tmp_path, n=400):
    me, rec = "1" * 12, []
    for i in range(n):
        t = pd.Timestamp(1_780_000_000 + 1800 * i, unit="s").strftime("%Y-%m-%dT%H:%M:%SZ")
        rec.append({"eventSource": "s3.amazonaws.com", "eventName": "GetObject" if i % 3 else "PutObject", "eventTime": t, "eventID": str(i), "recipientAccountId": me,
                    "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::{me}:user/u{i % 2}", "accountId": me}, "requestParameters": {"bucketName": "b", "key": f"k{i}"}})
    d = tmp_path / "logs"
    d.mkdir()
    (d / "a.json").write_text(json.dumps({"Records": rec}), encoding="utf8")
    return str(d)


def test_command_line_writes_a_loadable_model_and_a_report(tmp_path, capsys):
    logs, out, rep = cloudtrail(tmp_path), str(tmp_path / "m"), str(tmp_path / "r")
    Q.main(["--logs", logs, "--name", "acme", "--out", out, "--report", rep])
    text = capsys.readouterr().out
    pin = text.split("EXPECTED_MANIFEST_SHA256=")[1].split()[0]
    with open(f"{out}/manifest.json", "rb") as f, open(f"{out}/model.npz", "rb") as g:
        a = load_artifact(f.read(), g.read(), pin)
    md = open(os.path.join(rep, "universal.md"), encoding="utf8").read()
    assert a.m["personalised"] and "deployable: NO" in text
    assert "**Deployable: NO**" in md and "Attacks caught on real traffic: unknown" in md and pin in md
    with pytest.raises(SystemExit):                              # a model fitted to one account is no starting point for another
        Q.main(["--logs", logs, "--base", out, "--out", out, "--report", rep])
    with pytest.raises(SystemExit):
        Q.main(["--logs", logs, "--name", "../evil"])


def test_the_collector_fits_both_models(monkeypatch):
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import collect_aws as A
    ran = []
    monkeypatch.setattr(A, "Ctx", lambda region: object())
    monkeypatch.setattr(A, "status", lambda c: 20)
    monkeypatch.setattr(A, "download", lambda c: 3)
    monkeypatch.setattr(A.subprocess, "run", lambda cmd, **k: ran.append(cmd) or type("R", (), {"returncode": 0})())
    assert A.main(["train", "--region", "ap-south-1"]) == 0
    assert [os.path.basename(c[1]) for c in ran] == ["personal.py", "personal.py", "personal.py", "pipeline.py"]
    names = [c[c.index("--name") + 1] for c in ran]
    assert names == ["my_account", "my_account_v3", "my_account_v3_account", "my_account"]          # v2, both v3 models, and one from scratch
    assert all("--base" not in c for c in (ran[0], ran[3])) and ran[1][ran[1].index("--base") + 1].endswith("universal_v3")
