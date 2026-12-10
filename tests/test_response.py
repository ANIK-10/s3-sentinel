"""Response (sentinel_response, lambda_response): the right block for each identity, guardrails that hold, every action undone exactly,
and the undo plan putting files back - against emulated AWS (moto) and the console's simulated account, which must agree."""
import base64, glob, json, os, sys, time
import pytest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import boto3
from moto import mock_aws
from sentinel_response import playbook as P, restore as R, sim
from sentinel_response.execute import Executor

REGION = "us-east-1"
os.environ.update(AWS_DEFAULT_REGION=REGION, AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x")
USER = "arn:aws:iam::111122223333:user/mallory"
ROLE = "arn:aws:sts::111122223333:assumed-role/etl"
LAB = os.path.join(ROOT, "raw", "redteam_lab_f7")


def rec(name, t, who=USER, bucket="vault", key=None, **rp):
    ui = {"type": "IAMUser", "arn": who, "accountId": "111122223333", "accessKeyId": "AKIAEXAMPLE000000001"} if ":user/" in who else \
         {"type": "AssumedRole", "arn": who + "/session", "accountId": "111122223333"}
    params = {"bucketName": bucket, **({"key": key} if key else {}), **rp}
    return {"eventSource": "s3.amazonaws.com", "eventName": name, "recipientAccountId": "111122223333",
            "eventTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)), "userIdentity": ui, "requestParameters": params}


# ---- playbook -------------------------------------------------------------------------------------------------------------------------
def test_each_identity_gets_its_own_block():
    acts = P.contain({"principal": USER, "risk": "high"}, [rec("GetObject", 1_800_000_000, key="a")], now=1_800_000_000)
    assert [a["id"] for a in acts] == ["block_user", "disable_key"]
    doc = json.loads(acts[0]["calls"][0]["params"]["PolicyDocument"])
    assert doc["Statement"][0]["Effect"] == "Deny" and doc["Statement"][0]["Action"] == "*" and acts[0]["calls"][0]["params"]["UserName"] == "mallory"
    assert acts[0]["undo"][0]["op"] == "delete_user_policy" and acts[1]["undo"][0]["params"]["Status"] == "Active"
    assert acts[0]["cli"][0].startswith("aws iam put-user-policy --user-name mallory --policy-name S3SentinelQuarantine")
    role = P.contain({"principal": ROLE}, now=1_800_000_000)[0]
    cond = json.loads(role["calls"][0]["params"]["PolicyDocument"])["Statement"][0]["Condition"]
    assert role["id"] == "revoke_sessions" and not role["auto_ok"] and cond == {"DateLessThan": {"aws:TokenIssueTime": "2027-01-15T08:00:00Z"}}
    ext = P.contain({"principal": "account:999988887777"}, [dict(rec("GetObject", 1, key="a"), userIdentity={
        "type": "AWSAccount", "principalId": "X", "accountId": "999988887777"})])
    assert [a["id"] for a in ext] == ["deny_account"] and not ext[0]["auto_ok"]
    assert P.contain({"principal": "arn:aws:iam::111122223333:root"})[0]["manual"]
    assert P.contain({"principal": "service:cloudtrail.amazonaws.com"}) == []


def test_bucket_fixes_follow_what_the_attacker_did():
    t = 1_800_000_000
    life = rec("PutBucketLifecycle", t, LifecycleConfiguration={"Rule": {"ID": "cleanup", "Status": "Enabled", "Expiration": {"Days": "1"}}})
    acts = P.contain({"principal": USER, "risk": "medium"}, [
        rec("CopyObject", t, key="a", **{"x-amz-copy-source": "vault/a", "x-amz-server-side-encryption-customer-algorithm": "AES256"}),
        life, rec("PutBucketVersioning", t, VersioningConfiguration={"Status": "Suspended"}),
        rec("DeleteBucketPublicAccessBlock", t, bucket="www"), rec("PutBucketLogging", t, BucketLoggingStatus={})])
    ids = [a["id"] for a in acts]
    assert ids == ["block_user", "disable_key", "pause_lifecycle", "versioning_on", "block_ssec", "block_public", "review_logging_off"]
    assert acts[2]["calls"][0]["params"] == {"Bucket": "vault", "RuleIds": ["cleanup"]}
    st = acts[4]["calls"][0]["params"]["Statement"]
    assert st["Condition"] == {"Null": {"s3:x-amz-server-side-encryption-customer-algorithm": "false"}} and st["Resource"] == "arn:aws:s3:::vault/*"
    # without CloudTrail records the alert's reasons still lead to the right (manual) step
    alone = P.contain({"principal": USER, "reasons": ["RULE risky change: objects re-encrypted with a customer-supplied key"]})
    assert [a["id"] for a in alone][-1] == "block_ssec" and alone[-1]["manual"] and not alone[-1]["calls"]


def test_guardrails():
    acts = P.contain({"principal": USER}, [rec("GetObject", 1, key="a")])
    status = lambda alert, mode, **kw: [a["status"] for a in P.guard(acts, alert, mode, **kw)]
    assert status({"principal": USER, "risk": "high"}, "suggest") == ["suggested", "suggested"]
    assert status({"principal": USER, "risk": "high"}, "approve") == ["waiting", "waiting"]
    assert status({"principal": USER, "risk": "medium"}, "auto") == ["waiting", "waiting"]          # ML alone: a person decides
    assert status({"principal": USER, "risk": "high"}, "auto") == ["run", "run"]
    assert status({"principal": USER, "risk": "medium", "reasons": ["RULE risky change: versioning suspended"]}, "auto") == ["run", "run"]
    assert status({"principal": USER, "risk": "medium", "reasons": ["RULE habitual change: versioning suspended"]}, "auto") == ["waiting", "waiting"]
    assert status({"principal": USER, "risk": "high"}, "auto", patterns=["*:user/mal*"]) == ["skipped", "skipped"]
    role = P.contain({"principal": ROLE})
    assert [a["status"] for a in P.guard(role, {"principal": ROLE, "risk": "high"}, "auto")] == ["waiting"]
    assert [a["status"] for a in P.guard(role, {"principal": ROLE, "risk": "high"}, "auto", allow_roles=True)] == ["run"]
    with pytest.raises(ValueError):
        P.guard(acts, {}, "yolo")


# ---- carrying actions out, and undoing them exactly ------------------------------------------------------------------------------------
@mock_aws
def test_actions_and_their_undo_against_emulated_aws():
    s3, iam = boto3.client("s3", region_name=REGION), boto3.client("iam", region_name=REGION)
    s3.create_bucket(Bucket="vault")
    mine = {"Version": "2012-10-17", "Statement": [{"Sid": "Mine", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
                                                    "Resource": "arn:aws:s3:::vault/*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
    s3.put_bucket_policy(Bucket="vault", Policy=json.dumps(mine))
    s3.put_bucket_lifecycle_configuration(Bucket="vault", LifecycleConfiguration={"Rules": [
        {"ID": "keep", "Status": "Enabled", "Filter": {"Prefix": "tmp/"}, "Expiration": {"Days": 30}},
        {"ID": "cleanup", "Status": "Enabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": 1}}]})
    iam.create_user(UserName="mallory")
    t = 1_800_000_000
    acts = P.contain({"principal": USER, "risk": "high"}, [
        rec("CopyObject", t, key="a", **{"x-amz-copy-source": "vault/a", "x-amz-server-side-encryption-customer-algorithm": "AES256"}),
        rec("PutBucketLifecycle", t, LifecycleConfiguration={"Rule": {"ID": "cleanup", "Status": "Enabled", "Expiration": {"Days": "1"}}}),
        rec("DeleteBucketPublicAccessBlock", t)])
    acts = [a for a in acts if a["id"] != "disable_key"]          # moto has no such key
    dry = Executor({"s3": s3, "iam": iam}, dry_run=True)
    assert all(dry.run(a)["ok"] for a in acts) and json.loads(s3.get_bucket_policy(Bucket="vault")["Policy"]) == mine   # a dry run changes nothing
    ex = Executor({"s3": s3, "iam": iam}, dry_run=False)
    done = {a["id"]: ex.run(a) for a in acts}
    assert all(r["ok"] for r in done.values()), done
    assert iam.get_user_policy(UserName="mallory", PolicyName=P.QUARANTINE)["PolicyDocument"]["Statement"][0]["Effect"] == "Deny"
    sids = [s["Sid"] for s in json.loads(s3.get_bucket_policy(Bucket="vault")["Policy"])["Statement"]]
    assert sids == ["Mine", P.SID_SSEC]                                                       # added next to the owner's statement
    rules = {r["ID"]: r["Status"] for r in s3.get_bucket_lifecycle_configuration(Bucket="vault")["Rules"]}
    assert rules == {"keep": "Enabled", "cleanup": "Disabled"}                                # only the attacker's rule
    assert all(s3.get_public_access_block(Bucket="vault")["PublicAccessBlockConfiguration"].values())
    for r in done.values():
        assert all(u["ok"] for u in ex.undo(r["undo"]))
    assert json.loads(s3.get_bucket_policy(Bucket="vault")["Policy"]) == mine
    assert {r["ID"]: r["Status"] for r in s3.get_bucket_lifecycle_configuration(Bucket="vault")["Rules"]} == {"keep": "Enabled", "cleanup": "Enabled"}
    assert iam.list_user_policies(UserName="mallory")["PolicyNames"] == []
    with pytest.raises(Exception):
        s3.get_public_access_block(Bucket="vault")                                            # there was none before


# ---- the undo plan -----------------------------------------------------------------------------------------------------------------------
def scenario(s3, now):
    """Five files, then an attack: overwrite, re-encrypt, delete, purge every version, a new ransom note; and one file that the owner
    rewrites after the attacker. Returns the CloudTrail records and the original contents."""
    s3.create_bucket(Bucket="vault")
    s3.put_bucket_versioning(Bucket="vault", VersioningConfiguration={"Status": "Enabled"})
    orig = {k: f"original {k}".encode() for k in ("a.csv", "b.dat", "c.doc", "d.json", "e.txt")}
    for k, v in orig.items():
        s3.put_object(Bucket="vault", Key=k, Body=v)
    time.sleep(1.2)                                               # CloudTrail times are whole seconds
    t = now()
    recs = []
    s3.put_object(Bucket="vault", Key="a.csv", Body=b"garbage")
    recs.append(rec("PutObject", t, key="a.csv"))
    s3.put_object(Bucket="vault", Key="b.dat", Body=b"encrypted")
    recs.append(rec("CopyObject", t, key="b.dat", **{"x-amz-copy-source": "vault/b.dat", "x-amz-server-side-encryption-customer-algorithm": "AES256"}))
    s3.delete_object(Bucket="vault", Key="c.doc")
    recs.append(rec("DeleteObject", t, key="c.doc"))
    for v in s3.list_object_versions(Bucket="vault", Prefix="d.json")["Versions"]:
        s3.delete_object(Bucket="vault", Key="d.json", VersionId=v["VersionId"])
        recs.append(rec("DeleteObject", t, key="d.json", versionId=v["VersionId"]))
    s3.put_object(Bucket="vault", Key="HOW_TO_DECRYPT.txt", Body=b"pay")
    recs.append(rec("PutObject", t, key="HOW_TO_DECRYPT.txt"))
    s3.put_object(Bucket="vault", Key="e.txt", Body=b"garbage")
    recs.append(rec("PutObject", t, key="e.txt"))
    s3.put_object(Bucket="vault", Key="e.txt", Body=b"owner's new text")
    recs.append(rec("PutObject", t + 1, who="arn:aws:iam::111122223333:user/owner", key="e.txt"))
    recs.append(rec("GetObject", t, key="a.csv"))
    return recs, orig


EXPECT = {"a.csv": "copy back", "b.dat": "copy back", "c.doc": "undelete", "d.json": "lost", "HOW_TO_DECRYPT.txt": "created", "e.txt": "conflict"}


def check_plan(plan):
    s = plan["summary"]
    assert (s["files"], s["deleted"], s["destroyed"], s["reencrypted"], s["conflicts"], s["exposed_files"]) == (6, 1, 1, 1, 1, 1)
    assert {o["key"]: o["plan"] for o in plan["objects"]} == {"a.csv": "roll back", "b.dat": "roll back", "c.doc": "roll back",
                                                              "d.json": "lost", "HOW_TO_DECRYPT.txt": "roll back", "e.txt": "conflict"}


@mock_aws
def test_undo_plan_puts_files_back_in_emulated_s3():
    s3 = boto3.client("s3", region_name=REGION)
    recs, orig = scenario(s3, lambda: int(time.time()))
    plan = R.damage(recs, USER)
    check_plan(plan)
    steps = R.resolve(plan, s3)
    assert {x["key"]: x["status"] for x in steps} == EXPECT
    res = R.execute(steps, s3, dry_run=False)
    assert res["errors"] == [] and res["checked"] == 3
    for k in ("a.csv", "b.dat", "c.doc"):
        assert s3.get_object(Bucket="vault", Key=k)["Body"].read() == orig[k]
    assert s3.get_object(Bucket="vault", Key="e.txt")["Body"].read() == b"owner's new text"           # a conflict is left alone
    assert len(s3.list_object_versions(Bucket="vault", Prefix="a.csv")["Versions"]) == 3              # the attacker's version is kept
    again = R.resolve(plan, s3)                                                                         # running it twice is harmless
    assert {x["key"]: x["status"] for x in again if x["key"] in ("a.csv", "c.doc")} == {"a.csv": "fine", "c.doc": "fine"}
    gone = R.resolve(plan, s3, remove_new=True)
    assert [x["calls"] for x in gone if x["key"] == "HOW_TO_DECRYPT.txt"] == [[{"op": "delete_object", "params": {"Bucket": "vault", "Key": "HOW_TO_DECRYPT.txt"}}]]


def test_the_simulated_account_agrees_with_emulated_aws():
    clock = [1_800_000_000]
    s3 = sim.FakeS3(clock=lambda: clock[0])

    def now():
        clock[0] += 5
        return clock[0]
    recs, orig = scenario(s3, now)
    steps = R.resolve(R.damage(recs, USER), s3)
    assert {x["key"]: x["status"] for x in steps} == EXPECT
    assert R.execute(steps, s3, dry_run=False)["errors"] == []


def test_not_versioned_and_deadline():
    s3 = sim.FakeS3(clock=lambda: 1_800_000_100)
    s3.versioning["plain"] = "Suspended"
    s3._add("plain", "x", '"aa"', 1, t=1_799_990_000)
    s3.delete_object(Bucket="plain", Key="x")
    plan = R.damage([rec("DeleteObject", 1_800_000_100, bucket="plain", key="x"),
                     rec("PutBucketLifecycle", 1_800_000_000, LifecycleConfiguration={"Rule": {"ID": "z", "Status": "Enabled",
                                                                                                "NoncurrentVersionExpiration": {"NoncurrentDays": "1"}}})], USER)
    assert [x["status"] for x in R.resolve(plan, s3)] == ["not versioned"]
    assert plan["deadline"] == (1_800_000_000 // 86400 + 2) * 86400                     # one day later, rounded up to midnight UTC
    assert any("Before" in t for t in R.steps_text(plan))


@mock_aws
def test_console_deletes_are_found_and_undone():
    """The S3 console's delete, as real CloudTrail records it: DeleteObjects names only the bucket, and each file gets its own
    DeleteObject record (AwsServiceEvent) with requestParameters null and the file in resources[] only."""
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="vault")
    s3.put_bucket_versioning(Bucket="vault", VersioningConfiguration={"Status": "Enabled"})
    for k in ("docs/a.txt", "docs/b.txt"):
        s3.put_object(Bucket="vault", Key=k, Body=k.encode())
    time.sleep(1.2)                                               # CloudTrail times are whole seconds
    t = int(time.time())
    for k in ("docs/a.txt", "docs/b.txt"):
        s3.delete_object(Bucket="vault", Key=k)
    parent = dict(rec("DeleteObjects", t, bucket="vault", delete=""), eventType="AwsApiCall",
                  resources=[{"type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::vault"}, {"type": "AWS::S3::Object", "ARNPrefix": "arn:aws:s3:::vault/"}])
    kids = [dict(rec("DeleteObject", t), requestParameters=None, eventType="AwsServiceEvent",
                 resources=[{"type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::vault"}, {"type": "AWS::S3::Object", "ARN": f"arn:aws:s3:::vault/{k}"}])
            for k in ("docs/a.txt", "docs/b.txt")]
    plan = R.damage([parent, *kids], USER)
    assert plan["summary"]["files"] == 2 and plan["summary"]["deleted"] == 2
    steps = R.resolve(plan, s3)
    assert {x["key"]: x["status"] for x in steps} == {"docs/a.txt": "undelete", "docs/b.txt": "undelete"}
    assert R.execute(steps, s3, dry_run=False)["errors"] == []
    assert s3.get_object(Bucket="vault", Key="docs/a.txt")["Body"].read() == b"docs/a.txt"


@pytest.mark.skipif(not os.path.isdir(LAB), reason="laboratory F7 recordings not downloaded")
def test_every_laboratory_attack_is_undone_or_honestly_lost():
    from training.final_eval import shift
    for f in sorted(glob.glob(f"{LAB}/attack.*.jsonl")):
        with open(f, encoding="utf8") as fh:
            run = [json.loads(line) for line in fh if line.strip()]
        recs = shift(run, 1_800_000_000, USER)
        s = sim.simulate(recs, USER)
        lost = sum(1 for x in s["steps"] if x["status"] in ("lost", "not versioned"))
        assert s["ok"] and s["intact_after"] == s["files_before"] - lost, (f, s["result"])
        if "version_purge" not in f:
            assert lost == 0, f
        if any(k in f for k in ("ssec_overwrite", "wiper", "batch_delete", "s3fs_ransom")):
            assert s["damaged"] > 50 and s["intact_after"] == s["files_before"], f
    # blocked one minute in, the purge destroys far fewer versions
    run = [json.loads(line) for line in open(sorted(glob.glob(f"{LAB}/attack.version_purge.*.jsonl"))[0], encoding="utf8") if line.strip()]
    recs = shift(run, 1_800_000_000, USER)
    ts = sorted(R.parse_ts(r["eventTime"]) for r in recs)
    late, early = sim.simulate(recs, USER), sim.simulate(recs, USER, block_at=ts[len(ts) // 3])
    assert early["refused"] > 0 and early["damaged"] < late["damaged"]


# ---- the Response Lambda --------------------------------------------------------------------------------------------------------------
def make_table():
    return boto3.resource("dynamodb", region_name=REGION).create_table(
        TableName="response", BillingMode="PAY_PER_REQUEST", KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}])


def conf(mode, **kw):
    return dict(dict(mode=mode, protected=[], allow_roles=False, per_hour=10, minutes=30, lookback=900), **kw)


@mock_aws
def test_lambda_auto_mode_blocks_records_and_tells_how_to_undo():
    from lambda_response import handler as H
    table, iam = make_table(), boto3.client("iam", region_name=REGION)
    iam.create_user(UserName="mallory")
    sent = []
    alert = {"principal": USER, "risk": "high", "window_start": 1_800_000_000, "model_version": "v2", "reasons": []}
    acts = H.handle_alert(alert, conf("auto"), table, {"iam": iam, "s3": boto3.client("s3", region_name=REGION)}, lambda s, m: sent.append((s, m)), "")
    assert [(a["id"], a["status"]) for a in acts] == [("block_user", "done")]
    assert iam.list_user_policies(UserName="mallory")["PolicyNames"] == [P.QUARANTINE]
    subject, msg = sent[0]
    assert subject.startswith("S3 Sentinel RESPONSE (auto)") and "[DONE] Block IAM user mallory" in msg and "aws iam delete-user-policy" in msg
    items = table.scan()["Items"]
    audit = [i for i in items if i["pk"].startswith("action#")]
    assert len(audit) == 1 and audit[0]["status"] == "done" and json.loads(audit[0]["undo"])[0]["op"] == "delete_user_policy"
    again = H.handle_alert(alert, conf("auto"), table, {"iam": iam}, lambda s, m: sent.append((s, m)), "")
    assert [a["status"] for a in again] == ["repeat"]                                          # the next alert does not act twice
    other = dict(alert, principal="arn:aws:iam::111122223333:user/eve")
    iam.create_user(UserName="eve")
    limited = H.handle_alert(other, conf("auto", per_hour=1), table, {"iam": iam}, lambda s, m: None, "")
    assert [a["status"] for a in limited] == ["waiting"]                                       # the hourly limit holds


@mock_aws
def test_lambda_approval_link_works_once_and_only_by_its_button():
    from lambda_response import handler as H
    table, iam = make_table(), boto3.client("iam", region_name=REGION)
    iam.create_user(UserName="mallory")
    sent = []
    alert = {"principal": USER, "risk": "high", "window_start": 1_800_000_000, "model_version": "v2"}
    H.handle_alert(alert, conf("approve"), table, {"iam": iam}, lambda s, m: sent.append(m), "https://abc.lambda-url.us-east-1.on.aws/", now=1_800_000_000)
    link = next(line.split("Approve: ")[1] for line in sent[0].splitlines() if "Approve: " in line)
    q = dict(x.split("=", 1) for x in link.split("?", 1)[1].split("&"))
    ev = lambda method, body=None, **qs: {"requestContext": {"http": {"method": method}}, "queryStringParameters": qs,
                                         "body": base64.b64encode(body.encode()).decode() if body else None, "isBase64Encoded": bool(body)}
    page = H.handle_http(ev("GET", **q), table, {"iam": iam}, now=1_800_000_100)
    assert page["statusCode"] == 200 and "<form method=post>" in page["body"] and "script" not in page["body"]
    assert iam.list_user_policies(UserName="mallory")["PolicyNames"] == []                    # opening the link changes nothing
    assert H.handle_http(ev("POST", f"id={q['id']}&t=wrong"), table, {"iam": iam}, now=1_800_000_100)["statusCode"] == 403
    assert H.handle_http(ev("POST", f"id={q['id']}&t={q['t']}"), table, {"iam": iam}, now=1_800_000_000 + 3600)["statusCode"] == 410
    ok = H.handle_http(ev("POST", f"id={q['id']}&t={q['t']}"), table, {"iam": iam}, now=1_800_000_100)
    assert ok["statusCode"] == 200 and "done" in ok["body"] and iam.list_user_policies(UserName="mallory")["PolicyNames"] == [P.QUARANTINE]
    assert H.handle_http(ev("POST", f"id={q['id']}&t={q['t']}"), table, {"iam": iam}, now=1_800_000_100)["statusCode"] == 409


def test_template_is_valid():
    cfn = pytest.importorskip("cfnlint")
    import subprocess
    r = subprocess.run([sys.executable, "-c", "import sys; from cfnlint.runner import main; sys.exit(main())", os.path.join(ROOT, "infra", "template.yaml")],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert cfn
