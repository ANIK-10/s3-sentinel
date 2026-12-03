"""scripts/collect_aws.py against emulated AWS (moto): no real account is ever contacted."""
import json, os, sys
import boto3, pytest
from moto import mock_aws
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import collect_aws as A

R = "ap-south-1"


@pytest.fixture
def aws(monkeypatch, tmp_path):
    for k, v in dict(AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x", AWS_DEFAULT_REGION=R).items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(A, "DEST", str(tmp_path / "raw_aws"))
    with mock_aws():
        s3 = boto3.client("s3", region_name=R)
        for b in ("data", "trail-old"):
            s3.create_bucket(Bucket=b, CreateBucketConfiguration={"LocationConstraint": R})
        yield s3, boto3.client("cloudtrail", region_name=R)


def names(ct):
    return [t["Name"] for t in ct.describe_trails()["trailList"]]


def test_plan_and_missing_yes_change_nothing(aws):
    s3, ct = aws
    A.main(["plan", "--buckets", "data"])
    for cmd in (["enable", "--buckets", "data"], ["disable"]):
        with pytest.raises(SystemExit):
            A.main(cmd)
    assert names(ct) == [] and len(s3.list_buckets()["Buckets"]) == 2


def test_enable_is_scoped_private_and_leaves_other_trails_alone(aws):
    s3, ct = aws
    s3.put_bucket_policy(Bucket="trail-old", Policy=json.dumps({"Version": "2012-10-17", "Statement": []}))
    ct.create_trail(Name="existing", S3BucketName="trail-old")
    before = ct.get_event_selectors(TrailName="existing")
    A.main(["enable", "--buckets", "data", "--yes"])
    c = A.Ctx(R)
    assert sorted(names(ct)) == ["existing", A.TRAIL]
    assert ct.get_event_selectors(TrailName="existing").get("EventSelectors") == before.get("EventSelectors")
    sel = json.dumps(ct.get_event_selectors(TrailName=A.TRAIL)["AdvancedEventSelectors"])
    assert "arn:aws:s3:::data/" in sel and "Management" in sel and c.bucket not in sel
    assert all(s3.get_public_access_block(Bucket=c.bucket)["PublicAccessBlockConfiguration"].values())
    assert ct.get_trail_status(Name=A.TRAIL)["IsLogging"]
    with pytest.raises(SystemExit):                                        # second enable refuses
        A.main(["enable", "--buckets", "data", "--yes"])


def test_refuses_log_bucket_and_unknown_bucket(aws):
    for b in (A.Ctx(R).bucket, "does-not-exist"):
        with pytest.raises(SystemExit):
            A.main(["enable", "--buckets", b, "--yes"])
    assert names(aws[1]) == []


def test_failed_setup_leaves_no_trail(aws, monkeypatch):
    c = A.Ctx(R)

    def boom(**k):
        raise A.ClientError({"Error": {"Code": "Denied", "Message": ""}}, "PutEventSelectors")
    monkeypatch.setattr(c.ct, "put_event_selectors", boom)
    with pytest.raises(A.ClientError):
        A.enable(c, ["data"], True)
    assert names(aws[1]) == []


def test_download_incremental_train_gate_and_disable(aws):
    s3, ct = aws
    A.main(["enable", "--buckets", "data", "--yes"])
    c = A.Ctx(R)
    pre = f"AWSLogs/{c.account}/"
    tls = json.loads(s3.get_bucket_policy(Bucket=c.bucket)["Policy"])["Statement"][2]
    assert tls["Effect"] == "Deny" and tls["Condition"] == {"Bool": {"aws:SecureTransport": "false"}}
    s3.delete_bucket_policy(Bucket=c.bucket)        # moto ignores policy conditions and would deny every request
    for k in ("CloudTrail/r/a.json.gz", "CloudTrail-Digest/r/d.json.gz"):
        s3.put_object(Bucket=c.bucket, Key=pre + k, Body=b"x")
    assert A.download(c) == 1 and A.download(c) == 1
    with pytest.raises(SystemExit, match="not enough history"):
        A.main(["train"])
    A.main(["disable", "--yes"])
    assert names(ct) == [] and s3.head_bucket(Bucket=c.bucket)
    s3.put_object(Bucket=c.bucket, Key=pre + "CloudTrail/../../../../evil.json.gz", Body=b"x")
    with pytest.raises(ValueError, match="unsafe"):
        A.download(c)
