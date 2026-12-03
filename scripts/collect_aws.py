"""Collect your own S3 activity logs and train on them.

  python scripts/collect_aws.py plan    --buckets my-bucket other-bucket    # shows what would happen, changes nothing
  python scripts/collect_aws.py enable  --buckets my-bucket other-bucket --yes
  python scripts/collect_aws.py status
  python scripts/collect_aws.py train                                       # refuses before 14 days unless --early
  python scripts/collect_aws.py disable --yes                               # removes the trail, keeps the logs

Uses the standard AWS credentials (aws configure / AWS_PROFILE). Creates ONE new trail and ONE private log bucket;
existing trails and buckets are never modified. The log bucket is never logged (that would loop and cost money).
CloudTrail charges for S3 data events, and for management events if another trail already records them.
"""
import argparse, datetime as dt, json, os, subprocess, sys
import boto3
from botocore.exceptions import BotoCoreError, ClientError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRAIL, DAYS, KEEP = "s3-sentinel-training", 14, 90
DEST = os.path.join(ROOT, "raw_aws")


class Ctx:
    def __init__(self, region):
        self.region = region
        self.s3, self.ct = boto3.client("s3", region_name=region), boto3.client("cloudtrail", region_name=region)
        me = boto3.client("sts", region_name=region).get_caller_identity()
        self.account, self.who, self.part = me["Account"], me["Arn"], me["Arn"].split(":")[1]
        self.bucket = f"s3-sentinel-logs-{self.account}-{region}"
        self.arn = f"arn:{self.part}:cloudtrail:{region}:{self.account}:trail/{TRAIL}"

    def trail(self):
        return next((t for t in self.ct.describe_trails(includeShadowTrails=False)["trailList"]
                     if t.get("TrailARN") == self.arn), None)


def selectors(c, buckets, management):
    s = [{"Name": "S3 objects", "FieldSelectors": [
        {"Field": "eventCategory", "Equals": ["Data"]}, {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
        {"Field": "resources.ARN", "StartsWith": [f"arn:{c.part}:s3:::{b}/" for b in buckets]}]}]
    if management:
        s.append({"Name": "Management", "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]})
    return s


def policy(c):
    res, cond = f"arn:{c.part}:s3:::{c.bucket}", {"aws:SourceArn": c.arn}
    svc = {"Service": "cloudtrail.amazonaws.com"}
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "Acl", "Effect": "Allow", "Principal": svc, "Action": "s3:GetBucketAcl", "Resource": res,
         "Condition": {"StringEquals": cond}},
        {"Sid": "Write", "Effect": "Allow", "Principal": svc, "Action": "s3:PutObject",
         "Resource": f"{res}/AWSLogs/{c.account}/*",
         "Condition": {"StringEquals": {**cond, "s3:x-amz-acl": "bucket-owner-full-control"}}},
        {"Sid": "TlsOnly", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [res, res + "/*"],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}


def plan(c, buckets, management):
    if c.bucket in buckets:
        sys.exit("refusing to log the log bucket: every delivered log would create another log")
    for b in buckets:
        try:
            c.s3.head_bucket(Bucket=b, ExpectedBucketOwner=c.account)
        except ClientError as e:
            sys.exit(f"bucket {b!r} is not reachable in account {c.account}: {e.response['Error']['Code']}")
    others = [t["Name"] for t in c.ct.describe_trails()["trailList"] if t.get("TrailARN") != c.arn]
    print(f"account {c.account} as {c.who}, region {c.region}\n  new trail      {TRAIL}\n  new log bucket {c.bucket} "
          f"(private, encrypted, logs deleted after {KEEP} days)\n  records        object activity in: {', '.join(buckets)}"
          f"\n  management     {'yes' if management else 'no'}\n  other trails   {others or 'none'} (not touched)")
    if management and others:
        print("  COST: another trail exists, so management events may be billed as a second copy; use --no-management "
              "to avoid that (the model then sees no bucket-level recon or admin calls).")
    print("  COST: S3 data events are billed per event. See aws.amazon.com/cloudtrail/pricing and set a budget alert.")


def enable(c, buckets, management):
    if c.trail():
        sys.exit(f"trail {TRAIL} already exists; run status, or disable it first")
    mk = {} if c.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": c.region}}
    try:
        c.s3.head_bucket(Bucket=c.bucket, ExpectedBucketOwner=c.account)      # left over from an earlier run
    except ClientError as e:
        if e.response["Error"]["Code"] not in ("404", "NoSuchBucket"):
            sys.exit(f"cannot use {c.bucket}: {e.response['Error']['Code']}")
        c.s3.create_bucket(Bucket=c.bucket, **mk)
    c.s3.put_public_access_block(Bucket=c.bucket, PublicAccessBlockConfiguration=dict.fromkeys(
        ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True))
    c.s3.put_bucket_encryption(Bucket=c.bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    c.s3.put_bucket_lifecycle_configuration(Bucket=c.bucket, LifecycleConfiguration={"Rules": [
        {"ID": "expire", "Status": "Enabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": KEEP}}]})
    c.s3.put_bucket_policy(Bucket=c.bucket, Policy=json.dumps(policy(c)))
    c.ct.create_trail(Name=TRAIL, S3BucketName=c.bucket, IsMultiRegionTrail=True, IncludeGlobalServiceEvents=True,
                      EnableLogFileValidation=True)
    try:
        c.ct.put_event_selectors(TrailName=TRAIL, AdvancedEventSelectors=selectors(c, buckets, management))
        c.ct.start_logging(Name=TRAIL)
    except (ClientError, BotoCoreError):
        c.ct.delete_trail(Name=TRAIL)             # never leave a half-configured, billable trail behind
        raise
    print(f"logging started. Come back after {DAYS} days: python scripts/collect_aws.py train")


def status(c):
    """-> days since logging started (0 if there is no trail)."""
    if not c.trail():
        print("no collection trail: run enable")
        return 0
    s = c.ct.get_trail_status(Name=TRAIL)
    start = s.get("StartLoggingTime")
    days = (dt.datetime.now(dt.timezone.utc) - start.replace(tzinfo=start.tzinfo or dt.timezone.utc)).days if start else 0
    print(f"logging: {s['IsLogging']}  days collected: {days}/{DAYS}  last delivery: {s.get('LatestDeliveryTime', 'none yet')}")
    if s.get("LatestDeliveryError"):
        print("DELIVERY ERROR:", s["LatestDeliveryError"])
    return days


def download(c):
    n = new = 0
    root = os.path.realpath(DEST)
    for page in c.s3.get_paginator("list_objects_v2").paginate(Bucket=c.bucket, Prefix=f"AWSLogs/{c.account}/CloudTrail/"):
        for o in page.get("Contents", []):
            if not o["Key"].endswith(".json.gz"):
                continue
            path = os.path.realpath(os.path.join(root, *o["Key"].split("/")))
            if os.path.commonpath([root, path]) != root:
                raise ValueError(f"unsafe key {o['Key']!r}")
            n += 1
            if not (os.path.exists(path) and os.path.getsize(path) == o["Size"]):
                os.makedirs(os.path.dirname(path), exist_ok=True)
                c.s3.download_file(c.bucket, o["Key"], path)
                new += 1
    print(f"{n} log files ({new} new) in {DEST}")
    return n


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["plan", "enable", "status", "download", "train", "disable"])
    ap.add_argument("--buckets", nargs="+", default=[])
    ap.add_argument("--region", default=None)
    ap.add_argument("--no-management", action="store_true")
    ap.add_argument("--early", action="store_true", help=f"train before {DAYS} days (result will be experimental)")
    ap.add_argument("--yes", action="store_true", help="required for anything that changes your account")
    a = ap.parse_args(argv)
    region = a.region or boto3.Session().region_name
    if not region:
        sys.exit("no region: add --region, e.g. --region ap-south-1")
    if a.cmd in ("plan", "enable") and not a.buckets:
        sys.exit("name the buckets to watch with --buckets")
    if a.cmd in ("enable", "disable") and not a.yes:
        sys.exit(f"{a.cmd} changes your AWS account; run it again with --yes once you are happy with the plan")
    try:
        c = Ctx(region)
        if a.cmd in ("plan", "enable"):
            plan(c, a.buckets, not a.no_management)
        if a.cmd == "enable":
            enable(c, a.buckets, not a.no_management)
        elif a.cmd == "status":
            status(c)
        elif a.cmd == "download":
            download(c)
        elif a.cmd == "train":
            if status(c) < DAYS and not a.early:
                sys.exit(f"not enough history yet (need {DAYS} days); add --early to train anyway")
            if not download(c):
                sys.exit("no log files delivered yet")
            # the same logs for every candidate: the recommended universal model (v2) fitted to this account, v3 and v3 with account memory
            # fitted the same way (F7 could not separate them: docs/EVALUATION_PROTOCOL.md), and one model trained from scratch. Compare the reports.
            rep = os.path.join(ROOT, "reports_my_account")
            runs = [("personal.py", ["--logs", DEST, "--name", "my_account", "--report", rep])]
            for v in ("v3", "v3_account"):
                base = os.path.join(ROOT, "artifacts", f"universal_{v}")
                if os.path.exists(os.path.join(base, "manifest.json")):
                    runs.append(("personal.py", ["--logs", DEST, "--name", f"my_account_{v}", "--base", base, "--report", os.path.join(rep, v)]))
            runs.append(("pipeline.py", ["--data", DEST, "--trim", "0.01", "--name", "my_account", "--report", rep]))
            codes = [subprocess.run([sys.executable, os.path.join(ROOT, "training", s), *args]).returncode for s, args in runs]
            return max(codes)
        elif a.cmd == "disable":
            c.ct.delete_trail(Name=TRAIL)
            print(f"trail removed; logs kept in {c.bucket}")
    except (ClientError, BotoCoreError) as e:
        sys.exit(f"AWS error: {e}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
