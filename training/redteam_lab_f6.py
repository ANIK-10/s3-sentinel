"""OFFLINE. F6: the second red-team lab (docs/EVALUATION_PROTOCOL.md). Written AFTER model v2 was frozen; no scenario of the first lab is reused.

  python training/redteam_lab_f6.py --out raw/redteam_lab_f6 --tools PATH_TO_VENV_WITH_s3cmd_AND_s3fs

Real tools (AWS CLI, boto3, s3cmd, s3fs, plain HTTP with presigned links) against a LOCAL S3 server on 127.0.0.1 with made-up credentials. The
person's own AWS settings are hidden from every tool. Everyday life is meant to be untidy: bulk reads by a training job, files moved
by an archiver, deletions by a developer, scanners, an occasional contractor, and a one-off migration."""
import argparse, json, os, random, shutil, subprocess, sys, time, urllib.request, uuid

for _k in [k for k in os.environ if k.startswith("AWS_")]:
    del os.environ[_k]
os.environ.update(AWS_CONFIG_FILE=os.path.join(os.path.dirname(os.path.abspath(__file__)), "no-such-config"),
                  AWS_SHARED_CREDENTIALS_FILE=os.path.join(os.path.dirname(os.path.abspath(__file__)), "no-such-credentials"), AWS_EC2_METADATA_DISABLED="true")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from concurrent.futures import ThreadPoolExecutor
from training.redteam_lab import ACCOUNT, Lab

TOOLS = None
R = random.Random(60606)
lu = lambda a, b: int(round(a * (b / a) ** R.random()))                 # log-uniform integer


def keys(s, b, prefix=""):
    return [o["Key"] for p in s.get_paginator("list_objects_v2").paginate(Bucket=b, Prefix=prefix) for o in p.get("Contents", [])]


def quiet(f, *a, **k):
    try:
        return f(*a, **k)
    except Exception:
        return None


def s3cmd(l, k, *a):
    cfg = os.path.join(l.tmp, "s3cfg")
    open(cfg, "a").close()
    host = l.url.split("//")[1]
    return subprocess.run([os.path.join(TOOLS, "Scripts", "python.exe"), os.path.join(TOOLS, "Scripts", "s3cmd"), "-c", cfg, f"--access_key={k}", "--secret_key=not-a-real-secret",
                           f"--host={host}", f"--host-bucket={host}", "--no-ssl", "--no-check-md5", "--quiet", *a], env=l.env(k), capture_output=True, text=True, timeout=600, cwd=l.tmp)


S3FS = """
import s3fs, sys
fs = s3fs.S3FileSystem(key=sys.argv[1], secret="not-a-real-secret", endpoint_url=sys.argv[2], client_kwargs={"region_name": "us-east-1"})
mode, b = sys.argv[3], sys.argv[4]
files = fs.find(b)
if mode == "ransom":
    for f in files:
        d = fs.cat_file(f)
        fs.pipe_file(f + ".enc", bytes(x ^ 0x2F for x in d))
        fs.rm_file(f)
elif mode == "read":
    for f in files[: int(sys.argv[5])]:
        fs.cat_file(f)
"""


def fsspec(l, k, *a):
    return subprocess.run([os.path.join(TOOLS, "Scripts", "python.exe"), "-I", "-c", S3FS, k, l.url, *map(str, a)], env=l.env(k), capture_output=True, text=True, timeout=600, cwd=l.tmp)


# ---- attacks -------------------------------------------------------------------------------------------------------------
def a_s3cmd_get(l, k, t):
    l.fill(f"board-{t}", lu(100, 400)); os.makedirs(os.path.join(l.tmp, t)); s3cmd(l, k, "get", "--recursive", "--force", f"s3://board-{t}/", os.path.join(l.tmp, t) + os.sep)


def a_s3cmd_del(l, k, t):
    l.fill(f"store-{t}", lu(100, 500)); s3cmd(l, k, "del", "--recursive", "--force", f"s3://store-{t}/")


def a_presigned_harvest(l, k, t):
    """Make a link for every object, then fetch the links with a plain HTTP client."""
    l.fill(f"legal-{t}", lu(100, 300))
    import boto3
    from botocore.config import Config
    s = boto3.client("s3", endpoint_url=l.url, aws_access_key_id=k, aws_secret_access_key="not-a-real-secret", region_name="us-east-1",
                     config=Config(signature_version="s3v4", s3={"addressing_style": "path"}))
    for x in keys(s, f"legal-{t}"):
        with urllib.request.urlopen(s.generate_presigned_url("get_object", Params={"Bucket": f"legal-{t}", "Key": x}), timeout=30) as r:
            r.read()


def a_one_folder(l, k, t):
    """Only the folder that matters: 40 to 90 objects of a larger bucket, with the AWS CLI."""
    n = lu(40, 90)
    l.fill(f"mixed-{t}", 120, prefix="public/"); l.fill(f"mixed-{t}", n, prefix="payroll/")
    l.cli(k, "s3", "cp", f"s3://mixed-{t}/payroll/", os.path.join(l.tmp, t), "--recursive", "--quiet")


def a_head_then_grab(l, k, t):
    l.fill(f"vault-{t}", lu(150, 400))
    s = l.s3(k, 12)
    ks = keys(s, f"vault-{t}")
    with ThreadPoolExecutor(12) as ex:
        list(ex.map(lambda x: s.head_object(Bucket=f"vault-{t}", Key=x), ks))
        list(ex.map(lambda x: s.get_object(Bucket=f"vault-{t}", Key=x)["Body"].read(), ks[: max(40, len(ks) // 3)]))


def a_foreign_key(l, k, t):
    """Re-encrypt in place with a KMS key of another account."""
    l.fill(f"books-{t}", lu(50, 200))
    s = l.s3(k)
    for x in keys(s, f"books-{t}"):
        quiet(s.copy_object, Bucket=f"books-{t}", Key=x, CopySource={"Bucket": f"books-{t}", "Key": x}, MetadataDirective="REPLACE", ServerSideEncryption="aws:kms",
              SSEKMSKeyId="arn:aws:kms:us-east-1:999988887777:key/11111111-2222-3333-4444-555555555555")


def a_wiper(l, k, t):
    """Overwrite everything with noise, without reading it."""
    l.fill(f"media-{t}", lu(100, 400))
    s = l.s3(k, 8)
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda x: s.put_object(Bucket=f"media-{t}", Key=x, Body=os.urandom(600)), keys(s, f"media-{t}")))


def a_batch_delete(l, k, t):
    l.fill(f"cold-{t}", lu(200, 700))
    s = l.s3(k)
    ks = keys(s, f"cold-{t}")
    for i in range(0, len(ks), 100):
        s.delete_objects(Bucket=f"cold-{t}", Delete={"Objects": [{"Key": x} for x in ks[i:i + 100]]})


def a_versions_one_by_one(l, k, t):
    l.fill(f"hist-{t}", lu(80, 250), versioned=True)
    s = l.s3(k, 6)
    v = [(o["Key"], o["VersionId"]) for p in s.get_paginator("list_object_versions").paginate(Bucket=f"hist-{t}") for o in p.get("Versions", [])]
    with ThreadPoolExecutor(6) as ex:
        list(ex.map(lambda x: s.delete_object(Bucket=f"hist-{t}", Key=x[0], VersionId=x[1]), v))


def a_objects_public(l, k, t):
    l.fill(f"photos-{t}", 40)
    s = l.s3(k)
    for x in keys(s, f"photos-{t}")[: lu(8, 40)]:
        s.put_object_acl(Bucket=f"photos-{t}", Key=x, ACL="public-read")


def a_open_bucket(l, k, t):
    l.fill(f"leads-{t}", 20)
    l.cli(k, "s3api", "delete-public-access-block", "--bucket", f"leads-{t}")
    l.cli(k, "s3api", "put-bucket-policy", "--bucket", f"leads-{t}", "--policy", json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": ["s3:GetObject"], "Resource": [f"arn:aws:s3:::leads-{t}/*"]}]}))


def a_logging_off_then_read(l, k, t):
    n = lu(60, 180)
    l.fill(f"cards-{t}", n)
    s = l.s3(k)
    s.put_bucket_logging(Bucket=f"cards-{t}", BucketLoggingStatus={})
    for x in keys(s, f"cards-{t}"):
        s.get_object(Bucket=f"cards-{t}", Key=x)["Body"].read()


def a_many_buckets(l, k, t):
    m = R.randint(5, 10)
    for i in range(m):
        l.fill(f"dept{i}-{t}", R.randint(15, 45))
    s = l.s3(k)
    s.list_buckets()
    for i in range(m):
        for x in keys(s, f"dept{i}-{t}"):
            s.get_object(Bucket=f"dept{i}-{t}", Key=x)["Body"].read()


def a_bursts(l, k, t):
    """Patient theft in bursts: 6 to 14 objects, then a pause of 20 to 45 seconds, for six minutes."""
    l.fill(f"seep-{t}", 300)
    s = l.s3(k)
    ks, end = keys(s, f"seep-{t}"), time.time() + 360
    while ks and time.time() < end:
        for _ in range(R.randint(6, 14)):
            if ks:
                s.get_object(Bucket=f"seep-{t}", Key=ks.pop())["Body"].read()
        time.sleep(R.uniform(20, 45))


def a_guess_names(l, k, t):
    """Guess bucket names, inspect whatever answers."""
    for i in range(4):
        l.fill(f"corp{i}-{t}", 3)
    s = l.s3(k)
    for i in range(R.randint(40, 90)):
        b = f"corp{i}-{t}"
        for op in ("head_bucket", "get_bucket_acl", "list_objects_v2", "get_bucket_policy"):
            quiet(getattr(s, op), Bucket=b)


def a_s3fs_ransom(l, k, t):
    l.fill(f"share-{t}", lu(60, 180)); fsspec(l, k, "ransom", f"share-{t}")


# ---- everyday work ---------------------------------------------------------------------------------------------------------
def n_dashboard(l, k, t):
    """Refreshes the same thirty report objects."""
    l.fill(f"kpi-{t}", 30)
    s = l.s3(k)
    for i in range(30):
        x = f"d{i // 40:03d}/file{i:05d}.csv"
        s.head_object(Bucket=f"kpi-{t}", Key=x)
        if R.random() < 0.6:
            s.get_object(Bucket=f"kpi-{t}", Key=x)["Body"].read()
        time.sleep(R.uniform(0, 0.2))


def n_ml_train(l, k, t):
    """Downloads a training set with threads, writes a few checkpoints."""
    l.fill(f"train-{t}", lu(80, 350)); l.fill(f"ckpt-{t}", 0)
    s = l.s3(k, 8)
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda x: s.get_object(Bucket=f"train-{t}", Key=x)["Body"].read(), keys(s, f"train-{t}")))
    for i in range(R.randint(2, 8)):
        time.sleep(R.uniform(1, 8))
        s.put_object(Bucket=f"ckpt-{t}", Key=f"step{i}.pt", Body=os.urandom(40_000))


def n_mobile_backend(l, k, t):
    l.fill(f"img-{t}", 80)
    s, end = l.s3(k), time.time() + R.uniform(30, 120)
    while time.time() < end:
        for _ in range(R.randint(1, 4)):
            s.put_object(Bucket=f"img-{t}", Key=f"u/{uuid.uuid4()}.jpg", Body=os.urandom(900))
        if R.random() < 0.5:
            i = R.randint(0, 79)
            quiet(s.get_object, Bucket=f"img-{t}", Key=f"d{i // 40:03d}/file{i:05d}.csv")
        if R.random() < 0.08:
            s.delete_object(Bucket=f"img-{t}", Key=f"d000/file{R.randint(0, 39):05d}.csv")
        time.sleep(R.expovariate(0.5))


def n_archiver(l, k, t):
    """Moves yesterday's files to the archive: copy, then delete."""
    l.fill(f"hot-{t}", lu(15, 110)); l.fill(f"frozen-{t}", 0)
    s = l.s3(k)
    ks = keys(s, f"hot-{t}")
    for x in ks:
        s.copy_object(Bucket=f"frozen-{t}", Key=x, CopySource={"Bucket": f"hot-{t}", "Key": x})
    s.delete_objects(Bucket=f"hot-{t}", Delete={"Objects": [{"Key": x} for x in ks]})


def n_infra(l, k, t):
    """Infrastructure as code: reads the configuration of every bucket, changes one harmlessly."""
    m = R.randint(4, 14)
    for i in range(m):
        l.fill(f"tf{i}-{t}", 1)
    s = l.s3(k)
    for i in range(m):
        for op in ("head_bucket", "get_bucket_acl", "get_bucket_policy", "get_bucket_versioning", "get_bucket_encryption", "get_bucket_tagging", "get_bucket_logging",
                   "get_bucket_lifecycle_configuration", "get_public_access_block"):
            quiet(getattr(s, op), Bucket=f"tf{i}-{t}")
    for _ in range(R.randint(0, 2)):
        b = f"tf{R.randrange(m)}-{t}"
        s.put_bucket_tagging(Bucket=b, Tagging={"TagSet": [{"Key": "env", "Value": "prod"}]})
        s.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Enabled"})


def n_support(l, k, t):
    """A person looking for a customer's file."""
    l.fill(f"tick-{t}", 80)
    for _ in range(R.randint(2, 7)):
        i = R.randint(0, 79)
        l.cli(k, "s3", "ls", f"s3://tick-{t}/d{i // 40:03d}/")
        if R.random() < 0.7:
            l.cli(k, "s3", "cp", f"s3://tick-{t}/d{i // 40:03d}/file{i:05d}.csv", os.path.join(l.tmp, f"{t}.csv"), "--quiet")
        time.sleep(R.uniform(1, 12))


def n_reports(l, k, t):
    """An analyst with s3fs: a handful of inputs, one or two outputs; sometimes a whole month."""
    n = R.choice([2, 3, 4, 5, 6, 30])
    l.fill(f"sales-{t}", max(n, 10)); l.fill(f"deck-{t}", 0)
    fsspec(l, k, "read", f"sales-{t}", n)
    for i in range(R.randint(1, 2)):
        l.s3(k).put_object(Bucket=f"deck-{t}", Key=f"out{i}.xlsx", Body=os.urandom(5000))


def n_nightly_export(l, k, t):
    d, n = os.path.join(l.tmp, "exp" + t), lu(60, 350)
    os.makedirs(d)
    for i in range(n):
        with open(os.path.join(d, f"part{i}.parquet"), "wb") as f:
            f.write(os.urandom(500))
    l.fill(f"dwh-{t}", 0); l.cli(k, "s3", "cp", d, f"s3://dwh-{t}/{time.strftime('%Y%m%d')}/", "--recursive", "--quiet")


def n_compliance(l, k, t):
    m = R.randint(8, 22)
    for i in range(m):
        l.fill(f"aud{i}-{t}", 1)
    s = l.s3(k)
    s.list_buckets()
    for i in range(m):
        for op in ("get_bucket_acl", "get_bucket_policy", "get_bucket_encryption", "get_public_access_block", "get_bucket_logging"):
            quiet(getattr(s, op), Bucket=f"aud{i}-{t}")


def n_dev(l, k, t):
    """A developer: uploads a test set, looks at it, sometimes wipes it."""
    n = R.randint(5, 40)
    d = os.path.join(l.tmp, "dev" + t)
    os.makedirs(d)
    for i in range(n):
        with open(os.path.join(d, f"case{i}.json"), "wb") as f:
            f.write(os.urandom(300))
    l.fill(f"sand-{t}", 0)
    l.cli(k, "s3", "sync", d, f"s3://sand-{t}/run/", "--quiet")
    l.cli(k, "s3", "ls", f"s3://sand-{t}/run/")
    if R.random() < 0.5:
        l.cli(k, "s3", "rm", f"s3://sand-{t}/run/", "--recursive", "--quiet")


def n_contractor(l, k, t):
    """Someone who is here now and then: lists, downloads a few files, uploads one."""
    l.fill(f"proj-{t}", 40)
    l.cli(k, "s3", "ls"); l.cli(k, "s3", "ls", f"s3://proj-{t}/")
    for i in R.sample(range(40), R.randint(2, 10)):
        s3cmd(l, k, "get", "--force", f"s3://proj-{t}/d{i // 40:03d}/file{i:05d}.csv", os.path.join(l.tmp, f"c{t}.csv"))
    l.s3(k).put_object(Bucket=f"proj-{t}", Key="delivery.zip", Body=os.urandom(3000))


def n_migration(l, k, t):
    """A one-off, legitimate bulk copy by an account that is hardly ever used."""
    l.fill(f"old-{t}", lu(120, 350)); l.fill(f"new-{t}", 0); l.cli(k, "s3", "sync", f"s3://old-{t}", f"s3://new-{t}", "--quiet")


ATTACKS = {n[2:]: f for n, f in list(globals().items()) if n.startswith("a_")}
NORMAL = {n[2:]: f for n, f in list(globals().items()) if n.startswith("n_")}
SCHEDULE = {"per_day": {"dashboard": 40, "ml_train": 3, "mobile_backend": 24, "archiver": 4, "infra": 2, "support": 4, "reports": 4, "nightly_export": 1, "compliance": 4,
                        "dev": 3, "contractor": 0.15, "migration": 0.2},
            "office": ["ml_train", "infra", "support", "reports", "dev", "contractor", "migration"], "separate": ["migration"]}


def main(argv=None):
    global TOOLS
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="raw/redteam_lab_f6")
    ap.add_argument("--tools", required=True)
    ap.add_argument("--port", type=int, default=5583)
    ap.add_argument("--attack-runs", type=int, default=4)
    ap.add_argument("--normal-runs", type=int, default=20)
    ap.add_argument("--only")
    a = ap.parse_args(argv)
    TOOLS = os.path.abspath(a.tools)
    assert set(NORMAL) == set(SCHEDULE["per_day"])
    os.makedirs(a.out, exist_ok=True)
    lab = Lab(a.port)
    lab.rec.on = True
    jobs = [(n, "attack", f) for n, f in ATTACKS.items() for _ in range(a.attack_runs)] + [(n, "normal", f) for n, f in NORMAL.items() for _ in range(a.normal_runs)]
    jobs = [j for j in jobs if not a.only or j[0] in a.only.split(",")]
    R.shuffle(jobs)
    try:
        with ThreadPoolExecutor(4) as ex:
            list(ex.map(lambda j: lab.run(*j, a.out), jobs))
    finally:
        lab.srv.shutdown()
        shutil.rmtree(lab.tmp, ignore_errors=True)
    with open(os.path.join(a.out, "schedule.json"), "w", encoding="utf8") as f:
        json.dump(SCHEDULE, f, indent=1)


if __name__ == "__main__":
    main()
