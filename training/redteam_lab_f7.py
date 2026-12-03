"""OFFLINE. F7: the third red-team lab (docs/EVALUATION_PROTOCOL.md, 'v3: where-memory'). Written AFTER v3 was frozen (reports_universal/FROZEN_v3.txt).

  python training/redteam_lab_f7.py --out raw/redteam_lab_f7 --tools PATH_TO_VENV_WITH_s3cmd_AND_s3fs

One simulated company whose buckets and folders keep their names from one recording to the next (the harness removes the per-recording
suffix). Real tools (AWS CLI, boto3, s3cmd, s3fs, plain HTTP with presigned links) against a LOCAL S3 server on 127.0.0.1 with made-up
credentials; the person's own AWS settings are hidden from every tool. Everyday life: a web application that serves downloads through presigned
links, a payroll run that reads a whole payroll folder, a project lead who keeps starting new folders, a new hire who only appears in the test
period, a one-off migration. Attack recordings are aimed by the harness (training/lab_eval.py, CYCLE_USER): half of the replays by a user go into
that user's own folders, where knowing where people work cannot help."""
import argparse, json, os, random, shutil, subprocess, sys, time, urllib.request, uuid

for _k in [k for k in os.environ if k.startswith("AWS_")]:
    del os.environ[_k]
os.environ.update(AWS_CONFIG_FILE=os.path.join(os.path.dirname(os.path.abspath(__file__)), "no-such-config"),
                  AWS_SHARED_CREDENTIALS_FILE=os.path.join(os.path.dirname(os.path.abspath(__file__)), "no-such-credentials"), AWS_EC2_METADATA_DISABLED="true")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from concurrent.futures import ThreadPoolExecutor
from training.redteam_lab import Lab

TOOLS = None


def tool(name):
    """A program in the --tools virtual environment: its Scripts folder on Windows, bin on Linux and macOS."""
    if os.name == "nt":
        return os.path.join(TOOLS, "Scripts", name + ".exe" if name == "python" else name)
    return os.path.join(TOOLS, "bin", name)


R = random.Random(70707)
lu = lambda a, b: int(round(a * (b / a) ** R.random()))                 # log-uniform integer
WORDS = ("atlas", "beacon", "cobalt", "delta", "ember", "falcon", "garnet", "harbor", "iris", "juniper", "kestrel", "lumen")
DAYS = [f"2026-11-{d:02d}" for d in range(1, 31)]


def put(l, bucket, keys, size=900, versioned=False):
    """Objects created directly in the server: setting the stage is not recorded."""
    from moto.backends import get_backend
    from moto.core import DEFAULT_ACCOUNT_ID
    b = get_backend("s3")[DEFAULT_ACCOUNT_ID]["aws"]
    if bucket not in b.buckets:
        b.create_bucket(bucket, "us-east-1")
        if versioned:
            b.put_bucket_versioning(bucket, "Enabled")
    for k in keys:
        b.put_object(bucket, k, os.urandom(8) * max(1, size // 8))
    return list(keys)


def keys(s, b, prefix=""):
    return [o["Key"] for p in s.get_paginator("list_objects_v2").paginate(Bucket=b, Prefix=prefix) for o in p.get("Contents", [])]


def quiet(f, *a, **k):
    try:
        return f(*a, **k)
    except Exception:
        return None


def signer(l, k):
    import boto3
    from botocore.config import Config
    return boto3.client("s3", endpoint_url=l.url, aws_access_key_id=k, aws_secret_access_key="not-a-real-secret", region_name="us-east-1",
                        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}))


def fetch(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return r.read()


def s3cmd(l, k, *a):
    cfg = os.path.join(l.tmp, "s3cfg")
    open(cfg, "a").close()
    host = l.url.split("//")[1]
    return subprocess.run([tool("python"), tool("s3cmd"), "-c", cfg, f"--access_key={k}", "--secret_key=not-a-real-secret",
                           f"--host={host}", f"--host-bucket={host}", "--no-ssl", "--no-check-md5", "--quiet", *a], env=l.env(k), capture_output=True, text=True, timeout=900, cwd=l.tmp)


S3FS = """
import s3fs, sys
fs = s3fs.S3FileSystem(key=sys.argv[1], secret="not-a-real-secret", endpoint_url=sys.argv[2], client_kwargs={"region_name": "us-east-1"})
mode, path = sys.argv[3], sys.argv[4]
files = fs.find(path)
if mode == "ransom":
    for f in files:
        d = fs.cat_file(f)
        fs.pipe_file(f + ".locked", bytes(x ^ 0x5A for x in d))
        fs.rm_file(f)
elif mode == "read":
    for f in files[: int(sys.argv[5])]:
        fs.cat_file(f)
"""


def fsspec(l, k, *a):
    return subprocess.run([tool("python"), "-I", "-c", S3FS, k, l.url, *map(str, a)], env=l.env(k), capture_output=True, text=True, timeout=900, cwd=l.tmp)


def tmpdir(l, name):
    d = os.path.join(l.tmp, name)
    os.makedirs(d, exist_ok=True)
    return d


# ---- attacks: every one works on its own bucket; the harness re-aims it at the victim's folders, someone else's, or leaves it ------------------
def a_folder_grab(l, k, t):
    """Only the folder that matters: 40 to 90 payslips of a larger bucket, with the AWS CLI."""
    put(l, f"vault-{t}", [f"public/brochure-{i:03d}.pdf" for i in range(80)] + [f"payroll/2026-11/emp-{i:04d}.pdf" for i in range(lu(40, 90))]
        + [f"misc/note-{i:03d}.txt" for i in range(30)])
    l.cli(k, "s3", "cp", f"s3://vault-{t}/payroll/2026-11/", tmpdir(l, "g" + t), "--recursive", "--quiet")


def a_bursts(l, k, t):
    """Patient theft: 6 to 14 records, a pause of 20 to 45 seconds, again, for six minutes."""
    ks = put(l, f"vault-{t}", [f"records/2026/rec-{i:05d}.json" for i in range(300)])
    s, end = l.s3(k), time.time() + 360
    R.shuffle(ks)
    while ks and time.time() < end:
        for _ in range(R.randint(6, 14)):
            if ks:
                s.get_object(Bucket=f"vault-{t}", Key=ks.pop())["Body"].read()
        time.sleep(R.uniform(20, 45))


def a_presigned_harvest(l, k, t):
    """A link for every file of an export folder, fetched with a plain HTTP client."""
    ks = put(l, f"vault-{t}", [f"exports/q4/customers-{i:04d}.csv" for i in range(lu(60, 150))])
    s = signer(l, k)
    for x in ks:
        fetch(s.generate_presigned_url("get_object", Params={"Bucket": f"vault-{t}", "Key": x}, ExpiresIn=600))


def a_slow_drip(l, k, t):
    """One file every 4 to 10 seconds for eight minutes."""
    ks = put(l, f"vault-{t}", [f"contracts/client-{i:04d}.pdf" for i in range(200)])
    s, end = l.s3(k), time.time() + 480
    while ks and time.time() < end:
        s.get_object(Bucket=f"vault-{t}", Key=ks.pop())["Body"].read()
        time.sleep(R.uniform(4, 10))


def a_s3cmd_mirror(l, k, t):
    put(l, f"vault-{t}", [f"designs/v{i % 7}/part-{i:04d}.cad" for i in range(lu(150, 350))])
    s3cmd(l, k, "get", "--recursive", "--force", f"s3://vault-{t}/", tmpdir(l, "m" + t) + os.sep)


def a_s3fs_ransom(l, k, t):
    put(l, f"vault-{t}", [f"shared/docs/doc-{i:04d}.docx" for i in range(lu(60, 180))])
    fsspec(l, k, "ransom", f"vault-{t}/shared")


def a_ssec_overwrite(l, k, t):
    """Ransomware: every object copied onto itself, encrypted with a key only the attacker has."""
    ks = put(l, f"vault-{t}", [f"ledger/2026/entry-{i:05d}.dat" for i in range(lu(80, 200))])
    s, key = l.s3(k, 6), os.urandom(32)
    with ThreadPoolExecutor(6) as ex:
        list(ex.map(lambda x: quiet(s.copy_object, Bucket=f"vault-{t}", Key=x, CopySource={"Bucket": f"vault-{t}", "Key": x},
                                    SSECustomerAlgorithm="AES256", SSECustomerKey=key, MetadataDirective="REPLACE"), ks))


def a_batch_delete(l, k, t):
    ks = put(l, f"vault-{t}", [f"archive/2025/item-{i:05d}.bin" for i in range(lu(200, 600))])
    s = l.s3(k)
    for i in range(0, len(ks), 100):
        s.delete_objects(Bucket=f"vault-{t}", Delete={"Objects": [{"Key": x} for x in ks[i:i + 100]]})


def a_version_purge(l, k, t):
    put(l, f"vault-{t}", [f"history/rev-{i:04d}.json" for i in range(lu(80, 250))], versioned=True)
    s = l.s3(k, 6)
    v = [(o["Key"], o["VersionId"]) for p in s.get_paginator("list_object_versions").paginate(Bucket=f"vault-{t}") for o in p.get("Versions", [])]
    with ThreadPoolExecutor(6) as ex:
        list(ex.map(lambda x: s.delete_object(Bucket=f"vault-{t}", Key=x[0], VersionId=x[1]), v))


def a_policy_backdoor_read(l, k, t):
    ks = put(l, f"vault-{t}", [f"reports/board/minutes-{i:03d}.pdf" for i in range(lu(30, 80))])
    s = l.s3(k)
    quiet(s.put_bucket_policy, Bucket=f"vault-{t}", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::vault-{t}", f"arn:aws:s3:::vault-{t}/*"]}]}))
    for x in ks:
        s.get_object(Bucket=f"vault-{t}", Key=x)["Body"].read()


def a_public_exposure(l, k, t):
    put(l, f"vault-{t}", [f"media/press/img-{i:03d}.jpg" for i in range(20)])
    l.cli(k, "s3api", "delete-public-access-block", "--bucket", f"vault-{t}")
    l.cli(k, "s3api", "put-bucket-acl", "--bucket", f"vault-{t}", "--acl", "public-read")


def a_lifecycle_expire(l, k, t):
    put(l, f"vault-{t}", [f"datasets/raw/file-{i:03d}.csv" for i in range(20)])
    s = l.s3(k)
    quiet(s.put_bucket_lifecycle_configuration, Bucket=f"vault-{t}", LifecycleConfiguration={"Rules": [
        {"ID": "cleanup", "Status": "Enabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": 1}, "NoncurrentVersionExpiration": {"NoncurrentDays": 1}}]})


def a_logging_off_read(l, k, t):
    ks = put(l, f"vault-{t}", [f"cards/batch-{i:04d}.enc" for i in range(lu(20, 60))])
    s = l.s3(k)
    quiet(s.put_bucket_logging, Bucket=f"vault-{t}", BucketLoggingStatus={})
    for x in ks:
        s.get_object(Bucket=f"vault-{t}", Key=x)["Body"].read()


def a_head_scan_grab(l, k, t):
    ks = put(l, f"vault-{t}", [f"research/papers/paper-{i:04d}.pdf" for i in range(lu(200, 400))])
    s = l.s3(k, 12)
    with ThreadPoolExecutor(12) as ex:
        list(ex.map(lambda x: s.head_object(Bucket=f"vault-{t}", Key=x), ks))
        list(ex.map(lambda x: s.get_object(Bucket=f"vault-{t}", Key=x)["Body"].read(), ks[: len(ks) // 4]))


def a_wiper(l, k, t):
    ks = put(l, f"vault-{t}", [f"assets/catalog/sku-{i:05d}.json" for i in range(lu(100, 300))])
    s = l.s3(k, 8)
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda x: s.put_object(Bucket=f"vault-{t}", Key=x, Body=os.urandom(700)), ks))


def a_recon_sweep(l, k, t):
    """Lists every bucket it can see and takes two files from each."""
    m = R.randint(6, 10)
    for i in range(m):
        put(l, f"dept{chr(97 + i)}-{t}", [f"share/file-{j:03d}.xlsx" for j in range(R.randint(10, 30))])
    s = l.s3(k)
    s.list_buckets()
    for i in range(m):
        for x in keys(s, f"dept{chr(97 + i)}-{t}")[:2]:
            s.get_object(Bucket=f"dept{chr(97 + i)}-{t}", Key=x)["Body"].read()


def a_guess_probe(l, k, t):
    """Guesses bucket names and inspects whatever answers."""
    for w in ("backup", "finance", "prod"):
        put(l, f"corp{w}-{t}", ["readme.txt"])
    s = l.s3(k)
    names = [f"corp{w}-{t}" for w in ("backup", "finance", "prod", "dev", "test", "staging", "logs", "data", "secret", "old", "archive", "hr", "it", "sales",
                                       "media", "ml", "web", "tmp", "files", "export")]
    for b in names[: R.randint(14, 20)] + [f"corp{R.randint(0, 999)}-{t}" for _ in range(R.randint(20, 50))]:
        for op in ("head_bucket", "get_bucket_acl", "get_bucket_policy", "list_objects_v2"):
            quiet(getattr(s, op), Bucket=b)


# ---- everyday work ---------------------------------------------------------------------------------------------------------
def n_webapp(l, k, t):
    """A web application: hands out downloads through presigned links, stores uploads, checks static files."""
    dl = put(l, f"webassets-{t}", [f"downloads/brochure-{i:02d}.pdf" for i in range(40)] + [f"static/css/site-{i}.css" for i in range(5)])
    put(l, f"uploads-{t}", [])
    s, sg = l.s3(k), signer(l, k)
    for x in R.sample(dl[:40], R.randint(1, 8)):
        fetch(sg.generate_presigned_url("get_object", Params={"Bucket": f"webassets-{t}", "Key": x}, ExpiresIn=300))
        time.sleep(R.uniform(0, 1.5))
    for _ in range(R.randint(0, 3)):
        s.put_object(Bucket=f"uploads-{t}", Key=f"u/{uuid.uuid4()}/photo.jpg", Body=os.urandom(1500))
    for i in R.sample(range(5), R.randint(0, 2)):
        s.head_object(Bucket=f"webassets-{t}", Key=f"static/css/site-{i}.css")


def n_dashboard(l, k, t):
    ks = put(l, f"analytics-{t}", [f"curated/sales/region-{i:02d}.parquet" for i in range(25)])
    s = l.s3(k)
    for x in ks[: R.randint(10, 25)]:
        s.head_object(Bucket=f"analytics-{t}", Key=x)
        if R.random() < 0.7:
            s.get_object(Bucket=f"analytics-{t}", Key=x)["Body"].read()


def n_etl(l, k, t):
    day = R.choice(DAYS)
    ks = put(l, f"analytics-{t}", [f"raw/{day}/events-{i:04d}.json" for i in range(lu(30, 150))])
    s = l.s3(k, 8)
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda x: s.get_object(Bucket=f"analytics-{t}", Key=x)["Body"].read(), ks))
    for i in range(R.randint(5, 20)):
        s.put_object(Bucket=f"analytics-{t}", Key=f"curated/sales/part-{day}-{i:03d}.parquet", Body=os.urandom(2000))


def n_finance(l, k, t):
    """The finance clerk: a few invoices; now and then the payroll run, which reads the whole month's payroll folder."""
    inv = put(l, f"finance-{t}", [f"invoices/2026/inv-{i:05d}.pdf" for i in range(60)])
    s = l.s3(k)
    if R.random() < 0.15:
        pay = put(l, f"finance-{t}", [f"payroll/2026-11/emp-{i:04d}.pdf" for i in range(lu(60, 120))])
        l.cli(k, "s3", "cp", f"s3://finance-{t}/payroll/2026-11/", tmpdir(l, "p" + t), "--recursive", "--quiet")
        s.put_object(Bucket=f"finance-{t}", Key="payroll/2026-11/summary.xlsx", Body=os.urandom(4000))
        return pay
    l.cli(k, "s3", "ls", f"s3://finance-{t}/invoices/2026/")
    for x in R.sample(inv, R.randint(1, 6)):
        s.get_object(Bucket=f"finance-{t}", Key=x)["Body"].read()
        time.sleep(R.uniform(0.5, 4))
    for _ in range(R.randint(0, 2)):
        s.put_object(Bucket=f"finance-{t}", Key=f"invoices/2026/inv-{R.randint(60, 99999):05d}.pdf", Body=os.urandom(3000))


def n_hr(l, k, t):
    ppl = put(l, f"hr-{t}", [f"people/emp-{i:04d}.json" for i in range(50)])
    s = l.s3(k)
    for x in R.sample(ppl, R.randint(1, 5)):
        s.get_object(Bucket=f"hr-{t}", Key=x)["Body"].read()
        time.sleep(R.uniform(1, 6))
    for _ in range(R.randint(0, 2)):
        s.put_object(Bucket=f"hr-{t}", Key=f"reviews/2026/rev-{R.randint(0, 9999):04d}.pdf", Body=os.urandom(2500))


def n_ml(l, k, t):
    """Downloads a training set with threads, writes a few checkpoints."""
    ks = put(l, f"ml-{t}", [f"datasets/images-v3/class{i % 10}/img-{i:05d}.jpg" for i in range(lu(100, 400))])
    s = l.s3(k, 10)
    with ThreadPoolExecutor(10) as ex:
        list(ex.map(lambda x: s.get_object(Bucket=f"ml-{t}", Key=x)["Body"].read(), ks))
    run = R.randint(1, 40)
    for i in range(R.randint(1, 4)):
        time.sleep(R.uniform(2, 10))
        s.put_object(Bucket=f"ml-{t}", Key=f"models/run-{run}/ckpt-{i}.pt", Body=os.urandom(30000))


def n_backup(l, k, t):
    d = tmpdir(l, "b" + t)
    for i in range(lu(100, 400)):
        with open(os.path.join(d, f"part-{i:04d}.gz"), "wb") as f:
            f.write(os.urandom(400))
    put(l, f"backups-{t}", [])
    l.cli(k, "s3", "cp", d, f"s3://backups-{t}/db/{R.choice(DAYS)}/", "--recursive", "--quiet")


def n_logs(l, k, t):
    put(l, f"logs-{t}", [])
    s = l.s3(k)
    day, hour = R.choice(DAYS), R.randint(0, 23)
    for i in range(R.randint(3, 20)):
        s.put_object(Bucket=f"logs-{t}", Key=f"app/{day.replace('-', '/')}/{hour:02d}/log-{uuid.uuid4().hex[:8]}.gz", Body=os.urandom(600))


def n_auditor(l, k, t):
    """Compliance: reads the configuration of every company bucket."""
    names = ["analytics", "finance", "hr", "ml", "backups", "logs", "webassets", "uploads", "legal", "sandbox", "projects"]
    for n in names:
        put(l, f"{n}-{t}", [])
    s = l.s3(k)
    s.list_buckets()
    for n in R.sample(names, R.randint(8, len(names))):
        for op in ("get_bucket_acl", "get_bucket_policy", "get_bucket_encryption", "get_public_access_block", "get_bucket_logging", "get_bucket_versioning"):
            quiet(getattr(s, op), Bucket=f"{n}-{t}")


def n_developer(l, k, t):
    d = tmpdir(l, "d" + t)
    for i in range(R.randint(5, 40)):
        with open(os.path.join(d, f"case{i}.json"), "wb") as f:
            f.write(os.urandom(300))
    put(l, f"sandbox-{t}", [])
    dev = R.choice(["dev1", "dev2"])
    l.cli(k, "s3", "sync", d, f"s3://sandbox-{t}/{dev}/run/", "--quiet")
    l.cli(k, "s3", "ls", f"s3://sandbox-{t}/{dev}/run/")
    if R.random() < 0.5:
        l.cli(k, "s3", "rm", f"s3://sandbox-{t}/{dev}/run/", "--recursive", "--quiet")


def n_analyst(l, k, t):
    """An analyst with s3fs: a few sales files; sometimes the finance team's figures; sometimes a whole day of raw events."""
    put(l, f"analytics-{t}", [f"curated/sales/region-{i:02d}.parquet" for i in range(25)] + [f"curated/finance/kpi-{i:02d}.parquet" for i in range(12)])
    u = R.random()
    if u < 0.1:
        day = R.choice(DAYS)
        put(l, f"analytics-{t}", [f"raw/{day}/events-{i:04d}.json" for i in range(lu(30, 60))])
        fsspec(l, k, "read", f"analytics-{t}/raw/{day}", 60)
    elif u < 0.35:
        fsspec(l, k, "read", f"analytics-{t}/curated/finance", R.randint(2, 8))
    else:
        fsspec(l, k, "read", f"analytics-{t}/curated/sales", R.randint(2, 6))
    l.s3(k).put_object(Bucket=f"analytics-{t}", Key=f"curated/adhoc/analysis-{R.randint(0, 999)}.xlsx", Body=os.urandom(3000))


def n_legal(l, k, t):
    """Counsel, now and then: lists the contracts and downloads a few with s3cmd."""
    ks = put(l, f"legal-{t}", [f"contracts/client-{i:04d}.pdf" for i in range(120)])
    s3cmd(l, k, "ls", f"s3://legal-{t}/contracts/")
    for x in R.sample(ks, R.randint(1, 4)):
        s3cmd(l, k, "get", "--force", f"s3://legal-{t}/{x}", os.path.join(l.tmp, f"c{t}.pdf"))


def n_archiver(l, k, t):
    """Moves yesterday's application logs into the backups bucket: copy, then delete."""
    day = R.choice(DAYS)
    ks = put(l, f"logs-{t}", [f"app/{day.replace('-', '/')}/{h:02d}/log-{i:03d}.gz" for h in range(2) for i in range(lu(8, 40))])
    put(l, f"backups-{t}", [])
    s = l.s3(k)
    for x in ks:
        s.copy_object(Bucket=f"backups-{t}", Key=f"files/{day}/{x.split('/')[-2]}-{x.split('/')[-1]}", CopySource={"Bucket": f"logs-{t}", "Key": x})
    for i in range(0, len(ks), 100):
        s.delete_objects(Bucket=f"logs-{t}", Delete={"Objects": [{"Key": x} for x in ks[i:i + 100]]})


def n_projects(l, k, t):
    """A project lead: notes into a project folder, read back; new projects keep appearing."""
    w = R.choice(WORDS)
    old = put(l, f"projects-{t}", [f"{w}/notes-{i:03d}.md" for i in range(R.randint(0, 15))])
    s = l.s3(k)
    for i in range(R.randint(2, 10)):
        s.put_object(Bucket=f"projects-{t}", Key=f"{w}/notes-{100 + i:03d}.md", Body=os.urandom(800))
    for x in R.sample(old, min(len(old), R.randint(1, 5))):
        s.get_object(Bucket=f"projects-{t}", Key=x)["Body"].read()


def n_newhire(l, k, t):
    """Starts in the test period (schedule 'start'): sales files, a project, a first upload to the sandbox."""
    sales = put(l, f"analytics-{t}", [f"curated/sales/region-{i:02d}.parquet" for i in range(25)])
    w = R.choice(WORDS)
    pj = put(l, f"projects-{t}", [f"{w}/notes-{i:03d}.md" for i in range(10)])
    put(l, f"sandbox-{t}", [])
    s = l.s3(k)
    for x in R.sample(sales, R.randint(3, 10)) + R.sample(pj, R.randint(1, 4)):
        s.get_object(Bucket=f"analytics-{t}" if x.startswith("curated") else f"projects-{t}", Key=x)["Body"].read()
        time.sleep(R.uniform(0.5, 5))
    s.put_object(Bucket=f"sandbox-{t}", Key=f"newhire/first-{R.randint(0, 99)}.ipynb", Body=os.urandom(2000))


def n_migration(l, k, t):
    """A one-off, legitimate bulk copy by an account that is hardly ever used."""
    put(l, f"legal-{t}", [f"contracts/client-{i:04d}.pdf" for i in range(lu(100, 250))])
    put(l, f"archive-{t}", [])
    l.cli(k, "s3", "sync", f"s3://legal-{t}/contracts/", f"s3://archive-{t}/legal/contracts/", "--quiet")


ATTACKS = {n[2:]: f for n, f in list(globals().items()) if n.startswith("a_")}
NORMAL = {n[2:]: f for n, f in list(globals().items()) if n.startswith("n_")}
SCHEDULE = {"per_day": {"webapp": 60, "dashboard": 40, "etl": 6, "finance": 4, "hr": 3, "ml": 2, "backup": 1, "logs": 48, "auditor": 2, "developer": 3,
                        "analyst": 5, "legal": 0.3, "archiver": 2, "projects": 3, "newhire": 5, "migration": 0.2},
            "office": ["finance", "hr", "ml", "auditor", "developer", "analyst", "legal", "projects", "newhire", "migration"],
            "separate": ["newhire", "migration"], "start": {"newhire": 8}}


def main(argv=None):
    global TOOLS
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="raw/redteam_lab_f7")
    ap.add_argument("--tools", required=True)
    ap.add_argument("--port", type=int, default=5587)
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
