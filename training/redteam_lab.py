"""OFFLINE. Real tools (AWS CLI, boto3, s3transfer) against a LOCAL S3 server, recorded as CloudTrail-shaped events.

  python training/redteam_lab.py --out raw/redteam_lab          # about 10 minutes; needs: pip install "moto[server]" and the AWS CLI

Nothing here can reach AWS: the server listens on 127.0.0.1, every client gets that endpoint and made-up credentials, and the
metadata service is disabled.  The lab exists because public object-level attack logs hardly exist: these traces show what real
tools do (listing, concurrency, retries, copies, version deletes), not what our generator imagines.  Each scenario is run
several times; one JSONL file per run.  Evaluation places the runs on a calendar (training/final_eval.py)."""
import argparse, json, os, random, re, shutil, subprocess, sys, tempfile, threading, time, uuid
from datetime import datetime, timezone
from urllib.parse import parse_qs, unquote, unquote_plus
from xml.etree import ElementTree as ET

ACCOUNT = "111122223333"
BUCKET_Q = {"acl": "Acl", "policy": "Policy", "versioning": "Versioning", "location": "Location", "encryption": "Encryption",
            "publicAccessBlock": "PublicAccessBlock", "logging": "Logging", "lifecycle": "Lifecycle", "cors": "Cors", "website": "Website",
            "tagging": "Tagging", "replication": "Replication", "policyStatus": "PolicyStatus", "ownershipControls": "OwnershipControls",
            "notification": "Notification", "requestPayment": "RequestPayment", "accelerate": "AccelerateConfiguration", "object-lock": "ObjectLockConfiguration"}


def xml_dict(e):
    out = {}
    for c in e:
        k, v = c.tag.split("}")[-1], (xml_dict(c) if len(c) else (c.text or ""))
        out[k] = (out[k] if isinstance(out[k], list) else [out[k]]) + [v] if k in out else v
    return out


class Recorder:
    """WSGI middleware: forwards to the S3 server and writes what CloudTrail would have recorded."""
    def __init__(self, app, latency=(0.02, 0.07)):
        self.app, self.lat, self.lock, self.sink, self.on = app, latency, threading.Lock(), {}, False

    def __call__(self, env, start):
        body = b""
        if self.on:
            n = int(env.get("CONTENT_LENGTH") or 0)
            if n and n < 4_000_000:
                import io
                body = env["wsgi.input"].read(n)
                env["wsgi.input"] = io.BytesIO(body)
            time.sleep(random.uniform(*self.lat))
        st = {}

        def sr(status, headers, exc=None):
            st["code"], st["len"] = int(status.split()[0]), int(dict((k.lower(), v) for k, v in headers).get("content-length") or 0)
            return start(status, headers, exc) if exc else start(status, headers)
        out = self.app(env, sr)
        if self.on:
            try:
                self.record(env, body, st)
            except Exception as e:                                        # never disturb the tools, but do not hide a recorder bug
                print("recorder:", repr(e), file=sys.stderr)
        return out

    def record(self, env, body, st):
        m = re.search(r"Credential=([A-Z0-9]+)/", env.get("HTTP_AUTHORIZATION", "")) or re.search(r"X-Amz-Credential=([A-Z0-9]+)", env.get("QUERY_STRING", ""))
        key_id = m.group(1) if m else None
        path = unquote(env.get("PATH_INFO", "/")).lstrip("/")
        bucket, _, key = path.partition("/")
        q = {k: v[0] for k, v in parse_qs(env.get("QUERY_STRING", ""), keep_blank_values=True).items()}
        meth, hd = env["REQUEST_METHOD"], {k[5:].lower().replace("_", "-"): v for k, v in env.items() if k.startswith("HTTP_X_AMZ_")}
        rp, names = {"bucketName": bucket} if bucket else {}, []
        if key:
            rp["key"] = key
        rp.update({k: v for k, v in hd.items() if k.startswith(("x-amz-acl", "x-amz-grant", "x-amz-server-side", "x-amz-copy-source", "x-amz-bypass"))
                   and "key-md5" not in k and not k.endswith("customer-key")})
        conf = next((BUCKET_Q[k] for k in q if k in BUCKET_Q), None)
        if not bucket:
            names = ["ListBuckets"]
        elif not key:
            if meth == "HEAD":
                names = ["HeadBucket"]
            elif meth == "GET":
                names = ["GetBucket" + conf if conf else "ListObjectVersions" if "versions" in q else "ListMultipartUploads" if "uploads" in q else "ListObjects"]
            elif meth == "DELETE":
                names = ["DeleteBucket" + (conf or "")]
            elif meth == "PUT":
                names = ["PutBucket" + conf if conf else "CreateBucket"]
                if conf == "Policy":
                    rp["bucketPolicy"] = json.loads(body or b"{}")
                elif body.strip().startswith(b"<"):
                    x = ET.fromstring(body)
                    rp[x.tag.split("}")[-1]] = xml_dict(x)
            elif meth == "POST" and "delete" in q:
                names = ["DeleteObjects"]
                for o in ET.fromstring(body):
                    if o.tag.endswith("Object"):
                        d = xml_dict(o)
                        names.append(("DeleteObject", {"bucketName": bucket, "key": d.get("Key"), **({"versionId": d["VersionId"]} if d.get("VersionId") else {})}))
        elif meth == "GET":
            names = ["GetObjectAcl" if "acl" in q else "GetObjectTagging" if "tagging" in q else "GetObject"]
        elif meth == "HEAD":
            names = ["HeadObject"]
        elif meth == "PUT":
            names = ["UploadPart" if "partNumber" in q else "PutObjectAcl" if "acl" in q else "CopyObject" if "x-amz-copy-source" in hd else "PutObject"]
        elif meth == "DELETE":
            names = ["DeleteObject"]
            if q.get("versionId"):
                rp["versionId"] = q["versionId"]
        elif meth == "POST":
            names = ["CreateMultipartUpload" if "uploads" in q else "CompleteMultipartUpload" if "uploadId" in q else "PostObject"]
        ae = {"bytesTransferredOut": st.get("len", 0) if names == ["GetObject"] else 0, "bytesTransferredIn": int(env.get("CONTENT_LENGTH") or 0),
              # as CloudTrail records it: a presigned link carries its signature in the query string (recorded from 2026-12-02 on)
              "AuthenticationMethod": "QueryString" if re.search(r"(^|&)(X-Amz-Signature|Signature)=", env.get("QUERY_STRING", "")) else "AuthHeader"}
        if "x-amz-server-side-encryption-customer-algorithm" in hd:
            ae["SSEApplied"] = "SSE_C"
        err = None if st.get("code", 200) < 400 else "AccessDenied" if st["code"] == 403 else "NoSuchKey" if st["code"] == 404 else "ClientError"
        now = time.time()
        with self.lock:
            sink = self.sink.get(key_id)
            if sink is None:
                return
            for n in names:
                name, p = n if isinstance(n, tuple) else (n, rp)
                e = {"t": now, "eventTime": datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "eventSource": "s3.amazonaws.com",
                     "eventName": name, "requestParameters": p, "additionalEventData": ae, "recipientAccountId": ACCOUNT, "eventID": str(uuid.uuid4()),
                     "userAgent": env.get("HTTP_USER_AGENT", "")[:120], "userIdentity": {"type": "IAMUser", "accountId": ACCOUNT, "arn": f"arn:aws:iam::{ACCOUNT}:user/LAB"}}
                if err:
                    e["errorCode"] = err
                sink.append(e)


class Lab:
    def __init__(self, port):
        from moto.server import DomainDispatcherApplication, create_backend_app
        from werkzeug.serving import make_server
        import logging
        logging.getLogger("werkzeug").setLevel(logging.ERROR)
        self.url = f"http://127.0.0.1:{port}"
        self.rec = Recorder(DomainDispatcherApplication(create_backend_app))
        self.srv = make_server("127.0.0.1", port, self.rec, threaded=True)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.tmp = tempfile.mkdtemp(prefix="s3lab")
        self.aws = shutil.which("aws") or r"C:\Program Files\Amazon\AWSCLIV2\aws.exe"
        self.n, self.lock = 0, threading.Lock()

    def env(self, key):
        e = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
        e.update(AWS_ACCESS_KEY_ID=key, AWS_SECRET_ACCESS_KEY="not-a-real-secret", AWS_DEFAULT_REGION="us-east-1", AWS_ENDPOINT_URL=self.url,
                 AWS_EC2_METADATA_DISABLED="true", AWS_CONFIG_FILE=os.path.join(self.tmp, "none"), AWS_SHARED_CREDENTIALS_FILE=os.path.join(self.tmp, "none2"),
                 AWS_CLI_AUTO_PROMPT="off", AWS_PAGER="")
        return e

    def cli(self, key, *a, ok=True):
        r = subprocess.run([self.aws, *a, "--endpoint-url", self.url], env=self.env(key), capture_output=True, text=True, timeout=600, cwd=self.tmp)
        if ok and r.returncode not in (0, 1, 2):
            print("cli", a[:3], r.returncode, r.stderr[:200], file=sys.stderr)
        return r

    def s3(self, key, workers=10):
        import boto3
        from botocore.config import Config
        return boto3.client("s3", endpoint_url=self.url, aws_access_key_id=key, aws_secret_access_key="not-a-real-secret", region_name="us-east-1",
                            config=Config(s3={"addressing_style": "path"}, max_pool_connections=workers + 2, retries={"max_attempts": 2}))

    def run(self, name, kind, fn, sinkdir):
        """One recorded run with its own credentials and its own buckets."""
        with self.lock:
            self.n += 1
            n = self.n
        key, tag = f"AKIALAB{n:09d}", f"r{n}"
        log = []
        self.rec.sink[key] = log
        t = time.time()
        try:
            fn(self, key, tag)
        except Exception as e:
            print(f"{name}: {e!r}", file=sys.stderr)
        with open(os.path.join(sinkdir, f"{kind}.{name}.{n:03d}.jsonl"), "w", encoding="utf8") as f:
            f.write("\n".join(json.dumps(e) for e in log))
        print(f"{kind:7s}{name:22s} run {n:3d}: {len(log):5d} events in {time.time() - t:5.0f}s", flush=True)

    def fill(self, bucket, n, size=900, prefix="", versioned=False, per_dir=40):
        from moto.backends import get_backend
        from moto.core import DEFAULT_ACCOUNT_ID
        b = get_backend("s3")[DEFAULT_ACCOUNT_ID]["aws"]
        if bucket not in b.buckets:
            b.create_bucket(bucket, "us-east-1")
            if versioned:
                b.put_bucket_versioning(bucket, "Enabled")
        for i in range(n):
            b.put_object(bucket, f"{prefix}d{i // per_dir:03d}/file{i:05d}.csv", os.urandom(8) * (size // 8))


# ---- attacks -------------------------------------------------------------------------------------------------------------
def a_sync_down(l, k, t):
    l.fill(f"hr-{t}", random.randint(250, 700)); l.cli(k, "s3", "ls"); l.cli(k, "s3", "sync", f"s3://hr-{t}", os.path.join(l.tmp, t), "--quiet")


def a_cp_recursive(l, k, t):
    l.fill(f"fin-{t}", random.randint(120, 400)); l.cli(k, "s3", "cp", f"s3://fin-{t}", os.path.join(l.tmp, t), "--recursive", "--quiet")


def a_rm_recursive(l, k, t):
    l.fill(f"bak-{t}", random.randint(150, 500)); l.cli(k, "s3", "rm", f"s3://bak-{t}", "--recursive", "--quiet")


def a_mv_bucket(l, k, t):
    l.fill(f"src-{t}", random.randint(100, 300)); l.fill(f"dst-{t}", 0); l.cli(k, "s3", "mv", f"s3://src-{t}", f"s3://dst-{t}", "--recursive", "--quiet")


def a_copy_out(l, k, t):
    l.fill(f"crown-{t}", random.randint(150, 400)); l.fill(f"drop-{t}", 0); l.cli(k, "s3", "sync", f"s3://crown-{t}", f"s3://drop-{t}", "--quiet")


def a_ssec_inplace(l, k, t):
    """Codefinger pattern: copy every object onto itself with a customer key."""
    l.fill(f"data-{t}", random.randint(60, 200))
    s, key = l.s3(k), os.urandom(32)
    for p in s.get_paginator("list_objects_v2").paginate(Bucket=f"data-{t}"):
        for o in p.get("Contents", []):
            s.copy_object(Bucket=f"data-{t}", Key=o["Key"], CopySource={"Bucket": f"data-{t}", "Key": o["Key"]}, MetadataDirective="REPLACE", Metadata={"x": "1"},
                          SSECustomerAlgorithm="AES256", SSECustomerKey=key)


def a_ransom_classic(l, k, t):
    """Read, write encrypted copy, delete original, leave a note."""
    l.fill(f"docs-{t}", random.randint(60, 180))
    s = l.s3(k)
    for p in s.get_paginator("list_objects_v2").paginate(Bucket=f"docs-{t}"):
        for o in p.get("Contents", []):
            d = s.get_object(Bucket=f"docs-{t}", Key=o["Key"])["Body"].read()
            s.put_object(Bucket=f"docs-{t}", Key=o["Key"] + ".locked", Body=bytes(x ^ 0x5A for x in d))
            s.delete_object(Bucket=f"docs-{t}", Key=o["Key"])
    s.put_object(Bucket=f"docs-{t}", Key="HOW_TO_RECOVER_YOUR_FILES.txt", Body=b"pay")


def a_version_wipe(l, k, t):
    l.fill(f"ver-{t}", random.randint(150, 400), versioned=True)
    s = l.s3(k)
    for p in s.get_paginator("list_object_versions").paginate(Bucket=f"ver-{t}"):
        v = [{"Key": o["Key"], "VersionId": o["VersionId"]} for o in p.get("Versions", [])]
        for i in range(0, len(v), 1000):
            s.delete_objects(Bucket=f"ver-{t}", Delete={"Objects": v[i:i + 1000]})


def a_suspend_then_delete(l, k, t):
    l.fill(f"arch-{t}", random.randint(60, 200), versioned=True)
    l.cli(k, "s3api", "put-bucket-versioning", "--bucket", f"arch-{t}", "--versioning-configuration", "Status=Suspended")
    l.cli(k, "s3", "rm", f"s3://arch-{t}", "--recursive", "--quiet")


def a_policy_backdoor(l, k, t):
    l.fill(f"cust-{t}", 30)
    pol = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "s3:*",
                                                   "Resource": [f"arn:aws:s3:::cust-{t}", f"arn:aws:s3:::cust-{t}/*"]}]}
    l.cli(k, "s3api", "get-bucket-policy", "--bucket", f"cust-{t}")
    l.cli(k, "s3api", "put-bucket-policy", "--bucket", f"cust-{t}", "--policy", json.dumps(pol))


def a_lifecycle_nuke(l, k, t):
    l.fill(f"logs-{t}", 30)
    c = {"Rules": [{"ID": "x", "Status": "Enabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": 1}}]}
    l.cli(k, "s3api", "put-bucket-lifecycle-configuration", "--bucket", f"logs-{t}", "--lifecycle-configuration", json.dumps(c))


def a_enumerate(l, k, t):
    for i in range(12):
        l.fill(f"app{i}-{t}", 2)
    s = l.s3(k)
    s.list_buckets()
    for i in range(12):
        for op in ("get_bucket_acl", "get_bucket_policy", "get_bucket_versioning", "get_bucket_location", "get_bucket_encryption", "get_public_access_block",
                   "get_bucket_logging", "get_bucket_lifecycle_configuration", "get_bucket_cors", "get_bucket_website", "get_bucket_tagging", "list_objects_v2"):
            try:
                getattr(s, op)(Bucket=f"app{i}-{t}")
            except Exception:
                pass


def a_fast_threads(l, k, t):
    """A custom downloader with 24 threads."""
    from concurrent.futures import ThreadPoolExecutor
    n = random.randint(400, 900)
    l.fill(f"lake-{t}", n)
    s = l.s3(k, 24)
    keys = [o["Key"] for p in s.get_paginator("list_objects_v2").paginate(Bucket=f"lake-{t}") for o in p.get("Contents", [])]
    with ThreadPoolExecutor(24) as ex:
        list(ex.map(lambda x: s.get_object(Bucket=f"lake-{t}", Key=x)["Body"].read(), keys))


def a_slow_drip(l, k, t):
    """Patient theft: one object every 3-5 seconds for seven minutes."""
    l.fill(f"drip-{t}", 160)
    s = l.s3(k)
    keys = [o["Key"] for p in s.get_paginator("list_objects_v2").paginate(Bucket=f"drip-{t}") for o in p.get("Contents", [])]
    end = time.time() + 420
    for x in keys:
        if time.time() > end:
            break
        s.get_object(Bucket=f"drip-{t}", Key=x)["Body"].read()
        time.sleep(random.uniform(3, 5))


# ---- everyday work ---------------------------------------------------------------------------------------------------------
def n_deploy(l, k, t):
    d = os.path.join(l.tmp, "site" + t)
    os.makedirs(d)
    for i in range(random.randint(15, 60)):
        with open(os.path.join(d, f"page{i}.html"), "wb") as f:
            f.write(os.urandom(600))
    l.fill(f"web-{t}", random.randint(0, 8)); l.cli(k, "s3", "sync", d, f"s3://web-{t}", "--delete", "--quiet")


def n_analyst(l, k, t):
    l.fill(f"rep-{t}", 60)
    for _ in range(random.randint(1, 4)):
        l.cli(k, "s3", "ls", f"s3://rep-{t}/")
        i = random.randint(0, 59)
        l.cli(k, "s3", "cp", f"s3://rep-{t}/d{i // 40:03d}/file{i:05d}.csv", os.path.join(l.tmp, f"{t}.csv"), "--quiet")


def n_etl(l, k, t):
    l.fill(f"raw-{t}", random.randint(20, 60)); l.fill(f"out-{t}", 0)
    s = l.s3(k)
    for p in s.get_paginator("list_objects_v2").paginate(Bucket=f"raw-{t}"):
        for o in p.get("Contents", []):
            b = s.get_object(Bucket=f"raw-{t}", Key=o["Key"])["Body"].read()
            if random.random() < 0.3:
                s.put_object(Bucket=f"out-{t}", Key="agg/" + o["Key"], Body=b[:100])


def n_backup(l, k, t):
    l.fill(f"prod-{t}", random.randint(40, 120)); l.fill(f"safe-{t}", 0); l.cli(k, "s3", "sync", f"s3://prod-{t}", f"s3://safe-{t}", "--quiet")


def n_webapp(l, k, t):
    l.fill(f"media-{t}", 200)
    s = l.s3(k)
    end = time.time() + 90
    while time.time() < end:
        i = random.randint(0, 199)
        s.get_object(Bucket=f"media-{t}", Key=f"d{i // 40:03d}/file{i:05d}.csv")
        if random.random() < 0.15:
            s.put_object(Bucket=f"media-{t}", Key=f"up/{uuid.uuid4()}", Body=b"x" * 500)
        time.sleep(random.expovariate(1.5))


def n_admin(l, k, t):
    l.fill(f"adm-{t}", 5)
    s = l.s3(k)
    s.list_buckets()
    for op in ("get_bucket_acl", "get_bucket_versioning", "get_bucket_location", "get_bucket_encryption"):
        try:
            getattr(s, op)(Bucket=f"adm-{t}")
        except Exception:
            pass
    s.put_bucket_tagging(Bucket=f"adm-{t}", Tagging={"TagSet": [{"Key": "team", "Value": "x"}]})


def n_cleanup(l, k, t):
    l.fill(f"tmp-{t}", random.randint(20, 80), prefix="scratch/"); l.cli(k, "s3", "rm", f"s3://tmp-{t}/scratch/", "--recursive", "--quiet")


ATTACKS = {f.__name__[2:]: f for f in (a_sync_down, a_cp_recursive, a_rm_recursive, a_mv_bucket, a_copy_out, a_ssec_inplace, a_ransom_classic, a_version_wipe,
                                       a_suspend_then_delete, a_policy_backdoor, a_lifecycle_nuke, a_enumerate, a_fast_threads, a_slow_drip)}
NORMAL = {f.__name__[2:]: f for f in (n_deploy, n_analyst, n_etl, n_backup, n_webapp, n_admin, n_cleanup)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="raw/redteam_lab")
    ap.add_argument("--port", type=int, default=5577)
    ap.add_argument("--attack-runs", type=int, default=3)
    ap.add_argument("--normal-runs", type=int, default=6)
    ap.add_argument("--only")
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    random.seed(20261201)
    lab = Lab(a.port)
    lab.rec.on = True
    from concurrent.futures import ThreadPoolExecutor
    jobs = [(n, "attack", f) for n, f in ATTACKS.items() for _ in range(a.attack_runs)] + [(n, "normal", f) for n, f in NORMAL.items() for _ in range(a.normal_runs)]
    jobs = [j for j in jobs if not a.only or j[0] in a.only.split(",")]
    try:
        with ThreadPoolExecutor(4) as ex:
            list(ex.map(lambda j: lab.run(*j, a.out), jobs))
    finally:
        lab.srv.shutdown()
        shutil.rmtree(lab.tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
