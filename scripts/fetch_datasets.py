"""Download the public datasets that actually contain CloudTrail S3 DATA events.

    python scripts/fetch_datasets.py            # list what is available and what it is good for
    python scripts/fetch_datasets.py flaws      # one source
    python scripts/fetch_datasets.py --all

Everything lands under raw/<name>/. Each source is tagged with the only honest use for it:
  TRAIN  - enough benign volume and per-principal history to fit a model
  TEST   - real attack positives, too small / too narrow to train on
  EVAL   - evaluation sources of contract 1.3 (training/final_eval.py); kept as archives in raw/_dl, read in place, never extracted
Splunk's GitHub files are Git LFS pointers over raw.githubusercontent.com, so they are pulled from
media.githubusercontent.com, which serves the real bytes.
"""
import io, json, os, sys, tarfile, urllib.request, zipfile

UA = {"User-Agent": "s3-sentinel-dataset-fetcher"}
SPLUNK = "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques"
GIT = "https://codeload.github.com/{}/zip/refs/heads/main"
OTRF = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/aws"

SOURCES = {
    "ariel": ("TRAIN", "ArielCyber cloud_log_sampling: 662 benign windows + 40 labelled real attack windows",
              None),      # handled by the existing scripts/fetch_public_dataset.py
    "flaws": ("TRAIN", "flaws.cloud: 1.94M real CloudTrail events, 2017-2020, anonymised, many real attackers",
              "https://summitroute.com/downloads/flaws_cloudtrail_logs.tar"),
    "honeybucket": ("TEST", "OTRF honeypot bucket: 301 real probes, 284 of them anonymous",
                    f"{OTRF}/discovery/aws_s3_honeybucketlogs.zip"),
    "ec2_proxy_exfil": ("TEST", "OTRF S3 exfil via EC2 proxy (11 S3 events; Logstash @timestamp export)",
                        f"{OTRF}/collection/ec2_proxy_s3_exfiltration.zip"),
    "splunk_exfil": ("TEST", "Splunk T1530: 100 GetObject in one minute, one principal, no benign background",
                     f"{SPLUNK}/T1530/aws_exfil_high_no_getobject/cloudtrail.json"),
    "splunk_kms_reencrypt": ("TEST", "Splunk T1486: 2 CopyObject calls with SSE-KMS",
                             f"{SPLUNK}/T1486/s3_file_encryption/aws_cloudtrail_events.json"),
    "splunk_bucket_delete": ("TEST", "Splunk T1485: bucket decommissioning (create / policy / delete bucket)",
                             f"{SPLUNK}/T1485/decommissioned_buckets/cloudtrail.json"),
    "splunk_bucket_versioning": ("TEST", "Splunk T1490: bucket versioning suspended",
                                 f"{SPLUNK}/T1490/aws_bucket_version/cloudtrail.json"),
    "splunk_public_bucket": ("TEST", "Splunk T1530: bucket ACL made public",
                             f"{SPLUNK}/T1530/aws_s3_public_bucket/aws_cloudtrail_events.json"),
    "splunk_lifecycle": ("TEST", "Splunk T1562.008: log-bucket lifecycle tampering",
                         f"{SPLUNK}/T1562.008/put_bucketlifecycle/aws_cloudtrail_events.json"),
    "splunk_snapshot_exfil": ("TEST", "Splunk T1537: EC2 snapshots (no S3 events: expected to be unusable)",
                              f"{SPLUNK}/T1537/aws_snapshot_exfil/aws_cloudtrail_events.json"),
    "splunk_datasync_exfil": ("TEST", "Splunk T1119: DataSync / replication set-up (no object reads)",
                              f"{SPLUNK}/T1119/aws_exfil_datasync/cloudtrail.json"),
    "panther": ("EVAL", "Panther detection rules: 59 S3 test events, positive and negative, written by other people",
                GIT.format("panther-labs/panther-analysis")),
    "invictus": ("EVAL", "Invictus IR / Stratus Red Team in a real AWS account: 271 S3 events, control-plane attacks",
                 GIT.format("invictus-ir/aws_dataset")),
    "suzaku": ("EVAL", "Suzaku samples (260 MB): SANS 504 lab, four days of a real account, log delivery and its owner",
               GIT.format("Yamato-Security/suzaku-sample-data")),
    "botsv3": ("EVAL", "Splunk BOTSv3 (320 MB): simulated company, 912 CloudTrail S3 events and 1,278 access-log lines, one day",
               "https://botsdataset.s3.amazonaws.com/botsv3/botsv3_data_set.tgz"),
}


def keep_s3_only(tar_bytes, dst):
    """flaws.cloud ships 1.94M events of which only ~88k are S3; keep those and drop 240 MB of noise."""
    import gzip
    kept = total = 0
    recs = []
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as t:
        for m in sorted(t.getmembers(), key=lambda m: m.name):
            if not m.name.endswith(".json.gz"):
                continue
            with gzip.open(t.extractfile(m), "rt", encoding="utf-8", errors="replace") as f:
                d = json.load(f)
            rs = d["Records"] if isinstance(d, dict) else d
            total += len(rs)
            recs += [r for r in rs if r.get("eventSource") == "s3.amazonaws.com"]
    kept = len(recs)
    recs.sort(key=lambda r: str(r.get("eventTime")))
    with gzip.open(dst, "wt", encoding="utf-8") as f:
        json.dump({"Records": recs}, f)
    print(f"  kept {kept:,} S3 events out of {total:,} total -> {dst}")
    print("  NOTE: flaws.cloud has ZERO object-level events (no GetObject/PutObject/DeleteObject).")
    print("        It is real RECON + denied-probe traffic, not an exfiltration baseline.")


def get(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=1800) as r:
        return r.read()


def fetch(name):
    kind, desc, url = SOURCES[name]
    if kind == "EVAL":
        path = f"raw/_dl/{name}{'.tgz' if url.endswith('.tgz') else '.zip'}"
        os.makedirs("raw/_dl", exist_ok=True)
        if os.path.exists(path):
            print(f"{name}: already in {path}, skipped")
        else:
            print(f"[{kind}] {name}: downloading...")
            blob = get(url)
            with open(path, "wb") as f:
                f.write(blob)
            print(f"  {len(blob):,} bytes -> {path}")
        if name == "botsv3" and not os.path.exists("raw/botsv3/cloudtrail_s3.json.gz"):
            import subprocess
            subprocess.run([sys.executable, os.path.join("scripts", "convert_botsv3.py"), path, "raw/botsv3"], check=True)
        return
    out = os.path.join("raw", name)
    os.makedirs(out, exist_ok=True)
    if name == "ariel":
        import subprocess
        os.rmdir(out)
        if not all(os.path.exists(f"raw/{f}.json") for f in ("base", "train_labeled", "merged_cloudtrail")):
            subprocess.run([sys.executable, os.path.join("scripts", "fetch_public_dataset.py")], check=True)
        return
    if os.listdir(out):
        print(f"{name}: already in {out}, skipped")
        return
    print(f"[{kind}] {name}: downloading...")
    blob = get(url)
    print(f"  {len(blob):,} bytes")
    if name == "flaws":
        keep_s3_only(blob, os.path.join(out, "s3_events.json.gz"))
    elif url.endswith(".tar"):
        with tarfile.open(fileobj=io.BytesIO(blob)) as t:
            t.extractall(out, filter="data")          # filter= refuses absolute/parent paths
    elif url.endswith(".zip"):
        zipfile.ZipFile(io.BytesIO(blob)).extractall(out)
    else:
        with open(os.path.join(out, os.path.basename(url)), "wb") as f:
            f.write(blob)
    if name == "honeybucket":
        import subprocess
        csvs = [os.path.join(r, f) for r, _, fs in os.walk(out) for f in fs if f.lower().endswith(".csv")]
        subprocess.run([sys.executable, os.path.join("scripts", "convert_honeybucket.py"), csvs[0],
                        os.path.join(out, "events.json")], check=True)
    print(f"  -> {out}")


def main(argv):
    if not argv:
        print(__doc__)
        print(f"{'name':24s} {'use':6s} description")
        for n, (k, d, _) in SOURCES.items():
            print(f"{n:24s} {k:6s} {d}")
        print("\nAfter fetching, always verify a source really has S3 data events:")
        print('  python -c "from training.logs import load_events; print(len(load_events([\'raw/NAME\'])))"')
        return
    for n in (list(SOURCES) if argv[0] == "--all" else argv):
        if n not in SOURCES:
            sys.exit(f"unknown source {n!r}; run with no arguments to list them")
        fetch(n)


if __name__ == "__main__":
    main(sys.argv[1:])
