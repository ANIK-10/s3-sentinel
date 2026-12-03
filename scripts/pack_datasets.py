"""Pack the datasets in raw/ into one file that the console offers as a download (Overview, "Train on your own computer").

  python scripts/pack_datasets.py            ->  webapp/shared/s3sentinel-datasets.tgz  (+ .sha256), not in git

Leaves out raw/_dl (the original downloads; everything in it is already unpacked elsewhere in raw/) and raw_aws/ (a real AWS
account's logs are never shared). Run it again after adding a dataset. Unpack on another computer, in the project folder:
  tar -xzf s3sentinel-datasets.tgz          (Windows PowerShell, macOS and Linux all have tar)
"""
import hashlib, os, sys, tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from webapp.server import DATASETS_FILE

SKIP = {"_dl", "__pycache__"}


def pack(raw=os.path.join(ROOT, "raw"), out=DATASETS_FILE):
    if not os.path.isdir(raw):
        raise SystemExit(f"no datasets here: {raw} does not exist")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    tmp, files = out + ".tmp", 0
    with tarfile.open(tmp, "w:gz", compresslevel=6) as tar:
        for d, dirs, names in os.walk(raw, followlinks=False):
            dirs[:] = sorted(x for x in dirs if x not in SKIP and not os.path.islink(os.path.join(d, x)))
            for n in sorted(names):
                p = os.path.join(d, n)
                if os.path.isfile(p) and not os.path.islink(p):
                    tar.add(p, arcname=os.path.join("raw", os.path.relpath(p, raw)).replace(os.sep, "/"), recursive=False)
                    files += 1
    h = hashlib.sha256()
    with open(tmp, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    os.replace(tmp, out)
    with open(out + ".sha256", "w", encoding="ascii") as f:
        f.write(f"{h.hexdigest()}  {os.path.basename(out)}\n")
    return files, os.path.getsize(out), h.hexdigest()


if __name__ == "__main__":
    n, size, sha = pack()
    print(f"{n} files, {size / 1048576:.0f} MB -> {DATASETS_FILE}\nSHA-256 {sha}")
