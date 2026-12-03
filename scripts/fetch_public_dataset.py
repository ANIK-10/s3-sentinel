"""Downloads the public CloudTrail research dataset and puts the 3 JSON files into ./raw  (run from the project folder)."""
import io, os, urllib.request, zipfile

URL = os.environ.get("DATASET_URL", "https://github.com/ArielCyber/cloud_log_sampling/archive/HEAD.zip")
WANT = {"base_a.zip": "base.json", "train_labeled_a.zip": "train_labeled.json", "labeled_cloudtrail_a.zip": "merged_cloudtrail.json"}
os.makedirs("raw", exist_ok=True)
print("downloading dataset (about 11 MB, unpacks to about 115 MB)...")
repo = zipfile.ZipFile(io.BytesIO(urllib.request.urlopen(URL, timeout=120).read()))
for member in repo.namelist():
    inner = os.path.basename(member)
    if inner in WANT:
        z = zipfile.ZipFile(io.BytesIO(repo.read(member)))
        name = next(n for n in z.namelist() if n.endswith(".json"))
        with open(os.path.join("raw", os.path.basename(name)), "wb") as f:
            f.write(z.read(name))
        print("saved raw/" + os.path.basename(name))
print("done. files in raw:", sorted(os.listdir("raw")))
