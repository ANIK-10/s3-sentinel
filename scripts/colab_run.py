"""Helpers for notebooks/train_in_colab.ipynb: unpack the datasets safely, run one job, record exactly what was run.

The notebook downloads the code itself; everything after that lives here so the tests can check it (tests/test_colab_run.py).
Nothing here talks to GitHub or changes the repository: results go to the run folder, and the notebook copies that to Google Drive.
It works outside Colab too (Codespaces, a laptop):
  python scripts/colab_run.py benchmark --out runs/first --datasets s3sentinel-datasets.tgz
"""
import argparse, datetime, hashlib, importlib.metadata, json, os, platform, subprocess, sys, tarfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASETS_NAME = "s3sentinel-datasets.tgz"
JOBS = {
    "tests": "the test suite: checks that the code and the datasets work on this machine",
    "benchmark": "trains and compares the models on the datasets in configs/datasets.json and writes a report",
    "universal": "trains a new universal model on virtual accounts (training/universal.py); no datasets needed",
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def expected_sha(archive):
    """The SHA-256 written next to the archive by scripts/pack_datasets.py (archive + '.sha256'), or None."""
    side = archive + ".sha256"
    if os.path.isfile(side):
        words = open(side, encoding="utf-8").read().split()
        return words[0].lower() if words else None
    return None


def check_members(members):
    """The datasets file may only hold plain files and folders under raw/: no absolute paths, no '..', no links."""
    for m in members:
        parts = m.name.split("/")
        if m.name.startswith("/") or "\\" in m.name or ".." in parts or parts[0] != "raw" or ":" in parts[0]:
            raise ValueError(f"unexpected path in the datasets file: {m.name!r}")
        if not (m.isfile() or m.isdir()):
            raise ValueError(f"not a plain file or folder in the datasets file: {m.name!r}")


def extract_datasets(archive, root=ROOT, expected=None):
    """Check the archive's SHA-256 (if one is known) and its contents, then unpack it into root (it holds raw/...)."""
    got = sha256(archive)
    if expected and got != expected.strip().lower():
        raise ValueError(f"the datasets file has SHA-256 {got}, but {expected.strip().lower()} was expected: download it again")
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        check_members(members)
        if hasattr(tarfile, "data_filter"):
            tar.extractall(root, members=members, filter="data")
        else:
            tar.extractall(root, members=members)
    return {"files": sum(1 for m in members if m.isfile()), "sha256": got, "verified": bool(expected)}


def command(job, out, accounts=700):
    """The command a job runs, from the project folder."""
    py = sys.executable
    if job == "tests":
        return [py, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    if job == "benchmark":
        return [py, "training/benchmark.py", "--config", "configs/datasets.json", "--out", os.path.join(out, "benchmark")]
    if job == "universal":
        if not 10 <= int(accounts) <= 5000:
            raise ValueError("accounts must be between 10 and 5000 (the recommended model used 700)")
        return [py, "training/universal.py", "train", "--out", os.path.join(out, "model"), "--accounts", str(int(accounts))]
    raise ValueError(f"unknown job {job!r}: choose one of {', '.join(JOBS)}")


def _commit():
    try:
        r = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=30)
        return r.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def versions():
    out = {}
    for name in ("numpy", "pandas", "scikit-learn"):
        try:
            out[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            out[name] = None
    return out


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def run_command(argv, out, info=None, echo=print):
    """Run argv in the project folder, show its output as it comes, keep it in out/log.txt and write out/run_info.json."""
    os.makedirs(out, exist_ok=True)
    info = dict(info or {})
    info.update(command=[os.path.relpath(a, ROOT) if os.path.isabs(a) and a.startswith(ROOT) else a for a in argv],
                started=_now(), commit=_commit(), python=platform.python_version(), packages=versions(),
                machine=f"{platform.system()} {platform.machine()}, {os.cpu_count()} CPUs")
    t0 = time.time()
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    with open(os.path.join(out, "log.txt"), "w", encoding="utf-8") as log:
        proc = subprocess.Popen(argv, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                encoding="utf-8", errors="replace", bufsize=1)
        for line in proc.stdout:
            log.write(line)
            echo(line.rstrip("\n"))
        code = proc.wait()
    info.update(exit_code=code, finished=_now(), seconds=round(time.time() - t0, 1))
    with open(os.path.join(out, "run_info.json"), "w", encoding="utf-8") as f:
        json.dump(info, f, indent=1)
    return info


def run(job, out, accounts=700, extra=None, echo=print):
    return run_command(command(job, out, accounts), out, dict(extra or {}, job=job), echo=echo)


def reports(out):
    """Report files a run wrote (Markdown first), for the notebook to show."""
    found = []
    for d, _, names in os.walk(out):
        for n in sorted(names):
            if n.endswith((".md", ".pdf")):
                found.append(os.path.join(d, n))
    return sorted(found, key=lambda p: (not p.endswith(".md"), p))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("job", choices=list(JOBS))
    ap.add_argument("--out", required=True)
    ap.add_argument("--accounts", type=int, default=700)
    ap.add_argument("--datasets", help=f"a {DATASETS_NAME} to unpack into raw/ first")
    a = ap.parse_args(argv)
    extra = {}
    if a.datasets:
        got = extract_datasets(a.datasets, ROOT, expected_sha(a.datasets))
        print(f"datasets: {got['files']} files, SHA-256 {got['sha256']}" + ("" if got["verified"] else " (not checked: no .sha256 file)"))
        extra["datasets_sha256"] = got["sha256"]
    info = run(a.job, a.out, a.accounts, extra)
    print(f"finished in {info['seconds']} s, exit code {info['exit_code']}; results in {a.out}")
    return info["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
