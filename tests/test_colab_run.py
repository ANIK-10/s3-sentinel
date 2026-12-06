"""The Colab notebook (notebooks/train_in_colab.ipynb) and its helper (scripts/colab_run.py)."""
import ast, hashlib, io, json, os, re, sys, tarfile
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import colab_run as R

NOTEBOOK = os.path.join(ROOT, "notebooks", "train_in_colab.ipynb")


def make_tgz(path, members):
    """members: list of (name, bytes) for files, (name, None) for folders, (name, ('link', target)) for symlinks."""
    with tarfile.open(path, "w:gz") as tar:
        for name, data in members:
            ti = tarfile.TarInfo(name)
            if data is None:
                ti.type = tarfile.DIRTYPE
                tar.addfile(ti)
            elif isinstance(data, tuple):
                ti.type, ti.linkname = tarfile.SYMTYPE, data[1]
                tar.addfile(ti)
            else:
                ti.size = len(data)
                tar.addfile(ti, io.BytesIO(data))
    return path


def test_the_datasets_file_unpacks_into_raw_and_its_fingerprint_is_checked(tmp_path):
    archive = make_tgz(str(tmp_path / R.DATASETS_NAME), [("raw", None), ("raw/flaws", None), ("raw/flaws/a.json", b'{"Records": []}')])
    sha = hashlib.sha256(open(archive, "rb").read()).hexdigest()
    (tmp_path / (R.DATASETS_NAME + ".sha256")).write_text(f"{sha}  {R.DATASETS_NAME}\n")
    assert R.expected_sha(archive) == sha
    root = tmp_path / "project"
    root.mkdir()
    got = R.extract_datasets(archive, str(root), R.expected_sha(archive))
    assert got == {"files": 1, "sha256": sha, "verified": True}
    assert (root / "raw" / "flaws" / "a.json").read_bytes() == b'{"Records": []}'
    with pytest.raises(ValueError, match="download it again"):
        R.extract_datasets(archive, str(tmp_path / "other"), "0" * 64)
    assert not (tmp_path / "other").exists()
    unverified = R.extract_datasets(archive, str(root))
    assert unverified["verified"] is False


@pytest.mark.parametrize("members", [
    [("../evil.txt", b"x")],
    [("/evil.txt", b"x")],
    [("raw/../../evil.txt", b"x")],
    [("other/evil.txt", b"x")],
    [("raw/ok.json", b"{}"), ("raw/link", ("link", "../../evil.txt"))],
])
def test_a_datasets_file_with_anything_outside_raw_is_refused_before_anything_is_written(tmp_path, members):
    archive = make_tgz(str(tmp_path / "bad.tgz"), members)
    root = tmp_path / "project"
    root.mkdir()
    with pytest.raises(ValueError):
        R.extract_datasets(archive, str(root))
    assert list(root.iterdir()) == []
    assert not (tmp_path / "evil.txt").exists()


def test_every_job_runs_files_that_exist(tmp_path):
    for job in R.JOBS:
        argv = R.command(job, str(tmp_path), accounts=700)
        assert argv[0] == sys.executable
        for a in argv[1:]:
            if a.endswith((".py", ".json")):
                assert os.path.isfile(os.path.join(ROOT, a)), a
    assert R.command("universal", "x", accounts=50)[-2:] == ["--accounts", "50"]
    for bad in (0, 9, 5001):
        with pytest.raises(ValueError):
            R.command("universal", "x", accounts=bad)
    with pytest.raises(ValueError):
        R.command("deploy", "x")


def test_a_run_keeps_its_output_and_records_what_ran(tmp_path):
    out = tmp_path / "run"
    seen = []
    info = R.run_command([sys.executable, "-c", "print('hello'); print('second'); raise SystemExit(3)"], str(out),
                         {"job": "check"}, echo=seen.append)
    assert seen == ["hello", "second"]
    assert info["exit_code"] == 3 and info["job"] == "check"
    assert (out / "log.txt").read_text(encoding="utf-8") == "hello\nsecond\n"
    saved = json.loads((out / "run_info.json").read_text(encoding="utf-8"))
    assert saved == info
    for k in ("started", "finished", "seconds", "python", "packages", "machine", "commit"):
        assert k in saved
    assert saved["packages"]["numpy"]


def test_reports_lists_markdown_first(tmp_path):
    (tmp_path / "b").mkdir()
    for p in ("b/report.pdf", "b/report.md", "a.md", "log.txt"):
        (tmp_path / p).write_text("x")
    assert [os.path.relpath(p, tmp_path).replace(os.sep, "/") for p in R.reports(str(tmp_path))] == ["a.md", "b/report.md", "b/report.pdf"]


def test_the_notebook_is_clean_valid_and_matches_the_helper():
    nb = json.load(open(NOTEBOOK, encoding="utf-8"))
    assert nb["nbformat"] == 4 and nb["cells"]
    text = json.dumps(nb)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}", text), "a GitHub token is in the notebook"
    assert "https://github.com/ANIK-10/s3-sentinel.git" in text
    jobs = None
    for cell in nb["cells"]:
        src = "".join(cell["source"])
        if cell["cell_type"] != "code":
            continue
        assert cell.get("outputs") == [] and cell.get("execution_count") is None, "commit the notebook without outputs"
        ast.parse(src)                       # plain Python: no shell magics
        for name in re.findall(r"colab_run\.(\w+)", src):
            assert hasattr(R, name), name
        m = re.search(r'^JOB = "(\w+)"\s*#@param (\[.*\])', src, re.M)
        if m:
            jobs = ast.literal_eval(m.group(2))
            assert m.group(1) in jobs
    assert jobs == list(R.JOBS), "the notebook's job list and scripts/colab_run.py disagree"
