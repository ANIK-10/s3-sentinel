"""Build the public demo site (GitHub Pages): the console's own page, with every answer worked out in advance by the console's own code.

    python scripts/build_pages.py OUT_DIR [--url URL] [--forbid FILE] [--demos lab,bots] [--models universal_v2,...] [--modes suggest,auto]

Then commit OUT_DIR and push it as the gh-pages branch (Settings, Pages: deploy from the gh-pages branch, root folder).

GitHub Pages serves files only, so nothing can run there: each analysis is stored as it came out of webapp/engine.py, and each live replay
as a recording (one frame per simulated minute) that pages/pages.js plays back at the chosen speed. Uploads, reports and "Ask me first" need
a server and are left out (app.js hides them when status.site is set).

Public: only demos whose data may be published are built by default. The laboratory (F7) is made by this project; BOTSv3 is CC0 (Splunk).
ArielCyber's repository has no licence, so it is left out. Before anything is written the build refuses any 12-digit number (an AWS
account) that is not in the demo data itself, and any string listed in --forbid FILE (one per line: your account ID, bucket names).

OUT_DIR gets index.html, static/, data/, README.md and .nojekyll. Only data/ and static/ are emptied first; the rest (its .git) is kept."""
import argparse, datetime as dt, json, os, re, shutil, subprocess, sys, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from webapp import engine as E

PUBLIC_DEMOS = ("lab", "bots")
MODES = ("suggest", "auto")                    # "approve" needs a person acting on a running replay
ACCOUNT = re.compile(r"(?<!\d)\d{12}(?!\d)")


class _Clock:
    """Stands in for the time module inside webapp/engine.py while recording: Live.run sleeps once after each simulated minute,
    and that is when a frame is taken (no real waiting). Everything else is the real time module."""

    def __init__(self, real):
        self.real, self.hook = real, None

    def sleep(self, seconds):
        (self.hook or self.real.sleep)(seconds)

    def __getattr__(self, name):
        return getattr(self.real, name)


def record(model, demo, mode, probes=()):
    """Replay a demo through E.Live (the scoring Lambda's own score_window, the response playbook) and keep a frame per minute.
    Returns (recording, undo plans per incident, final view, {minutes: view} for each probe)."""
    clock = _Clock(time)
    E.time, ready, box = clock, threading.Event(), {}
    frames, versions, inc_pool, inc_ix, act_pool, act_ix, seen = [], [], [], {}, [], {}, {}
    probes = set(probes)

    def pooled(pool, index, obj):
        key = json.dumps(obj, sort_keys=True)
        if key not in index:
            index[key] = len(pool)
            pool.append(obj)
        return index[key]

    def snap(_seconds):
        ready.wait()
        L = box["live"]
        with L.lock:
            ids = []
            for v in sorted(L.incidents.values(), key=lambda v: v["n"]):
                a = pooled(act_pool, act_ix, E.jsonable(v["actions"]))
                ids.append(pooled(inc_pool, inc_ix, dict(E.jsonable({k: x for k, x in v.items() if k != "actions"}), actions=a)))
            if ids and (not versions or versions[-1] != ids):
                versions.append(ids)
            m = L.minutes[-1] if L.minutes else [0, 0, 0]
            frames.append([L.now, len(L.alerts), len(L.minutes), m[1], m[2], len(versions) - 1 if ids else -1] + [L.totals[k] for k in box["keys"]])
        if len(frames) in probes:
            seen[len(frames)] = E.jsonable(L.view())

    clock.hook = snap
    try:
        L = E.Live(model, demo, speed=2000, mode=mode)
        box.update(live=L, keys=list(L.totals))
        ready.set()
        L.thread.join()
        final = E.jsonable(L.view())
        undo = {str(i["n"]): E.jsonable(L.restore(i["n"])) for i in final["incidents"]}
    finally:
        E.time = time
    rec = dict(model=final["model"], demo=final["demo"], mode=mode, mode_name=final["mode_name"], first=final["first"], last=final["last"],
               reaction=final["reaction"], has_records=final["has_records"], total_keys=box["keys"], frames=frames, minutes=final["minutes"],
               alerts=final["alerts"], versions=versions, incident_pool=inc_pool, action_pool=act_pool,
               undo_file=f"live/{model}/{demo}/{mode}.undo.json")
    return rec, undo, final, seen


def status(demos):
    models, others = E.models_info()
    commit = subprocess.run(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=no"], capture_output=True, text=True).stdout.strip()
    return dict(models=models, baselines=others, demos=[d for d in E.demos_info() if d["key"] in demos], reports=[], uploads=[],
                contract=E.C.CONTRACT_VERSION, trash=None, datasets=None, access=dict(mode="site"),
                site=dict(built=dt.date.today().isoformat(), commit=None if dirty or not commit else commit))


def page():
    with open(os.path.join(ROOT, "webapp", "static", "index.html"), encoding="utf-8") as f:
        html = f.read()
    for old, new in (("<title>S3 Sentinel · local console</title>",
                      '<title>S3 Sentinel · demo</title>\n<meta name="description" content="S3 Sentinel: behaviour-based detection of attacks on Amazon S3. '
                      'A demo on recorded data.">'),
                     ('<script src="/static/app.js" defer></script>', '<script src="/static/pages.js" defer></script>\n<script src="/static/app.js" defer></script>'),
                     ('<span class="pill" id="scope">Local console · this computer only</span>', '<span class="pill" id="scope">Demo · recorded data</span>')):
        if old not in html:
            raise SystemExit(f"webapp/static/index.html changed: cannot find {old!r}; update scripts/build_pages.py")
        html = html.replace(old, new, 1)
    # relative paths: a project site lives in a folder (https://<user>.github.io/<repo>/), not at the root
    return html.replace('href="/static/', 'href="static/').replace('src="/static/', 'src="static/')


README = """# S3 Sentinel · demo

A public demo of the S3 Sentinel console: behaviour-based detection of attacks on Amazon S3 (data theft, ransomware, sabotage).
{where}
Every result here was worked out in advance with the console's own code, the same detection code as the AWS Lambdas, and the page plays
it back. Nothing here contacts AWS, and nothing you do on the page is sent anywhere. These files are the built site only, made by
`scripts/build_pages.py` in the S3 Sentinel project: change the project, then build again, rather than editing them.

## The data

* **Test company (laboratory F7)**: a simulated company made by the S3 Sentinel project, with 16 everyday users and 17 recorded attacks.
* **BOTSv3**: Splunk's Boss of the SOC v3 dataset, [CC0 1.0](https://github.com/splunk/botsv3). As its README warns, it may contain
  offensive language.

Built {built}.
"""


def build(out, demos, models, modes, forbid=(), url=None):
    files = {}                                                     # relative path -> bytes, written only after the checks pass
    put = lambda rel, obj: files.__setitem__(rel, json.dumps(obj, separators=(",", ":"), default=E.jsonable).encode())
    put("data/status.json", E.jsonable(status(demos)))
    for demo in demos:
        past, fut = E.demo(demo)
        src = dict(kind="demo", key=demo, name=E.DEMOS[demo]["name"], note=E.DEMOS[demo]["note"])
        for model in models:
            t = time.time()
            s = E.analyse(model, past, fut, source=src)
            put(f"data/analyse/{model}/{demo}.json", E.jsonable(s))
            print(f"analyse  {model:22} {demo:5} {s['summary']['scored']:6} minutes, {s['summary']['flagged']:4} alerts  {time.time() - t:5.1f} s", flush=True)
            for mode in modes:
                t = time.time()
                rec, undo, final, _ = record(model, demo, mode)
                put(f"data/live/{model}/{demo}/{mode}.json", rec)
                put("data/" + rec["undo_file"], undo)
                print(f"live     {model:22} {demo:5} {mode:7} {len(rec['frames']):5} minutes, {len(rec['alerts']):4} alerts, "
                      f"{len(final['incidents']):3} incidents  {time.time() - t:5.1f} s", flush=True)
    for name in ("app.css", "app.js", "favicon.svg"):
        with open(os.path.join(ROOT, "webapp", "static", name), "rb") as f:
            files[f"static/{name}"] = f.read()
    with open(os.path.join(ROOT, "pages", "pages.js"), "rb") as f:
        files["static/pages.js"] = f.read()
    files["index.html"] = page().encode()
    files[".nojekyll"] = b""
    files[".gitattributes"] = b"* -text\n"                         # git keeps every byte as built, as in the project itself
    files["README.md"] = README.format(where=f"Open it at **{url}**.\n" if url else "", built=dt.date.today().isoformat()).encode()

    # privacy: no AWS account that is not in the demo data, and nothing from the forbid list
    allowed = set()
    for demo in demos:
        past, fut = E.demo(demo)
        allowed |= set(ACCOUNT.findall(json.dumps([past, fut, E.records(demo)], default=str)))
    bad = []
    for rel, data in files.items():
        text = data.decode("utf-8", "replace")
        bad += [(rel, "an AWS account not in the demo data")] if set(ACCOUNT.findall(text)) - allowed else []
        bad += [(rel, "a string from the forbid list")] if any(s and s in text for s in forbid) else []
    if bad:
        raise SystemExit("refused to write the site: " + "; ".join(f"{r}: {w}" for r, w in bad))

    for d in ("data", "static"):
        shutil.rmtree(os.path.join(out, d), ignore_errors=True)
    for rel, data in files.items():
        path = os.path.join(out, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
    size = sum(len(v) for v in files.values())
    print(f"wrote {len(files)} files, {size / 1e6:.1f} MB, to {out}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out")
    ap.add_argument("--demos", default=",".join(PUBLIC_DEMOS))
    ap.add_argument("--models", default=",".join(E.MODELS))
    ap.add_argument("--modes", default=",".join(MODES))
    ap.add_argument("--forbid", help="a file of strings that must not appear in the site, one per line")
    ap.add_argument("--url", help="where the site will be served, for its README (e.g. https://anik-10.github.io/s3-sentinel/)")
    a = ap.parse_args()
    demos, models, modes = a.demos.split(","), a.models.split(","), a.modes.split(",")
    for x, ok, what in ((demos, E.DEMOS, "demo"), (models, E.MODELS, "model"), (modes, E.RESPONSE_MODES, "mode")):
        if set(x) - set(ok):
            raise SystemExit(f"unknown {what}: {', '.join(sorted(set(x) - set(ok)))}")
    if "ariel" in demos:
        print("note: the ArielCyber repository has no licence; publishing results from it needs its authors' permission", file=sys.stderr)
    forbid = []
    if a.forbid:
        with open(a.forbid, encoding="utf-8") as f:
            forbid = [s.strip() for s in f if s.strip()]
    build(a.out, demos, models, modes, forbid, a.url)
