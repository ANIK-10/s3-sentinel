"""The public demo site (scripts/build_pages.py + pages/pages.js): built from the console's own results, it must show exactly what the
console shows, and it must refuse to publish anything private."""
import json, os, shutil, subprocess, sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
pytestmark = pytest.mark.skipif(not os.path.exists(os.path.join(ROOT, "raw", "botsv3", "cloudtrail_s3.json.gz")), reason="BOTSv3 data not in raw/")

NODE = shutil.which("node")
MODEL, DEMO, MODE = "universal_v2", "bots", "auto"

# pages.js in Node: a fake clock and fetch reading the built site; prints what the page would have received
CHECK = r"""
const fs = require("fs"), path = require("path");
const [site, pagesJs, probesArg] = process.argv.slice(2);
let ms = 0;
Object.defineProperty(globalThis, "performance", { value: { now: () => ms }, configurable: true, writable: true });
globalThis.window = globalThis;
globalThis.fetch = async (url) => {
  const p = path.join(site, ...url.split("/").filter(Boolean));
  if (!fs.existsSync(p)) return { ok: false, status: 404 };
  const text = fs.readFileSync(p, "utf8");
  return { ok: true, status: 200, json: async () => JSON.parse(text) };
};
URL.createObjectURL = () => "blob:plan";
require(path.resolve(pagesJs));
const api = window.SENTINEL_STATIC, [model, demo, mode] = ["%s", "%s", "%s"], probes = JSON.parse(probesArg), speed = 60;
const err = async (f) => { try { await f(); return null; } catch (e) { return e.message; } };
(async () => {
  const out = { status: await api("/api/status") };
  const { job } = await api("/api/analyse", { method: "POST", json: { model, source: "demo:" + demo } });
  out.job_running = await api("/api/jobs/" + job);
  ms += 5000;
  out.job_done = await api("/api/jobs/" + job);
  out.upload_error = await err(() => api("/api/upload", { method: "POST" }));
  out.upload_source_error = await err(() => api("/api/analyse", { method: "POST", json: { model, source: "upload:abc" } }));
  const t0 = ms, { session } = await api("/api/live", { method: "POST", json: { model, demo, speed, mode } });
  out.start = await api(`/api/live/${session}?since=0`);
  out.views = {};
  for (const k of probes) { ms = t0 + (k / speed) * 1000 + 1; out.views[k] = await api(`/api/live/${session}?since=0`); }
  ms = t0 + 1e9;
  out.final = await api(`/api/live/${session}?since=0`);
  out.tail = await api(`/api/live/${session}?since=${out.final.alerts_total - 1}`);
  out.undo = out.final.incidents.length ? await api(`/api/live/${session}/incident/${out.final.incidents[0].n}/restore`) : null;
  // pause holds the clock, resume carries on from there, stop ends it
  const t1 = ms, s2 = (await api("/api/live", { method: "POST", json: { model, demo, speed, mode } })).session;
  ms = t1 + 500; await api(`/api/live/${s2}/control`, { method: "POST", json: { action: "pause" } });
  const held = await api(`/api/live/${s2}`);
  ms = t1 + 60000; const later = await api(`/api/live/${s2}`);
  await api(`/api/live/${s2}/control`, { method: "POST", json: { action: "resume" } });
  ms = t1 + 61000; const resumed = await api(`/api/live/${s2}`);
  await api(`/api/live/${s2}/control`, { method: "POST", json: { action: "stop" } });
  ms = t1 + 1e9; const stopped = await api(`/api/live/${s2}`);
  out.pause = { held: [held.state, held.now], later: [later.state, later.now], resumed: [resumed.state, resumed.now], stopped: [stopped.state, stopped.now] };
  console.log(JSON.stringify(out));
})().catch((e) => { console.error(e); process.exit(1); });
""" % (MODEL, DEMO, MODE)


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    import build_pages as B
    out = tmp_path_factory.mktemp("site")
    with pytest.raises(SystemExit, match="refused to write the site"):     # a string that must not be published stops the build
        B.build(str(out), [DEMO], [MODEL], [MODE], forbid=["BOTSv3"])
    assert not os.listdir(out), "nothing may be written when the check fails"
    B.build(str(out), [DEMO], [MODEL], [MODE])
    return out


def test_the_site_has_the_console_page_and_the_demo_results_only(site):
    for rel in ("index.html", ".nojekyll", "README.md", "static/app.js", "static/app.css", "static/favicon.svg", "static/pages.js",
                "data/status.json", f"data/analyse/{MODEL}/{DEMO}.json", f"data/live/{MODEL}/{DEMO}/{MODE}.json", f"data/live/{MODEL}/{DEMO}/{MODE}.undo.json"):
        assert (site / rel).exists(), rel
    html = (site / "index.html").read_text(encoding="utf-8")
    assert html.index('src="static/pages.js"') < html.index('src="static/app.js"'), "pages.js must be in place before app.js asks for anything"
    assert '"/static/' not in html, "paths must be relative: a project site lives in a folder (github.io/s3-sentinel/)"
    st = json.loads((site / "data/status.json").read_text(encoding="utf-8"))
    assert st["site"]["built"] and st["access"] == {"mode": "site"}
    assert [d["key"] for d in st["demos"]] == [DEMO] and st["reports"] == [] and st["uploads"] == [] and st["datasets"] is None
    with open(os.path.join(ROOT, "webapp", "static", "app.js"), "rb") as f:
        assert (site / "static/app.js").read_bytes() == f.read(), "the site runs the console's own page code"


def test_the_build_refuses_an_aws_account_that_is_not_in_the_demo_data(tmp_path, monkeypatch):
    import build_pages as B
    real = B.status
    monkeypatch.setattr(B, "status", lambda demos: dict(real(demos), note="account 999988887777"))
    monkeypatch.setattr(B.E, "analyse", lambda *a, **k: {"summary": {"scored": 0, "flagged": 0}})
    monkeypatch.setattr(B, "record", lambda *a, **k: ({"undo_file": "live/x.undo.json", "frames": [], "alerts": []}, {}, {"incidents": []}, {}))
    with pytest.raises(SystemExit, match="an AWS account not in the demo data"):
        B.build(str(tmp_path), [DEMO], [MODEL], [MODE])
    assert not os.listdir(tmp_path)


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_pages_js_plays_the_recording_back_exactly_as_the_console_showed_it(site, tmp_path):
    import build_pages as B
    from webapp import engine as E
    probes = (1, 30, 77)
    rec, undo, final, seen = B.record(MODEL, DEMO, MODE, probes=probes)
    assert set(seen) == set(probes)
    script = tmp_path / "check.js"
    script.write_text(CHECK, encoding="utf-8")
    run = subprocess.run([NODE, str(script), str(site), os.path.join(ROOT, "pages", "pages.js"), json.dumps(probes)],
                         capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stderr
    got = json.loads(run.stdout)

    assert got["status"]["site"] and got["job_running"]["status"] == "running"
    assert got["job_done"]["status"] == "done"
    assert got["job_done"]["result"] == json.loads((site / f"data/analyse/{MODEL}/{DEMO}.json").read_text(encoding="utf-8"))
    assert "no server" in got["upload_error"] and "no server" in got["upload_source_error"]

    same = ("state", "now", "first", "last", "progress", "totals", "minutes", "alerts", "alerts_total", "model", "demo", "mode", "mode_name",
            "reaction", "has_records", "incidents")
    assert got["start"]["now"] == final["first"] and got["start"]["alerts_total"] == 0 and got["start"]["incidents"] == []
    for k in probes:                                            # mid-way: the real replay's view after k minutes
        assert {x: got["views"][str(k)][x] for x in same} == {x: seen[k][x] for x in same}, f"after {k} minutes"
    assert {x: got["final"][x] for x in same} == {x: final[x] for x in same}
    assert got["final"]["state"] == "finished" and got["tail"]["alerts"] == final["alerts"][-1:]
    if final["incidents"]:
        n = str(final["incidents"][0]["n"])
        want = {k: v for k, v in undo[n].items() if k != "plan"}
        if undo[n].get("plan"):
            want["plan_url"] = "blob:plan"
        assert got["undo"] == want

    p = got["pause"]
    assert p["held"][0] == "paused" and p["later"] == p["held"], "a paused replay does not move"
    assert p["resumed"][0] == "running" and p["resumed"][1] > p["held"][1]
    assert p["stopped"][0] == "stopped" and p["stopped"][1] == p["resumed"][1], "a stopped replay stays where it was stopped"
    assert E.time is __import__("time"), "recording must give webapp/engine.py its time module back"
