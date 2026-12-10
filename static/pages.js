"use strict";
// The public demo site (GitHub Pages) has no server. This file answers the console's /api/ requests from results worked out in advance
// by scripts/build_pages.py with the console's own code (webapp/engine.py): analyses as they came out, live replays as recordings, one
// frame per simulated minute, played back at the chosen speed. app.js calls window.SENTINEL_STATIC instead of fetch when it exists.
(() => {
  const ROOT = "data/";                 // relative: the site may live in a folder (a project site, github.io/s3-sentinel/)
  const files = new Map();
  const load = (p) => {
    if (!files.has(p)) files.set(p, fetch(ROOT + p).then((r) => { if (!r.ok) throw new Error(`this demo has no ${p} (${r.status})`); return r.json(); }));
    return files.get(p);
  };
  const fail = (msg) => { throw new Error(msg); };
  const NO_SERVER = "This demo site has no server, so it cannot read log files or change anything. The console on your own computer does that, "
    + "and your logs never leave it.";
  const jobs = new Map(), lives = new Map();
  let seq = 0;
  const id = () => (++seq).toString(16).padStart(12, "0");
  const clock = () => performance.now() / 1000;

  // ---- analyse: a short progress bar, then the stored result ----
  function startJob(body) {
    const source = String(body.source || "");
    if (!source.startsWith("demo:")) fail(NO_SERVER);
    const j = id();
    jobs.set(j, { t0: clock(), model: String(body.model || ""), demo: source.slice(5) });
    return { job: j };
  }
  async function job(j) {
    const x = jobs.get(j) || fail("no such job");
    const result = await load(`analyse/${x.model}/${x.demo}.json`);
    const f = (clock() - x.t0) / 1.2;
    if (f < 1) return { status: "running", progress: 0.1 + 0.85 * f,
      message: f < 0.35 ? "Learning the habits of every user in the learning period" : f < 0.8 ? `Scoring ${result.summary.scored.toLocaleString("en-US")} minutes the way the Lambda does` : "Explaining the alerts" };
    return { status: "done", progress: 1, message: "Done", result };
  }

  // ---- live: a recording replayed against the wall clock ----
  async function startLive(body) {
    const mode = String(body.mode || "auto");
    const rec = await load(`live/${body.model}/${body.demo}/${mode}.json`).catch(() => fail(`This demo has no recording of that choice (${mode}).`));
    const s = id();
    lives.set(s, { rec, speed: Math.min(Math.max(Number(body.speed) || 60, 1), 2000), t0: clock(), held: null, state: "running", stopAt: null });
    return { session: s };
  }
  function frameIndex(L) {
    const n = L.rec.frames.length;
    if (L.stopAt !== null) return L.stopAt;
    const t = L.held !== null ? L.held : clock() - L.t0;
    return Math.min(Math.floor(t * L.speed) - 1, n - 1);             // frame k: the state after k + 1 simulated minutes
  }
  function incidents(rec, v) {
    return v < 0 ? [] : rec.versions[v].map((k) => { const inc = rec.incident_pool[k]; return { ...inc, actions: rec.action_pool[inc.actions].map((a) => ({ ...a })) }; });
  }
  function view(L, since) {
    const r = L.rec, k = frameIndex(L), F = r.frames;
    const f = k >= 0 ? F[k] : null;                                     // [now, alerts, minute buckets, last bucket windows, flagged, version, ...totals]
    const now = f ? f[0] : r.first;
    const minutes = f ? r.minutes.slice(0, f[2]).map((m, i) => (i === f[2] - 1 ? [m[0], f[3], f[4]] : [...m])) : [];
    const totals = {};
    r.total_keys.forEach((key, i) => { totals[key] = f ? f[6 + i] : 0; });
    const done = k >= F.length - 1;
    const state = L.state === "stopped" ? "stopped" : done ? "finished" : L.held !== null ? "paused" : "running";
    if (done && L.state === "running") L.state = "finished";
    const n = f ? f[1] : 0;
    return { state, now, first: r.first, last: r.last, speed: L.speed, progress: (now - r.first) / Math.max(r.last - r.first, 60), totals, minutes,
      alerts: r.alerts.slice(Math.min(since, n), n), alerts_total: n, model: r.model, demo: r.demo, mode: r.mode, mode_name: r.mode_name,
      reaction: r.reaction, has_records: r.has_records, incidents: incidents(r, f ? f[5] : -1) };
  }
  function control(L, action) {
    if (L.state === "finished" || L.state === "stopped" || frameIndex(L) >= L.rec.frames.length - 1) return {};
    if (action === "pause" && L.held === null) L.held = clock() - L.t0;
    if (action === "resume" && L.held !== null) { L.t0 = clock() - L.held; L.held = null; }
    if (action === "stop") { L.stopAt = Math.max(frameIndex(L), -1); L.state = "stopped"; }
    return {};
  }
  async function undo(L, n) {
    const plans = await load(L.rec.undo_file);
    const d = plans[String(n)] || fail("no such incident");
    if (!d.available) return d;
    const out = { ...d };
    if (d.plan) out.plan_url = URL.createObjectURL(new Blob([JSON.stringify(d.plan, null, 1)], { type: "application/json" }));
    delete out.plan;
    if (frameIndex(L) < L.rec.frames.length - 1)
      out.note = "On this demo site the undo plan is worked out once, for the end of the replay: it may include damage the replay has not shown yet.";
    return out;
  }

  window.SENTINEL_STATIC = async (path, opts = {}) => {
    const method = String(opts.method || "GET").toUpperCase(), body = opts.json || {};
    const [p, query] = String(path).split("?");
    const since = Number(new URLSearchParams(query || "").get("since")) || 0;
    let m;
    if (p === "/api/status" && method === "GET") return load("status.json");
    if (p === "/api/analyse" && method === "POST") return startJob(body);
    if ((m = p.match(/^\/api\/jobs\/([0-9a-f]+)$/))) return job(m[1]);
    if (p === "/api/live" && method === "POST") return startLive(body);
    if ((m = p.match(/^\/api\/live\/([0-9a-f]+)(?:\/(control|incident\/(\d+)\/(restore|approve)))?$/))) {
      const L = lives.get(m[1]) || fail("no such session");
      if (!m[2]) return view(L, since);
      if (m[2] === "control") return control(L, String(body.action || ""));
      if (m[4] === "restore") return undo(L, Number(m[3]));
      fail("Approving needs a running replay to act on: on this demo site choose \"Act automatically\" to see a block take effect.");
    }
    fail(NO_SERVER);
  };
})();
