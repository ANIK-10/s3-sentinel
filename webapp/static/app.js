"use strict";
// S3 Sentinel local console. Everything that comes from logs (user names, reasons) is inserted with textContent, never as HTML.

const $ = (s) => document.querySelector(s);
const state = { status: null, upload: null, job: null, live: null, liveSince: 0, liveTimer: null, results: null };

// ---------- helpers ----------
function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat()) if (c !== null && c !== undefined) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}
const svgEl = (tag, attrs) => { const e = document.createElementNS("http://www.w3.org/2000/svg", tag); for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v); return e; };
const int = (n) => (n === null || n === undefined ? "–" : Number(n).toLocaleString("en-US"));
const pct = (x, d = 1) => (x === null || x === undefined ? "–" : (100 * x).toFixed(d) + "%");
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const two = (n) => String(n).padStart(2, "0");
function when(t, withDate = true) {
  const d = new Date(t * 1000);
  const hm = `${two(d.getUTCHours())}:${two(d.getUTCMinutes())}`;
  return withDate ? `${two(d.getUTCDate())} ${MON[d.getUTCMonth()]} ${d.getUTCFullYear()} ${hm}` : hm;
}
const day = (t) => { const d = new Date(t * 1000); return `${two(d.getUTCDate())} ${MON[d.getUTCMonth()]}`; };
function shortUser(arn) {
  if (!arn) return "";
  const s = String(arn);
  if (s.includes(":assumed-role/")) return "role " + s.split(":assumed-role/")[1].split("/")[0];
  if (s.includes(":user/")) return s.split(":user/")[1];
  if (s.startsWith("service:")) return s.slice(8);
  return s.length > 48 ? "…" + s.slice(-46) : s;
}
const human = (k) => String(k || "").replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());
const WORDS = { get_count: "reads", put_count: "writes", delete_count: "deletes", list_count: "listings", recon_count: "inspections",
  head_count: "metadata checks", admin_count: "configuration changes", denied_count: "denied", qs_count: "through presigned links",
  sse_c_count: "with a customer key", rekey_count: "re-encrypted", delete_version_count: "versions deleted" };
function whatHappened(c) {
  const parts = Object.entries(c || {}).filter(([k]) => WORDS[k]).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, v]) => `${int(v)} ${WORDS[k]}`);
  return parts.join(", ") || "–";
}

async function api(path, opts = {}) {
  const o = { ...opts, headers: { ...(opts.headers || {}) } };
  if (o.method && o.method !== "GET") o.headers["X-Sentinel"] = "1";
  if (o.json !== undefined) { o.body = JSON.stringify(o.json); o.headers["Content-Type"] = "application/json"; delete o.json; }
  const r = await fetch(path, o);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || `${r.status} ${r.statusText}`);
  return body;
}
function show(node, on) { node.classList.toggle("hidden", !on); }
function errorBox(node, msg) { node.textContent = msg || ""; show(node, !!msg); }

// ---------- tooltip ----------
const tip = $("#tip");
function tipShow(ev, value, label, color) {
  tip.replaceChildren(el("div", { class: "tv", text: value }), el("div", {}, color ? el("span", { class: "tk", "data-c": color }) : null, label));
  const k = tip.querySelector(".tk"); if (k) k.style.background = color;
  show(tip, true);
  const x = Math.min(ev.clientX + 14, window.innerWidth - tip.offsetWidth - 8), y = Math.max(ev.clientY - tip.offsetHeight - 10, 8);
  tip.style.left = x + "px"; tip.style.top = y + "px";
}
const tipHide = () => show(tip, false);

// ---------- column chart: one series, thin bars, 4px rounded tops, recessive grid, a hover target per column ----------
function niceMax(v) {                            // counts: a top that halves into a whole number
  if (v <= 0) return 2;
  if (v <= 10) return Math.max(2, Math.ceil(v / 2) * 2);
  const p = Math.pow(10, Math.floor(Math.log10(v))); for (const m of [1, 2, 4, 5, 10]) if (m * p >= v) return m * p; return 10 * p;
}
function columnChart(host, data, { value, color, title, height = 130, label, step = 3600, axis = true }) {
  const W = Math.max(host.clientWidth || 0, 320), H = height, L = 44, R = 8, T = 8, B = axis ? 22 : 8;
  const pw = W - L - R, ph = H - T - B, n = Math.max(data.length, 1), band = pw / n, bw = Math.max(1, Math.min(24, band - 2));
  const max = niceMax(Math.max(0, ...data.map(value)));
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": title });
  for (const f of [0, 0.5, 1]) {
    const y = T + ph - f * ph;
    svg.append(svgEl("line", { x1: L, x2: W - R, y1: y, y2: y, class: f === 0 ? "baseline" : "gridline" }));
    const tx = svgEl("text", { x: L - 6, y: y + 4, "text-anchor": "end", class: "tick" }); tx.textContent = int(Math.round(max * f)); svg.append(tx);
  }
  data.forEach((d, i) => {
    const v = value(d), h = (v / max) * ph, x = L + i * band + (band - bw) / 2, y0 = T + ph, y = y0 - h, r = Math.min(4, bw / 2, h);
    if (h > 0) {
      const p = `M${x},${y0} V${y + r} Q${x},${y} ${x + r},${y} H${x + bw - r} Q${x + bw},${y} ${x + bw},${y + r} V${y0} Z`;
      svg.append(svgEl("path", { d: p, fill: color, class: "mark" }));
    }
    const hit = svgEl("rect", { x: L + i * band, y: T, width: band, height: ph, fill: "transparent", tabindex: "-1" });
    const lab = `${label} · ${when(d.t)}${step > 60 ? "–" + when(d.t + step, false) : ""} UTC`;
    hit.addEventListener("pointermove", (ev) => tipShow(ev, int(v), lab, color));
    hit.addEventListener("pointerleave", tipHide);
    svg.append(hit);
  });
  if (axis && data.length) {                       // day boundaries, at most ~8 labels
    const every = Math.max(1, Math.ceil(data.length / 8));
    let last = null;
    data.forEach((d, i) => {
      if (i % every) return;
      const k = day(d.t);                           // the date only where it changes
      const tx = svgEl("text", { x: L + i * band + band / 2, y: H - 6, "text-anchor": "middle", class: "tick" });
      tx.textContent = k !== last ? `${k} ${when(d.t, false)}` : when(d.t, false);
      svg.append(tx);
      last = k;
    });
  }
  const wrap = el("div", { class: "chart" }, el("div", { class: "title", text: title }));
  wrap.append(svg);
  host.append(wrap);
}
const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

// ---------- theme and tabs ----------
function initTheme() {
  const saved = localStorage.getItem("sentinel-theme");
  if (saved) document.documentElement.dataset.theme = saved;
  $("#theme").addEventListener("click", () => {
    const dark = document.documentElement.dataset.theme ? document.documentElement.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    document.documentElement.dataset.theme = dark ? "light" : "dark";
    localStorage.setItem("sentinel-theme", document.documentElement.dataset.theme);
    if (state.results) renderChart(state.results);
    if (state.lastLive) renderLiveChart(state.lastLive);
  });
}
function go(view, keepHash) {
  if (!document.getElementById("view-" + view)) view = "overview";
  if (!keepHash && location.hash.slice(1).split("/")[0] !== view) history.replaceState(null, "", "#" + view);
  document.querySelectorAll("nav.tabs button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.view === view)));
  document.querySelectorAll("section.view").forEach((s) => s.classList.toggle("active", s.id === "view-" + view));
  if (view === "analyse" && state.results) renderChart(state.results);
}

// ---------- overview, models, reports ----------
function modelOptions(select) {
  select.replaceChildren(...state.status.models.map((m) => el("option", { value: m.key, text: m.name + (m.recommended ? " (recommended)" : "") })));
}
function renderOverview() {
  const s = state.status, rec = s.models.find((m) => m.recommended) || s.models[0];
  $("#ov-model").textContent = rec ? rec.name : "–";
  $("#ov-model-s").textContent = rec ? rec.note : "No model found in artifacts/.";
  const start = $("#ov-start");
  start.replaceChildren(
    el("div", { class: "card" }, el("h2", { text: "1. See it on recorded data" }), el("p", { class: "muted small", text: "Run a model over a recorded company or a real account and see every alert explained." }),
      el("button", { class: "btn", type: "button", text: "Analyse a demo", onclick: () => go("analyse") })),
    el("div", { class: "card" }, el("h2", { text: "2. Watch it work live" }), el("p", { class: "muted small", text: "Replay two days of activity through the Lambda's own code and watch the alerts arrive." }),
      el("button", { class: "btn", type: "button", text: "Open the live monitor", onclick: () => go("live") })),
    el("div", { class: "card" }, el("h2", { text: "3. Try your own logs" }), el("p", { class: "muted small", text: "Upload CloudTrail S3 data events or S3 access logs. They are read here and never sent anywhere." }),
      el("button", { class: "btn ghost", type: "button", text: "Upload logs", onclick: () => { go("analyse"); $("#an-source").value = "upload"; onSource(); } })));
  if (s.datasets) {
    const mb = Math.round(s.datasets.size / 1048576);
    start.append(el("div", { class: "card" }, el("h2", { text: "4. Train on your own computer" }),
      el("p", { class: "muted small", text: "Every dataset the models were trained and tested on, in one file. Unpack it into the raw folder of your copy of the "
        + "project (CONTRIBUTING.md, \"Datasets\")." }),
      s.datasets.sha256 ? el("p", { class: "muted small mono breakall", text: `SHA-256 ${s.datasets.sha256}` }) : null,
      el("a", { class: "btn ghost", href: `/datasets/${encodeURIComponent(s.datasets.name)}`, download: s.datasets.name, text: `Download the datasets (${mb} MB)` })));
  }
  const rows = s.models.filter((m) => m.f7).map((m) => ({ name: m.name + (m.recommended ? " (recommended)" : ""), ...m.f7 }));
  for (const [k, n] of [["old_recipe", "Old recipe (trained from scratch on the account)"], ["rules_only", "Rules alone"]]) if (s.baselines[k]) rows.push({ name: n, ...s.baselines[k] });
  const t = $("#ov-table");
  t.replaceChildren(el("tr", {}, el("th", { text: "Model" }), el("th", { text: "Attacks caught within 5 minutes (target 80%)" }), el("th", { class: "n", text: "False alarms (target ≤ 1%)" }),
    el("th", { class: "n", text: "New hire's minutes flagged" })));
  for (const r of rows) {
    const bar = el("div", { class: "inbar" }, el("div", { class: "track" }, el("div", { class: "fill" })), el("span", { class: "num", text: pct(r.caught) }));
    bar.querySelector(".fill").style.width = pct(r.caught, 2);
    const fa = el("span", { class: "num", text: `${int(r.false_alarms)} of ${int(r.normal_windows)}` });
    t.append(el("tr", {}, el("td", { text: r.name }), el("td", {}, bar), el("td", { class: "n" }, fa),
      el("td", { class: "n", text: r.newcomer ? `${int(r.newcomer[0])} of ${int(r.newcomer[1])}` : "–" })));
  }
}
function renderModels() {
  $("#md-cards").replaceChildren(...state.status.models.map((m) => el("div", { class: "card" },
    el("h2", {}, m.name, " ", m.recommended ? el("span", { class: "badge yes", text: "recommended" }) : null),
    el("p", { class: "muted small", text: m.note }),
    el("table", {},
      el("tr", {}, el("td", { class: "muted", text: "Contract" }), el("td", { text: m.contract })),
      el("tr", {}, el("td", { class: "muted", text: "Behaviour features" }), el("td", { class: "num", text: int(m.features) })),
      el("tr", {}, el("td", { class: "muted", text: "Alert budget" }), el("td", { text: m.budget + "% of normal minutes" })),
      el("tr", {}, el("td", { class: "muted", text: "Trained on" }), el("td", { text: `${int(m.trained_on.normal)} normal and ${int(m.trained_on.attack)} attack minutes from ${int(m.trained_on.accounts)} accounts` })),
      m.f7 ? el("tr", {}, el("td", { class: "muted", text: "Last test (F7)" }), el("td", { text: `${pct(m.f7.caught)} of attacks caught, ${int(m.f7.false_alarms)} of ${int(m.f7.normal_windows)} normal minutes flagged` })) : null),
    el("p", { class: "muted small", text: m.trained_on.note || "" }))));
}
const reportTitle = (r) => r.name.replace(/_/g, " ").replace(/\.pdf$/i, "");
const localWhen = (sec) => new Date(sec * 1000).toLocaleString(undefined, { weekday: "short", day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
function inputValue(ms) {
  const d = new Date(ms), p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}
function reportMessage(msg, isError) {
  const box = $("#rp-msg");
  box.textContent = msg || "";
  box.classList.toggle("err", !!isError);
  box.classList.toggle("ok", !isError);
  show(box, !!msg);
}
async function refreshReports() {
  state.status = await api("/api/status");
  renderReports();
}
async function deleteReport(r) {
  const trash = state.status.trash || "the Recycle Bin";
  if (!confirm(`Delete "${reportTitle(r)}"?\n\nIt goes to ${trash} on the computer running the console, where it can be restored.`)) return;
  try {
    const res = await api(`/api/reports/${encodeURIComponent(r.folder)}/${encodeURIComponent(r.name)}`, { method: "DELETE" });
    reportMessage(`Deleted "${reportTitle(r)}"` + (res.recycled ? `. It is in ${res.where || trash} if you need it back.` : "."));
  } catch (e) { reportMessage(`Could not delete "${reportTitle(r)}": ${e.message}`, true); }
  state.scheduling = null;
  await refreshReports();
}
async function scheduleDelete(r, atSeconds) {
  try {
    await api("/api/reports/schedule", { method: "POST", json: { folder: r.folder, name: r.name, at: atSeconds } });
    reportMessage(atSeconds === null ? `No longer scheduled: "${reportTitle(r)}".` : `"${reportTitle(r)}" will be deleted ${localWhen(atSeconds)}.`);
    state.scheduling = null;
  } catch (e) { reportMessage(`Could not schedule "${reportTitle(r)}": ${e.message}`, true); }
  await refreshReports();
}
function scheduleRow(r) {
  const input = el("input", { type: "datetime-local", "aria-label": "Delete on", min: inputValue(Date.now() + 60000),
    value: inputValue(r.delete_at ? r.delete_at * 1000 : Date.now() + 7 * 86400000) });
  const quick = [["In 1 hour", 3600], ["In 1 day", 86400], ["In 7 days", 7 * 86400], ["In 30 days", 30 * 86400]].map(([label, sec]) =>
    el("button", { class: "btn ghost sm", type: "button", text: label, onclick: () => { input.value = inputValue(Date.now() + sec * 1000); } }));
  const go = () => {
    const ms = new Date(input.value).getTime();
    if (!input.value || Number.isNaN(ms)) return reportMessage("Choose a date and time first.", true);
    if (ms <= Date.now()) return reportMessage("Choose a time in the future.", true);
    scheduleDelete(r, Math.floor(ms / 1000));
  };
  return el("tr", { class: "sched-row" }, el("td", { colspan: 5 },
    el("div", { class: "sched-form" }, el("strong", { text: "Delete on" }), input, ...quick,
      el("button", { class: "btn sm", type: "button", text: r.delete_at ? "Change" : "Schedule", onclick: go }),
      el("button", { class: "linkbtn", type: "button", text: "Close", onclick: () => { state.scheduling = null; renderReports(); } })),
    el("div", { class: "small muted", text: "Times are in this device's time zone. The console checks every 30 seconds; if it is not running at that time, "
      + `the report is deleted as soon as it starts again. It goes to ${state.status.trash || "the Recycle Bin"} on the computer running the console.` })));
}
function renderReports() {
  const t = $("#rp-table"), rs = [...state.status.reports].sort((a, b) => b.modified - a.modified);
  t.replaceChildren(el("tr", {}, el("th", { text: "Report" }), el("th", { text: "Folder" }), el("th", { class: "n", text: "Size" }), el("th", { text: "Written (UTC)" }), el("th", { text: "Actions" })));
  if (!rs.length) t.append(el("tr", {}, el("td", { colspan: 5, class: "muted", text: "No reports." })));
  for (const r of rs) {
    const id = r.folder + "/" + r.name, href = `/reports/${encodeURIComponent(r.folder)}/${encodeURIComponent(r.name)}`;
    const nameCell = el("td", {}, reportTitle(r));
    if (r.delete_at) nameCell.append(el("div", { class: "sched" }, `Deletes ${localWhen(r.delete_at)}`,
      el("button", { class: "linkbtn", type: "button", text: "Cancel", onclick: () => scheduleDelete(r, null) })));
    t.append(el("tr", {}, nameCell, el("td", { class: "muted", text: r.folder }),
      el("td", { class: "n", text: Math.round(r.size / 1024) + " KB" }), el("td", { class: "muted num", text: when(r.modified) }),
      el("td", { class: "actions" },
        el("a", { href, target: "_blank", rel: "noopener", text: "Open" }),
        el("button", { class: "linkbtn", type: "button", text: r.delete_at ? "Change schedule" : "Schedule delete", "aria-expanded": String(state.scheduling === id),
          onclick: () => { state.scheduling = state.scheduling === id ? null : id; renderReports(); } }),
        el("button", { class: "linkbtn danger", type: "button", text: "Delete", onclick: () => deleteReport(r) }))));
    if (state.scheduling === id) t.append(scheduleRow(r));
  }
  // refresh the list soon after the next scheduled delete, so it disappears without reloading the page
  const next = Math.min(...rs.map((r) => r.delete_at || Infinity)) * 1000 - Date.now();
  clearTimeout(state.reportTimer);
  if (Number.isFinite(next) && next < 86400000) state.reportTimer = setTimeout(() => refreshReports().catch(() => {}), Math.max(next, 0) + 35000);
  const ups = state.status.uploads;
  $("#up-list").replaceChildren(ups.length ? el("ul", {}, ...ups.map((u) => el("li", { text: `${u.files.length} file(s), ${Math.round(u.bytes / 1024)} KB: ${u.files.join(", ")}` })))
    : el("span", { class: "muted", text: "None." }));
  $("#up-clear").disabled = !ups.length;
}

// ---------- analyse ----------
function sourceOptions() {
  const sel = $("#an-source"), keep = sel.value;
  const opts = state.status.demos.map((d) => el("option", { value: "demo:" + d.key, text: d.name }));
  for (const u of state.status.uploads) opts.push(el("option", { value: "upload:" + u.token, text: `Uploaded earlier: ${u.files.slice(0, 2).join(", ")}${u.files.length > 2 ? "…" : ""}` }));
  opts.push(el("option", { value: "upload", text: "Upload new log files…" }));
  sel.replaceChildren(...opts);
  if ([...sel.options].some((o) => o.value === keep)) sel.value = keep;
}
function onSource() {
  const v = $("#an-source").value;
  show($("#an-upload"), v === "upload");
  show($("#an-frac-field"), v.startsWith("upload"));
}
async function uploadFiles(files) {
  const note = $("#an-upload-s");
  const limit = (state.status.access && state.status.access.upload_limit) || Infinity;
  for (const f of files) {
    if (f.size > limit) { note.textContent = `${f.name} is larger than ${Math.round(limit / 1048576)} MB, the most this link accepts per file. Split it, or upload it on the computer running the console.`; return; }
    note.textContent = `Uploading ${f.name}…`;
    try {
      const r = await api("/api/upload", { method: "POST", body: f, headers: { "X-Filename": encodeURIComponent(f.name), ...(state.upload ? { "X-Upload-Token": state.upload } : {}) } });
      state.upload = r.token;
      note.textContent = `Ready: ${r.files.join(", ")}`;
    } catch (e) { note.textContent = `${f.name}: ${e.message}`; return; }
  }
}
async function runAnalysis() {
  const model = $("#an-model").value;
  let source = $("#an-source").value;
  if (source === "upload") {
    if (!state.upload) return errorBox($("#an-error"), "Upload at least one log file first.");
    source = "upload:" + state.upload;
  }
  errorBox($("#an-error"), "");
  $("#an-run").disabled = true;
  show($("#an-progress"), true);
  $("#an-results").classList.add("dim");
  try {
    const { job } = await api("/api/analyse", { method: "POST", json: { model, source, learn_fraction: Number($("#an-frac").value) / 100 } });
    for (;;) {
      const j = await api("/api/jobs/" + job);
      $("#an-bar").style.width = pct(j.progress, 0);
      $("#an-msg").textContent = j.message;
      if (j.status === "done") { state.results = j.result; renderResults(j.result); break; }
      if (j.status === "error") throw new Error(j.error);
      await new Promise((r) => setTimeout(r, 450));
    }
  } catch (e) { errorBox($("#an-error"), e.message); }
  finally { $("#an-run").disabled = false; show($("#an-progress"), false); }
}
function tile(k, v, s) { return el("div", { class: "tile" }, el("div", { class: "k", text: k }), el("div", { class: "v num", text: v }), el("div", { class: "s", text: s || "" })); }
function renderResults(r) {
  show($("#an-results"), true);
  const d = r.data, s = r.summary, src = d.source || {};
  $("#an-source-line").replaceChildren(el("b", { text: r.model.name }), ` on ${src.name || "the data"}. Learned the habits of ${int(d.learned_users)} users from ${int(d.learned_windows)} minutes of activity `,
    `(${when(d.learned_from)} to ${when(d.learned_to)} UTC), then scored ${int(s.scored)} minutes (${when(d.scored_from)} to ${when(d.scored_to)} UTC).`);
  const q = src.quality;
  $("#an-quality").textContent = q ? `Data check: ${q.verdict || "–"}. ${(q.reasons || []).join("; ")}${q.reasons && q.reasons.length ? "." : ""} ` +
    "A short or thin history gives more false alarms: weeks of logs are needed before trusting the result." : (src.note || "");
  const tiles = [tile("Minutes scored", int(s.scored), `${int(s.users)} users and applications`), tile("Alerts", int(s.flagged), `${int(s.high)} high, ${int(s.medium)} medium`)];
  if (s.labelled) {
    tiles.push(tile("False alarms", `${int(s.false_alarms)} of ${int(s.normal)}`, `${pct(s.false_alarms / Math.max(s.normal, 1))} of normal minutes`));
    tiles.push(tile("Attacks caught within 5 min", `${int(s.attack_runs_caught)} of ${int(s.attack_runs)}`, `${int(s.attack_windows_flagged)} of ${int(s.attack_windows)} attack minutes flagged`));
  } else {
    tiles.push(tile("Share of minutes flagged", pct(s.flagged / Math.max(s.scored, 1)), "on logs without labels every alert needs a look"));
    tiles.push(tile("Users flagged", int(r.users.filter((u) => u.flagged).length), `of ${int(s.users)}`));
  }
  $("#an-tiles").replaceChildren(...tiles);
  renderChart(r);
  // the attacks
  show($("#an-attacks-card"), r.attacks.length > 0);
  const at = $("#an-attacks");
  at.replaceChildren(el("tr", {}, el("th", { text: "Attack" }), el("th", { text: "Carried out by" }), el("th", { text: "Started (UTC)" }), el("th", { class: "n", text: "Minutes" }),
    el("th", { text: "Caught within 5 minutes" }), el("th", { class: "n", text: "First alert after" })));
  for (const e of r.attacks) {
    at.append(el("tr", {}, el("td", {}, human(e.attack), e.aim ? el("span", { class: "tag ml6", text: { own: "in the victim's own folders", other: "in someone else's folders", fresh: "in unused data" }[e.aim] || e.aim }) : null),
      el("td", { class: "mono", text: shortUser(e.principal), title: e.principal }), el("td", { class: "num", text: when(e.start) }), el("td", { class: "n", text: `${e.flagged} of ${e.windows} flagged` }),
      el("td", {}, el("span", { class: "badge " + (e.within_5_min ? "yes" : "no"), text: e.within_5_min ? "caught" : e.flagged ? "late" : "missed" })),
      el("td", { class: "n", text: e.delay_min === null ? "–" : `${e.delay_min} min` })));
  }
  renderAlerts();
  // users
  const ut = $("#an-users"), maxw = Math.max(1, ...r.users.map((u) => u.windows));
  ut.replaceChildren(el("tr", {}, el("th", { text: "User or application" }), el("th", { text: "Known from the learning period" }), el("th", { class: "n", text: "Minutes" }),
    el("th", { text: "Normal minutes flagged" }), s.labelled ? el("th", { class: "n", text: "Attack minutes flagged" }) : null));
  for (const u of r.users) {
    const share = u.flagged / Math.max(u.windows - u.attack, 1);
    const bar = el("div", { class: "inbar" }, el("div", { class: "track" }, el("div", { class: "fill bad" })), el("span", { class: "num", text: `${int(u.flagged)} (${pct(share)})` }));
    bar.querySelector(".fill").style.width = pct(Math.min(share * 5, 1), 2);
    ut.append(el("tr", {}, el("td", { class: "mono", text: shortUser(u.principal), title: u.principal }), el("td", { text: u.learned ? "yes" : "no: judged as a newcomer" }),
      el("td", { class: "n", text: int(u.windows) }), el("td", {}, bar), s.labelled ? el("td", { class: "n", text: u.attack ? `${int(u.attack_flagged)} of ${int(u.attack)}` : "–" }) : null));
  }
  $("#an-results").classList.remove("dim");
}
function renderChart(r) {
  const host = $("#an-chart");
  host.replaceChildren();
  columnChart(host, r.timeline, { value: (d) => d.windows, color: css("--series-1"), title: "Minutes of activity scored", label: "minutes scored", axis: false, height: 120 });
  columnChart(host, r.timeline, { value: (d) => d.flagged, color: css("--critical"), title: "Alerts raised", label: "alerts", height: 110 });
  const t = $("#an-chart-table");
  t.replaceChildren(el("tr", {}, el("th", { text: "Hour (UTC)" }), el("th", { class: "n", text: "Minutes scored" }), el("th", { class: "n", text: "Alerts" }), el("th", { class: "n", text: "Attack minutes" })),
    ...r.timeline.map((d) => el("tr", {}, el("td", { class: "num", text: when(d.t) }), el("td", { class: "n", text: int(d.windows) }), el("td", { class: "n", text: int(d.flagged) }), el("td", { class: "n", text: int(d.attack) }))));
}
function truth(a) {
  if (a.label === 1) return el("span", { class: "badge attack", text: "real attack" + (a.attack_name ? ": " + human(a.attack_name) : "") });
  if (a.label === -1) return el("span", { class: "badge grey", text: "after the attack" });
  return el("span", { class: "badge fa", text: "false alarm" });
}
function renderAlerts() {
  const r = state.results; if (!r) return;
  const risk = $("#an-risk").value, q = $("#an-q").value.trim().toLowerCase();
  const rows = r.alerts.filter((a) => (!risk || a.risk === risk) && (!q || (a.principal + " " + a.reasons.join(" ")).toLowerCase().includes(q)));
  $("#an-alerts-n").textContent = `${int(rows.length)} shown of ${int(r.alerts_total)}`;
  const t = $("#an-alerts");
  t.replaceChildren(el("tr", {}, el("th", { text: "Minute (UTC)" }), el("th", { text: "User or application" }), el("th", { text: "Risk" }), el("th", { text: "What happened" }),
    el("th", { text: "Why it was flagged" }), r.summary.labelled ? el("th", { text: "In truth" }) : null));
  for (const a of rows.slice(0, 600)) {
    t.append(el("tr", {}, el("td", { class: "num", text: when(a.t) }), el("td", { class: "mono", text: shortUser(a.principal), title: a.principal }),
      el("td", {}, el("span", { class: "badge " + a.risk, text: a.risk })), el("td", { class: "small", text: whatHappened(a.counters) }),
      el("td", { class: "small" }, el("ul", { class: "reasons" }, ...a.reasons.slice(0, 4).map((x) => el("li", { text: x })))), r.summary.labelled ? el("td", {}, truth(a)) : null));
  }
}

// ---------- live ----------
async function liveStart() {
  errorBox($("#lv-error"), "");
  $("#lv-start").disabled = true;
  try {
    const { session } = await api("/api/live", { method: "POST", json: { model: $("#lv-model").value, demo: $("#lv-demo").value, speed: Number($("#lv-speed").value) } });
    state.live = session; state.liveSince = 0;
    $("#lv-feed").replaceChildren(el("div", { class: "muted small", text: "Learning the users' habits, then replaying…" }));
    show($("#lv-panel"), true);
    $("#lv-pause").disabled = false; $("#lv-stop").disabled = false; $("#lv-pause").textContent = "Pause";
    clearInterval(state.liveTimer);
    state.liveTimer = setInterval(livePoll, 500);
  } catch (e) { errorBox($("#lv-error"), e.message); $("#lv-start").disabled = false; }
}
async function livePoll() {
  if (!state.live) return;
  let v;
  try { v = await api(`/api/live/${state.live}?since=${state.liveSince}`); } catch (e) { errorBox($("#lv-error"), e.message); clearInterval(state.liveTimer); return; }
  state.lastLive = v;
  $("#lv-clock").textContent = when(v.now);
  $("#lv-bar").style.width = pct(Math.min(v.progress, 1), 1);
  $("#lv-state").textContent = `${v.model} · ${v.demo} · ${v.state}`;
  $("#lv-windows").textContent = int(v.totals.windows);
  $("#lv-sent").textContent = int(v.totals.published);
  $("#lv-flagged").textContent = `${int(v.totals.flagged)} minutes flagged in all`;
  $("#lv-attack").textContent = v.totals.attack_windows ? `${int(v.totals.attack_flagged)} of ${int(v.totals.attack_windows)}` : "–";
  if (v.alerts.length) {
    const feed = $("#lv-feed");
    if (state.liveSince === 0) feed.replaceChildren();
    for (const a of v.alerts) {
      feed.prepend(el("div", { class: "alert" },
        el("div", { class: "head" }, el("span", { class: "badge " + a.risk, text: a.risk }), el("span", { class: "who mono", text: shortUser(a.principal), title: a.principal }),
          el("span", { class: "muted small num", text: when(a.t) + " UTC" }), truth(a)),
        el("div", { class: "small muted mt4", text: whatHappened(a.counters) }),
        el("ul", { class: "reasons small mt4" }, ...a.reasons.slice(0, 3).map((x) => el("li", { text: x })))));
    }
    while (feed.children.length > 250) feed.lastChild.remove();
    state.liveSince += v.alerts.length;
  }
  renderLiveChart(v);
  if (v.state === "finished" || v.state === "stopped") {
    clearInterval(state.liveTimer);
    $("#lv-start").disabled = false; $("#lv-pause").disabled = true; $("#lv-stop").disabled = true;
    if (!v.alerts_total) $("#lv-feed").replaceChildren(el("div", { class: "muted small", text: "The replay ended without an alert." }));
  }
}
function renderLiveChart(v) {
  const host = $("#lv-chart"), data = v.minutes.map(([t, w, f]) => ({ t, windows: w, flagged: f }));
  host.replaceChildren();
  columnChart(host, data, { value: (d) => d.windows, color: css("--series-1"), title: "Minutes of activity scored", label: "minutes scored", axis: false, height: 110, step: 600 });
  columnChart(host, data, { value: (d) => d.flagged, color: css("--critical"), title: "Minutes flagged", label: "flagged", height: 100, step: 600 });
}
async function liveControl(action) {
  if (!state.live) return;
  try { await api(`/api/live/${state.live}/control`, { method: "POST", json: { action } }); } catch (e) { errorBox($("#lv-error"), e.message); }
  if (action === "pause" || action === "resume") $("#lv-pause").textContent = action === "pause" ? "Resume" : "Pause";
}

// ---------- start ----------
function renderAccess() {
  const acc = state.status.access || { mode: "local" };
  if (!acc.share && acc.mode !== "internet") return;
  const net = acc.via === "tailscale" ? "your Tailscale network" : "your Wi-Fi";
  const where = [acc.share ? net : null, acc.mode === "internet" ? "the internet" : null].filter(Boolean).join(" and ");
  $("#scope").textContent = acc.via === "tailscale" ? `Console · ${net} (with key)` : `Console · this computer and ${where} (with key)`;
  $("#ov-runs").textContent = location.host;
  const kids = [];
  if (acc.internet) kids.push("From anywhere: ", el("span", { class: "mono breakall", text: acc.internet }), ". ");
  else if (acc.tunnel === "starting") kids.push("The internet link is being set up… ");
  else if (acc.mode === "internet") kids.push("The internet link stopped: restart the console for a new one. ");
  if (acc.share) kids.push(acc.via === "tailscale" ? "In your Tailscale network: " : "On the same Wi-Fi: ", el("span", { class: "mono breakall", text: acc.share }), ". ");
  kids.push("Share links only with people you trust. No AWS account is contacted; uploads are stored on the computer running the console"
    + (acc.mode === "internet" ? ", and pages seen over the internet pass through Cloudflare." : "."));
  $("#ov-runs-s").replaceChildren(...kids);
  $("#foot-where").textContent = location.host;
  $("#foot-note").textContent = acc.mode === "internet" ? "reachable from the internet through a Cloudflare tunnel, key required"
    : acc.via === "tailscale" ? "open to devices in your Tailscale network that have the key" : "open to devices on this Wi-Fi that have the key";
  if (acc.mode === "internet" && !acc.internet && acc.tunnel === "starting" && (state.accessTries = (state.accessTries || 0) + 1) <= 30)
    setTimeout(async () => { try { state.status.access = (await api("/api/status")).access; } catch (e) { /* try again next time */ } renderAccess(); }, 2000);
}
async function load() {
  state.status = await api("/api/status");
  $("#contract").textContent = "contract " + state.status.contract;
  $("#foot-contract").textContent = state.status.contract;
  renderAccess();
  modelOptions($("#an-model")); modelOptions($("#lv-model"));
  $("#lv-demo").replaceChildren(...state.status.demos.map((d) => el("option", { value: d.key, text: d.name })));
  sourceOptions(); onSource();
  renderOverview(); renderModels(); renderReports();
}
document.addEventListener("DOMContentLoaded", async () => {
  initTheme();
  document.querySelectorAll("nav.tabs button").forEach((b) => b.addEventListener("click", () => go(b.dataset.view)));
  $("#an-source").addEventListener("change", onSource);
  $("#an-frac").addEventListener("input", () => { $("#an-frac-v").textContent = $("#an-frac").value + "%"; });
  $("#an-run").addEventListener("click", runAnalysis);
  $("#an-risk").addEventListener("change", renderAlerts);
  $("#an-q").addEventListener("input", renderAlerts);
  $("#an-files").addEventListener("change", (e) => uploadFiles([...e.target.files]));
  const drop = $("#an-drop");
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); uploadFiles([...e.dataTransfer.files]); });
  $("#lv-start").addEventListener("click", liveStart);
  $("#lv-pause").addEventListener("click", () => liveControl($("#lv-pause").textContent === "Pause" ? "pause" : "resume"));
  $("#lv-stop").addEventListener("click", () => liveControl("stop"));
  $("#up-clear").addEventListener("click", async () => {
    if (!confirm("Remove every uploaded log file from this computer's console folder?")) return;
    await api("/api/uploads", { method: "DELETE" }); state.upload = null; await load();
  });
  window.addEventListener("resize", () => { if (state.results) renderChart(state.results); if (state.lastLive) renderLiveChart(state.lastLive); });
  try { await load(); } catch (e) { document.querySelector("main").prepend(el("div", { class: "notice err", text: "The console could not load: " + e.message })); return; }
  route();
});
// links such as #analyse, #analyse/run/universal_v3/demo:lab or #live/run/universal_v3/lab/240 open a tab, and can start a run
function route() {
  const [view, action, model, source, speed] = decodeURIComponent(location.hash.slice(1)).split("/");
  go(view || "overview", true);
  const pick = (sel, v) => { if (v && [...sel.options].some((o) => o.value === v)) sel.value = v; };
  if (view === "analyse" && action === "run") { pick($("#an-model"), model); pick($("#an-source"), source); onSource(); runAnalysis(); }
  if (view === "live" && action === "run") { pick($("#lv-model"), model); pick($("#lv-demo"), source); pick($("#lv-speed"), speed); liveStart(); }
}
