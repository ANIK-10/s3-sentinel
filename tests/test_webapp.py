"""The local console (webapp/): this computer only (or your Wi-Fi with a key), only from its own page, the same scores as the Lambda, honest errors."""
import http.client, json, os, sys, threading, time, urllib.error, urllib.request
import pytest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from webapp import engine as G, server as S

# only the tests that analyse the BOTSv3 demo need the dataset (raw/ is not in git, so GitHub runs the rest)
needs_bots = pytest.mark.skipif(not os.path.exists(os.path.join(ROOT, "raw", "botsv3", "cloudtrail_s3.json.gz")), reason="BOTSv3 not downloaded")


@pytest.fixture(scope="module")
def srv(tmp_path_factory):
    S.UPLOADS = str(tmp_path_factory.mktemp("uploads"))
    s = S.make_server(0)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_port}"
    s.shutdown()


def call(url, method="GET", body=None, headers=None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


POST = {"X-Sentinel": "1", "Content-Type": "application/json"}


def test_it_listens_on_this_computer_only(srv):
    s = S.make_server(0)
    assert s.server_address[0] == "127.0.0.1"
    with pytest.raises(OSError):                                             # a second console cannot take the same port
        S.make_server(s.server_port)
    s.server_close()
    code, body, h = call(srv + "/")
    assert code == 200 and b"S3 Sentinel" in body and "script-src 'self'" in h["Content-Security-Policy"]
    assert call(srv + "/api/status", headers={"Host": "evil.example"})[0] == 421                 # DNS rebinding
    assert call(srv + "/api/analyse", "POST", b"{}", {"Content-Type": "application/json"})[0] == 403   # not from its own page
    assert call(srv + "/static/..%2Fserver.py")[0] == 404 and call(srv + "/reports/..%2Fdocs/EVALUATION_PROTOCOL.md")[0] == 404


@needs_bots
def test_status_lists_models_demos_and_reports(srv):
    st = json.loads(call(srv + "/api/status")[1])
    assert [m["key"] for m in st["models"] if m["recommended"]] == ["universal_v2"] and st["contract"] == "1.4"
    assert "bots" in [d["key"] for d in st["demos"]]
    assert st["access"]["mode"] == "local" and not st["access"]["share"] and not st["access"]["internet"]
    for r in st["reports"]:
        assert call(f"{srv}/reports/{r['folder']}/{r['name']}")[2]["Content-Type"] == "application/pdf"


def wait(srv, job):
    for _ in range(240):
        j = json.loads(call(f"{srv}/api/jobs/{job}")[1])
        if j["status"] != "running":
            return j
        time.sleep(0.25)
    raise AssertionError("job did not finish")


@needs_bots
def test_a_demo_analysis_finds_the_opened_bucket(srv):
    job = json.loads(call(srv + "/api/analyse", "POST", json.dumps({"model": "universal_v2", "source": "demo:bots"}).encode(), POST)[1])["job"]
    j = wait(srv, job)
    assert j["status"] == "done", j.get("error")
    r = j["result"]
    assert r["summary"]["attack_runs_caught"] == r["summary"]["attack_runs"] == 1 and r["summary"]["false_alarms"] == 0
    assert any("public" in x for a in r["alerts"] for x in a["reasons"])


@needs_bots
def test_uploads_are_checked_and_too_little_history_is_said_plainly(srv):
    up = lambda name, data, extra=None: call(srv + "/api/upload", "POST", data, {"X-Sentinel": "1", "X-Filename": name, **(extra or {})})
    assert up("run.exe", b"x")[0] == 400 and up("a.json", b"x", {"X-Upload-Token": "../../etc"})[0] == 400
    with open(os.path.join(ROOT, "raw", "botsv3", "cloudtrail_s3.json.gz"), "rb") as f:
        code, body, _ = up("cloudtrail.json.gz", f.read())
    assert code == 200
    tok = json.loads(body)["token"]
    assert os.path.exists(os.path.join(S.UPLOADS, tok, "cloudtrail.json.gz"))
    job = json.loads(call(srv + "/api/analyse", "POST", json.dumps({"model": "universal_v2", "source": "upload:" + tok}).encode(), POST)[1])["job"]
    j = wait(srv, job)
    assert j["status"] in ("done", "error") and (j["status"] == "done" or "nothing to learn from" in j["error"])
    assert call(srv + "/api/uploads", "DELETE", headers={"X-Sentinel": "1"})[0] == 200 and not os.path.exists(os.path.join(S.UPLOADS, tok))


def small_upload(folder, minutes, start=1_796_000_000):
    """A CloudTrail export: an application and a person working for `minutes` minutes (made up, no dataset needed)."""
    recs = []
    for m in range(minutes):
        t = start + 60 * m
        for who, ops in (("app", ("PutObject", "GetObject") * (1 + m % 3)), ("alice", ("GetObject",) * (m % 4) + ("DeleteObject",) * (m % 5 == 0))):
            for n, op in enumerate(ops):
                recs.append({"eventVersion": "1.11", "eventSource": "s3.amazonaws.com", "eventName": op, "eventID": f"{who}-{m}-{n}",
                             "eventTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t + n)), "awsRegion": "us-east-1",
                             "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::111122223333:assumed-role/{who}/s", "accountId": "111122223333"},
                             "requestParameters": {"bucketName": "data", "key": f"{who}/f{(m * 7 + n) % 23}.csv"}})
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "trail.json"), "w", encoding="utf-8") as f:
        json.dump({"Records": recs}, f)
    return folder


def test_the_consoles_small_fit_is_the_frozen_one_without_its_floor(tmp_path):
    """Below 30 learned minutes the console fits by itself (training/universal.py is frozen and refuses): where both run, they agree."""
    from training import realdata as R, universal as U
    from training.logs import load_events
    from training.windows import build_items
    items = R.tidy(build_items(load_events([small_upload(str(tmp_path / "logs"), 40)])))
    assert 30 <= len(items) < 300                                       # both run, and neither tunes the alert lines
    m0, arrays = G.model("universal_v2")
    same = lambda a, b: json.dumps(a, sort_keys=True, default=str) == json.dumps(b, sort_keys=True, default=str)
    assert same(G._personalise_small(m0, items), U.personalise(m0, arrays, items, "local"))


def test_one_minute_of_activity_is_enough_to_learn(tmp_path):
    past, fut, q = G.uploaded(small_upload(str(tmp_path / "logs"), 2), 0.5)
    assert len({i["window_start"] for i in past}) == 1 and fut                  # the first minute is learned, the second scored
    r = G.analyse("universal_v2", past, fut, source="tiny")
    assert r["data"]["learned_windows"] == len(past) and r["summary"]["scored"] == len(fut)
    assert q["verdict"] == "EXPERIMENTAL" and "about an hour" in q["reasons"][0]
    assert G.fit("universal_v2", past[:1]).m["training"]["windows"] == 1           # a single window (one user, one minute) is enough
    with pytest.raises(ValueError, match="nothing to learn from"):
        G.fit("universal_v2", [])


def test_the_data_check_wants_about_an_hour_and_only_notes_the_days(tmp_path):
    past, fut, q = G.uploaded(small_upload(str(tmp_path / "hour"), 100), 0.7)      # about 70 minutes learned
    assert len(past) >= G.QUICK_MINUTES and q["verdict"] == "READY" and q["reasons"] == []
    assert q["notes"] and "1 day and 1 of 7 weekdays" in q["notes"][0]
    past, fut, q = G.uploaded(small_upload(str(tmp_path / "short"), 30), 0.7)
    assert q["verdict"] == "EXPERIMENTAL" and "want 60+" in q["reasons"][0]


@needs_bots
def test_live_replay_runs_the_lambda_and_agrees_with_the_batch_scores():
    live = G.Live("universal_v2", "bots", speed=2000)
    live.thread.join(120)
    v = live.view()
    past, fut = G.demo("bots")
    r = G.analyse("universal_v2", past, fut)
    assert v["state"] == "finished" and v["totals"]["windows"] == r["summary"]["scored"]
    assert v["totals"]["flagged"] == r["summary"]["flagged"] and v["totals"]["published"] >= 1


@pytest.mark.skipif(not os.path.isdir(os.path.join(ROOT, "raw", "redteam_lab_f7")), reason="laboratory F7 not downloaded")
def test_live_response_blocks_refuses_and_plans_the_undo(srv):
    assert call(srv + "/api/live", "POST", json.dumps({"model": "universal_v2", "demo": "lab", "mode": "yolo"}).encode(), POST)[0] == 400
    sid = json.loads(call(srv + "/api/live", "POST", json.dumps({"model": "universal_v2", "demo": "lab", "speed": 2000, "mode": "auto"}).encode(), POST)[1])["session"]
    inc = None
    for _ in range(300):                                   # until the first identity is blocked and its block has refused something
        v = json.loads(call(f"{srv}/api/live/{sid}")[1])
        inc = next((i for i in v["incidents"] if i["blocked_at"] and i["refused_windows"]), None)
        if inc or v["state"] != "running":
            break
        time.sleep(0.2)
    call(f"{srv}/api/live/{sid}/control", "POST", b'{"action": "pause"}', POST)
    assert inc and inc["blocked_by"] == "automatic" and [a["status"] for a in inc["actions"] if a["id"] == "block_user"] == ["done"]
    assert v["mode"] == "auto" and v["totals"]["refused"] >= inc["refused_windows"] and v["reaction"] == 240
    d = json.loads(call(f"{srv}/api/live/{sid}/incident/{inc['n']}/restore")[1])
    assert d["available"] and d["ok"] and d["intact_after"] == d["files_before"] and "plan" not in d
    code, body, h = call(f"{srv}/api/live/{sid}/incident/{inc['n']}/plan.json")
    assert code == 200 and "attachment" in h["Content-Disposition"] and json.loads(body)["principal"] == inc["principal"]
    assert call(f"{srv}/api/live/{sid}/incident/999/restore")[0] == 404
    assert call(f"{srv}/api/live/{sid}/incident/999/approve", "POST", b"{}", POST)[0] == 404
    assert call(f"{srv}/api/live/{sid}/incident/{inc['n']}/approve", "POST", b"{}", {"Content-Type": "application/json"})[0] == 403   # not from its page
    call(f"{srv}/api/live/{sid}/control", "POST", b'{"action": "stop"}', POST)


def raw(port, path, headers=None, method="GET", body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    out = r.status, r.read(), {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return out


def test_wifi_mode_lets_in_only_devices_with_the_key(tmp_path, monkeypatch):
    ip = S.lan_ip()
    assert ip is None or not ip.startswith("127.")
    monkeypatch.setattr(S, "KEY_FILE", str(tmp_path / ".lan_key"))
    s = S.make_server(0, lan=True, ip="127.0.0.1", bind="127.0.0.1")       # a test never opens a port to the network
    s.trust_loopback = False                                                 # treat the test client like a phone
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        port, key = s.server_port, s.key
        assert len(key) >= 20 and S.lan_key() == key                         # the same key after a restart, so saved links keep working
        if os.name != "nt":
            assert os.stat(S.KEY_FILE).st_mode & 0o077 == 0                  # other accounts on a shared server cannot read the key
        code, body, _ = raw(port, "/")
        assert code == 401 and b"Key needed" in body and key.encode() not in body
        assert raw(port, "/api/status")[0] == 401 and raw(port, "/static/app.js")[0] == 401
        assert raw(port, "/reports/reports_universal/S3_Sentinel_Version_3_Report.pdf")[0] == 401
        assert raw(port, "/api/analyse", POST, "POST", b"{}")[0] == 401
        assert raw(port, "/?key=" + "x" * len(key))[0] == 401 and raw(port, "/?key=")[0] == 401
        code, _, h = raw(port, "/?key=" + key)
        assert code == 303 and h["location"] == "/"
        assert "HttpOnly" in h["set-cookie"] and "SameSite=Lax" in h["set-cookie"]
        cookie = h["set-cookie"].split(";")[0]
        code, body, _ = raw(port, "/", {"Cookie": "other=1; " + cookie})
        assert code == 200 and b"S3 Sentinel" in body
        st = json.loads(raw(port, "/api/status", {"Cookie": cookie})[1])
        assert st["access"]["mode"] == "lan" and st["access"]["share"].endswith("?key=" + key)
        assert raw(port, "/api/status", {"Cookie": cookie, "Host": "evil.example"})[0] == 421      # DNS rebinding
        assert raw(port, "/api/analyse", {"Cookie": cookie, "Content-Type": "application/json"}, "POST", b"{}")[0] == 403
        assert raw(port, "/api/status", {"Cookie": "sentinel_key=" + key[:-1] + "A"})[0] == 401
    finally:
        s.shutdown()
        s.server_close()


FAKE_CLOUDFLARED = '''import sys, time
assert sys.argv[1:4] == ["tunnel", "--no-autoupdate", "--url"] and sys.argv[4].startswith("http://127.0.0.1:")
for line in ["INF Requesting new quick Tunnel on https://api.trycloudflare.com/tunnel...",
             "INF |  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |",
             "INF |  https://quiet-river-1234.trycloudflare.com                                                 |",
             "INF Registered tunnel connection connIndex=0 location=bom01 protocol=quic"]:
    print("2026-12-03T05:00:00Z " + line, flush=True)
time.sleep(60)
'''


def test_internet_mode_needs_the_key_even_though_the_tunnel_connects_from_this_computer(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "KEY_FILE", str(tmp_path / ".lan_key"))
    fake = tmp_path / "fake_cloudflared.py"
    fake.write_text(FAKE_CLOUDFLARED)
    assert S.find_cloudflared(str(fake)) == str(fake)
    s = S.make_server(0, internet=True)                                     # internet mode itself listens on 127.0.0.1 only
    assert s.server_address[0] == "127.0.0.1" and s.trust_loopback          # the real rule, not the test switch
    threading.Thread(target=s.serve_forever, daemon=True).start()
    proc = S.start_tunnel(s, [sys.executable, "-I", str(fake)], say=lambda m: None)
    try:
        for _ in range(100):
            if s.access["tunnel"] == "ready":
                break
            time.sleep(0.1)
        port, key, host = s.server_port, s.key, "quiet-river-1234.trycloudflare.com"
        assert s.tunnel_host == host and s.access["internet"] == f"https://{host}/?key={key}"
        visitor = {"Host": host, "Cf-Connecting-Ip": "203.0.113.9", "Cf-Ray": "8f1b-BOM", "X-Forwarded-For": "203.0.113.9"}
        code, body, _ = raw(port, "/", visitor)                                # arrives from 127.0.0.1, still needs the key
        assert code == 401 and b"Key needed" in body
        assert raw(port, "/api/status", visitor)[0] == 401
        assert raw(port, "/api/analyse", {**visitor, **POST}, "POST", b"{}")[0] == 401
        assert raw(port, "/", {"Host": host})[0] == 401                         # the tunnel's name without Cloudflare's headers: not this computer
        assert raw(port, "/", {"X-Forwarded-For": "203.0.113.9"})[0] == 401     # a local name with a proxy header: not this computer
        assert raw(port, "/", {"Host": "other-tunnel.trycloudflare.com", "Cf-Connecting-Ip": "203.0.113.9"})[0] == 421
        assert raw(port, "/")[0] == 200                                         # a browser on this computer
        code, _, h = raw(port, "/?key=" + key, visitor)
        assert code == 303 and h["location"] == "/" and "Secure" in h["set-cookie"] and "HttpOnly" in h["set-cookie"]
        cookie = {"Cookie": h["set-cookie"].split(";")[0]}
        assert raw(port, "/", {**visitor, **cookie})[0] == 200
        st = json.loads(raw(port, "/api/status", {**visitor, **cookie})[1])
        assert st["access"]["mode"] == "internet" and st["access"]["upload_limit"] == S.TUNNEL_MAX_UPLOAD
        assert json.loads(raw(port, "/api/status")[1])["access"]["upload_limit"] == S.MAX_UPLOAD
        code, body, _ = raw(port, "/api/upload", {**visitor, **cookie, "X-Sentinel": "1", "X-Filename": "big.json.gz",
                                                   "Content-Length": str(S.TUNNEL_MAX_UPLOAD + 1)}, "POST", b"")
        assert code == 413 and b"internet" in body
    finally:
        proc.terminate()
        proc.wait(10)
        s.shutdown()
        s.server_close()
    for _ in range(50):
        if s.access["tunnel"] == "stopped":
            break
        time.sleep(0.1)
    assert s.access["tunnel"] == "stopped"


def test_the_tunnel_address_is_read_from_cloudflared_and_never_its_api():
    assert not S.TUNNEL_URL.search("Requesting new quick Tunnel on https://api.trycloudflare.com/tunnel")
    assert S.TUNNEL_URL.search("|  https://a-b-c.trycloudflare.com   |").group(0) == "https://a-b-c.trycloudflare.com"


def test_reports_can_be_deleted_now_or_at_a_chosen_time(tmp_path, monkeypatch):
    dirs = [tmp_path / "reports_universal", tmp_path / "reports_my_account"]
    for d in dirs:
        d.mkdir()
    for d, n in [(dirs[0], "A.pdf"), (dirs[0], "B.pdf"), (dirs[1], "C.pdf"), (dirs[0], "notes.txt")]:
        (d / n).write_bytes(b"%PDF-1.4 test")
    (tmp_path / "secret.pdf").write_bytes(b"%PDF-1.4 not a report")
    binned, fail = [], []

    def fake_trash(path):                                                    # never the real Recycle Bin in a test
        if fail:
            raise OSError("it is open in a PDF viewer")
        binned.append(os.path.basename(path))
        os.replace(path, tmp_path / os.path.basename(path))
    monkeypatch.setattr(S, "REPORT_DIRS", [str(d) for d in dirs])
    monkeypatch.setattr(S, "SCHEDULE_FILE", str(tmp_path / "scheduled_deletes.json"))
    monkeypatch.setattr(S, "TRASH", fake_trash)
    s = S.make_server(0)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    base, now = f"http://127.0.0.1:{s.server_port}", time.time()
    names = lambda: sorted(r["name"] for r in json.loads(call(base + "/api/status")[1])["reports"])
    sched = lambda folder, name, at: call(base + "/api/reports/schedule", "POST", json.dumps({"folder": folder, "name": name, "at": at}).encode(), POST)
    try:
        assert names() == ["A.pdf", "B.pdf", "C.pdf"] and call(base + "/reports/reports_universal/A.pdf")[0] == 200
        # delete now: only listed reports, only from the console's own page
        assert call(base + "/api/reports/reports_universal/A.pdf", "DELETE")[0] == 403
        for bad in ["reports_universal/..%2F..%2Fsecret.pdf", "reports_universal/notes.txt", "reports_universal/Z.pdf", "elsewhere/A.pdf"]:
            assert call(f"{base}/api/reports/{bad}", "DELETE", headers={"X-Sentinel": "1"})[0] == 404, bad
        code, body, _ = call(base + "/api/reports/reports_universal/A.pdf", "DELETE", headers={"X-Sentinel": "1"})
        assert code == 200 and json.loads(body)["ok"] and binned == ["A.pdf"] and names() == ["B.pdf", "C.pdf"]
        assert (tmp_path / "secret.pdf").exists()
        # schedule: checked, shown, cancelled
        assert sched("reports_universal", "B.pdf", now - 5)[0] == 400
        assert sched("reports_universal", "B.pdf", now + 10 * 366 * 86400)[0] == 400
        assert sched("reports_universal", "B.pdf", "soon")[0] == 400
        assert sched("reports_universal", "Z.pdf", now + 3600)[0] == 404
        assert sched("reports_universal", "B.pdf", now + 3600)[0] == 200
        st = {r["name"]: r["delete_at"] for r in json.loads(call(base + "/api/status")[1])["reports"]}
        assert abs(st["B.pdf"] - (now + 3600)) < 1 and st["C.pdf"] is None
        assert sched("reports_universal", "B.pdf", None)[0] == 200 and S.load_schedule() == {}
        # the time comes (or came while the console was off)
        assert sched("reports_universal", "B.pdf", now + 3600)[0] == 200
        assert S.run_due(now + 60, say=lambda m: None) == [] and names() == ["B.pdf", "C.pdf"]
        fail.append(1)                                                         # cannot delete yet: it stays scheduled and is retried
        assert S.run_due(now + 3601, say=lambda m: None) == [] and "reports_universal/B.pdf" in S.load_schedule()
        assert call(base + "/api/reports/reports_my_account/C.pdf", "DELETE", headers={"X-Sentinel": "1"})[0] == 409
        fail.clear()
        assert S.run_due(now + 3601, say=lambda m: None) == ["reports_universal/B.pdf"] and names() == ["C.pdf"] and S.load_schedule() == {}
        # deleting a scheduled report now clears its schedule; a report removed by hand just leaves the schedule
        assert sched("reports_my_account", "C.pdf", now + 100)[0] == 200
        assert call(base + "/api/reports/reports_my_account/C.pdf", "DELETE", headers={"X-Sentinel": "1"})[0] == 200 and S.load_schedule() == {}
        (dirs[0] / "D.pdf").write_bytes(b"%PDF-1.4 test")
        assert sched("reports_universal", "D.pdf", now + 100)[0] == 200
        os.remove(dirs[0] / "D.pdf")
        assert S.run_due(now + 101, say=lambda m: None) == ["reports_universal/D.pdf"] and S.load_schedule() == {}
        assert binned == ["A.pdf", "B.pdf", "C.pdf"]
    finally:
        s.shutdown()
        s.server_close()


FAKE_TAILSCALE = '''import sys
assert sys.argv[1:] == ["ip", "-4"]
print("100.101.102.103")
'''


def test_tailscale_mode_finds_its_address_and_says_plainly_when_tailscale_is_missing(tmp_path, capsys):
    fake = tmp_path / "fake_tailscale.py"
    fake.write_text(FAKE_TAILSCALE)
    assert S.tailscale_ip([sys.executable, "-I", str(fake)]) == "100.101.102.103"
    fake.write_text("print('Tailscale is stopped.')")
    assert S.tailscale_ip([sys.executable, "-I", str(fake)]) is None
    assert S.tailscale_ip([str(tmp_path / "no-such-program")]) is None
    with pytest.raises(SystemExit) as e:                                    # not with --internet: the tunnel needs 127.0.0.1, which it does not listen on
        S.main(["--tailscale", "--internet"])
    assert e.value.code == 2 and "--tailscale works on its own" in capsys.readouterr().err
    fake.write_text('import json; print(json.dumps({"Self": {"DNSName": "My-Laptop.tail1234.ts.net."}}))')
    assert S.tailscale_name([sys.executable, "-I", str(fake)]) == "my-laptop.tail1234.ts.net"
    fake.write_text("print('not json')")
    assert S.tailscale_name([sys.executable, "-I", str(fake)]) is None
    s = S.make_server(0, lan=True, ip="127.0.0.1", bind="127.0.0.1", via="tailscale", names=["my-laptop.tail1234.ts.net"])
    s.trust_loopback = False
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        port = s.server_port
        assert s.access["via"] == "tailscale" and s.access["mode"] == "lan"
        # a friend may reach a shared machine at another 100.x address, or by its Tailscale name: both are this console
        for host in [f"100.101.102.103:{port}", f"100.64.0.7:{port}", f"my-laptop.tail1234.ts.net:{port}"]:
            assert raw(port, "/", {"Host": host})[0] == 401, host                 # recognised, then asks for the key
        for host in [f"evil.example:{port}", f"100.101.102.103:{port + 1}", f"10.0.0.7:{port}", f"100.128.0.1:{port}",
                     f"my-laptop.tail1234.ts.net.evil.example:{port}"]:
            assert raw(port, "/", {"Host": host})[0] == 421, host                 # DNS rebinding and look-alikes
    finally:
        s.shutdown()
        s.server_close()
    w = S.make_server(0, lan=True, ip="127.0.0.1", bind="127.0.0.1")           # Wi-Fi mode does not accept Tailscale addresses
    threading.Thread(target=w.serve_forever, daemon=True).start()
    try:
        assert raw(w.server_port, "/", {"Host": f"100.101.102.103:{w.server_port}"})[0] == 421
    finally:
        w.shutdown()
        w.server_close()


@pytest.mark.skipif(os.name == "nt", reason="Windows uses the Recycle Bin (checked by hand, see README)")
def test_on_linux_a_deleted_report_goes_to_a_folder_it_can_be_restored_from(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "TRASH_DIR", str(tmp_path / "deleted_reports"))
    for i in range(3):
        (tmp_path / "A.pdf").write_bytes(b"%PDF-1.4 copy " + str(i).encode())
        S.recycle(str(tmp_path / "A.pdf"))
        assert not (tmp_path / "A.pdf").exists()
    kept = sorted(os.listdir(tmp_path / "deleted_reports"))
    assert len(kept) == 3 and "A.pdf" in kept and all(k.endswith(".pdf") for k in kept)      # same name again: every copy is kept
    assert sorted((tmp_path / "deleted_reports" / k).read_bytes() for k in kept) == [b"%PDF-1.4 copy " + str(i).encode() for i in range(3)]


def test_friends_with_the_key_can_download_the_datasets_and_nothing_else(tmp_path, monkeypatch):
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import pack_datasets, tarfile
    data = tmp_path / "raw"
    for rel, content in [("base.json", b"[1]"), ("botsv3/a.json.gz", b"gz"), ("_dl/botsv3.tgz", b"original download")]:
        (data / rel).parent.mkdir(parents=True, exist_ok=True)
        (data / rel).write_bytes(content)
    out = tmp_path / "shared" / "s3sentinel-datasets.tgz"
    monkeypatch.setattr(S, "DATASETS_FILE", str(out))
    monkeypatch.setattr(S, "KEY_FILE", str(tmp_path / ".lan_key"))
    s = S.make_server(0, lan=True, ip="127.0.0.1", bind="127.0.0.1", via="tailscale")
    s.trust_loopback = False                                                 # treat the test client like a friend's laptop
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        port, url = s.server_port, "/datasets/s3sentinel-datasets.tgz"
        cookie = {"Cookie": raw(port, "/?key=" + s.key)[2]["set-cookie"].split(";")[0]}
        assert json.loads(raw(port, "/api/status", cookie)[1])["datasets"] is None
        assert raw(port, url, cookie)[0] == 404                              # not packed yet: said plainly
        n, size, sha = pack_datasets.pack(raw=str(data), out=str(out))
        with tarfile.open(out) as t:
            assert sorted(t.getnames()) == ["raw/base.json", "raw/botsv3/a.json.gz"]      # the original downloads stay out
        st = json.loads(raw(port, "/api/status", cookie)[1])["datasets"]
        assert n == 2 and st["size"] == size == out.stat().st_size and st["sha256"] == sha
        assert raw(port, url)[0] == 401                                      # no key: no datasets
        code, body, h = raw(port, url, cookie)
        assert code == 200 and body == out.read_bytes() and h["content-disposition"] == 'attachment; filename="s3sentinel-datasets.tgz"'
        for other in ["/datasets/s3sentinel-datasets.tgz.sha256", "/datasets/..%2F.lan_key", "/datasets/", "/shared/s3sentinel-datasets.tgz"]:
            assert raw(port, other, cookie)[0] == 404, other
    finally:
        s.shutdown()
        s.server_close()
