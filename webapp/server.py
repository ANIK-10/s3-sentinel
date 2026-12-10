"""S3 Sentinel local console: a website on this computer (with --lan, also your own Wi-Fi; with --internet, also anywhere).

  .venv\\Scripts\\python webapp\\server.py              then open http://127.0.0.1:8765   (this computer only)
  .venv\\Scripts\\python webapp\\server.py --lan        phones and other computers on the same Wi-Fi, with a secret key in the link
  .venv\\Scripts\\python webapp\\server.py --internet   any device anywhere, through a Cloudflare quick tunnel (https), with the key
  .venv/bin/python webapp/server.py --tailscale       a shared server: only devices in your Tailscale network, with the key (docs/SERVER.md)
  python webapp/server.py --port 9000 --open

By default it listens on 127.0.0.1 only. With --lan it also listens on the Wi-Fi address. With --internet it starts cloudflared
(tools\\cloudflared.exe or on PATH), which connects out to Cloudflare and gets a random https://....trycloudflare.com address leading here;
nothing is opened on the router or the firewall, and the address changes every time. Any device that is not this computer must open the
link with ?key=... once (the key is kept in webapp/.lan_key; delete that file to make a new key and lock out old links). The tunnel also
connects from 127.0.0.1, so "this computer" means a loopback connection with a local host name and no proxy headers.
It answers only to its own host names (no DNS rebinding), and every request that changes something must carry the header
X-Sentinel: 1 (a page on another site cannot send it). Uploaded logs stay in webapp/uploads until you remove them.
--lan is plain HTTP: use it only on a network you trust. Pages seen through the tunnel pass through Cloudflare. Nothing here contacts AWS."""
import argparse, hmac, http.server, ipaddress, json, os, re, secrets, shutil, socket, subprocess, sys, threading, time, traceback, uuid, webbrowser
from urllib.parse import parse_qs, unquote, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from webapp import engine as G

STATIC = os.path.join(HERE, "static")
UPLOADS = os.path.join(HERE, "uploads")
REPORT_DIRS = [os.path.join(ROOT, "reports_universal"), os.path.join(ROOT, "reports_my_account")]
MAX_UPLOAD = 300 * 1024 ** 2
TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml",
         ".png": "image/png", ".ico": "image/x-icon", ".pdf": "application/pdf"}
JOBS, LIVE, LOCK = {}, {}, threading.Lock()
KEY_FILE = os.path.join(HERE, ".lan_key")
DATASETS_FILE = os.path.join(HERE, "shared", "s3sentinel-datasets.tgz")    # made by scripts/pack_datasets.py, offered as a download; not in git
COOKIE = "sentinel_key"
TUNNEL_URL = re.compile(r"https://(?!api\.)[a-z0-9-]+\.trycloudflare\.com")
PROXY_HEADERS = ("Cf-Connecting-Ip", "Cf-Ray", "Cf-Warp-Tag-Id", "X-Forwarded-For", "X-Forwarded-Host", "Forwarded")
TUNNEL_MAX_UPLOAD = 100 * 1024 ** 2          # Cloudflare refuses larger request bodies on its free plans
LOCKED = (b"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
          b"<title>S3 Sentinel: key needed</title></head><body><h1>Key needed</h1><p>This S3 Sentinel console only opens with its full link, the one "
          b"that ends in <code>?key=...</code>. It is printed in the console window on the computer that runs S3 Sentinel, and shown on that "
          b"computer's Overview tab.</p></body></html>")


def lan_ip():
    """The address other devices on this network use to reach this computer: the one on the default route (connecting UDP sends nothing)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        ip = s.getsockname()[0]
        return None if ip.startswith(("127.", "0.")) else ip
    except OSError:
        return None
    finally:
        s.close()


def lan_key():
    """One secret per installation, so a link saved on a phone keeps working after a restart."""
    try:
        with open(KEY_FILE, encoding="ascii") as f:
            k = f.read().strip()
        if re.fullmatch(r"[A-Za-z0-9_-]{20,}", k):
            return k
    except (OSError, UnicodeDecodeError):
        pass
    k = secrets.token_urlsafe(18)
    fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)     # on a shared server, other accounts cannot read it
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(k)
    return k


def _tailscale_cmd():
    exe = shutil.which("tailscale")
    if not exe and os.name == "nt":                         # the Windows installer does not always put it on PATH for running programs
        p = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Tailscale", "tailscale.exe")
        exe = p if os.path.isfile(p) else None
    return [exe]


def tailscale_ip(cmd=None):
    """This machine's Tailscale address (100.x.y.z), or None when Tailscale is not installed or not connected.
    `cmd` is the program to run (a list); the tests pass a stand-in."""
    cmd = cmd or _tailscale_cmd()
    if not cmd[0]:
        return None
    try:
        out = subprocess.run(cmd + ["ip", "-4"], capture_output=True, text=True, timeout=15).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return None
    return out[0] if out and tailnet_ip(out[0]) else None


def tailscale_name(cmd=None):
    """This machine's Tailscale name (MagicDNS), like my-laptop.tail1234.ts.net, or None."""
    cmd = cmd or _tailscale_cmd()
    if not cmd[0]:
        return None
    try:
        out = subprocess.run(cmd + ["status", "--json", "--peers=false"], capture_output=True, text=True, timeout=15).stdout
        name = str((json.loads(out).get("Self") or {}).get("DNSName") or "").rstrip(".").lower()
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
        return None
    return name if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", name) else None


def tailnet_ip(text):
    """True for a Tailscale address (100.64.0.0/10)."""
    try:
        return ipaddress.ip_address(text) in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return False


def find_cloudflared(given=None):
    for c in (given, os.path.join(ROOT, "tools", "cloudflared.exe"), os.path.join(ROOT, "tools", "cloudflared"), shutil.which("cloudflared")):
        if c and os.path.isfile(c):
            return c
    return None


def start_tunnel(srv, cmd, say=print):
    """Run a Cloudflare quick tunnel to this server and publish its address once cloudflared prints it.
    `cmd` is the program to run (a list); the tests pass a stand-in that prints like cloudflared."""
    proc = subprocess.Popen(cmd + ["tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{srv.server_port}"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    # same console window as the server (no new window: its output is piped), so closing that window closes the tunnel too
    srv.access["tunnel"] = "starting"

    def watch():
        for line in proc.stdout:
            if srv.verbose:
                sys.stderr.write("[cloudflared] " + line)
            m = TUNNEL_URL.search(line)
            if m and not srv.tunnel_host:
                srv.tunnel_host = m.group(0)[len("https://"):]
                srv.access["internet"] = f"{m.group(0)}/?key={srv.key}"
                say(f"  from anywhere (internet):             {srv.access['internet']}\n  (connecting to Cloudflare; the link works within a few seconds)")
            if "Registered tunnel connection" in line and srv.access.get("tunnel") != "ready":
                srv.access["tunnel"] = "ready"
                say("  internet link ready.")
        code = proc.wait()
        srv.access["tunnel"] = "stopped"
        say(f"cloudflared stopped (exit code {code}): the internet link no longer works. Restart the console to get a new one.")
    threading.Thread(target=watch, daemon=True).start()
    return proc


def datasets_info():
    """The datasets download, if scripts/pack_datasets.py has made one: name, size, time and SHA-256 (to check the download)."""
    try:
        st = os.stat(DATASETS_FILE)
    except OSError:
        return None
    try:
        with open(DATASETS_FILE + ".sha256", encoding="ascii") as f:
            sha = f.read().split()[0]
    except (OSError, IndexError):
        sha = None
    return dict(name=os.path.basename(DATASETS_FILE), size=st.st_size, modified=int(st.st_mtime), sha256=sha)


def reports():
    out = []
    for d in REPORT_DIRS:
        if os.path.isdir(d):
            for n in sorted(os.listdir(d)):
                if n.lower().endswith(".pdf"):
                    st = os.stat(os.path.join(d, n))
                    out.append(dict(name=n, folder=os.path.basename(d), size=st.st_size, modified=int(st.st_mtime)))
    plan = load_schedule()
    for r in out:
        r["delete_at"] = plan.get(f"{r['folder']}/{r['name']}")
    return out


# ---- deleting reports, now or at a chosen time. "Delete" means the Windows Recycle Bin, or webapp/deleted_reports on Linux and macOS
# (a server has no Recycle Bin), so a mistake can be undone either way.
SCHEDULE_FILE = os.path.join(HERE, "scheduled_deletes.json")
TRASH_DIR = os.path.join(HERE, "deleted_reports")
TRASH_NAME = "the Recycle Bin" if os.name == "nt" else "the webapp/deleted_reports folder"
SCHED_LOCK = threading.Lock()
MAX_SCHEDULE = 5 * 366 * 86400


class NoSuchReport(LookupError):
    pass


def report_path(folder, name):
    """The file of a report that reports() would list, else None: only listed names, so no path tricks."""
    for d in REPORT_DIRS:
        if os.path.basename(d) == folder and os.path.isdir(d) and name.lower().endswith(".pdf") and name in os.listdir(d):
            p = os.path.join(d, name)
            return p if os.path.isfile(p) else None
    return None


def load_schedule():
    try:
        with open(SCHEDULE_FILE, encoding="utf-8") as f:
            d = json.load(f)
        return {str(k): float(v) for k, v in d.items()} if isinstance(d, dict) else {}
    except (OSError, ValueError, TypeError, AttributeError):
        return {}


def save_schedule(plan):
    tmp = SCHEDULE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=1, sort_keys=True)
    os.replace(tmp, SCHEDULE_FILE)


def recycle(path):
    """Windows: move a file to the Recycle Bin. Linux and macOS: move it into webapp/deleted_reports (not in git). Restorable either way."""
    path = os.path.abspath(path)
    if os.name != "nt":
        os.makedirs(TRASH_DIR, exist_ok=True)
        stem, ext = os.path.splitext(os.path.basename(path))
        dest, n = os.path.join(TRASH_DIR, stem + ext), 1
        while os.path.exists(dest):                               # an earlier copy with the same name is kept too
            n += 1
            dest = os.path.join(TRASH_DIR, f"{stem} (deleted {time.strftime('%Y-%m-%d %H.%M.%S')}{f' #{n}' if n > 2 else ''}){ext}")
        shutil.move(path, dest)
        return
    import ctypes
    from ctypes import wintypes

    class SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [("hwnd", wintypes.HWND), ("wFunc", wintypes.UINT), ("pFrom", wintypes.LPCWSTR), ("pTo", wintypes.LPCWSTR),
                    ("fFlags", ctypes.c_ushort), ("fAnyOperationsAborted", wintypes.BOOL), ("hNameMappings", ctypes.c_void_p),
                    ("lpszProgressTitle", wintypes.LPCWSTR)]
    FO_DELETE, FOF_SILENT, FOF_NOCONFIRMATION, FOF_ALLOWUNDO, FOF_NOERRORUI = 3, 0x4, 0x10, 0x40, 0x400
    op = SHFILEOPSTRUCTW(None, FO_DELETE, path + "\0", None, FOF_SILENT | FOF_NOCONFIRMATION | FOF_ALLOWUNDO | FOF_NOERRORUI, False, None, None)
    rc = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))         # pFrom must end in two NULs: ours plus the one ctypes adds
    if rc or op.fAnyOperationsAborted or os.path.exists(path):
        raise OSError(f"could not move {os.path.basename(path)} to the Recycle Bin (code {rc}); if it is open in a PDF viewer, close it and try again")


TRASH = recycle                                     # the tests replace this, so they never touch the real Recycle Bin


def _unschedule(keys_at):
    with SCHED_LOCK:
        plan = load_schedule()
        changed = False
        for k, at in keys_at:
            if k in plan and (at is None or plan[k] == at):       # a time changed meanwhile stays
                del plan[k]
                changed = True
        if changed:
            save_schedule(plan)


def delete_report(folder, name):
    path = report_path(folder, name)
    if not path:
        raise NoSuchReport("that report is no longer there")
    TRASH(path)
    _unschedule([(f"{folder}/{name}", None)])


def schedule_delete(folder, name, at, now=None):
    """at: seconds since 1970 (UTC), or None to cancel."""
    if not report_path(folder, name):
        raise NoSuchReport("that report is no longer there")
    now = time.time() if now is None else now
    if at is not None:
        at = float(at)
        if not now < at <= now + MAX_SCHEDULE:
            raise ValueError("choose a time in the future, at most 5 years ahead")
    with SCHED_LOCK:
        plan = load_schedule()
        if at is None:
            plan.pop(f"{folder}/{name}", None)
        else:
            plan[f"{folder}/{name}"] = at
        save_schedule(plan)
    return at


def run_due(now=None, say=print):
    """Delete every report whose time has come, including times that passed while the console was not running."""
    now = time.time() if now is None else now
    with SCHED_LOCK:
        due = sorted((at, k) for k, at in load_schedule().items() if at <= now)
    done = []
    for at, key in due:
        folder, _, name = key.partition("/")
        path = report_path(folder, name)
        try:
            if path:
                TRASH(path)
                say(f"Scheduled delete: {name} moved to {TRASH_NAME}.")
            done.append((key, at))                                # a report that is already gone just leaves the schedule
        except OSError as e:
            say(f"Scheduled delete of {name} failed, will try again shortly: {e}")
    _unschedule(done)
    return [k for k, _ in done]


def start_scheduler(say=print, every=30):
    def loop():
        while True:
            try:
                run_due(say=say)
            except Exception:
                traceback.print_exc()
            time.sleep(every)
    threading.Thread(target=loop, daemon=True, name="scheduled-deletes").start()


def upload_batches():
    if not os.path.isdir(UPLOADS):
        return []
    out = []
    for b in sorted(os.listdir(UPLOADS)):
        d = os.path.join(UPLOADS, b)
        if os.path.isdir(d):
            files = sorted(os.listdir(d))
            out.append(dict(token=b, files=files, bytes=sum(os.path.getsize(os.path.join(d, f)) for f in files)))
    return out


def start_job(fn, *args):
    jid = uuid.uuid4().hex[:12]
    job = dict(id=jid, status="running", progress=0.02, message="Starting", result=None, error=None, started=time.time())
    with LOCK:
        JOBS[jid] = job

    def progress(f, msg):
        job.update(progress=float(f), message=msg)

    def run():
        try:
            job["result"] = G.jsonable(fn(*args, progress))
            job.update(status="done", progress=1.0, message="Done")
        except Exception as e:                                         # shown to the person, with the reason
            job.update(status="error", error=str(e) or e.__class__.__name__, message="Failed")
            traceback.print_exc()
    threading.Thread(target=run, daemon=True).start()
    return jid


def analysis(model, source, learn_fraction, progress):
    if source.startswith("demo:"):
        key = source[5:]
        progress(0.05, "Loading the demo data (the first time takes a little while)")
        past, fut = G.demo(key)
        src = dict(kind="demo", key=key, name=G.DEMOS[key]["name"], note=G.DEMOS[key]["note"])
    elif source.startswith("upload:"):
        token = source[7:]
        if not re.fullmatch(r"[0-9a-f]{12}", token) or not os.path.isdir(os.path.join(UPLOADS, token)):
            raise ValueError("those uploaded files are no longer here")
        progress(0.05, "Reading your log files")
        past, fut, q = G.uploaded(os.path.join(UPLOADS, token), learn_fraction)
        src = dict(kind="upload", token=token, name="Your uploaded logs", files=os.listdir(os.path.join(UPLOADS, token)), quality=q, learn_fraction=learn_fraction)
    else:
        raise ValueError("choose a demo or upload log files")
    return G.analyse(model, past, fut, progress, src)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "S3Sentinel-local/1.4"

    def log_message(self, fmt, *args):
        if self.server.verbose:
            sys.stderr.write("%s %s\n" % (self.log_date_time_string(), fmt % args))

    # ---- helpers
    def _host(self):
        return (self.headers.get("Host") or "").lower()

    def _via_tunnel(self):
        return bool(self.server.tunnel_host) and self._host() == self.server.tunnel_host

    def _host_ok(self):
        return self._host() in self.server.hosts or self._via_tunnel() or self._tailnet_host()

    def _tailnet_host(self):
        """--tailscale: any Tailscale address of this machine with our port. A shared machine can get another 100.x address in a friend's
        network; a web page elsewhere cannot make a browser send a bare 100.x address as the host name (DNS rebinding sends a name)."""
        host, _, port = self._host().rpartition(":")
        return self.server.access.get("via") == "tailscale" and port == str(self.server.server_port) and tailnet_ip(host)

    def _same(self, given):
        return bool(given) and hmac.compare_digest(given.encode("utf-8", "replace"), self.server.key.encode())

    def _this_computer(self):
        """A browser on this computer. cloudflared also connects from 127.0.0.1, but its requests carry the tunnel's host name and
        Cloudflare's headers, so they never count as this computer."""
        return (self.client_address[0].startswith("127.") and self._host() in self.server.local_hosts
                and not any(self.headers.get(h) for h in PROXY_HEADERS))

    def _key_ok(self):
        """Local mode, or this computer itself: no key. Any other device: the key cookie set by opening the ?key= link."""
        if not self.server.key or (self.server.trust_loopback and self._this_computer()):
            return True
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE and self._same(value):
                return True
        return False

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; object-src 'none'; "
                                                    "frame-ancestors 'none'; base-uri 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)

    def _err(self, code, msg):
        self._send(code, {"error": msg})

    def _upload_limit(self):
        return TUNNEL_MAX_UPLOAD if self._via_tunnel() else MAX_UPLOAD

    def _file(self, path):
        ext = os.path.splitext(path)[1].lower()
        with open(path, "rb") as f:
            self._send(200, f.read(), TYPES.get(ext, "application/octet-stream"))

    def _download(self, path):
        """A big file sent in pieces as a download (the datasets are about 180 MB), never read into memory whole."""
        try:
            f = open(path, "rb")
        except OSError:
            return self._err(404, "no datasets file here yet: on the computer that runs the console, run scripts/pack_datasets.py")
        with f:
            self.send_response(200)
            self.send_header("Content-Type", "application/gzip")
            self.send_header("Content-Length", str(os.fstat(f.fileno()).st_size))
            self.send_header("Content-Disposition", f'attachment; filename="{os.path.basename(path)}"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            shutil.copyfileobj(f, self.wfile, 1024 * 1024)

    def _drain(self, limit=1024 * 1024):
        """Read and drop a small request body that is being refused, so the refusal reaches the browser: closing a connection
        with unread data resets it (Windows), and the browser then shows a network error instead of our message."""
        n = int(self.headers.get("Content-Length") or 0)
        if 0 < n <= limit:
            self.rfile.read(n)
        elif n > limit:
            self.close_connection = True

    def _body(self, limit=1024 * 1024):
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            raise ValueError("request too large")
        return self.rfile.read(n) if n else b""

    def _json_body(self):
        try:
            return json.loads(self._body() or b"{}")
        except json.JSONDecodeError:
            raise ValueError("bad JSON")

    # ---- GET
    def do_GET(self):
        if not self._host_ok():
            return self._err(421, "this console answers only at its own addresses")
        u = urlparse(self.path)
        p, q = unquote(u.path), parse_qs(u.query)
        if not self._key_ok():
            if self._same((q.get("key") or [""])[0]):                   # the shared link: remember the key, then drop it from the address bar
                secure = "; Secure" if self._via_tunnel() else ""                # the tunnel is https; the Wi-Fi link is plain http
                return self._send(303, b"", "text/plain; charset=utf-8",
                                  {"Location": u.path or "/", "Set-Cookie": f"{COOKIE}={self.server.key}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000{secure}"})
            if p.startswith("/api/"):
                return self._err(401, "open the console with its full link (the one that ends in ?key=...)")
            return self._send(401, LOCKED, "text/html; charset=utf-8")
        try:
            if p in ("/", "/index.html"):
                return self._file(os.path.join(STATIC, "index.html"))
            if p.startswith("/static/"):
                name = p[len("/static/"):]
                if name in os.listdir(STATIC) and os.path.isfile(os.path.join(STATIC, name)):
                    return self._file(os.path.join(STATIC, name))
                return self._err(404, "not found")
            if p.startswith("/reports/"):
                folder, _, name = p[len("/reports/"):].partition("/")
                path = report_path(folder, name)
                return self._file(path) if path else self._err(404, "not found")
            if p == "/datasets/" + os.path.basename(DATASETS_FILE):          # one fixed name: nothing else can be fetched this way
                return self._download(DATASETS_FILE)
            if p == "/api/status":
                models, others = G.models_info()
                return self._send(200, G.jsonable(dict(models=models, baselines=others, demos=G.demos_info(), reports=reports(), uploads=upload_batches(),
                                                       contract=G.C.CONTRACT_VERSION, trash=TRASH_NAME, datasets=datasets_info(),
                                                       access=dict(self.server.access, upload_limit=self._upload_limit()))))
            if p.startswith("/api/jobs/"):
                job = JOBS.get(p[len("/api/jobs/"):])
                if not job:
                    return self._err(404, "no such job")
                return self._send(200, {k: v for k, v in job.items() if k != "started"})
            m = re.fullmatch(r"/api/live/([0-9a-f]{12})/incident/(\d{1,4})/(restore|plan\.json)", p)
            if m:
                live = LIVE.get(m.group(1))
                if not live:
                    return self._err(404, "no such session")
                try:
                    got = live.restore(int(m.group(2)))
                except KeyError:
                    return self._err(404, "no such incident")
                if m.group(3) == "restore":
                    return self._send(200, G.jsonable({k: v for k, v in got.items() if k != "plan"}))
                if not got.get("available"):
                    return self._err(409, got.get("reason") or "no plan")
                body = json.dumps(G.jsonable(got["plan"]), indent=1).encode()
                return self._send(200, body, "application/json; charset=utf-8",
                                  {"Content-Disposition": f'attachment; filename="undo-plan-incident-{int(m.group(2))}.json"'})
            if p.startswith("/api/live/"):
                live = LIVE.get(p[len("/api/live/"):])
                if not live:
                    return self._err(404, "no such session")
                return self._send(200, G.jsonable(live.view(int((q.get("since") or ["0"])[0]))))
            return self._err(404, "not found")
        except Exception as e:
            traceback.print_exc()
            return self._err(500, str(e))

    do_HEAD = do_GET

    # ---- POST / DELETE: only from this console's own page
    def _guard(self):
        refusal = (None if self._host_ok() else (421, "this console answers only at its own addresses")) or \
                  (None if self._key_ok() else (401, "open the console with its full link (the one that ends in ?key=...)")) or \
                  (None if self.headers.get("X-Sentinel") == "1" else (403, "missing X-Sentinel header"))
        if refusal:
            self._drain()
            self._err(*refusal)
            return False
        return True

    def do_POST(self):
        if not self._guard():
            return
        p = urlparse(self.path).path
        try:
            if p == "/api/upload":
                name = os.path.basename(unquote(self.headers.get("X-Filename") or ""))
                name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:120]
                if not name or name.startswith(".") or not name.lower().endswith((".json", ".jsonl", ".gz", ".zip", ".log", ".txt", ".csv", ".ndjson")):
                    self._drain()
                    return self._err(400, "upload CloudTrail or S3 access logs: .json, .jsonl, .gz, .zip, .log, .txt or .csv")
                token = self.headers.get("X-Upload-Token") or uuid.uuid4().hex[:12]
                if not re.fullmatch(r"[0-9a-f]{12}", token):
                    self._drain()
                    return self._err(400, "bad upload token")
                n, limit = int(self.headers.get("Content-Length") or 0), self._upload_limit()
                if n <= 0 or n > limit:
                    self._drain()
                    return self._err(413, f"a file must be between 1 byte and {limit // 1024 ** 2} MB" + (" over the internet link" if self._via_tunnel() else ""))
                d = os.path.join(UPLOADS, token)
                os.makedirs(d, exist_ok=True)
                left = n
                with open(os.path.join(d, name), "wb") as f:
                    while left:
                        chunk = self.rfile.read(min(left, 1 << 20))
                        if not chunk:
                            break
                        f.write(chunk)
                        left -= len(chunk)
                return self._send(200, dict(token=token, files=sorted(os.listdir(d))))
            body = self._json_body()
            if p == "/api/analyse":
                model = body.get("model")
                if model not in G.MODELS:
                    return self._err(400, "unknown model")
                frac = float(body.get("learn_fraction") or 0.7)
                if not 0.2 <= frac <= 0.9:
                    return self._err(400, "the learning period must be between 20% and 90% of the logs")
                return self._send(200, dict(job=start_job(analysis, model, str(body.get("source") or ""), frac)))
            if p == "/api/live":
                model, demo, mode = body.get("model"), body.get("demo"), body.get("mode") or "suggest"
                if model not in G.MODELS or demo not in G.DEMOS:
                    return self._err(400, "choose a model and a demo")
                if mode not in G.RESPONSE_MODES:
                    return self._err(400, "choose what happens when an alert fires")
                with LOCK:
                    for s in LIVE.values():
                        s.control("stop")
                live = G.Live(model, demo, float(body.get("speed") or 60), mode)
                sid = uuid.uuid4().hex[:12]
                with LOCK:
                    LIVE[sid] = live
                return self._send(200, dict(session=sid))
            if p == "/api/reports/schedule":
                at = schedule_delete(str(body.get("folder") or ""), str(body.get("name") or ""), body.get("at"))
                return self._send(200, dict(ok=True, delete_at=at))
            m = re.fullmatch(r"/api/live/([0-9a-f]{12})/incident/(\d{1,4})/approve", p)
            if m:
                live = LIVE.get(m.group(1))
                if not live:
                    return self._err(404, "no such session")
                try:
                    return self._send(200, dict(ok=True, approved=live.approve(int(m.group(2)))))
                except KeyError:
                    return self._err(404, "no such incident")
            m = re.fullmatch(r"/api/live/([0-9a-f]{12})/control", p)
            if m:
                live = LIVE.get(m.group(1))
                if not live:
                    return self._err(404, "no such session")
                live.control(str(body.get("action") or ""), body.get("speed"))
                return self._send(200, dict(ok=True))
            return self._err(404, "not found")
        except NoSuchReport as e:
            return self._err(404, str(e))
        except (ValueError, TypeError) as e:
            return self._err(400, str(e))
        except Exception as e:
            traceback.print_exc()
            return self._err(500, str(e))

    def do_DELETE(self):
        if not self._guard():
            return
        p = unquote(urlparse(self.path).path)
        if p == "/api/uploads":
            shutil.rmtree(UPLOADS, ignore_errors=True)
            return self._send(200, dict(ok=True))
        if p.startswith("/api/reports/"):
            folder, _, name = p[len("/api/reports/"):].partition("/")
            try:
                delete_report(folder, name)
            except NoSuchReport as e:
                return self._err(404, str(e))
            except OSError as e:
                return self._err(409, str(e))
            return self._send(200, dict(ok=True, recycled=True, where=TRASH_NAME))
        return self._err(404, "not found")


class Server(http.server.ThreadingHTTPServer):
    """On Windows, SO_REUSEADDR would let a second console start silently on a port that is already in use; claim the port exclusively."""
    daemon_threads = True
    allow_reuse_address = os.name != "nt"

    def server_bind(self):
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def make_server(port=8765, verbose=False, lan=False, ip=None, bind=None, internet=False, via="wifi", names=()):
    """lan=False: 127.0.0.1 only. lan=True: every interface, the Wi-Fi address accepted as a host name, and a key for other devices.
    internet=True: a key for other devices, and the tunnel's host name accepted once start_tunnel learns it (still 127.0.0.1 only).
    `bind` overrides the listening address: --tailscale listens on the Tailscale address only (the tests use it so they never open a
    port to the network). `via` names the network for the page: "wifi" or "tailscale"."""
    if lan:
        ip = ip or lan_ip()
        if not ip:
            raise SystemExit("No network connection found. Connect to Wi-Fi, or pass --ip with this computer's address.")
    srv = Server((bind or ("0.0.0.0" if lan else "127.0.0.1"), port), Handler)
    srv.verbose, srv.trust_loopback = verbose, True
    srv.key = lan_key() if (lan or internet) else None
    srv.local_hosts = {f"127.0.0.1:{srv.server_port}", f"localhost:{srv.server_port}"}
    srv.hosts = srv.local_hosts | ({f"{ip.lower()}:{srv.server_port}"} if lan else set()) | {f"{n.lower()}:{srv.server_port}" for n in names if n}
    srv.tunnel_host = None
    srv.share = f"http://{ip}:{srv.server_port}/?key={srv.key}" if lan else None
    srv.access = dict(mode="internet" if internet else "lan" if lan else "local", host=f"{ip if lan else '127.0.0.1'}:{srv.server_port}",
                      share=srv.share, via=via if lan else None, internet=None, tunnel=None)
    return srv


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8765)
    net = ap.add_mutually_exclusive_group()
    net.add_argument("--lan", action="store_true", help="also open it to phones and computers on the same Wi-Fi (they need the link with the key)")
    net.add_argument("--tailscale", action="store_true", help="for a shared server: listen only on this machine's Tailscale address, so only "
                     "devices in your Tailscale network can reach it (they need the link with the key); see docs/SERVER.md")
    ap.add_argument("--ip", help="with --lan: this computer's Wi-Fi address, if the one found automatically is wrong")
    ap.add_argument("--internet", action="store_true", help="also reachable from anywhere through a Cloudflare quick tunnel (needs cloudflared; key required)")
    ap.add_argument("--cloudflared", help="with --internet: path to cloudflared, if it is not in tools\\ or on PATH")
    ap.add_argument("--open", action="store_true", help="open the console in your browser")
    ap.add_argument("--verbose", action="store_true", help="print every request")
    a = ap.parse_args(argv)
    bind, ts_name = None, None
    if a.tailscale:
        if a.internet or a.ip:
            ap.error("--tailscale works on its own: Tailscale already reaches your group from anywhere, and finds its own address")
        ip = tailscale_ip()
        if not ip:
            raise SystemExit("Tailscale is not connected on this machine. Log in to Tailscale (on Windows: the icon near the clock; on Linux: "
                             "'sudo tailscale up', docs/SERVER.md), then try again.")
        a.lan, a.ip, bind = True, ip, ip
        ts_name = tailscale_name()
    exe = None
    if a.internet:
        exe = find_cloudflared(a.cloudflared)
        if not exe:
            raise SystemExit("cloudflared was not found. Put cloudflared.exe in the tools folder (README, 'From anywhere'), or install it with\n"
                             "  winget install --id Cloudflare.cloudflared\nand run this again.")
    try:
        srv = make_server(a.port, a.verbose, a.lan, a.ip, bind=bind, internet=a.internet, via="tailscale" if a.tailscale else "wifi",
                          names=[ts_name] if ts_name else [])
    except OSError as e:
        raise SystemExit(f"Port {a.port} is in use ({e.strerror}). Is the console already running in another window? Close it, or add --port 8766.")
    url = srv.share if a.tailscale else f"http://127.0.0.1:{srv.server_port}"
    say = lambda s: print(s, flush=True)
    if a.tailscale:
        say(f"S3 Sentinel console (Ctrl+C to stop)\n  on devices in your Tailscale network:  {srv.share}")
        if ts_name:
            say(f"  or by name:                            http://{ts_name}:{srv.server_port}/?key={srv.key}")
        say("Only devices in your Tailscale network can reach it, and they need this link with the key. Delete webapp/.lan_key to make a new key.")
    elif a.lan or a.internet:
        say(f"S3 Sentinel console (Ctrl+C or close this window to stop)\n  on this computer:                     {url}")
        if a.lan:
            say(f"  on phones and computers on this Wi-Fi: {srv.share}")
        say("Anyone who has a link with the key can use the console while it runs: share it only with people you trust.")
        if a.lan and os.name == "nt":
            say("If Wi-Fi devices cannot connect, allow Python through Windows Firewall (see README, 'Other devices').")
    else:
        say(f"S3 Sentinel local console: {url}  (this computer only; Ctrl+C to stop)")
    tunnel = start_tunnel(srv, [exe], say) if a.internet else None
    start_scheduler(say)
    if a.open:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if tunnel and tunnel.poll() is None:
            tunnel.terminate()
        srv.server_close()


if __name__ == "__main__":
    main()
