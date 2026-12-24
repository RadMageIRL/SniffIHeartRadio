"""Runs the real executable against a local HTTP server and against fixtures:
transport behavior, destination checks, exit codes, exports, the web service,
and equality of command line and web results."""
import concurrent.futures
import csv
import http.client
import http.server
import io
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HERE = pathlib.Path(__file__).parent
EXE = str(pathlib.Path(sys.argv[1]).resolve())
TMP = tempfile.TemporaryDirectory()
ENV = dict(os.environ, TMP=TMP.name, TEMP=TMP.name, TMPDIR=TMP.name, LOCALAPPDATA=TMP.name, XDG_STATE_HOME=TMP.name)
total, failed = 0, []


def check(name, ok, detail=""):
    global total
    total += 1
    if not ok:
        failed.append(name)
        print("FAIL", name, str(detail)[:600])


def cli(*args, timeout=40):
    p = subprocess.run([EXE, *args], capture_output=True, env=ENV, timeout=timeout)
    return p.returncode, p.stdout.decode("utf8").replace("\r\n", "\n"), p.stderr.decode("utf8").replace("\r\n", "\n")


def cli_json(*args, **kw):
    rc, out, err = cli(*args, "--format", "json", **kw)
    return rc, json.loads(out)


# ---- A small server with awkward behavior -------------------------------------
hits = []


class Upstream(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline().decode("latin1").split()
        headers = {}
        while (h := self.rfile.readline().strip()):
            k, _, v = h.decode("latin1").partition(":")
            headers[k.lower()] = v.strip()
        path = line[1]
        hits.append((path, headers))
        port = self.server.server_address[1]

        def reply(status, body=b"", *extra, length=True):
            head = [f"HTTP/1.1 {status} X", "Connection: close", *extra]
            if length:
                head.append(f"Content-Length: {len(body)}")
            self.wfile.write(("\r\n".join(head) + "\r\n\r\n").encode() + body)
        try:
            if path == "/loop":
                reply(302, b"", "Location: /loop")
            elif path == "/scheme":
                reply(302, b"", "Location: file:///etc/passwd")
            elif path == "/inward":
                reply(302, b"", f"Location: http://127.0.0.1:{port}/live.m3u8")
            elif path == "/chain":
                reply(301, b"", "Location: live.m3u8")
            elif path == "/live.m3u8":
                n = int(time.time() * 2)
                segs = "".join(f"#EXTINF:0.5,title=\"T\",artist=\"A\"\n/seg/{n + i}.aac\n" for i in range(3))
                reply(200, f"#EXTM3U\n#EXT-X-TARGETDURATION:1\n#EXT-X-MEDIA-SEQUENCE:{n}\n{segs}".encode(), "Content-Type: application/vnd.apple.mpegurl")
            elif path == "/huge.m3u8":
                self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.apple.mpegurl\r\n\r\n#EXTM3U\n")
                for _ in range(200):
                    self.wfile.write(b"#" * 65535 + b"\n")
            elif path == "/slow":
                time.sleep(6)
            elif path == "/drip":  # headers arrive, the body never ends
                self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.apple.mpegurl\r\nContent-Length: 9999\r\n\r\n#EXTM3U\n")
                time.sleep(6)
            elif path == "/icy":  # old Shoutcast status line
                meta = b"StreamTitle='Band - Don\x92t Stop';".ljust(48, b"\0")
                self.wfile.write(b"ICY 200 OK\r\nicy-name:Caf\xe9 FM\r\nicy-metaint:512\r\ncontent-type:audio/mpeg\r\n\r\n")
                for _ in range(100):
                    self.wfile.write(b"\xff" * 512 + bytes([3]) + meta)
                    time.sleep(0.01)
            elif path == "/503":
                reply(503, b"busy")
            elif path.startswith("/seg/"):
                reply(200, b"ID3\x04\0\0\0\0\0\x10TIT2\0\0\0\x06\0\0\x03Hello" + b"\xff\xf1" * 5000)
            else:
                reply(404, b"no")
        except OSError:
            pass  # the client hung up, which several cases expect


class Threaded(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


up = Threaded(("0.0.0.0", 0), Upstream)
threading.Thread(target=up.serve_forever, daemon=True).start()
PORT = up.server_address[1]
BASE = f"http://127.0.0.1:{PORT}"
OK = ("--allow-private",)

# ---- Destination checks. None of these may reach the server. -------------------
name = socket.gethostname()
for host in ["127.0.0.1", "localhost", "[::1]", "[::ffff:127.0.0.1]", "2130706433", "0x7f.1", "0177.0.0.1", "127.1", name]:
    rc, d = cli_json("stream", f"http://{host}:{PORT}/live.m3u8")
    blocked = d["error"] and d["error"]["code"] in ("blocked_destination", "dns", "invalid_input")
    check(f"refuses {'the machine name' if host == name else host}", blocked and rc in (5, 3, 2) and d["status"] == "failed", d["error"])
check("numeric host blocked at the socket", cli_json("stream", f"http://0x7f.1:{PORT}/")[1]["error"]["code"] == "blocked_destination")
check("refused addresses were never contacted", hits == [], hits)

# ---- Transport ------------------------------------------------------------------
rc, d = cli_json("stream", BASE + "/chain", *OK)
check("follows a relative redirect", rc == 0 and d["stream"]["final_url"] == BASE + "/live.m3u8", d["error"])
check("reads the segment tags", d["stream"]["segment"]["id3"]["title"] == "Hello", d["stream"].get("segment"))
check("measures timings", d["exchanges"][0]["timings"]["first_byte_ms"] is not None)
check("identifies itself", re.fullmatch(r"SniffIHeartRadio/\S+", hits[0][1]["user-agent"]) is not None, hits[0])
cases = [("/loop", 4, "too_many_redirects"), ("/scheme", 4, "bad_redirect"), ("/503", 4, "http_status"), ("/huge.m3u8", 4, "too_large"), ("/drip", 4, "too_large")]
for path, code, err in cases:
    rc, d = cli_json("stream", BASE + path, "--timeout", "3", *OK)
    e = d["error"] or {}
    check(f"{path} gives {err}", rc == code and e.get("code") == err, (rc, e))
t0 = time.time()
rc, d = cli_json("stream", BASE + "/slow", "--timeout", "1", *OK)
check("a silent server times out", rc == 6 and d["error"]["code"] == "timeout" and time.time() - t0 < 4, (rc, d["error"]))
rc, d = cli_json("stream", BASE + "/icy", *OK)
check("reads an ICY status line stream", rc == 0 and d["stream"]["kind"] == "icy" and d["stream"]["icy"]["name"] == "Café FM", d["error"])
check("splits the ICY title", d["now_playing"]["artist"] == "Band" and d["now_playing"]["confidence"] == "heuristic", d["now_playing"])
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    closed = s.getsockname()[1]
rc, d = cli_json("stream", f"http://127.0.0.1:{closed}/", "--timeout", "3", *OK)
check("a closed port is a network failure", (rc, d["error"]["code"]) in ((3, "connect"), (6, "timeout")), (rc, d["error"]))
rc, d = cli_json("latency", BASE + "/live.m3u8", "--samples", "3", "--interval", "2", *OK)
check("latency sees the live edge move", rc == 0 and d["live_edge"]["advanced_s"] > 0 and not d["live_edge"]["stalled"], d.get("live_edge"))
rc, out, _ = cli("latency", BASE + "/live.m3u8", "--samples", "1", *OK)
check("latency text shows connection setup", rc == 0 and re.search(r"Connection setup +DNS \S+ ms, connect \S+ ms on the first request", out) is not None, out)
rc, d = cli_json("latency", BASE + "/live.m3u8", "--samples", "2", "--interval", "2", "--compare", BASE + "/live.m3u8", *OK)
check("latency compares two playlists", d["mean_offset_s"] is not None and abs(d["mean_offset_s"]) <= 1, d.get("mean_offset_s"))

# ---- Command line ------------------------------------------------------------------
def replay(s):
    return ("--replay", str(HERE / "fixtures" / s))


for args, code in [((), 2), (("nope",), 2), (("station",), 2), (("station", "4366", "extra"), 2), (("station", "4366", "--bogus"), 2),
                   (("station", "4366", "--samples", "3"), 2), (("latency", "4366", "--samples", "0"), 2), (("latency", "4366", "--samples", "x"), 2),
                   (("latency", "4366", "--samples"), 2), (("station", "4366", "--format", "xml"), 2), (("station", "abc"), 2), (("help",), 0),
                   (("help", "latency"), 0), (("help", "nope"), 2), (("version",), 0), (("--version",), 0), (("--help",), 0), (("latency", "--help"), 0),
                   (("station", "4366", *replay("song")), 0), (("station", "4366", *replay("missing")), 1), (("metadata", "4366", *replay("malformed")), 1),
                   (("station", "4366", *replay("down")), 3), (("station", "4366", "--replay", "nowhere"), 2), (("serve", "--bind", "0.0.0.0"), 2),
                   (("serve", "--bind", "192.168.1.5"), 2), (("-S",), 2)]:
    rc, out, err = cli(*args)
    check(f"exit code of {args}", rc == code, (rc, err))
    if code == 2:
        check(f"usage errors use stderr {args}", out == "" and err != "" or args and args[0] == "station" and args[1:2] == ("abc",), (out, err))
rc, out, _ = cli("help")
for word in ("station", "metadata", "stream", "latency", "handshake", "monitor", "report", "cache", "serve", "-S", "-M", "-P"):
    check(f"help lists {word}", re.search(rf"^  {re.escape(word)}\s", out, re.M) is not None)
target = pathlib.Path(TMP.name) / "out.json"
rc, out, _ = cli("station", "4366", "--format=json", "-o", str(target), *replay("song"))
check("writes a file", rc == 0 and out == "" and json.loads(target.read_text("utf8"))["status"] == "ok")
target.write_text("mine")
rc, _, err = cli("station", "4366", "-f", "json", "-o", str(target), *replay("song"))
check("keeps an existing file and says how to replace it", rc == 7 and target.read_text() == "mine" and "--force" in err, err)
rc, _, _ = cli("station", "4366", "-f", "json", "-o", str(target), "--force", *replay("song"))
check("replaces a file with --force", rc == 0 and target.read_text("utf8").startswith("{"))
rc, out, _ = cli("station", "4366", "-q", *replay("missing"))
check("quiet prints nothing", rc == 1 and out == "")
rc, out, _ = cli("stream", "4366", "--format", "csv", *replay("song"))
rows = list(csv.reader(io.StringIO(out)))
check("CSV is regular", len(rows) == 4 and {len(r) for r in rows} == {14} and rows[0][0] == "Sequence", rows)
raw = subprocess.run([EXE, "stream", "4366", "--format", "csv", *replay("song")], capture_output=True, env=ENV).stdout
check("CSV line ends are single", b"\r\r" not in raw and raw.count(b"\r\n") == 4, raw)
rc, out, _ = cli("report", "4366", *replay("song"))
check("a report is Markdown", rc == 0 and out.startswith("# Diagnostic report") and "## Sources" in out and "## Latency" in out)
rc, out, _ = cli("monitor", "4366", "--count", "2", "--format", "json", *replay("song"))
check("monitor prints JSON lines", rc == 0 and [json.loads(x)["state"] for x in out.splitlines()] == ["song"], out)
cache = str(pathlib.Path(TMP.name) / "c.json")
rc, _, err = cli("station", "4366", "--save", "--cache-file", cache, *replay("song"))
check("saves a confirmed station", rc == 0 and json.load(open(cache, encoding="utf8"))["zc4366"]["station_name"] == "92.5 The Breeze", err)
rc, _, err = cli("station", "4366", "--save", "--cache-file", cache + "2", *replay("down"))
check("does not save an unconfirmed station", rc == 3 and not os.path.exists(cache + "2"), err)
rc, d = cli_json("cache", "--cache-file", cache)
check("lists the cache", rc == 0 and d["entries"][0]["token"] == "zc4366")
rc, out, _ = cli("station", "4366", *replay("song"))
check("does not touch the cache unless asked", not os.path.exists(os.path.join(TMP.name, "re-moct-iheart-stations.json")))

# ---- Every example in the README ------------------------------------------------------
readme = (HERE.parent / "README.md").read_text("utf8")
examples = [x.split()[1:] for block in re.findall(r"```console\n(.*?)```", readme, re.S) for x in block.strip().splitlines()]
shown = {x[0] for x in examples}
check("README shows every command", shown >= {"station", "metadata", "stream", "latency", "handshake", "monitor", "report", "cache", "serve", "-S", "-M", "-P"}, shown)
with tempfile.TemporaryDirectory() as folder:
    demo = dict(ENV, TMP=folder, TEMP=folder, TMPDIR=folder, LOCALAPPDATA=folder, XDG_STATE_HOME=folder)
    for x in examples:
        text = " ".join(x)
        if x[0] == "serve":
            p = subprocess.Popen([EXE, *x, *replay("song")], env=demo, cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 **({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {}))
            line = p.stdout.readline().decode()
            p.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
            p.communicate(timeout=10)
            # A port may already be in use on the machine that runs the tests.
            check(f"README: {text}", "is running at http://127.0.0.1:" in line and p.returncode == 0 or p.returncode == 7, (line, p.returncode))
        else:
            p = subprocess.run([EXE, *x, *(() if x[0] == "cache" else replay("song"))], env=demo, cwd=folder, capture_output=True, timeout=90)
            check(f"README: {text}", p.returncode == 0 and (p.stdout or "--output" in x), (p.returncode, p.stderr))

# ---- Unusual account names and several copies at once --------------------------------
odd = pathlib.Path(TMP.name) / "Jos\u00e9 \u6771\u4eac"
odd.mkdir()
odd_env = dict(ENV, TMP=str(odd), TEMP=str(odd), TMPDIR=str(odd), LOCALAPPDATA=str(odd), XDG_STATE_HOME=str(odd), PYTHONIOENCODING="utf8")
for args in [("station", "4366", "--save"), ("cache", "list"), ("-S", "https://stream.revma.ihrhls.com/zc4366/hls.m3u8"), ("station", "4366", "-o", str(odd / "\u00e9.json"))]:
    extra = () if args[0] == "cache" else replay("song")
    p = subprocess.run([EXE, *args, *extra], capture_output=True, env=odd_env, timeout=30)
    check(f"works under a non-ASCII folder: {args[0]} {args[-1][:6]}", p.returncode == 0, p.stderr)
check("files land in that folder", (odd / "\u00e9.json").exists() and (odd / "re-moct-iheart-stations.json").exists() and (odd / "re-moct-iheartbeat.log").exists(), list(odd.iterdir()))
shared = str(pathlib.Path(TMP.name) / "shared.json")
json.dump({f"zc{i}": {"station_id": i} for i in range(1, 40)}, open(shared, "w"))
for i in range(101, 109):  # eight different stations, so a lost update is visible
    d = pathlib.Path(TMP.name) / f"st{i}"
    d.mkdir()
    (d / "index.json").write_text((HERE / "fixtures/song/index.json").read_text("utf8").replace("4366", str(i)), "utf8")
many = [subprocess.Popen([EXE, "station", str(i), "--save", "--cache-file", shared, "--replay", str(pathlib.Path(TMP.name) / f"st{i}")],
                         env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for i in range(101, 109)]
check("parallel saves all succeed", [p.wait(30) for p in many] == [0] * 8)
kept = json.load(open(shared, encoding="utf8"))
check("parallel saves keep every entry", len(kept) == 47 and all(f"zc{i}" in kept for i in range(101, 109)), len(kept))

# ---- Interrupt -----------------------------------------------------------------------
flags = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {}
stop = signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT
for args, code in [(("stream", BASE + "/slow", "--timeout", "20", *OK), 130), (("monitor", "4366", "--interval", "60", *replay("song")), 0)]:
    p = subprocess.Popen([EXE, *args], env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **flags)
    time.sleep(1.2)
    t0 = time.time()
    p.send_signal(stop)
    try:
        p.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill()
    check(f"interrupt ends {args[0]} promptly", p.returncode == code and time.time() - t0 < 3, (p.returncode, time.time() - t0))

# ---- Web service ----------------------------------------------------------------------


class Service:
    def __init__(self, *args):
        self.p = subprocess.Popen([EXE, "serve", "--port", "0", *args], env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **flags)
        self.port = int(re.search(rb":(\d+)/", self.p.stdout.readline()).group(1))

    def raw(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        c.request(method, path, body, headers or {})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, dict((k.lower(), v) for k, v in r.getheaders()), data

    def api(self, method, path, obj=None, **extra):
        h = {"X-Sniff-Request": "1", "Content-Type": "application/json", **extra}
        s, _, d = self.raw(method, "/api/v1/" + path, json.dumps(obj) if obj is not None else None, h)
        return s, json.loads(d)

    def run(self, kind, target, **options):
        s, j = self.api("POST", "jobs", {"kind": kind, "target": target, "options": options})
        if s != 202:
            return s, j
        for _ in range(400):
            _, v = self.api("GET", "jobs/" + j["id"])
            if v["state"] not in ("queued", "running"):
                return v["state"], self.api("GET", "results/" + j["id"])[1]
            time.sleep(0.05)
        return "timeout", v

    def close(self):
        t0 = time.time()
        self.p.send_signal(stop)
        try:
            self.p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            self.p.kill()
        return self.p.returncode, time.time() - t0


def steady(d):
    """Drops wall clock values, the only part allowed to differ between two runs."""
    if isinstance(d, dict):
        return {k: steady(v) for k, v in d.items() if k not in ("duration_ms", "timings", "observed_s", "first_byte", "total", "advanced_s")}
    return [steady(x) for x in d] if isinstance(d, list) else d


data_dir = os.path.join(TMP.name, "data")
for scenario in ("song", "break", "down", "missing", "malformed"):
    s = Service("--no-history", *replay(scenario))
    for kind, args, opts in [("station", (), {}), ("metadata", ("--all-endpoints",), {"all_endpoints": True}), ("stream", ("--no-id3",), {"id3": False}),
                             ("handshake", (), {}), ("latency", ("--samples", "2", "--interval", "2"), {"samples": 2, "interval": 2})]:
        if kind == "latency" and scenario != "song":
            continue  # samples really wait in the web service
        web = s.run(kind, "4366", **opts)[1]
        _, mine = cli_json(kind, "4366", *args, *replay(scenario))
        check(f"parity {scenario} {kind}", steady(web) == steady(mine), "documents differ")
    s.close()

# Sound in a separate track: only what was read counts, and both interfaces say the same.
s = Service("--no-history", *replay("separate"))
for case, result, words in [("good", "match", "Confirmed match"), ("wrong", "mismatch", "Confirmed mismatch: format"), ("missing", "unverified", "Declared but not verified")]:
    address = f"https://video.example/{case}.m3u8"
    web = s.run("stream", address)[1]
    rc, mine = cli_json("stream", address, *replay("separate"))
    a = mine["stream"]["audio"]
    check(f"separate track {case}", rc == 0 and a["result"] == result and a["track"]["name"] == "English" and a["declared"][0]["verdict"] == result, a)
    check(f"parity separate {case}", steady(web) == steady(mine), "documents differ")
    for f in ("text", "md"):
        out = cli("stream", address, *replay("separate"), "--format", f)[1]
        check(f"separate track {case} as {f}", words in out and (case != "missing" or "Confirmed" not in out), out)
s.close()

# Protection: ordinary encryption, a login, DRM and a false declaration are told apart, in every report.
s = Service("--no-history", *replay("protected"))
for case, kind, sure, words in [
        ("open.m3u8", "encrypted", "confirmed", "Ordinary encryption (confirmed)"), ("login.m3u8", "encrypted", "declared", "asks for a login (HTTP 401)"), ("wrongkey.m3u8", "encrypted", "declared", "tried, no known audio came out"),
        ("session.m3u8", "drm", "declared", "Apple FairPlay (declared, EXT-X-SESSION-KEY)"), ("halfopen.m3u8", "encrypted", "declared", "start of the file arrived"), ("picture.m3u8", "encrypted", "confirmed", "verified, a readable container came out"), ("late.m3u8", "encrypted", "confirmed", "verified, audio came out"),
        ("multi.m3u8", "drm", "confirmed", "DRM (confirmed)"), ("fairplay.m3u8", "drm", "declared", "Apple FairPlay (declared, EXT-X-KEY)"), ("unknown.m3u8", "unidentified", "declared", "Protected, kind not known (declared)"),
        ("untrue.m3u8", "clear", "confirmed", "Not encrypted (confirmed)"), ("manifest.mpd", "drm", "declared", "DASH manifest"), ("members?exp=1798040000&sig=FIXTURESIGNATURE", "unchecked", "unavailable", "Bearer, a login is required")]:
    address = "https://key.example/" + case
    web, mine = s.run("stream", address)[1], cli_json("stream", address, *replay("protected"))[1]
    p = mine["stream"]["protection"]
    check(f"protection {case}", (p["class"], p["confidence"]) == (kind, sure), p)
    check(f"parity protection {case}", steady(web) == steady(mine), "documents differ")
    for f in ("text", "md", "csv", "json"):
        out = cli("stream", address, *replay("protected"), "--format", f, *(["-v", "-v"] if f == "text" else []))[1]
        check(f"protection {case} as {f} shows no secret", not any(x in out for x in ("FIXTURE", "fixture-key", "666978747572652d", "46495854555245", "RklYVF")), out)
        plain = out.replace("\\", "")
        check(f"protection {case} as {f}", (words in plain) if f in ("text", "md") else (kind in out and sure in out) if f == "json" else (f",{kind},{sure}," in out or words in out), out)
s.close()

s = Service("--data-dir", data_dir, "--cache-file", cache, *replay("song"))
st, h, page = s.raw("GET", "/")
check("serves the page", st == 200 and b"<title>SniffIHeartRadio" in page)
check("sends security headers", "default-src 'none'" in h["content-security-policy"] and h["x-content-type-options"] == "nosniff" and "access-control-allow-origin" not in h, h)
J = {"X-Sniff-Request": "1", "Content-Type": "application/json"}
job = json.dumps({"kind": "station", "target": "4366"})
for label, method, path, body, head, want in [
        ("another Host name", "GET", "/api/v1/info", None, {"Host": "evil.example"}, 421),
        ("a rebound Host name with the port", "GET", "/", None, {"Host": f"evil.example:{s.port}"}, 421),
        ("another origin", "POST", "/api/v1/jobs", job, {**J, "Origin": "http://evil.example"}, 403),
        ("a null origin", "POST", "/api/v1/jobs", job, {**J, "Origin": "null"}, 403),
        ("a cross site read", "GET", "/api/v1/results", None, {"Sec-Fetch-Site": "cross-site"}, 403),
        ("a write without the header", "POST", "/api/v1/jobs", job, {"Content-Type": "application/json"}, 403),
        ("a form post", "POST", "/api/v1/jobs", job, {"X-Sniff-Request": "1", "Content-Type": "text/plain"}, 415),
        ("broken JSON", "POST", "/api/v1/jobs", "{", J, 400),
        ("a large body", "POST", "/api/v1/jobs", "x" * 70000, J, 413),
        ("an unknown path", "GET", "/../../etc/passwd", None, {}, 404),
        ("a path as an id", "GET", "/api/v1/results/..%2f..%2fstations", None, {}, 404),
        ("an unknown export", "GET", "/api/v1/results/0123456789abcdef/export", None, {}, 404),
        ("a DELETE without the header", "DELETE", "/api/v1/results", None, {}, 403)]:
    got = s.raw(method, path, body, head)[0]
    check(f"refuses {label}", got == want, got)
check("accepts its own origin", s.raw("POST", "/api/v1/jobs", job, {**J, "Origin": f"http://127.0.0.1:{s.port}"})[0] == 202)
for bad in ["http://127.0.0.1/", "http://localhost:%d/" % s.port, "http://169.254.169.254/latest/"]:
    state, d = s.run("stream", bad)
    check(f"web refuses {bad}", d["error"]["code"] == "blocked_destination", d["error"])
state, d = s.run("metadata", "4366")
rid = s.api("GET", "results")[1]["results"][0]["id"]
for f, start in [("json", b"{"), ("csv", b"Source,"), ("md", b"# "), ("txt", b"metadata: ")]:
    st, h, body = s.raw("GET", f"/api/v1/results/{rid}/export?format={f}")
    check(f"exports {f}", st == 200 and body.startswith(start) and "attachment" in h["content-disposition"], (st, body[:40]))
check("refuses an unknown export format", s.raw("GET", f"/api/v1/results/{rid}/export?format=exe")[0] == 400)
check("saves to the cache from a result", s.api("POST", "cache", {"result": rid})[0] == 200)
check("does not save made up results", s.api("POST", "cache", {"result": "0" * 16, "station": {"id": 1}})[0] == 404)
check("saves a station", s.api("POST", "stations", {"name": "Breeze", "target": "4366"})[0] == 201)
check("refuses a station with a token", s.api("POST", "stations", {"name": "x", "target": "http://h.example/a?rj-tok=AAA"})[0] == 400)
check("refuses a station without an address", s.api("POST", "stations", {"name": "x", "target": "file:///x"})[0] == 400)
extra_id = s.api("POST", "jobs", {"kind": "station", "target": "4366"})[1]["id"]
time.sleep(0.5)
check("deletes a result once", [s.api("DELETE", "results/" + extra_id)[0] for _ in range(2)] == [200, 404])
st, j = s.api("POST", "jobs", {"kind": "monitor", "target": "4366", "options": {"interval": 60}})
time.sleep(0.5)
s.api("POST", f"jobs/{j['id']}/cancel")
time.sleep(0.5)
check("cancels a monitor", s.api("GET", "jobs/" + j["id"])[1]["state"] == "cancelled")
check("keeps a cancelled monitor's changes", len(s.api("GET", "results/" + j["id"])[1]["events"]) == 1)
s.api("POST", "jobs", {"kind": "monitor", "target": "4366", "options": {"interval": 60}})
time.sleep(0.3)
rc, took = s.close()
check("stops cleanly while a job runs", rc == 0 and took < 3, (rc, took))
s = Service("--data-dir", data_dir, "--cache-file", cache, *replay("song"))
check("history survives a restart", any(r["id"] == rid for r in s.api("GET", "results")[1]["results"]))
check("stations survive a restart", s.api("GET", "stations")[1]["stations"][0]["name"] == "Breeze")
with concurrent.futures.ThreadPoolExecutor(20) as pool:
    codes = list(pool.map(lambda _: s.api("POST", "jobs", {"kind": "station", "target": "4366"})[0], range(60)))
# At least three running and eight queued jobs fit; the rest depends on how fast they finish.
check("a burst is limited, not dropped", 11 <= codes.count(202) <= 30 and set(codes) <= {202, 429, 503}, {c: codes.count(c) for c in set(codes)})
check("still answers after the burst", s.raw("GET", "/api/v1/info")[0] == 200)
rc, _, err = cli("serve", "--port", str(s.port), "--no-history")
check("reports a port in use", rc == 7 and "in use" in err, (rc, err))
with socket.socket() as probe:
    probe.settimeout(1)
    lan = [a[4][0] for a in socket.getaddrinfo(name, None, socket.AF_INET) if not a[4][0].startswith("127.")]
    check("listens on loopback only", not lan or probe.connect_ex((lan[0], s.port)) != 0)
s.close()
s = Service("--no-history", *OK)
state, d = s.run("stream", BASE + "/slow", timeout=1)
check("web reports a timeout", d["error"]["code"] == "timeout", d)
st, j = s.api("POST", "jobs", {"kind": "stream", "target": BASE + "/drip", "options": {"timeout": 20}})
time.sleep(0.7)
t0 = time.time()
s.api("POST", f"jobs/{j['id']}/cancel")
while s.api("GET", "jobs/" + j["id"])[1]["state"] == "running" and time.time() - t0 < 5:
    time.sleep(0.05)
check("cancels a transfer in progress", time.time() - t0 < 2.5, time.time() - t0)
s.close()

# ---- One other site, when the person allows it --------------------------------------
SITE = "https://site.example"
s = Service("--no-history", "--allow-origin", SITE + "/", *replay("song"))
st, h, _ = s.raw("OPTIONS", "/api/v1/jobs", None, {"Origin": SITE, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type,x-sniff-request"})
check("answers the browser's question for the allowed site", st == 204 and h["access-control-allow-origin"] == SITE and "X-Sniff-Request" in h["access-control-allow-headers"], (st, h))
st, h, _ = s.raw("GET", "/api/v1/info", None, {"Origin": SITE, "Sec-Fetch-Site": "cross-site"})
check("the allowed site can read", st == 200 and h["access-control-allow-origin"] == SITE and h["vary"] == "Origin" and "access-control-allow-credentials" not in h, (st, h))
check("the allowed site can start a job", s.raw("POST", "/api/v1/jobs", job, {**J, "Origin": SITE, "Sec-Fetch-Site": "cross-site"})[0] == 202)
check("the allowed site still needs the header", s.raw("POST", "/api/v1/jobs", job, {"Content-Type": "application/json", "Origin": SITE})[0] == 403)
for label, origin in [("a longer name", SITE + ".evil"), ("plain http", "http://site.example"), ("another port", SITE + ":8443"), ("a null origin", "null")]:
    st, h, _ = s.raw("GET", "/api/v1/info", None, {"Origin": origin, "Sec-Fetch-Site": "cross-site"})
    check(f"allowing one site does not allow {label}", st == 403 and "access-control-allow-origin" not in h, (st, h))
check("the allowed site needs the right Host", s.raw("GET", "/api/v1/info", None, {"Origin": SITE, "Host": "site.example"})[0] == 421)
s.close()
for bad in ["*", "null", "https://site.example/path", "http://site.example", "site.example"]:
    check(f"refuses --allow-origin {bad}", cli("serve", "--port", "0", "--allow-origin", bad, timeout=5)[0] == 2)

# ---- Certificates ---------------------------------------------------------------------
if shutil.which("openssl"):
    fetched = []

    class Issuer(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            fetched.append(self.path)
            self.send_error(404)

        def log_message(self, *a):
            pass

    issuer = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Issuer)
    threading.Thread(target=issuer.serve_forever, daemon=True).start()
    ca, cakey, key, csr, cert, ext = (os.path.join(TMP.name, n) for n in ("ca.pem", "ca.key", "k.pem", "k.csr", "c.pem", "ext.cnf"))
    unique = os.urandom(8).hex()  # Windows remembers what it could not fetch
    pathlib.Path(ext).write_text(f"subjectAltName=IP:127.0.0.1\nauthorityInfoAccess=caIssuers;URI:http://127.0.0.1:{issuer.server_port}/{unique}.crt\n")
    for a in (["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN=Unknown {unique}", "-keyout", cakey, "-out", ca],
              ["req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1", "-keyout", key, "-out", csr],
              ["x509", "-req", "-in", csr, "-CA", ca, "-CAkey", cakey, "-set_serial", "2", "-days", "2", "-extfile", ext, "-out", cert]):
        subprocess.run(["openssl", *a], check=True, capture_output=True, env=dict(os.environ, MSYS_NO_PATHCONV="1"))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    asked = []

    class Tls(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                with ctx.wrap_socket(self.request, server_side=True) as c:
                    asked.append(c.recv(100))
            except OSError:
                pass

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Tls) as t:
        threading.Thread(target=t.serve_forever, daemon=True).start()
        rc, d = cli_json("stream", f"https://127.0.0.1:{t.server_address[1]}/live", "--allow-private")
        check("refuses an untrusted certificate", rc == 3 and d["error"]["code"] == "tls" and not any(asked), (rc, d["error"], asked))
        time.sleep(1)
        check("does not fetch an address named by a certificate", not fetched, fetched)
        t.shutdown()
else:
    print("skipped: the certificate check needs openssl")

print(f"{total} checks, {len(failed)} failed")
sys.exit(1 if failed else 0)
