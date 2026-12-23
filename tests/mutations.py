"""Targeted mutation tests. Each mutant changes one decision in a scratch copy of
the project, and at least one suite must fail. The working tree is never touched.
Usage: python tests/mutations.py <scratch dir> [first letters of mutant names, or 1/2 and 2/2 to split the run]
Set SNIFF_WASM to the folder with sniff.js to include the browser edition's scripts, and SNIFF_CURL_PREFIX
to test with the libcurl of the release."""
import hashlib
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORK = pathlib.Path(sys.argv[1]).resolve() / "mutation"
ONLY = sys.argv[2] if len(sys.argv) > 2 else ""
WASM = os.environ.get("SNIFF_WASM", "")
JOBS = os.environ.get("JOBS", "6")
C, W, L = "src/core/", "src/web/", "src/cli/"
MUTANTS = [  # name, file, original text, changed text
    ("private 10/8 allowed", C + "net.cpp", "b[0] == 10 || ", ""),
    ("172.16/12 mask", C + "net.cpp", "(b[1] & 0xF0) == 16", "b[1] == 16"),
    ("mapped IPv6 allowed", C + "net.cpp", "!std::memcmp(b, mapped, 12) || ", ""),
    ("socket check removed", C + "curl_transport.cpp", "if (!ok) { st.blocked = true; return CURL_SOCKET_BAD; }", ""),
    ("literal check removed", C + "net.cpp", "const bool v6 = u.host.front() == '[';", "const bool v6 = u.host.front() == '['; if (true) return {};"),
    ("redirect policy skipped", C + "net.cpp", "if (Error e = policy.check(cur))", "if (Error e = n ? Error{} : policy.check(cur))"),
    ("redirect limit 6", C + "net.cpp", "kMaxRedirects = 5", "kMaxRedirects = 6"),
    ("redirect limit 4", C + "net.cpp", "kMaxRedirects = 5", "kMaxRedirects = 4"),
    ("proxy allowed ports", C + "net.cpp", "u.port < 1024", "u.port < 1023"),
    ("body limit ignored", C + "curl_transport.cpp", "if (len > room) { st.overflow = true;", "if (false) { st.overflow = true;"),
    ("truncated playlist accepted", C + "diagnostics.cpp", "if (p.valid && r.response.truncated)", "if (false)"),
    ("grace 151", C + "../../include/sniff/parse.h", "kHistoryGrace = 150", "kHistoryGrace = 151"),
    ("grace 149", C + "../../include/sniff/parse.h", "kHistoryGrace = 150", "kHistoryGrace = 149"),
    ("future skew 59", C + "parse.cpp", "now + 60", "now + 59"),
    ("oldest track chosen", C + "parse.cpp", "t.start > best->start", "t.start < best->start"),
    ("milliseconds kept", C + "parse.cpp", "v > 100000000000LL ? v / 1000 : v", "v"),
    ("promo counted as ad", C + "parse.cpp", 'if (spot == "T" && inst == "-1") return SegmentClass::Promo;', ""),
    ("first ID3 tag only", C + "parse.cpp", "while (r.tags < 8", "while (r.tags < 1"),
    ("ID3 v2.4 size", C + "parse.cpp", "ver == 4 ? syncsafe(b, 4) : plain(b, 4)", "ver == 3 ? syncsafe(b, 4) : plain(b, 4)"),
    ("oldest segments kept", C + "parse.cpp", "if (p.segments.size() > kListLimit) p.segments.erase(p.segments.begin(), p.segments.end() - kListLimit);", "if (p.segments.size() > kListLimit) p.segments.resize(kListLimit);"),
    ("ICY apostrophe", C + "parse.cpp", 'r.raw.find("\';", v)', 'r.raw.find("\'", v)'),
    ("ended API song beats promo", C + "diagnostics.cpp", 's.state == "song" && s.confidence == Confidence::Confirmed;', 's.state == "song" && fresh(s);'),
    ("API song beats the audio", C + "diagnostics.cpp", 'return s.audio_aligned && s.state == "song" && fresh(s);', 'return !s.audio_aligned && s.state == "song" && fresh(s);'),
    ("id not required", C + "diagnostics.cpp", "if (s.info && s.info->id != id)", "if (s.info && s.info->id != 0 && s.info->id != id)"),
    ("final redaction removed", C + "diagnostics.cpp", 'if (k != "exchanges") hideSecrets(v);', "(void)v;"),
    ("header redaction removed", C + "diagnostics.cpp", 'secretName(k) ? "REDACTED" : redact(clip(v, 2048))', "clip(v, 2048)"),
    ("encoded tokens shown", C + "result.cpp", 'const bool encoded = code(v, "3d");', "const bool encoded = false;"),
    ("C1 controls printed", C + "result.cpp", "if (c == 0xC2 && i + 1 < s.size() && static_cast<unsigned char>(s[i + 1]) < 0xA0)", "if (false)"),
    ("JSON depth unlimited", C + "result.cpp", "64", "6400"),
    ("user name overwritten", C + "cache.cpp", "if (!user && !name.empty())", "if (!name.empty())"),
    ("cache lock removed", C + "cache.cpp", "const FileLock lock(path_);", 'const FileLock lock(path_ + randomHex(8));'),
    ("damaged cache not kept", C + "cache.cpp", "if (const Error k = keepDamaged(path_, preserved_)) return k;", ""),
    ("cache uses currentTrackMeta", C + "cache.cpp", 'entry["meta_url"] = historyUrl(id);', 'entry["meta_url"] = stationEndpoints(id, false)[1].url;'),
    ("replace without force", C + "files.cpp", "if (!replace && fs::exists(path, ec))", "if (false)"),
    ("CSV formula", C + "render.cpp", 'std::strchr("=+-@", v[0])', 'std::strchr("+-@", v[0])'),
    ("Markdown escape", C + "render.cpp", 'std::strchr("\\\\`*_[]<>|#", c)', 'std::strchr("\\\\`*_[]>|#", c)'),
    ("host check removed", W + "server.cpp", "if (!hostAllowed(host))", "if (false)"),
    ("origin check removed", W + "server.cpp", 'if (!origin.empty() && origin != "http://" + host)', "if (false)"),
    ("write header not required", W + "server.cpp", 'req.get_header_value("X-Sniff-Request") == "1"', "true"),
    ("content type ignored", W + "server.cpp", 'req.get_header_value("Content-Type").rfind("application/json", 0) != 0', "false"),
    ("any bind address", W + "server.cpp", 'if (!v4 && o.bind != "::1")', "if (false)"),
    ("id check removed", W + "jobs.cpp", 'return id.size() == 16 && ', "return "),
    ("rate limit 31", W + "jobs.h", "kPerMinute = 30", "kPerMinute = 31"),
    ("three monitors", W + "jobs.cpp", "if (n >= Limits::kMonitors)", "if (n > Limits::kMonitors)"),
    ("queue limit off by one", W + "jobs.cpp", "queue_.size() >= static_cast<size_t>(Limits::kQueue)", "queue_.size() > static_cast<size_t>(Limits::kQueue)"),
    ("pruning removed", W + "jobs.cpp", "items_.size() > Limits::kKeepResults || ", ""),
    ("damaged stations dropped", W + "jobs.cpp", "blocked_ = keepDamaged(file_, copy_);", ""),
    ("cancel ignores the queue", W + "jobs.cpp", "queue_.erase(q);", ""),
    ("timeout exit code", L + "main.cpp", 'if (c == "timeout") return kTimeout;', ""),
    ("force ignored", L + "main.cpp", '!opt.count("force")', "false"),
    ("unconfirmed station saved", L + "main.cpp", 'if (d["station"]["id_confirmed"] == true)', "if (true)"),
    ("legacy caches unconfirmed", L + "legacy.cpp", "if (info && info->id != ref->id) info.reset();", "if (!info) info.emplace();"),
    ("hidden redirect not checked", C + "net.cpp", "if (!e) e = policy.check(end);", ""),
    ("tags that disagree are confirmed", C + "diagnostics.cpp", "if (split) {", "if (false) {"),
    ("every site allowed", W + "server.cpp", "origin == o.allow_origin", "!origin.empty()"),
    ("allowed origin with a path", W + "server.cpp", 'u.path != "/" || ', ""),
    ("browser sends cookies", "web/browser/host.js", "credentials: 'omit'", "credentials: 'include'"),
    ("browser tries plain http", "web/browser/host.js", "this.secure && url.startsWith('http:')", "false"),
    ("browser monitor ignores stop", "web/browser/host.js", "cancel() { this.cancelled = true;", "cancel() {"),
    ("legacy log keeps tokens", L + "legacy.cpp", "const std::string r = redact(toUtf8(s));", "const std::string r = toUtf8(s);"),
]


def run(cmd, timeout=240):
    try:
        p = subprocess.run(cmd, cwd=WORK, capture_output=True, text=True, encoding="utf8", errors="replace", timeout=timeout, env=dict(os.environ, PYTHONIOENCODING="utf8"))
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return -1, "timed out"


def suites():
    """Returns the name of the first suite that fails and its first failure."""
    exe = "build/SniffIHeartRadio" + (".exe" if os.name == "nt" else "")
    for name, cmd in [("unit", [str(WORK / "build/tests/unit_tests")]), ("legacy", [sys.executable, "tests/legacy_golden.py", exe]),
                      ("integration", [sys.executable, "tests/integration.py", exe]),
                      *([("browser", ["node", "tests/browser_parity.mjs", WASM, exe])] if WASM else [])]:
        rc, out = run(cmd)
        if rc:
            fails = [x for x in out.splitlines() if "FAIL" in x or "expected" in x]
            return name, (fails or [out[-150:]])[0]
    return None, ""


if WORK.exists():
    shutil.rmtree(WORK)
shutil.copytree(ROOT, WORK, ignore=shutil.ignore_patterns("build", "build-*", "dist", ".git", "*.exe", "docs"))
rc, out = run(["cmake", "-S", ".", "-B", "build", "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Debug", "-DCMAKE_CXX_FLAGS_DEBUG=-O0",
               "-DSNIFF_CURL_PREFIX=" + os.environ.get("SNIFF_CURL_PREFIX", "")])
rc, out = run(["cmake", "--build", "build", "-j", JOBS], 900)
assert rc == 0, out[-2000:]
assert suites()[0] is None, "the unchanged copy must pass first: " + str(suites())
# Ties the result to one exact source tree.
tree = hashlib.sha256()
for d in ("cmake", "include", "src", "tests", "web"):
    for f in sorted((WORK / d).rglob("*")):
        if f.is_file() and "__pycache__" not in f.parts:
            tree.update(f.relative_to(WORK).as_posix().encode() + b"\0" + f.read_bytes().replace(b"\r\n", b"\n") + b"\0")
print("unchanged copy passes, tree", tree.hexdigest(), flush=True)
alive = []
count = 0
part = [int(x) for x in ONLY.split("/")] if len(ONLY) == 3 and ONLY[1] == "/" else None
for n, (name, file, a, b) in enumerate(MUTANTS):
    if part and n % part[1] != part[0] - 1:
        continue
    if ONLY and not part and not any(name.startswith(x) for x in ONLY.split(",")):
        continue
    count += 1
    path = WORK / file
    text = path.read_text("utf8")
    if file.endswith(".js") and not WASM:
        print(f"skipped  {name}: SNIFF_WASM is not set")
        count -= 1
        continue
    if text.count(a) < 1:
        print(f"INVALID  {name}: text not found")
        alive.append(name)
        continue
    path.write_text(text.replace(a, b, 1), "utf8", newline="\n")
    rc, out = run(["cmake", "--build", "build", "-j", JOBS], 900)
    if rc:
        print(f"INVALID  {name}: does not build: {[x for x in out.splitlines() if 'error' in x][:1]}", flush=True)
        alive.append(name)
    else:
        suite, why = suites()
        print(f"{'killed' if suite else 'SURVIVED':8} {name}: {suite} {why.strip()[:110]}", flush=True)
        if not suite:
            alive.append(name)
    path.write_text(text, "utf8", newline="\n")
print(f"{count - len(alive)} of {count} mutants killed")
sys.exit(1 if alive else 0)
