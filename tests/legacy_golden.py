"""Compares the new -S, -M and -P modes with output recorded from the original
programs (tests/legacy/golden). Every accepted difference is listed below with
its reason; anything else fails."""
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).parent
EXE = str(pathlib.Path(sys.argv[1]).resolve())
URL = "https://stream.revma.ihrhls.com/zc4366/hls.m3u8"
CACHE = "re-moct-iheart-stations.json"
TITLE = "Trans-Siberian Orchestra - Christmas Canon"

# case -> {line in the original: line now}. None on the right means the line is gone.
HISTORY = "https://api.iheart.com/api/v3/live-meta/stream/4366/trackHistory"
NAME_LINES = {  # D2: the station name was chosen by alphabetical key order
    '    >> spotted station name-ish: "KBEB-FM"': '    >> spotted station name-ish: "92.5 The Breeze"',
    "  station name: Sacramento's Christmas Favorites": "  station name: 92.5 The Breeze"}


failures, redacted = [], []


def run(mode, scenario, cache=None):
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, TMP=tmp, TEMP=tmp, TMPDIR=tmp, TZ="UTC0")
        f = pathlib.Path(tmp) / CACHE
        if cache is not None:
            f.write_text(cache, encoding="utf8")
        p = subprocess.run([EXE, "-" + mode, URL, "--replay", str(HERE / "fixtures" / scenario)],
                           capture_output=True, env=env, timeout=60)
        out = p.stdout.decode("utf8").replace("\r\n", "\n")
        log = (pathlib.Path(tmp) / "re-moct-iheartbeat.log").read_text("utf8")
        # Checked on the raw text, because the comparison below hides tokens on both sides.
        if "FIXTURETOKEN" in out + log or "FIXTUREDIGITAL" in out + log:
            failures.append(f"{scenario}.{mode}: a session token was printed or logged")
        redacted.append("rj-tok=REDACTED" in out)
        out = re.sub(r"\S*[\\/](re-moct-iheart)", r"<TEMP>/\1", out)
        copies = sorted(x.name for x in pathlib.Path(tmp).iterdir() if ".damaged" in x.name or ".tmp" in x.name)
        return out.splitlines() + [f"[exit {p.returncode}]"], json.loads(f.read_text("utf8")) if f.exists() else None, copies


def golden(name):
    return (HERE / "legacy/golden" / (name + ".txt")).read_text("utf8").splitlines()


def normal(line):
    line = re.sub(r"rj-tok=[A-Za-z0-9]+", "rj-tok=REDACTED", line)  # D8: tokens are hidden
    return line.rstrip().replace("\u2014", "--")


def compare(case, got, expected_changes, removed=(), added=()):
    want = []
    for line in map(normal, golden(case)):
        if line in removed:
            continue
        want.append(expected_changes.get(line, line))
    have = [normal(x) for x in got if normal(x) not in added]
    missing_added = [a for a in added if a not in map(normal, got)]
    if have != want or missing_added:
        diff = [f"  - {w}\n  + {h}" for w, h in zip(want, have) if w != h][:6]
        failures.append(f"{case}: {len(want)} lines expected, {len(have)} found, not added {missing_added}\n" + "\n".join(diff))


def check(case, ok, detail):
    if not ok:
        failures.append(f"{case}: {detail}")


GOOD = {"station_id": 4366, "meta_url": HISTORY, "station_name": "92.5 The Breeze", "name_source": "iheart"}
entry = lambda c: {k: v for k, v in c["zc4366"].items() if k != "resolved_at"}

out, cache, _ = run("S", "song")
compare("song.S", out, NAME_LINES)
check("song.S cache", entry(cache) == GOOD, cache)                       # D1: was currentTrackMeta
check("song.S stamp", cache["zc4366"]["resolved_at"] == "2026-12-23T14:50:00", cache)

out, cache, _ = run("S", "break")
compare("break.S", out, NAME_LINES)
check("break.S cache", entry(cache) == GOOD, cache)

for sc in ("song", "break"):
    out, cache, _ = run("M", sc)
    compare(sc + ".M", out, {})
    original = json.loads((HERE / f"legacy/golden/{sc}.M.cache.json").read_text("utf8"))
    check(sc + ".M cache", cache == original, cache)                     # byte for byte the same entry
    out, _, _ = run("P", sc)
    compare(sc + ".P", out, {})

# D1: the original could not read back what its own -S mode had written.
check("original S-then-M", golden("song.S-then-M")[-1] == "[exit 1]", "baseline changed")
_, cache, _ = run("S", "song")
out, _, _ = run("M", "song", json.dumps(cache))
check("S-then-M", "now-playing: " + TITLE in out and out[-1] == "[exit 0]", out)

# D3: a name the user chose survives, and so do the other stations.
seed = {"zc4366": {"station_id": 4366, "meta_url": "x", "station_name": "My Name", "name_source": "user", "extra": 1},
        "zc1": {"station_id": 1, "meta_url": "x", "station_name": "Keep"}}
_, cache, _ = run("S", "song", json.dumps(seed))
check("user name", cache["zc4366"]["station_name"] == "My Name" and cache["zc4366"]["name_source"] == "user", cache)
check("other entries", cache["zc1"] == seed["zc1"] and cache["zc4366"]["extra"] == 1, cache)

# D4: a damaged cache is copied aside, not discarded.
_, cache, copies = run("S", "song", '{"zc4366": {"station_id"')
check("damaged cache", copies == [CACHE + ".damaged-1"] and entry(cache) == GOOD, copies)

# D5: null timestamps used to end the process.
check("original crash", golden("malformed.M")[-1] == "[exit 127]", "baseline changed")
out, cache, _ = run("M", "malformed")
check("malformed.M", out[-1] == "[exit 1]" and cache is None, out)

# D6: nothing is cached for a station that was never confirmed.
for sc in ("down", "missing"):
    check("original cached " + sc, (HERE / f"legacy/golden/{sc}.M.cache.json").exists(), "baseline changed")
    out, cache, _ = run("M", sc)
    check(sc + ".M", cache is None and "resolved=true station_id=4366 name=\"\"" in out and out[-1] == "[exit 1]", out)
    out, cache, _ = run("S", sc)
    check(sc + ".S", cache is None and out[-1] == golden(sc + ".S")[-1], out)
    out, _, _ = run("P", sc)
    check(sc + ".P", out[-1] == golden(sc + ".P")[-1], out)
out, _, _ = run("P", "malformed")
check("malformed.P", out[-1] == golden("malformed.P")[-1], out)

check("tokens appeared in hidden form", any(redacted), redacted)
print("\n".join(failures) if failures else "legacy output matches the recorded baseline")
sys.exit(1 if failures else 0)
