"""Writes the fixture scenarios used by the unit, golden and parity tests.

Shapes were taken from live responses captured on 2026-12-23. Tokens, cookies and
most unrelated fields were removed. Binary bodies are synthesized; no station
audio is stored. Run it only when a scenario needs to change.
"""
import json
import pathlib

HERE = pathlib.Path(__file__).parent
NOW = 1798037400
API = "https://api.iheart.com/api"
US = "https://us.api.iheart.com/api"
EDGE = "https://stream.revma.ihrhls.com/zc4366/hls.m3u8"
NODE = "https://n28a-e2.revma.ihrhls.com/zc4366"
SEG = "https://cloud-proxy-hls.revma.ihrhls.com/zc4366/40_fixture/main/"
HLS = {"Content-Type": "application/vnd.apple.mpegurl; charset=UTF-8"}
JS = {"Content-Type": "application/json"}

LIVE = {"duration": 4, "total": 1, "hits": [{
    "id": 4366, "score": 0.0, "name": "92.5 The Breeze", "responseType": "LIVE",
    "description": "Sacramento's Christmas Favorites", "band": "FM", "callLetters": "KBEB-FM",
    "freq": "92.5", "logo": "https://i.iheart.com/v3/re/assets.streams/fixture",
    "streams": {"hls_stream": "http://stream.revma.ihrhls.com/zc4366/hls.m3u8",
                "secure_hls_stream": EDGE,
                "secure_shoutcast_stream": "https://stream.revma.ihrhls.com/zc4366"},
    "isActive": True,
    "markets": [{"name": "SACRAMENTO-CA", "city": "Sacramento", "stateAbbreviation": "CA", "primary": True}],
    "genres": [{"id": 97, "name": "Holiday", "primary": False}, {"id": 13, "name": "Mix", "primary": True}],
    "format": "ACMAINSTREAM", "provider": "Clear Channel", "website": "https://925thebreeze.iheart.com"}]}


def track(title, artist, start, end, album="Fixture Album"):
    return {"artistId": 1, "trackId": 2, "title": title, "artist": artist, "album": album,
            "trackDuration": end - start, "imagePath": "http://image.iheart.com/fixture.jpg",
            "startTime": start, "endTime": end, "dataSource": "Pnp"}


def ctm(t):
    t = dict(t)
    t["startTime"] *= 1000
    t["endTime"] *= 1000
    return t


def history(*tracks):
    return {"meta": {"offset": 0, "pageSize": 10, "totalSize": 2604}, "data": list(tracks)}


def extinf(title, artist, spot, inst, length, cart=""):
    q = '\\"'
    return (f'#EXTINF:10,title="{title}",artist="{artist}",url="song_spot={q}{spot}{q} spotInstanceId={q}{inst}{q} '
            f'length={q}{length}{q} MediaBaseId={q}{q} TAID={q}0{q} TPID={q}0{q} cartcutId={q}{cart}{q} amgArtworkURL={q}{q}"')


def media(seq, *infos):
    lines = ["#EXTM3U", "#EXT-X-TARGETDURATION:10", f"#EXT-X-MEDIA-SEQUENCE:{seq}"]
    for i, info in enumerate(infos):
        lines += [info, f"{SEG}{seq + i}.aac?rj-org=n28a-e2"]
    return lines


def frame(fid, payload):
    n = len(payload)
    return fid.encode() + bytes([n >> 21 & 127, n >> 14 & 127, n >> 7 & 127, n & 127]) + b"\0\0" + payload


def tag(*frames):
    b = b"".join(frames)
    n = len(b)
    return b"ID3\x04\0\0" + bytes([n >> 21 & 127, n >> 14 & 127, n >> 7 & 127, n & 127]) + b


def segment(title, artist, spot, inst="-1"):
    """Two consecutive tags, which is what the live segments contain."""
    ts = tag(frame("PRIV", b"com.apple.streaming.transportStreamTimestamp\0" + bytes(4) + b"\x01\x71\xa3\x66"))
    song = tag(frame("TIT2", b"\x03" + title.encode()), frame("TPE1", b"\x03" + artist.encode()),
               frame("WXXX", b"\0URL\0" + f'song_spot="{spot}" spotInstanceId="{inst}"'.encode()))
    return ts + song + b"\xff\xf1\x50\x80\x02\x1f\xfc" + bytes(64)


def R(url, status=200, headers=None, **body):
    d = {"url": url, "status": status}
    if headers:
        d["headers"] = headers
    d.update(body)
    return d


def stream_routes(lines, seg_hex, seq_last):
    return [
        R(EDGE, 302, {"Location": NODE + "/hls.m3u8?rj-ttl=5&rj-tok=FIXTURETOKEN"}, body=""),
        R(NODE + "/hls.m3u8?rj-ttl=5&rj-tok=FIXTURETOKEN", 200, HLS, lines=[
            "#EXTM3U", '#EXT-X-STREAM-INF:BANDWIDTH=24000,CODECS="mp4a.40.2"', NODE + "/40_fixture/playlist.m3u8"]),
        {"url": EDGE + "?streamid=", "prefix": True, "status": 302,
         "headers": {"Location": NODE + "/hls.m3u8?rj-ttl=5&rj-tok=FIXTUREDIGITAL&streamid=4366"}, "body": ""},
        R(NODE + "/hls.m3u8?rj-ttl=5&rj-tok=FIXTUREDIGITAL&streamid=4366", 200, HLS, lines=[
            "#EXTM3U", '#EXT-X-STREAM-INF:BANDWIDTH=24000,CODECS="mp4a.40.2"',
            NODE + "/40_digital/playlist.m3u8?streamid=4366"]),
        R(NODE + "/40_fixture/playlist.m3u8", 200, HLS, lines=lines),
        R(NODE + "/40_digital/playlist.m3u8?streamid=4366", 200, HLS, lines=lines),
        R(f"{SEG}{seq_last}.aac?rj-org=n28a-e2", 200, {"Content-Type": "audio/aac"}, hex=seg_hex),
    ]


def write(name, desc, routes, **extra):
    d = HERE / name
    d.mkdir(exist_ok=True)
    doc = {"description": desc, "now": NOW, **extra, "routes": routes}
    (d / "index.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf8", newline="\n")


t1 = track("Christmas Canon", "Trans-Siberian Orchestra", NOW - 81, NOW + 175)
t2 = track("A Holly Jolly Christmas", "Burl Ives", NOW - 211, NOW - 79)
S = API + "/v3/live-meta/stream/4366"
NOTFOUND = {"error": {"description": "Not found", "code": 5, "debugInfo": None, "httpCode": 404}, "duration": 5, "total": 0}
GONE = {"code": 410, "reason": ["No meta data for 4366"], "fields": []}
ALT404 = R(S + "/track-history", 404, JS, json={"code": 404, "reason": ["HTTP 404 Not Found"], "fields": []})
CTM = "/v3/live-meta/stream/4366/currentTrackMeta"

song = extinf("Christmas Canon", "Trans-Siberian Orchestra", "M", "-1", "00:04:15", "735398")
liner = extinf("KBEB-LINER S-1", " ", "T", "-1", "00:00:04")
paid = extinf("Example Sponsor", "Example Sponsor", "T", "77150642", "00:00:15", "8339595001")

write("song", "Station playing a song; every source agrees.", [
    R(API + "/v2/content/liveStations/4366", 200, JS, json=LIVE),
    R(API + CTM, 200, JS, json=ctm(t1)), R(API + CTM + "?defaultMetadata=true", 200, JS, json=ctm(t1)),
    R(US + CTM, 200, JS, json=ctm(t1)), R(US + CTM + "?defaultMetadata=true", 200, JS, json=ctm(t1)),
    R(S + "/trackHistory", 200, JS, json=history(t1, t2)), ALT404,
] + stream_routes(media(180091911, song, song, song), segment("Christmas Canon", "Trans-Siberian Orchestra", "M").hex(), 180091913))

old = track("Christmas Canon", "Trans-Siberian Orchestra", NOW - 700, NOW - 400)
write("break", "Ad break: current track endpoint has nothing, history is stale, manifest carries spots.", [
    R(API + "/v2/content/liveStations/4366", 200, JS, json=LIVE),
    R(API + CTM, 410, JS, json=GONE), R(API + CTM + "?defaultMetadata=true", 204, None, body=""),
    R(US + CTM, 410, JS, json=GONE), R(US + CTM + "?defaultMetadata=true", 204, None, body=""),
    R(S + "/trackHistory", 200, JS, json=history(old, t2 | {"startTime": NOW - 900, "endTime": NOW - 700})), ALT404,
] + stream_routes(media(180091911, song, liner, paid), segment("Example Sponsor", "Example Sponsor", "T", "77150642").hex(), 180091913))

down = [API + "/v2/content/liveStations/4366", API + CTM, API + CTM + "?defaultMetadata=true", US + CTM,
        US + CTM + "?defaultMetadata=true", S + "/trackHistory", S + "/track-history", EDGE]
write("down", "Upstream unreachable.", [{"url": u, "error": "connect"} for u in down]
      + [{"url": EDGE + "?streamid=", "prefix": True, "error": "connect"}])

write("missing", "Station id does not exist.", [
    R(API + "/v2/content/liveStations/4366", 404, JS, json=NOTFOUND),
    R(API + CTM, 404, JS, json=GONE | {"code": 404}), R(API + CTM + "?defaultMetadata=true", 404, JS, json=GONE | {"code": 404}),
    R(US + CTM, 404, JS, json=GONE | {"code": 404}), R(US + CTM + "?defaultMetadata=true", 404, JS, json=GONE | {"code": 404}),
    R(S + "/trackHistory", 404, JS, json=GONE | {"code": 404}), ALT404,
    R(EDGE, 404, {"Content-Type": "text/plain"}, body="not found"),
    {"url": EDGE + "?streamid=", "prefix": True, "status": 404, "body": "not found"}])

bad = {"title": 7, "artist": None, "startTime": None, "endTime": "soon", "trackDuration": []}
write("malformed", "Unexpected types, truncated JSON, HTML in place of JSON, and a damaged playlist.", [
    R(API + "/v2/content/liveStations/4366", 200, JS, body='{"hits":[{"id":4366,"name":"92.5 The'),
    R(API + CTM, 200, {"Content-Type": "text/html"}, body="<html><body>Service unavailable</body></html>"),
    R(API + CTM + "?defaultMetadata=true", 200, {"Content-Type": "text/html"}, body="<html></html>"),
    R(US + CTM, 200, JS, body="[]"), R(US + CTM + "?defaultMetadata=true", 200, JS, body="[]"),
    R(S + "/trackHistory", 200, JS, json=history(bad, "not an object")), ALT404,
] + stream_routes(["#EXTM3U", "#EXT-X-TARGETDURATION:abc", "#EXT-X-MEDIA-SEQUENCE:", '#EXTINF:,title="unterminated',
                   "seg-without-number.aac", "#EXTINF:nan"], "49443304000000ffffff", 1))

ICYURL = "http://radio.example.com:8000/live"
pcm = "ff" * 1024


def icy(text):
    b = text.encode()
    blocks = (len(b) + 15) // 16
    return bytes([blocks]).hex() + b.ljust(blocks * 16, b"\0").hex()


write("icy", "Shoutcast style stream with interleaved metadata, and a PLS playlist that points at it.", [
    R(ICYURL, 200, {"Content-Type": "audio/mpeg", "icy-name": "Fixture FM", "icy-genre": "Rock", "icy-br": "128",
                    "icy-metaint": "1024"},
      hex=pcm + icy("StreamTitle='Example Artist - Don't Stop';StreamUrl='';") + pcm + "00" + pcm),
    R("http://radio.example.com/listen.pls", 200, {"Content-Type": "audio/x-scpls"},
      lines=["[playlist]", "NumberOfEntries=1", "File1=" + ICYURL, "Title1=Fixture FM"])])
print("fixtures written")
