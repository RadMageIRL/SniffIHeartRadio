"""Writes the fixture scenarios used by the unit, golden and parity tests.

Shapes were taken from live responses captured on 2026-12-23. Tokens, cookies and
most unrelated fields were removed. Binary bodies are synthesized; no station
audio is stored. Run it only when a scenario needs to change.
"""
import json
import pathlib
import uuid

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


def adts(count, size=64):
    """AAC frame headers as iHeart sends them, 24 kHz mono, with filler in place of audio."""
    return (b"\xff\xf1\x58" + bytes([1 << 6 | size >> 11, size >> 3 & 255, (size & 7) << 5 | 0x1F]) + b"\xfc" + b"a" * (size - 7)) * count


def packet(pid, start, payload):
    """One MPEG-TS packet; the payload is padded at the front as the format requires."""
    head = b"\x47" + ((0x4000 if start else 0) | pid).to_bytes(2, "big")
    pad = 183 - len(payload)
    if pad < 0:
        return head + b"\x10" + payload[:184]
    return head + b"\x30" + bytes([pad]) + (b"\0" + b"\xff" * (pad - 1) if pad else b"") + payload


def table(kind, body):
    """A program table with its CRC-32, which strict readers check."""
    t = b"\0" + bytes([kind]) + (0xB000 | len(body) + 4).to_bytes(2, "big") + body
    crc = 0xFFFFFFFF
    for x in t[1:]:
        crc ^= x << 24
        for _ in range(8):
            crc = (crc << 1 ^ (0x04C11DB7 if crc >> 31 else 0)) & 0xFFFFFFFF
    return t + crc.to_bytes(4, "big")


def video_only(count=8):
    """A transport stream whose program map lists H.264 and no sound."""
    pat = table(0, b"\0\1\xc1\0\0\0\1\xe1\0")
    pmt = table(2, b"\0\1\xc1\0\0\xe1\1\xf0\0\x1b\xe1\1\xf0\0")
    return packet(0, True, pat) + packet(0x100, True, pmt) + b"".join(packet(0x101, not i, b"v" * 184) for i in range(count))


def segment(title, artist, spot, inst="-1"):
    """Two consecutive tags, which is what the live segments contain."""
    ts = tag(frame("PRIV", b"com.apple.streaming.transportStreamTimestamp\0" + bytes(4) + b"\x01\x71\xa3\x66"))
    song = tag(frame("TIT2", b"\x03" + title.encode()), frame("TPE1", b"\x03" + artist.encode()),
               frame("WXXX", b"\0URL\0" + f'song_spot="{spot}" spotInstanceId="{inst}"'.encode()))
    return ts + song + adts(8)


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
V = "https://video.example/"
TS = {"Content-Type": "video/mp2t"}
AAC = {"Content-Type": "audio/aac"}


def separate(name, audio):
    """A video variant without sound and an audio track with a playlist of its own."""
    return [
        R(V + name + ".m3u8", 200, HLS, lines=[
            "#EXTM3U", f'#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="a",NAME="English",LANGUAGE="en",DEFAULT=YES,URI="{name}-audio.m3u8"',
            '#EXT-X-STREAM-INF:BANDWIDTH=900000,CODECS="avc1.4d401f,mp4a.40.2",AUDIO="a"', "video.m3u8"])] + audio


write("separate", "Video with its sound in a separate track: readable, of another format than declared, and missing.", [
    R(V + "video.m3u8", 200, HLS, lines=["#EXTM3U", "#EXT-X-TARGETDURATION:6", "#EXT-X-MEDIA-SEQUENCE:7", "#EXTINF:6,", "v7.ts"]),
    R(V + "v7.ts", 200, TS, hex=video_only().hex())]
    + separate("good", [R(V + "good-audio.m3u8", 200, HLS, lines=["#EXTM3U", "#EXT-X-TARGETDURATION:6", "#EXTINF:6,", "a7.aac"]),
                        R(V + "a7.aac", 200, AAC, hex=adts(8).hex())])
    + separate("wrong", [R(V + "wrong-audio.m3u8", 200, HLS, lines=["#EXTM3U", "#EXT-X-TARGETDURATION:6", "#EXTINF:6,", "w7.aac"]),
                         R(V + "w7.aac", 200, AAC, hex=((b"\xff\xfb\x90\0" + b"a" * 413) * 6).hex())])
    + separate("missing", [R(V + "missing-audio.m3u8", 404, {"Content-Type": "text/plain"}, body="not found")]))


# ---- Protection. Every key here was made up for these fixtures and opens nothing else. ----
def cbc(data, key, iv):
    """AES-128 CBC with padding, written out so that the generator needs no package. Checked against openssl."""
    def twice(v):
        return (v << 1 ^ (0x11B if v & 0x80 else 0)) & 0xFF
    log, exp, v = {}, [], 1
    for i in range(255):
        exp.append(v)
        log[v] = i
        v ^= twice(v)
    box = []
    for i in range(256):
        q = exp[(255 - log[i]) % 255] if i else 0
        box.append(q ^ (q << 1 | q >> 7) & 255 ^ (q << 2 | q >> 6) & 255 ^ (q << 3 | q >> 5) & 255 ^ (q << 4 | q >> 4) & 255 ^ 0x63)
    w, r = [list(key[i:i + 4]) for i in range(0, 16, 4)], 1
    for i in range(4, 44):
        t = w[-1]
        if i % 4 == 0:
            t = [box[b] for b in t[1:] + t[:1]]
            t[0] ^= r
            r = twice(r)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    rk = [sum(w[i:i + 4], []) for i in range(0, 44, 4)]
    data += bytes([16 - len(data) % 16]) * (16 - len(data) % 16)
    out, last = b"", iv
    for i in range(0, len(data), 16):
        s = [a ^ b ^ c for a, b, c in zip(data[i:i + 16], last, rk[0])]
        for n in range(1, 11):
            s = [box[s[(k + 4 * (k % 4)) % 16]] for k in range(16)]
            if n < 10:
                for c in range(0, 16, 4):
                    a = s[c:c + 4]
                    s[c:c + 4] = [twice(a[k] ^ a[(k + 1) % 4]) ^ a[(k + 1) % 4] ^ a[(k + 2) % 4] ^ a[(k + 3) % 4] for k in range(4)]
            s = [a ^ b for a, b in zip(s, rk[n])]
        last = bytes(s)
        out += last
    return out


def mp4(kind, body):
    return (len(body) + 8).to_bytes(4, "big") + kind.encode() + body


def locked_mp4(scheme, *systems):
    """An initialization section with an encrypted AAC track. Only the header exists, there is no audio."""
    config = b"\x05\x02\x12\x10"
    decoder = b"\x04\x11\x40\x15" + bytes(11) + config
    esds = mp4("esds", bytes(4) + b"\x03" + bytes([len(decoder) + 3]) + bytes(3) + decoder)
    size, constant = (8, b"") if scheme == "cenc" else (0, b"\x10" + bytes(16))
    tenc = mp4("tenc", bytes(6) + bytes([1, size]) + bytes(range(16)) + constant)
    sinf = mp4("sinf", mp4("frma", b"mp4a") + mp4("schm", bytes(4) + scheme.encode() + b"\0\1\0\0") + mp4("schi", tenc))
    entry = mp4("enca", bytes(6) + b"\0\1" + bytes(8) + b"\0\2\0\x10" + bytes(4) + (44100).to_bytes(2, "big") + bytes(2) + esds + sinf)
    stbl = mp4("stbl", mp4("stsd", bytes(4) + b"\0\0\0\1" + entry))
    pssh = b"".join(mp4("pssh", bytes(4) + uuid.UUID(s).bytes + b"\0\0\0\x0f" + b"FIXTUREPSSHDATA") for s in systems)
    return mp4("ftyp", b"iso6") + mp4("moov", pssh + mp4("trak", mp4("mdia", mp4("minf", stbl))))


K = "https://key.example/"
KEY, OTHER = b"fixture-key-0001", b"fixture-key-0002"
WIDEVINE, PLAYREADY = "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed", "9a04f079-9840-4286-ab92-e65be0885f95"
FAIRPLAY = 'KEYFORMAT="com.apple.streamingkeydelivery",KEYFORMATVERSIONS="1"'
sound = segment("Christmas Canon", "Trans-Siberian Orchestra", "M")
number = (7).to_bytes(16, "big")  # the IV of segment 7 when the playlist states none
BYTES = {"Content-Type": "application/octet-stream"}
locked = []


def secured(name, lines, data=None, kind=AAC, ext="aac"):
    """A playlist whose last segment is number 7."""
    locked.append(R(K + name + ".m3u8", 200, HLS, lines=["#EXTM3U", "#EXT-X-VERSION:5", "#EXT-X-TARGETDURATION:10"] + lines + ["#EXTINF:10,", f"{name}-7.{ext}"]))
    if data is not None:
        locked.append(R(K + f"{name}-7.{ext}", 200, kind, hex=data.hex()))


def picture_first(count, sound=b""):
    """Video packets first, as real streams have them. The program map lists AAC, which comes last or not at all."""
    d = video_only(0)
    pmt = table(2, b"\0\1\xc1\0\0\xe1\1\xf0\0\x1b\xe1\1\xf0\0\x0f\xe1\2\xf0\0")
    d = d[:188] + packet(0x100, True, pmt) + b"".join(packet(0x101, not i, b"v" * 184) for i in range(count))
    return d + (packet(0x102, True, b"\0\0\1\xc0\0\0\x80\0\0" + sound) if sound else b"")


seq = "#EXT-X-MEDIA-SEQUENCE:7"
secured("open", [seq, '#EXT-X-KEY:METHOD=AES-128,URI="keys/open.key?token=FIXTUREKEYTOKEN&user=1"'], cbc(sound, KEY, number))
locked.append(R(K + "keys/open.key?token=FIXTUREKEYTOKEN&user=1", 200, BYTES, hex=KEY.hex()))
secured("stated", [seq, '#EXT-X-KEY:METHOD=AES-128,URI="keys/plain.key",IV=0x000102030405060708090A0B0C0D0E0F,KEYFORMAT="identity",KEYFORMATVERSIONS="1"'], cbc(sound, KEY, bytes(range(16))))
locked.append(R(K + "keys/plain.key", 200, BYTES, hex=KEY.hex()))
secured("offset", [seq, '#EXT-X-KEY:METHOD=AES-128,URI="keys/plain.key",IV=0xFFEEDDCCBBAA99887766554433221100'], cbc(sound, KEY, number))  # the stated IV is wrong
secured("ranged", [seq, '#EXT-X-KEY:METHOD=AES-128,URI="keys/plain.key",IV=0xFFEEDDCCBBAA99887766554433221100', "#EXT-X-BYTERANGE:720@7000"], cbc(sound, KEY, number))  # the server ignores the range
TS = {"Content-Type": "video/mp2t"}
secured("late", [seq, '#EXT-X-KEY:METHOD=AES-128,URI="keys/plain.key"'], cbc(picture_first(90, adts(5, 32)), KEY, number), TS, "ts")  # the sound starts after 16 KB
secured("picture", [seq, '#EXT-X-KEY:METHOD=AES-128,URI="keys/plain.key"'], cbc(picture_first(4), KEY, number), TS, "ts")  # opens, but holds no sound
secured("halfopen", [seq, "#EXT-X-BYTERANGE:640@0", "#EXTINF:10,", "halfopen-7.aac", '#EXT-X-KEY:METHOD=AES-128,URI="keys/plain.key"', "#EXT-X-BYTERANGE:640@640"], sound + cbc(sound, KEY, number))  # only the newest part is encrypted, and the server ignores ranges
locked.append(R(K + "session.m3u8", 200, HLS, lines=["#EXTM3U", '#EXT-X-SESSION-KEY:METHOD=SAMPLE-AES,URI="skd://FIXTUREASSET",' + FAIRPLAY, '#EXT-X-STREAM-INF:BANDWIDTH=99000,CODECS="mp4a.40.2"', "open.m3u8"]))
secured("boxed", [seq, '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="keys/plain.key"', '#EXT-X-MAP:URI="multi-init.mp4"'], mp4("moof", bytes(8)), {"Content-Type": "video/mp4"}, "m4s")  # DRM is named only in the initialization section
secured("noinit", [seq, '#EXT-X-MAP:URI="gone-init.mp4"'], mp4("moof", bytes(8)), {"Content-Type": "video/mp4"}, "m4s")
secured("wrongkey", [seq, '#EXT-X-KEY:METHOD=AES-128,URI="keys/other.key"'], cbc(sound, KEY, number))
locked.append(R(K + "keys/other.key", 200, BYTES, hex=OTHER.hex()))
secured("login", [seq, '#EXT-X-KEY:METHOD=AES-128,URI="keys/login.key"'], cbc(sound, KEY, number))
locked.append(R(K + "keys/login.key", 401, {"WWW-Authenticate": 'Basic realm="FIXTUREREALM"'}, body="login"))
secured("refused", [seq, '#EXT-X-KEY:METHOD=AES-128,URI="keys/refused.key"'], cbc(sound, KEY, number))
locked.append(R(K + "keys/refused.key", 403, None, body="no"))
secured("page", [seq, '#EXT-X-KEY:METHOD=AES-128,URI="keys/page.key"'], cbc(sound, KEY, number))
locked.append(R(K + "keys/page.key", 200, {"Content-Type": "text/html"}, body="<html><body>Sign in</body></html>"))
secured("untrue", [seq, '#EXT-X-KEY:METHOD=AES-128,URI="keys/plain.key"'], sound)  # declared as encrypted, sent in the clear
secured("rotating", ["#EXT-X-MEDIA-SEQUENCE:4", '#EXT-X-KEY:METHOD=AES-128,URI="keys/other.key"', "#EXTINF:10,", "a4.aac", "#EXT-X-KEY:METHOD=NONE", "#EXTINF:10,", "a5.aac",
                     '#EXT-X-KEY:METHOD=AES-128,URI="keys/other.key"', "#EXTINF:10,", "a6.aac", '#EXT-X-KEY:METHOD=AES-128,URI="keys/plain.key"'], cbc(sound, KEY, number))
secured("sample", [seq, '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="keys/plain.key",IV=0x01'], sound)  # headers stay readable
secured("fairplay", [seq, '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://FIXTUREASSET",' + FAIRPLAY], sound)
secured("multi", [seq, '#EXT-X-KEY:METHOD=SAMPLE-AES-CTR,URI="data:text/plain;base64,RklYVFVSRVBTU0g=",KEYFORMAT="urn:uuid:' + WIDEVINE + '",KEYFORMATVERSIONS="1"',
                  '#EXT-X-KEY:METHOD=SAMPLE-AES-CTR,URI="data:text/plain;base64,RklYVFVSRVBSTw==",KEYFORMAT="com.microsoft.playready",KEYFORMATVERSIONS="1"',
                  '#EXT-X-MAP:URI="multi-init.mp4"'], mp4("moof", bytes(8)), {"Content-Type": "video/mp4"}, "m4s")
locked.append(R(K + "multi-init.mp4", 200, {"Content-Type": "video/mp4"}, hex=locked_mp4("cenc", WIDEVINE, PLAYREADY).hex()))
secured("unknown", [seq, '#EXT-X-KEY:METHOD=EXAMPLE-LOCK,URI="https://key.example/lock",KEYFORMAT="com.example.lock"'], b"\x9c\x17" * 400)
locked.append(R(K + "manifest.mpd", 200, {"Content-Type": "application/dash+xml"}, body='<?xml version="1.0"?>\n<MPD xmlns="urn:mpeg:dash:schema:mpd:2011"><Period><AdaptationSet mimeType="audio/mp4">'
                '<ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" value="cbcs"/><ContentProtection schemeIdUri="urn:uuid:' + WIDEVINE.upper() + '"><cenc:pssh>RklYVFVSRVBTU0g=</cenc:pssh></ContentProtection>'
                "</AdaptationSet></Period></MPD>"))
locked.append(R(K + "members?exp=1798040000&sig=FIXTURESIGNATURE", 401, {"WWW-Authenticate": 'Bearer error="FIXTURECHALLENGE"'}, body="login"))
write("protected", "Encrypted, DRM signaled, login protected and falsely declared streams. All keys and names are invented.", locked)
print("fixtures written")

# ---- Broken transfers, playlists that are over, and AAC profiles ----------------
C = "https://check.example/"


def bits(*fields):  # (value, width), most significant bit first
    n = "".join(format(v, f"0{w}b") for v, w in fields)
    n += "0" * (-len(n) % 8)
    return bytes(int(n[i:i + 8], 2) for i in range(0, len(n), 8))


def loas(count, *config):  # every frame carries its configuration; the audio is filler
    body = bits((0, 2), (1, 1), (0, 13), *config, (0, 3), (255, 8), (0, 2)).ljust(200, b"a")
    return (bits((0x2B7, 11), (len(body), 13)) + body) * count


USAC = [(31, 5), (10, 6), (3, 4), (2, 4), (3, 5), (3, 3), (2, 5), (0, 8)]  # xHE-AAC, 48 kHz, stereo


def songs(first, count, *tags, end=False):
    out = ["#EXTM3U", "#EXT-X-TARGETDURATION:1", f"#EXT-X-MEDIA-SEQUENCE:{first}", *tags]
    for i in range(first, first + count):
        out += [f'#EXTINF:1,title="Song {i}",artist="Band"', f"part-{i}.aac"]
    return out + (["#EXT-X-ENDLIST"] if end else [])


def listed(name, *versions):
    if len(versions) == 1:
        return R(C + name, 200, HLS, lines=versions[0])
    return {"url": C + name, "sequence": [{"status": 200, "headers": HLS, "lines": v} for v in versions]}


def profile(name, codecs):
    return [listed(name + ".m3u8", ["#EXTM3U", f'#EXT-X-STREAM-INF:BANDWIDTH=48000,CODECS="{codecs}"', name + "-media.m3u8"]),
            listed(name + "-media.m3u8", ["#EXTM3U", "#EXT-X-TARGETDURATION:1", "#EXTINF:1,", "usac.loas"])]


REFUSED = {"backend": "OpenSSL", "refused": True, "certificate": True, "code": "20", "first_problem_only": True, "certificates": None, "local_certificates": None, "not_checked": ["hostname"],
           "causes": [{"cause": "issuer_not_found", "text": "The issuer of a certificate in the chain was not found, so the chain does not reach a trusted authority.", "place": None}],
           "possible": [{"cause": "missing_intermediate", "text": "The server may leave out an intermediate certificate."}, {"cause": "unknown_authority", "text": "The issuing authority may not be known to this computer."}]}
write("accuracy", "Transfers that break off, playlists that are over or contradict themselves, AAC profiles, and a refused certificate.", [
    listed("live.m3u8", songs(50, 4), songs(51, 4)), listed("event.m3u8", songs(0, 4, "#EXT-X-PLAYLIST-TYPE:EVENT")),
    listed("recording.m3u8", songs(0, 4, "#EXT-X-START:TIME-OFFSET=2.5,PRECISE=YES", end=True)), listed("vod.m3u8", songs(0, 4, "#EXT-X-PLAYLIST-TYPE:VOD", end=True)),
    listed("window.m3u8", songs(2869011, 4, end=True)), listed("growing.m3u8", songs(0, 4, end=True), songs(0, 5, end=True)), listed("open-vod.m3u8", songs(0, 4, "#EXT-X-PLAYLIST-TYPE:VOD")),
    listed("cut-segment.m3u8", ["#EXTM3U", "#EXT-X-TARGETDURATION:1", "#EXTINF:1,", "cut.aac"]),
    {**R(C + "cut.aac", 200, {"Content-Type": "audio/aac"}, hex=adts(30).hex()), "cut": "short"}, {**R(C + "cut-early.aac", 200, {"Content-Type": "audio/aac"}, hex=adts(1).hex()), "cut": "reset"},
    {**R(C + "cut.m3u8", 200, HLS, lines=songs(0, 3)), "cut": "short"}, {**R(C + "cut-503", 503, {"Content-Type": "text/plain"}, body="busy"), "cut": "short"},
    *profile("profile-wrong", "mp4a.40.2"), *profile("profile-right", "mp4a.40.42"), R(C + "usac.loas", 200, {}, hex=loas(6, *USAC).hex()),
    {"url": C + "certificate", "error": "tls", "tls": REFUSED},
    {"url": C + "part-", "prefix": True, "status": 200, "headers": {"Content-Type": "audio/aac"}, "hex": adts(30).hex()},
])
