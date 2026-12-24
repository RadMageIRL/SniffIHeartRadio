#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <thread>

#include "sniff/diagnostics.h"
#include "test.h"
using namespace sniff;
namespace fs = std::filesystem;

static json run(const char* kind, const char* scenario, const char* input = "4366", Options o = {}, int cancel_after = -1, std::vector<json>* events = nullptr) {
    Error e;
    auto t = ReplayTransport::open(std::string(FIXTURES) + "/" + scenario, e);
    CHECK(t != nullptr);
    CancelToken c;
    long long now = t->now();
    int sleeps = 0;
    Env env{*t, [&] { return now; }, c, [&](int ms) { now += ms / 1000; if (++sleeps == cancel_after) c.cancel(); }, {},
            [&](const json& ev) { if (events) events->push_back(ev); }, {}};
    return runnerFor(kind)(env, input, o);
}
static fs::path scratch(const char* name) {
    const fs::path p = unitDir() / randomHex(8) / name;
    fs::create_directories(p.parent_path());
    return p;
}
static std::string slurp(const fs::path& p) { std::ifstream in(p, std::ios::binary); return {std::istreambuf_iterator<char>(in), {}}; }

TEST("session tokens and identifiers are hidden") {
    EQ(redact("u?rj-ttl=5&rj-tok=AAABm&x=1"), "u?rj-ttl=5&rj-tok=REDACTED&x=1");
    CHECK(redact("a?listenerId=abc&profileId=42").find("abc") == std::string::npos);
    CHECK(redact("a?listenerId=abc&profileId=42").find("42") == std::string::npos);
    EQ(redact("https://h/zc4366/hls.m3u8"), "https://h/zc4366/hls.m3u8");
}
TEST("secrets are hidden in every form upstream uses") {
    for (const char* s : {"a rj-tok=\"SECRET\" b", "url=\"rj-tok=\\\"SECRET\\\"\"", R"({"listenerId":"SECRET","x":1})", R"({"listenerId" : "SECRET"})", R"({"profileId":5317,"x":1})",
                          R"("{\"sessionId\":\"SECRET\"}")", "u=http%3A%2F%2Fh%2F%3Frj-tok%3DSECRET%26x%3D1", "StreamUrl='http://h/?rj-tok=SECRET';"}) {
        const std::string r = redact(s);
        CHECK(r.find("SECRET") == std::string::npos && r.find("5317") == std::string::npos && r.find("REDACTED") != std::string::npos);
    }
    EQ(redact(R"({"profileId":5317,"x":1})"), R"({"profileId":"REDACTED","x":1})");
    EQ(redact("u%3Frj-tok%3DS%26x%3D1"), "u%3Frj-tok%3DREDACTED%26x%3D1");
    for (const char* same : {"The key: a minor", "Session one", "token", "key=", "a%", "%3", "title=\"Secret Love\"", R"({"name":"Key West"})"}) EQ(redact(same), same);
    CHECK(secretName("X-Session-Token") && secretName("Set-Cookie") && !secretName("content-type") && !secretName("icy-name"));
}
TEST("text helpers keep output safe") {
    EQ(printable("a\xE2\x80\xAE" "b\xE2\x81\xA6" "c\xE2\x80\x99"), "abc\xE2\x80\x99");
    EQ(dumpJson("a\xC2\x9B\x7F\xC2\xA9"), "\"a\\u009b\\u007f\xC2\xA9\"");
    EQ(printable("a\x1b[31mb\r\nc\x7f"), "a [31mb  c ");
    EQ(printable("a\xC2\x9B" "31mb"), "a 31mb");  // C1 control sequence introducer
    EQ(clip("ab\xC3\xA9", 3), "ab");
    EQ(toUtf8("\xE9"), "\xC3\xA9");
    EQ(toUtf8("\x93Hi\x94 \x96 Don\x92t"), "\xE2\x80\x9CHi\xE2\x80\x9D \xE2\x80\x93 Don\xE2\x80\x99t");  // Windows-1252
    EQ(toUtf8("Bj\xC3\xB6rk J\xC3"), "Bj\xC3\xB6rk J"); EQ(toUtf8("Bj\xC3\xB6rk \xE2\x80"), "Bj\xC3\xB6rk ");  // cut inside a character
    EQ(toUtf8("Bj\xC3\xB6rk J\xFFga"), "Bj\xC3\xB6rk J\xEF\xBF\xBDga");  // one bad byte costs one character
    CHECK(!isUtf8("\xC0\x80")); CHECK(!isUtf8("\xED\xA0\x80")); CHECK(isUtf8("\xF0\x9F\x98\x80"));
}
TEST("JSON parsing reports errors and limits depth") {
    json j; std::string why;
    CHECK(!parseJson("{", j, why) && !why.empty());
    CHECK(!parseJson(std::string(100, '[') + std::string(100, ']'), j, why));
    CHECK(parseJson(std::string(60, '[') + std::string(60, ']'), j, why));
    CHECK(!parseJson(std::string(1000000, '['), j, why));
    EQ(isoUtc(1798037400), "2026-12-23T14:50:00Z");
}
TEST("a playing song is confirmed by every source") {
    const json d = run("metadata", "song");
    EQ(d["status"], "ok"); EQ(d["now_playing"]["display"], "Trans-Siberian Orchestra - Christmas Canon");
    EQ(d["now_playing"]["confidence"], "confirmed"); EQ(d["now_playing"]["agreement"], "all"); EQ(d["now_playing"]["source"], "id3");
    EQ(d["station"]["name"], "92.5 The Breeze"); EQ(d["station"]["id_confirmed"], true); EQ(d["sources"].size(), 4u);
}
TEST("during a break the last song is not reported as playing") {
    const json d = run("metadata", "break");
    EQ(d["now_playing"]["state"], "ad");
    for (const auto& s : d["sources"])
        if (s["id"] == "track_history") EQ(s["confidence"], "stale");
}
// Serves one fixture but with chosen playlist tags and history end time.
namespace {
struct Edited : Transport {
    std::unique_ptr<ReplayTransport> inner;
    std::string spot = "M"; long long end = 0; bool other = false;  // other: the API lists a different song
    HttpResponse fetchOnce(const HttpRequest& q, const NetPolicy& p, const CancelToken& c) override {
        HttpResponse r = inner->fetchOnce(q, p, c);
        if (q.url.find("playlist.m3u8") != std::string::npos)
            for (size_t i = 0; (i = r.body.find("song_spot=\\\"M", i)) != std::string::npos; i += 13) r.body.replace(i + 12, 1, spot);
        if (q.url.find("currentTrackMeta") != std::string::npos) { r.status = 204; r.body.clear(); }
        if (q.url.find("trackHistory") != std::string::npos) {
            json j = json::parse(r.body);
            j["data"][0]["endTime"] = end;
            if (other) for (auto& x : j["data"]) x["title"] = "Another Song";
            r.body = j.dump();
        }
        return r;
    }
};
json edited(const char* spot, long long ended_ago, bool id3 = false, bool other = false) {
    Error e; Edited t; CancelToken c; Options o; o.inspect_id3 = id3;
    t.inner = ReplayTransport::open(std::string(FIXTURES) + "/song", e);
    t.spot = spot; t.other = other; t.end = t.inner->now() - ended_ago;
    const long long now = t.inner->now();
    Env env{t, [now] { return now; }, c, [](int) {}, {}, {}, {}};
    return runMetadata(env, "4366", o)["now_playing"];
}
}  // namespace
TEST("a promo in the audio yields only to a song that is still running") {
    EQ(edited("M", 65)["source"], "manifest"); EQ(edited("M", 65)["state"], "song");
    EQ(edited("T", 65)["state"], "promo");           // seen live: the API song ended 65 s ago
    EQ(edited("T", -30)["source"], "track_history"); EQ(edited("T", -30)["state"], "song");
}
TEST("stream tags that contradict each other are a best guess") {
    const json n = edited("T", 65, true);  // seen live: the playlist lists a spot while the segment tag names the song
    EQ(n["state"], "song"); EQ(n["source"], "id3"); EQ(n["agreement"], "mixed"); EQ(n["confidence"], "heuristic");
    const json same = edited("M", 65, true);
    EQ(same["source"], "id3"); EQ(same["confidence"], "confirmed");
}
TEST("a segment tag whose song is long over does not win") {
    const json n = edited("T", 400, true);  // seen live on 1469: the ID3 tag kept a song for minutes of ads
    EQ(n["source"], "manifest"); EQ(n["state"], "promo"); CHECK(n["confidence"] != "heuristic");
    EQ(edited("T", 150, true)["source"], "id3");               // still within the time the API may lag
    EQ(edited("T", 400, true, true)["source"], "id3");         // the API does not know the song, so nothing is proven
    EQ(edited("M", 400, true)["source"], "id3");               // the playlist still names the same song
}
TEST("failures carry an error state") {
    const json down = run("metadata", "down");
    EQ(down["status"], "failed"); EQ(down["error"]["code"], "connect"); EQ(down["now_playing"]["confidence"], "unavailable");
    const json missing = run("station", "missing");
    EQ(missing["status"], "no_data"); EQ(missing["error"]["code"], "not_found"); EQ(missing["station"]["id_confirmed"], false);
    const json bad = run("metadata", "malformed");
    EQ(bad["status"], "no_data"); CHECK(bad["warnings"].size() >= 4);
}
namespace {
struct Fixed : Transport {  // the same body for every address
    std::string body, type;
    std::vector<std::pair<std::string, std::string>> extra;
    HttpResponse fetchOnce(const HttpRequest&, const NetPolicy&, const CancelToken&) override {
        HttpResponse r;
        r.status = 200; r.body = body; r.headers = extra;
        r.headers.emplace_back("content-type", type);
        return r;
    }
};
json fixed(const char* kind, const char* input, std::string body, const char* type, std::vector<std::pair<std::string, std::string>> extra = {}) {
    Fixed t; t.body = std::move(body); t.type = type; t.extra = std::move(extra);
    CancelToken c; Options o; o.max_ticks = 1; o.samples = 1;
    return runnerFor(kind)({t, [] { return 1000LL; }, c, [](int) {}, {}, {}, {}}, input, o);
}
}  // namespace
TEST("a reply without the requested id confirms nothing") {
    for (const char* b : {R"({"hits":[{"id":"abc","name":"Wrong FM"}]})", R"({"hits":[{"name":"Wrong FM"}]})", R"({"hits":[{"id":7,"name":"Wrong FM"}]})"}) {
        const json d = fixed("station", "4366", b, "application/json");
        EQ(d["station"]["id_confirmed"], false); CHECK(d["station"]["confidence"] != "confirmed"); CHECK(d["status"] != "ok");
    }
    EQ(fixed("station", "4366", R"({"hits":[{"id":4366,"name":"Right FM"}]})", "application/json")["station"]["id_confirmed"], true);
}
TEST("no part of a document carries a secret") {
    const std::string list = "#EXTM3U\n#EXT-X-TARGETDURATION:9\n#EXTINF:9,title=\"t?rj-tok=SECRET\",artist=\"a\",url=\"song_spot=\\\"M\\\" rj-tok=\\\"SECRET\\\" art=\\\"http://h/?rj-tok=SECRET\\\"\"\nx.aac?rj-tok=SECRET\n";
    for (const char* k : {"stream", "monitor", "report", "latency"}) {
        const std::string s = dumpJson(fixed(k, "http://h.example/a", list, "application/vnd.apple.mpegurl", {{"x-session-token", "SECRET"}, {"link", "rj-tok=SECRET"}}));
        CHECK(s.find("SECRET") == std::string::npos); CHECK(s.find("REDACTED") != std::string::npos);
    }
    std::string meta = "StreamTitle='rj-tok=SECRET';StreamUrl='http://h/?rj-tok=SECRET';";
    meta.resize(80, '\0');
    const std::string icy = std::string(16, 'a') + char(5) + meta;
    CHECK(dumpJson(fixed("stream", "http://h.example/a", icy, "audio/mpeg", {{"icy-metaint", "16"}, {"icy-url", "http://h/?token=SECRET"}})).find("SECRET") == std::string::npos);
}
TEST("oversized fields do not make oversized documents") {
    const std::string big(3900000, 'x');
    CHECK(dumpJson(fixed("stream", "http://h.example/a", "#EXTM3U\n#EXT-X-TARGETDURATION:9\n#EXTINF:9,title=\"" + big + "\",artist=\"a\"\nx.aac\n", "application/vnd.apple.mpegurl")).size() < 400000);
    CHECK(dumpJson(fixed("station", "4366", R"({"hits":[{"id":4366,"name":")" + big + "\"}]}", "application/json")).size() < 400000);
    const json d = fixed("stream", "http://h.example/a", "#EXTM3U\n#EXT-X-TARGETDURATION:9\n#EXTINF:9,\n" + big + "\n#EXTINF:9,\nok.aac\n", "application/vnd.apple.mpegurl");
    EQ(d["stream"]["media"]["segments"].size(), 1u); EQ(d["stream"]["media"]["segment_count"], 2);
}
TEST("unusable input is refused without a request") {
    for (const char* k : {"station", "metadata", "stream", "latency", "handshake", "monitor", "report"}) {
        const json d = run(k, "song", "not a station");
        EQ(d["status"], "failed"); EQ(d["error"]["code"], "invalid_input"); EQ(d["exchanges"].size(), 0u);
    }
    CHECK(runnerFor("shell") == nullptr);
}
TEST("documents never contain session tokens") {
    Options o; o.player_params = true;
    for (const char* k : {"metadata", "stream", "latency", "handshake", "report"}) {
        const std::string s = dumpJson(run(k, "song", "4366", o));
        CHECK(s.find("FIXTURETOKEN") == std::string::npos); CHECK(s.find("FIXTUREDIGITAL") == std::string::npos);
        CHECK(s.find("REDACTED") != std::string::npos);
    }
}
TEST("ICY streams give a best guess") {
    const json d = run("stream", "icy", "http://radio.example.com/listen.pls");
    EQ(d["stream"]["kind"], "icy"); EQ(d["now_playing"]["confidence"], "heuristic"); EQ(d["now_playing"]["title"], "Don't Stop");
    EQ(d["stream"]["icy"]["metaint"], 1024);
}
TEST("latency counts samples and offsets") {
    Options o; o.samples = 3;
    o.compare_url = "https://n28a-e2.revma.ihrhls.com/zc4366/40_digital/playlist.m3u8?streamid=4366";
    const json d = run("latency", "song", "4366", o);
    EQ(d["samples"].size(), 3u); CHECK(d["mean_offset_s"].is_number()); EQ(d["status"], "ok");
}
TEST("handshake follows each request to the stream") {
    Options o; o.player_params = true;
    const json d = run("handshake", "song", "4366", o);
    EQ(d["chains"].size(), 3u);
    EQ(run("handshake", "song")["chains"].size(), 1u);
    for (const auto& c : d["chains"]) { EQ(c["reached"], true); EQ(c["hops"].size(), 2u); EQ(c["token_issued"], true); }
    EQ(run("handshake", "down")["status"], "failed");
}
TEST("a monitor reports a change once and honors its limits") {
    Options o; o.max_ticks = 4; std::vector<json> ev;
    const json d = run("monitor", "song", "4366", o, -1, &ev);
    EQ(d["ticks"], 4); EQ(ev.size(), 1u); EQ(d["events"].size(), 1u);
    o.max_ticks = 0; o.max_seconds = 20; o.interval_ms = 5000;
    const json timed = run("monitor", "song", "4366", o);
    EQ(timed["ticks"], 4);  // at 0, 5, 10 and 15 seconds
    o.max_seconds = 7;
    EQ(run("monitor", "song", "4366", o)["ticks"], 2);
    o.max_seconds = 0;
    const json stopped = run("monitor", "song", "4366", o, 2);
    EQ(stopped["status"], "cancelled"); EQ(stopped["events"].size(), 1u);
}

TEST("renderers agree on the facts and escape their format") {
    json d = run("metadata", "song");
    d["now_playing"]["display"] = d["now_playing"]["title"] = "=cmd|'/c calc'!A1 \x1b[2J<b>x</b>";
    d["sources"][0]["title"] = "=cmd,\"x\"";
    d["sources"][0]["artist"] = "";
    const std::string text = renderText(d, 0), md = renderMarkdown(d), csv = renderCsv(d);
    CHECK(text.find('\x1b') == std::string::npos); CHECK(md.find("<b>") == std::string::npos); CHECK(md.find("\\<b\\>") != std::string::npos);
    CHECK(csv.find("\"'=cmd,\"\"x\"\"\"") != std::string::npos);
    for (const auto* s : {&text, &md}) CHECK(s->find("92.5 The Breeze") != std::string::npos);
    CHECK(renderText(d, 1).find("Requests") != std::string::npos); CHECK(text.find("Requests") == std::string::npos);
}
TEST("negative numbers stay numbers in CSV") {
    const std::string c = renderCsv(run("stream", "song"));
    CHECK(c.find(",-1,") != std::string::npos); CHECK(c.find("'-1") == std::string::npos);
}
TEST("every kind renders in every format for every scenario") {
    for (const char* k : {"station", "metadata", "stream", "latency", "handshake", "monitor", "report"})
        for (const char* s : {"song", "break", "down", "missing", "malformed"}) {
            Options o; o.samples = 2; o.max_ticks = 2;
            const json d = run(k, s, "4366", o);
            for (const char* f : {"schema", "kind", "tool", "target", "started_at", "duration_ms", "status", "error", "warnings", "exchanges"}) CHECK(d.contains(f));
            CHECK(!renderText(d, 2).empty() && !renderMarkdown(d).empty() && !renderCsv(d).empty());
        }
}

TEST("the cache keeps user names, other stations and unknown fields") {
    const auto p = scratch("cache.json");
    std::ofstream(p) << R"({"zc1":{"station_name":"Mine","name_source":"user","x":1},"zc2":{"station_id":2}})";
    StationCache c(p.string());
    CHECK(!c.put(1, "Theirs", "2026-01-01T00:00:00"));
    json j; std::string why;
    CHECK(parseJson(slurp(p), j, why));
    EQ(j["zc1"]["station_name"], "Mine"); EQ(j["zc1"]["x"], 1); EQ(j["zc1"]["meta_url"], historyUrl(1)); EQ(j["zc2"]["station_id"], 2);
    CHECK(!c.put(3, "New", "t"));
    CHECK(parseJson(slurp(p), j, why));
    EQ(j["zc3"]["station_name"], "New"); EQ(j["zc3"]["name_source"], "iheart"); EQ(j.size(), 3u);
}
#ifdef _WIN32
TEST("a save waits for a program that has the cache open") {
    const auto p = scratch("cache.json");
    std::ofstream(p) << R"({"zc2":{"station_id":2}})";
    auto reader = std::make_unique<std::ifstream>(p);  // opened without delete sharing, as most programs do
    std::thread t([&] { std::this_thread::sleep_for(std::chrono::milliseconds(150)); reader.reset(); });
    CHECK(!StationCache(p.string()).put(3, "New", "t"));
    t.join();
    CHECK(slurp(p).find("zc3") != std::string::npos);
    std::ifstream stays(p);
    CHECK(!!StationCache(p.string()).put(4, "Late", "t")); CHECK(slurp(p).find("zc4") == std::string::npos);
}
#endif
TEST("damaged caches are reported and copied before a write") {
    const auto p = scratch("cache.json");
    std::ofstream(p) << "{oops";
    StationCache c(p.string());
    CHECK(c.load().code == ErrorCode::ParseError);
    CHECK(!c.put(1, "A", "t"));
    EQ(slurp(c.preserved()), "{oops");
    CHECK(!c.load());
    CHECK(StationCache((p.parent_path() / "none.json").string()).load().code == ErrorCode::NotFound);
    int files = 0;
    for (const auto& f : fs::directory_iterator(p.parent_path())) files += f.path().extension() != ".lock";
    EQ(files, 2);  // no temporary file is left behind; the lock file stays on Linux by design
}
TEST("a folder in place of the cache is reported as such") {
    const auto p = scratch("folder");
    fs::create_directories(p);
    CHECK(StationCache(p.string()).load().code == ErrorCode::Io);
}
TEST("the file lock excludes a second holder and is released") {
    const auto p = scratch("x").string();
    {
        FileLock a(p);
        CHECK(a.held());
        const auto t0 = std::chrono::steady_clock::now();
        FileLock b(p);
        CHECK(!b.held()); CHECK(std::chrono::steady_clock::now() - t0 > std::chrono::seconds(4));
    }
    CHECK(FileLock(p).held());
}
TEST("a write without permission to replace keeps the file") {
    const auto p = scratch("out");
    CHECK(!writeFileAtomic(p.string(), "one", false)); CHECK(!!writeFileAtomic(p.string(), "two", false)); EQ(slurp(p), "one");
    CHECK(!writeFileAtomic(p.string(), "two")); EQ(slurp(p), "two");
}
TEST("cache entries RE-MOCT cannot use are flagged") {
    const auto p = scratch("cache.json");
    std::ofstream(p) << R"({"zc1":{"station_id":1,"meta_url":"https://api.iheart.com/api/v3/live-meta/stream/1/currentTrackMeta"},
        "zc2":{"station_id":2,"meta_url":"https://api.iheart.com/api/v3/live-meta/stream/2/trackHistory","station_name":"N"},"zc3":7})";
    StationCache c(p.string());
    CHECK(!c.load());
    for (const auto& e : c.entries()) EQ(e.token + (e.problem.empty() ? " ok" : " flagged"), e.token + (e.token == "zc2" ? " ok" : " flagged"));
    EQ(c.entries().size(), 3u);
}
