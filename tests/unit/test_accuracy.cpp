// What a transfer that broke off, a playlist that is over, an AAC profile and a refused certificate may and may not claim.
#include <cmath>

#include "samples.h"
#include "sniff/tls.h"

namespace {
struct Writer {  // most significant bit first
    std::string out;
    int used = 0;
    Writer& put(unsigned v, int n) {
        while (n-- > 0) { if (used % 8 == 0) out += '\0'; out.back() = static_cast<char>(out.back() | (v >> n & 1) << (7 - used++ % 8)); }
        return *this;
    }
    Writer& add(const Writer& w) { for (int i = 0; i < w.used; ++i) put(static_cast<unsigned char>(w.out[static_cast<size_t>(i / 8)]) >> (7 - i % 8) & 1, 1); return *this; }
};
Writer type(Writer w, unsigned t) { return t < 31 ? w.put(t, 5) : w.put(31, 5).put(t - 32, 6); }
Writer lc(unsigned rate, unsigned channels) { return type({}, 2).put(rate, 4).put(channels, 4).put(0, 3); }
Writer he(unsigned outer, unsigned core, unsigned full, unsigned channels) { return type(type({}, outer).put(core, 4).put(channels, 4).put(full, 4), 2).put(0, 3); }
Writer usac(unsigned rate, unsigned channels) { return type({}, 42).put(rate, 4).put(channels, 4).put(rate, 5).put(3, 3).put(channels, 5).put(0, 8); }
Writer withExtension(Writer w, unsigned full, bool stereo) { w.put(0x2B7, 11).put(5, 5).put(1, 1).put(full, 4); if (stereo) w.put(0x548, 11).put(1, 1); return w; }
// LOAS frames, of which only the first carries the configuration when `once` is set.
std::string loas(int n, const Writer& config, bool once = false, size_t len = 200) {
    std::string out;
    for (int i = 0; i < n; ++i) {
        Writer w;
        if (once && i) w.put(1, 1); else w.put(0, 1).put(0, 1).put(1, 1).put(0, 6).put(0, 4).put(0, 3).add(config).put(0, 3).put(0xFF, 8).put(0, 2);
        w.out.resize(len, 'a');
        out += be(0x56E000u | static_cast<unsigned>(len), 3) + w.out;
    }
    return out;
}
std::string mp4(const std::string& kind, const std::string& inner, int channels, int rate) {
    const std::string entry = box(kind.c_str(), std::string(6, '\0') + be(1, 2) + std::string(8, '\0') + be(static_cast<unsigned>(channels), 2) + be(16, 2) + be(0, 4) + be(static_cast<unsigned>(rate), 2) + be(0, 2) + inner);
    return box("ftyp", "iso5") + box("moov", box("trak", box("mdia", box("minf", box("stbl", box("stsd", be(0, 4) + be(1, 4) + entry))))));
}
std::string esds(const Writer& config) {
    const std::string c = std::string("\x05") + static_cast<char>(config.out.size()) + config.out;
    const std::string decoder = std::string("\x04") + static_cast<char>(13 + c.size()) + "\x40\x15" + std::string(11, '\0') + c;
    return box("esds", std::string(4, '\0') + "\x03" + static_cast<char>(decoder.size() + 3) + std::string(3, '\0') + decoder);
}
std::string dolbyPlus(int n, unsigned rate, unsigned blocks, unsigned mode, unsigned bass, unsigned stream = 0, unsigned sub = 0) {
    std::string out;
    for (int i = 0; i < n; ++i) {
        std::string f = Writer{}.put(0x0B77, 16).put(stream, 2).put(sub, 3).put(255, 11).put(rate, 2).put(blocks, 2).put(mode, 3).put(bass, 1).put(16, 5).out;
        f.resize(512, 'a');
        out += f;
    }
    return out;
}
std::string dolby(int n, unsigned mode, int levels, unsigned bass, unsigned mix = 0) {  // 48 kHz, 192 kbps: 768 bytes
    std::string out;
    for (int i = 0; i < n; ++i) {
        std::string f = Writer{}.put(0x0B77, 16).put(0, 16).put(0, 2).put(20, 6).put(8, 5).put(0, 3).put(mode, 3).put(mix, levels).put(bass, 1).out;
        f.resize(768, 'a');
        out += f;
    }
    return out;
}
std::string le(unsigned v, int n) { std::string s; for (int i = 0; i < n; ++i) s += static_cast<char>(v >> 8 * i & 255); return s; }
std::string ogg(const std::string& packet) { return std::string("OggS\0\2", 6) + std::string(20, '\0') + "\x01" + static_cast<char>(packet.size()) + packet; }
std::string speex(unsigned rate, unsigned channels) { return "Speex   1.2" + std::string(17, '\0') + le(1, 4) + le(80, 4) + le(rate, 4) + le(1, 4) + le(4, 4) + le(channels, 4) + std::string(28, '\0'); }

HttpResponse cut(std::string body, const char* kind, const char* how = "short", long status = 200) {
    HttpResponse r = answer("", kind);
    r.status = status; r.received = body.size(); r.partial = std::move(body); r.broke = how; r.phase = "body"; r.answered = true;
    r.error = {std::string(how) == "timeout" ? ErrorCode::Timeout : ErrorCode::Network, "The transfer broke off."};
    return r;
}
Playlist media(long long first, int count, const char* tags = "", bool ended = false, const char* name = "s") {
    std::string s = "#EXTM3U\n#EXT-X-TARGETDURATION:10\n#EXT-X-MEDIA-SEQUENCE:" + std::to_string(first) + "\n" + tags;
    for (int i = 0; i < count; ++i) s += "#EXTINF:10,\n" + std::string(name) + std::to_string(first + i) + ".ts\n";
    return parsePlaylist(s + (ended ? "#EXT-X-ENDLIST\n" : ""));
}
Lifecycle life(std::vector<std::pair<Playlist, double>> reads) {
    PlaylistWatch w;
    for (const auto& [p, at] : reads) w.add(p, at);
    return lifecycleOf(reads.back().first, w);
}
std::string state(std::vector<std::pair<Playlist, double>> reads) { return life(std::move(reads)).state; }

struct Turns : Transport {  // every address ending gives its answers in turn, and the last one stays
    std::vector<std::pair<std::string, std::vector<std::string>>> by;
    std::vector<size_t> at;
    HttpResponse fetchOnce(const HttpRequest& q, const NetPolicy&, const CancelToken&) override {
        at.resize(by.size());
        for (size_t i = 0; i < by.size(); ++i)
            if (q.url.ends_with(by[i].first)) { const auto& v = by[i].second; return answer(v[std::min(at[i]++, v.size() - 1)], by[i].first.ends_with("m3u8") ? kList : ""); }
        HttpResponse none; none.status = 404; return none;
    }
};
json turns(std::vector<std::string> lists, const char* kind, Options o = {}, int* slept = nullptr) {
    Turns t; t.by = {{"/a.m3u8", std::move(lists)}, {".aac", {adts(9)}}}; CancelToken c; long long now = 1000;
    return runnerFor(kind)({t, [&] { return now; }, c, [&](int ms) { now += ms / 1000; if (slept) *slept += ms; }, {}, {}, {}}, "http://h.example/a.m3u8", o);
}
std::string songs(long long first, int count, const char* tags, bool ended) {
    std::string s = "#EXTM3U\n#EXT-X-TARGETDURATION:10\n#EXT-X-MEDIA-SEQUENCE:" + std::to_string(first) + "\n" + tags;
    for (int i = 0; i < count; ++i) s += "#EXTINF:10,title=\"Song " + std::to_string(first + i) + "\",artist=\"Band\"\ns" + std::to_string(first + i) + ".aac\n";
    return s + (ended ? "#EXT-X-ENDLIST\n" : "");
}
std::string why;
Verdict profile(const char* codecs, const std::string& data) { return judgeProfile(claimFromCodecs(codecs), detectAudio(data), why); }
const Verdict yes = Verdict::Match, no = Verdict::Mismatch, open_ = Verdict::Unverified;
std::ostream& operator<<(std::ostream& o, Verdict v) { return o << static_cast<int>(v); }
}  // namespace

// ---- Transfers -------------------------------------------------------------

TEST("every way a request can end has its own name") {
    HttpResponse r; r.status = 200;
    EQ(std::string(outcomeName(r)), "complete");
    r.truncated = true; EQ(std::string(outcomeName(r)), "sampled");
    r = {}; r.status = 503; EQ(std::string(outcomeName(r)), "http_error");
    EQ(std::string(outcomeName(cut("abc", ""))), "interrupted"); EQ(std::string(outcomeName(cut("abc", "", "timeout"))), "interrupted");
    r = {}; r.error = {ErrorCode::Connect, "x"}; r.phase = "connect"; EQ(std::string(outcomeName(r)), "no_response");
    r = {}; r.status = 200; r.error = {ErrorCode::Network, "x"}; r.phase = "headers"; EQ(std::string(outcomeName(r)), "incomplete_headers");
    r = {}; r.error = {ErrorCode::BrowserBlocked, "x"}; EQ(std::string(outcomeName(r)), "browser_blocked");
}
TEST("an interrupted stream stays failed, and what arrived is still examined") {
    const json d = open({{"/a", cut(adts(9), "audio/aac")}}, "http://h.example/a");
    EQ(d["status"], "failed"); EQ(d["error"]["code"], "network");
    const json s = d["stream"], a = s["audio"];
    EQ(s["partial"]["bytes"], 9 * 371); EQ(s["partial"]["looks_like"], "audio"); EQ(a["format"], "AAC in ADTS"); EQ(a["from_partial"], true); EQ(a["result"], "match");
    CHECK(a["note"].get<std::string>().rfind("The transfer broke off after 3339 bytes. The format was read from what had arrived.", 0) == 0);
    const json x = d["exchanges"][0];
    EQ(x["bytes"], 3339); EQ(x["outcome"], "interrupted"); EQ(x["interruption"], "short"); EQ(x["failed_during"], "body"); EQ(x["body_partial"], true); EQ(x["status"], 200);
    for (const std::string& t : {renderText(d, 1), renderMarkdown(d)}) { CHECK(t.find("3339 bytes arrived before the transfer broke off") != std::string::npos); CHECK(t.find("interrupted") != std::string::npos); }
}
TEST("too little of an interrupted stream names no format") {
    json a = open({{"/a", cut(adts(1), "audio/aac", "reset")}}, "http://h.example/a")["stream"]["audio"];
    EQ(a["reason"], "interrupted"); EQ(a["result"], "unverified"); EQ(a["format"], ""); EQ(a["from_partial"], false); EQ(a["declared"][0]["verdict"], "unverified");
    a = open({{"/a", cut("", "audio/aac")}}, "http://h.example/a")["stream"]["audio"];
    EQ(a["reason"], "interrupted"); CHECK(a["note"].get<std::string>().find("before any data arrived") != std::string::npos);
}
TEST("a playlist that broke off is not used, and its tokens stay hidden") {
    const json d = open({{"/a.m3u8", cut(playlist("", "s1.aac") + "#EXTINF:9,\nhttp://h.example/s2.aac?rj-tok=SECRETSEC", kList)}, {"/s1.aac", answer(adts(9), "audio/aac")}}, "http://h.example/a.m3u8");
    EQ(d["status"], "failed"); EQ(d["stream"]["partial"]["looks_like"], "playlist"); EQ(d["stream"]["partial"]["segments"], 2); EQ(d["exchanges"].size(), 1u);
    EQ(d["stream"]["audio"]["reason"], "interrupted"); CHECK(d.dump().find("SECRETSEC") == std::string::npos); CHECK(d["exchanges"][0]["body"].get<std::string>().find("s1.aac") != std::string::npos);
    const json h = open({{"/a.m3u8", cut("#EXTM3U\nhttp://h.example/s?tok", kList)}}, "http://h.example/a.m3u8");
    CHECK(h["exchanges"][0]["body"].get<std::string>().find("tok") == std::string::npos);  // the last line has no end, so it is not shown
}
TEST("an interrupted error page is an HTTP error") {
    const json d = open({{"/a", cut("<html>gone", "text/html", "short", 503)}}, "http://h.example/a");
    EQ(d["error"]["code"], "http_status"); EQ(d["error"]["message"], "HTTP 503. The rest of the answer did not arrive."); CHECK(!d["stream"].contains("partial"));
}
TEST("an interrupted segment makes the result partial") {
    json d = open({{"/a.m3u8", answer(playlist("", "s1.aac"), kList)}, {"/s1.aac", cut(adts(9), "audio/aac", "reset")}}, "http://h.example/a.m3u8");
    EQ(d["status"], "partial"); EQ(d["stream"]["segment"]["partial_bytes"], 3339); EQ(d["stream"]["audio"]["format"], "AAC in ADTS"); EQ(d["stream"]["audio"]["from_partial"], true);
    CHECK(d["warnings"].dump().find("The newest segment broke off after 3339 bytes.") != std::string::npos); CHECK(renderCsv(d).find("interrupted") != std::string::npos);
    d = open({{"/a.m3u8", answer(playlist("#EXT-X-KEY:METHOD=AES-128,URI=\"k\"\n", "s1.aac"), kList)}, {"/s1.aac", cut(adts(9), "")}}, "http://h.example/a.m3u8");
    EQ(d["stream"]["audio"]["format"], "");  // encrypted data is never read as audio
    d = open({{"/a.m3u8", answer(playlist("#EXT-X-BYTERANGE:900@7000\n", "s1.aac"), kList)}, {"/s1.aac", cut(adts(9), "")}}, "http://h.example/a.m3u8");
    EQ(d["stream"]["audio"]["format"], "");  // the server ignored the range, so these bytes are other data
}
TEST("a slow connection over several addresses is explained once") {
    HttpResponse r = answer(adts(9), "audio/aac");
    r.tried = {"192.0.2.1", "192.0.2.2"}; r.remote_ip = "192.0.2.2"; r.timings.connect = 4000;
    json d = open({{"/a", r}}, "http://h.example/a");
    EQ(d["warnings"][0], "Connecting took 4.0 s. 2 addresses were tried, and 192.0.2.2 accepted. An address before it did not answer in time."); EQ(d["exchanges"][0]["addresses_tried"].size(), 2u);
    r.timings.connect = 999; EQ(open({{"/a", r}}, "http://h.example/a")["warnings"].size(), 0u);
    r.timings.connect = 4000; r.tried.pop_back(); EQ(open({{"/a", r}}, "http://h.example/a")["warnings"].size(), 0u);
}

// ---- Playlists -------------------------------------------------------------

TEST("playlist type and start are read") {
    Playlist p = media(7, 3, "#EXT-X-PLAYLIST-TYPE:VOD\n#EXT-X-START:TIME-OFFSET=-12.5,PRECISE=YES\n", true);
    EQ(p.type, "VOD"); CHECK(p.start_offset.has_value()); EQ(*p.start_offset, -12.5); CHECK(p.start_precise); EQ(p.duration, 30.0); CHECK(p.warnings.empty());
    p = media(0, 1, "#EXT-X-PLAYLIST-TYPE:LIVE\n#EXT-X-START:PRECISE=YES\n");
    EQ(p.type, ""); CHECK(!p.start_offset); EQ(p.warnings.size(), 2u);
}
TEST("the life of a playlist is judged on declarations and movement") {
    EQ(state({{media(50, 5), 0}}), "live"); EQ(std::string(life({{media(50, 5), 0}}).basis), "declared");
    EQ(state({{media(50, 5), 0}, {media(51, 5), 10}}), "live"); EQ(std::string(life({{media(50, 5), 0}, {media(51, 5), 10}}).basis), "observed");
    EQ(state({{media(50, 5), 0}, {media(50, 5), 30}}), "live"); EQ(state({{media(50, 5), 0}, {media(50, 5), 31}}), "stalled");
    EQ(state({{media(0, 5, "#EXT-X-PLAYLIST-TYPE:EVENT\n"), 0}}), "event"); EQ(state({{media(0, 5), 0}, {media(0, 6), 10}}), "event");
    EQ(state({{media(0, 5, "#EXT-X-PLAYLIST-TYPE:EVENT\n"), 0}, {media(1, 5, "#EXT-X-PLAYLIST-TYPE:EVENT\n"), 10}}), "contradictory");
    // An end tag alone does not make a recording, and neither does a first number of 0.
    EQ(state({{media(0, 5, "", true), 0}}), "ended"); EQ(state({{media(0, 5, "", true), 0}, {media(0, 5, "", true), 10}}), "recording"); EQ(state({{media(0, 5), 0}}), "live");
    EQ(state({{media(0, 5, "", true), 0}, {media(0, 5, "", true), 9}}), "ended");  // watched for less than one segment
    EQ(state({{media(2869011, 10, "", true), 0}}), "final_window"); EQ(state({{media(2869011, 10, "", true), 0}, {media(2869011, 10, "", true), 300}}), "final_window");
    EQ(state({{media(0, 5, "#EXT-X-PLAYLIST-TYPE:VOD\n", true), 0}}), "recording"); EQ(state({{media(40, 5, "#EXT-X-PLAYLIST-TYPE:VOD\n", true), 0}}), "recording");
    EQ(state({{media(0, 5, "#EXT-X-PLAYLIST-TYPE:VOD\n"), 0}}), "contradictory");
    EQ(state({{media(0, 5, "", true), 0}, {media(0, 6, "", true), 10}}), "contradictory"); EQ(state({{media(9, 5, "", true), 0}, {media(10, 5, "", true), 10}}), "contradictory");
    EQ(state({{media(0, 5), 0}, {media(0, 6, "", true), 10}}), "ended");  // it was completed while being watched
    CHECK(life({{media(0, 5, "", true), 0}}).over); CHECK(!life({{media(0, 5, "", true), 0}, {media(0, 6, "", true), 10}}).over); CHECK(!life({{media(0, 5), 0}}).over);
}
TEST("new tokens in the addresses are not movement") {
    const Playlist a = media(3, 4, "", true, "http://h.example/t1/s"), b = media(3, 4, "", true, "http://h.example/t2/s");
    PlaylistWatch w; w.add(a, 0); w.add(b, 10);
    CHECK(!w.changed()); w.add(media(2, 4), 20); CHECK(w.went_back);
}
TEST("a playlist with an end tag is read twice, and its titles are history") {
    int slept = 0;
    json d = turns({songs(0, 4, "", true)}, "metadata", {}, &slept);
    json m = d["stream"]["media"];
    EQ(m["live"], false); EQ(m["lifecycle"]["state"], "recording"); EQ(m["lifecycle"]["basis"], "inferred"); EQ(m["observed"]["reads"], 2); EQ(m["observed"]["changed"], false); EQ(m["declared"]["end_tag"], true); CHECK(slept >= 10000);
    EQ(d["now_playing"]["state"], "unknown"); EQ(d["now_playing"]["source"], nullptr); CHECK(d["now_playing"]["note"].get<std::string>().find("history") != std::string::npos);
    for (const auto& s : d["sources"]) if (s["id"] == "manifest") { EQ(s["title"], "Song 3"); EQ(s["historical"], true); EQ(s["confidence"], "stale"); }
    slept = 0;
    d = turns({songs(0, 4, "", false)}, "metadata", {}, &slept);
    EQ(slept, 0); EQ(d["now_playing"]["title"], "Song 3"); EQ(d["stream"]["media"]["live"], true); EQ(d["stream"]["media"]["observed"]["reads"], 1); EQ(d["stream"]["media"]["observed"]["changed"], nullptr);
    d = turns({songs(5000, 4, "", true)}, "stream");
    EQ(d["stream"]["media"]["lifecycle"]["state"], "final_window"); EQ(d["now_playing"]["state"], "unknown");
}
TEST("a playlist that grows after its end tag contradicts itself") {
    const json d = turns({songs(0, 4, "", true), songs(0, 5, "", true)}, "metadata"), m = d["stream"]["media"];
    EQ(m["lifecycle"]["state"], "contradictory"); EQ(m["lifecycle"]["contradictions"].size(), 1u); EQ(m["observed"]["segments_added"], 1); EQ(m["observed"]["segments_removed"], 0); EQ(m["live"], false);
    EQ(d["now_playing"]["title"], "Song 4"); EQ(d["now_playing"]["confidence"], "heuristic"); CHECK(d["warnings"].dump().find("marked as complete, but it changed") != std::string::npos);
    for (const std::string& t : {renderText(d, 0), renderMarkdown(d)}) CHECK(t.find("Contradictory (observed)") != std::string::npos);
}
TEST("a complete playlist is not a stalled one") {
    Options o; o.samples = 5; o.interval_ms = 10000;
    json d = turns({songs(0, 4, "", true)}, "latency", o);
    EQ(d["live_edge"]["stalled"], false); EQ(d["live_edge"]["complete"], true); EQ(d["playlist"]["lifecycle"]["state"], "recording"); CHECK(renderText(d, 0).find("the playlist is complete") != std::string::npos);
    d = turns({songs(0, 4, "", false)}, "latency", o);
    EQ(d["live_edge"]["complete"], false); EQ(d["playlist"]["lifecycle"]["state"], "stalled");
    d = turns({songs(7, 4, "", false), songs(8, 4, "", false), songs(9, 4, "", false)}, "report", o);
    EQ(d["stream"]["media"]["lifecycle"]["state"], "live"); EQ(d["stream"]["media"]["lifecycle"]["basis"], "observed"); CHECK(d["stream"]["media"]["observed"]["reads"] > 2);
}
TEST("a monitor does not announce the last title of a recording") {
    Options o; o.max_ticks = 3;
    const json d = turns({songs(0, 4, "", true)}, "monitor", o);
    for (const auto& e : d["events"]) EQ(e["state"], "unknown");
}

// ---- Audio -----------------------------------------------------------------

TEST("LOAS frames are read down to their configuration") {
    AudioFormat f = detectAudio(loas(6, lc(3, 2)));
    EQ(name(f), "aac/loas"); EQ(f.sample_rate, 48000); EQ(f.channels, 2); EQ(f.profile, "LC"); EQ(f.profile_basis, "core");
    f = detectAudio(loas(6, he(5, 6, 3, 2))); EQ(f.profile, "HE-AAC"); EQ(f.sample_rate, 48000); EQ(f.profile_basis, "stated");
    f = detectAudio(loas(6, he(29, 6, 3, 1))); EQ(f.profile, "HE-AAC v2"); EQ(f.channels, 2);
    f = detectAudio(loas(6, usac(3, 2))); EQ(f.profile, "xHE-AAC"); EQ(f.sample_rate, 48000); EQ(f.channels, 2);
    f = detectAudio(loas(6, type({}, 42).put(6, 4).put(2, 4).put(3, 5).put(3, 3).put(1, 5).put(0, 8))); EQ(f.sample_rate, 48000); EQ(f.channels, 1);  // the values inside the USAC part count, not the outer ones
    f = detectAudio(loas(8, usac(5, 1), true)); EQ(name(f), "aac/loas"); EQ(f.profile, "xHE-AAC"); EQ(f.sample_rate, 32000); EQ(f.channels, 1); EQ(f.frames, 8);
    const std::string later = loas(8, lc(4, 2), true).substr(203);  // the stream was joined after the configuration
    f = detectAudio(later); EQ(name(f), "aac/loas"); EQ(f.profile, ""); EQ(f.sample_rate, 0);
    const json a = open({{"/a", answer(later, "audio/aac; codecs=\"mp4a.40.42\"")}}, "http://h.example/a")["stream"]["audio"];
    EQ(a["result"], "match"); EQ(a["profile"]["verdict"], "unverified"); EQ(a["profile"]["note"], "The data that was read does not name the AAC profile.");
    for (const Writer& w : {lc(3, 2), he(29, 6, 3, 1), usac(3, 2)}) { const std::string s = loas(4, w); for (size_t n = 0; n < 260; ++n) { std::string x = s; x[n] = '\xFF'; detectAudio(x); detectAudio(s.substr(0, n)); } }
}
TEST("MP4 configurations name every AAC profile") {
    AudioFormat f = detectAudio(mp4("mp4a", esds(usac(5, 2)), 2, 32000)); EQ(name(f), "aac/mp4"); EQ(f.profile, "xHE-AAC"); EQ(f.sample_rate, 32000);
    f = detectAudio(mp4("mp4a", esds(withExtension(lc(7, 2), 4, false)), 2, 22050)); EQ(f.profile, "HE-AAC"); EQ(f.sample_rate, 44100); EQ(f.profile_basis, "extension");
    f = detectAudio(mp4("mp4a", esds(withExtension(lc(7, 1), 4, true)), 1, 22050)); EQ(f.profile, "HE-AAC v2"); EQ(f.channels, 2);
    f = detectAudio(mp4("mp4a", esds(lc(7, 2)), 2, 22050)); EQ(f.profile, "LC"); EQ(f.profile_basis, "core");
}
TEST("a profile is compared on its own") {
    const std::string stereo = adts(9), low = adts(9, 7), mono = adts(9, 7, 1);
    EQ(profile("mp4a.40.2", stereo), yes); EQ(profile("mp4a.40.02", stereo), yes); EQ(profile("mp4a.40.2", low), open_); EQ(profile("mp4a.40.5", low), open_); EQ(profile("mp4a.40.05", stereo), open_);
    EQ(profile("mp4a.40.29", low), no); EQ(profile("mp4a.40.29", mono), open_); EQ(profile("mp4a.40.42", stereo), no); EQ(profile("mp4a.40.1", stereo), no); EQ(profile("mp4a.40", stereo), Verdict::None); EQ(profile("mp4a.40.2", mp3(9)), Verdict::None);
    const std::string x = loas(6, usac(3, 2)), v1 = loas(6, he(5, 6, 3, 2)), hidden = mp4("mp4a", esds(withExtension(lc(7, 2), 4, false)), 2, 22050);
    EQ(profile("mp4a.40.42", x), yes); EQ(profile("mp4a.40.2", x), no); EQ(profile("mp4a.40.5", x), no); EQ(profile("mp4a.40.5", v1), yes); EQ(profile("mp4a.40.2", v1), no); EQ(profile("mp4a.40.29", v1), no);
    EQ(profile("mp4a.40.2", hidden), yes); EQ(profile("mp4a.40.5", hidden), yes);  // made so that players of either kind can use it
}
TEST("a matching codec does not hide a wrong profile") {
    const std::string top = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=99000,CODECS=\"mp4a.40.2\"\nm3u8\n";
    const json d = open({{"/top", answer(top, kList)}, {"/m3u8", answer(playlist("", "s1"), kList)}, {"/s1", answer(loas(6, usac(3, 2)), "")}}, "http://h.example/top"), a = d["stream"]["audio"];
    EQ(a["result"], "mismatch"); EQ(a["mismatched"], json({"profile"})); EQ(a["profile"]["verdict"], "mismatch"); EQ(a["declared"][0]["field"], "format"); EQ(a["declared"][0]["verdict"], "match");
    EQ(a["conflicts"][0]["message"], "The master playlist says mp4a.40.2, which is AAC LC, but the data is xHE-AAC.");
    for (const std::string& t : {renderText(d, 0), renderMarkdown(d)}) CHECK(t.find("Confirmed mismatch: profile") != std::string::npos);
}
TEST("Dolby, Speex and their labels") {
    AudioFormat f = detectAudio(dolbyPlus(6, 0, 3, 7, 1)); EQ(name(f), "e-ac-3/e-ac-3"); EQ(f.channels, 6); EQ(f.sample_rate, 48000); EQ(std::lround(f.kbps), 128); CHECK(f.evidence.find("E-AC-3 frame headers") != std::string::npos);
    f = detectAudio(dolbyPlus(6, 3, 0, 2, 0)); EQ(f.sample_rate, 24000); EQ(f.channels, 2);
    std::string pairs; for (int i = 0; i < 5; ++i) pairs += dolbyPlus(1, 0, 3, 7, 1) + dolbyPlus(1, 0, 3, 2, 0, 1);
    f = detectAudio(pairs); EQ(f.channels, 6); EQ(std::lround(f.kbps), 256);  // the second substream adds data, not time
    EQ(detectAudio(dolby(6, 7, 4, 1)).channels, 6); EQ(detectAudio(dolby(6, 2, 2, 0)).channels, 2); EQ(detectAudio(dolby(6, 2, 2, 0, 2)).channels, 2); EQ(detectAudio(dolby(6, 7, 4, 0, 15)).channels, 5); EQ(detectAudio(dolby(6, 1, 0, 1)).channels, 2); EQ(name(detectAudio(dolby(6, 7, 4, 1))), "ac-3/ac-3");  // mix levels are not the bass channel
    f = detectAudio(mp4("ec-3", box("dec3", Writer{}.put(0, 16).put(0, 2).put(16, 5).put(0, 5).put(7, 3).put(1, 1).put(0, 8).out), 2, 48000)); EQ(name(f), "e-ac-3/mp4"); EQ(f.channels, 6);
    f = detectAudio(mp4("ac-3", box("dac3", Writer{}.put(0, 2).put(8, 5).put(0, 3).put(7, 3).put(1, 1).put(0, 10).out), 2, 48000)); EQ(f.channels, 6);
    f = detectAudio(ogg(speex(16000, 1))); EQ(name(f), "speex/ogg"); EQ(f.sample_rate, 16000); EQ(f.channels, 1);
    f = detectAudio(ogg(speex(5, 9))); EQ(f.sample_rate, 0); EQ(f.channels, 0);
    const json a = open({{"/a", answer(dolbyPlus(6, 0, 3, 7, 1), "audio/ac3")}}, "http://h.example/a")["stream"]["audio"]; EQ(a["result"], "mismatch"); EQ(a["format"], "E-AC-3");
}
TEST("codec declarations are read with their parameters") {
    const auto c = [](const char* t) { const Claim x = claimFromContentType(t); return means(x) + (x.profile.empty() ? "" : " " + x.profile); };
    EQ(c("audio/mp4; codecs=\"mp4a.40.42\""), "aac/mp4 xHE-AAC"); EQ(c("audio/aac;codecs=mp4a.40.5"), "aac/ HE-AAC"); EQ(c("audio/mpeg; codecs=\"mp4a.40.2\""), "mp3/"); EQ(c("audio/x-speex"), "speex/");
    EQ(c("audio/eac3"), "e-ac-3/"); EQ(c("audio/MP4A-LATM"), "aac/"); EQ(c("audio/aacp"), "aac/"); EQ(means(claimFromCodecs("mp4a.a6")), "e-ac-3/"); EQ(means(hintFromUrl("http://h/a.ec3")), "e-ac-3/");
}

// ---- Certificates ----------------------------------------------------------

TEST("OpenSSL results become causes, and open questions stay open") {
    const auto first = [](long v) { const json j = tlsFromOpenssl(v, true); return j["causes"].empty() ? std::string() : j["causes"][0]["cause"].get<std::string>(); };
    EQ(first(10), "expired"); EQ(first(9), "not_yet_valid"); EQ(first(18), "self_signed"); EQ(first(19), "untrusted_authority"); EQ(first(20), "issuer_not_found"); EQ(first(21), "issuer_not_found"); EQ(first(23), "revoked"); EQ(first(0), "hostname_mismatch"); EQ(first(79), ""); EQ(first(1), "");
    json j = tlsFromOpenssl(20, true);
    EQ(j["possible"].size(), 2u); EQ(j["first_problem_only"], true); EQ(j["not_checked"], json({"hostname"})); EQ(j["code"], "20");
    CHECK(describeTls(j).find("The server may leave out an intermediate certificate.") != std::string::npos);
    j = tlsFromOpenssl(79, true); EQ(j["code"], "79"); CHECK(describeTls(j).find("could not be determined") != std::string::npos);
    // libcurl compares the name itself and leaves no number, so here its own text is the only evidence.
    for (const char* m : {"SSL: no alternative certificate subject name matches target hostname 'a.example'", "SSL: certificate subject name 'b.example' does not match target hostname 'a.example'"}) {
        j = tlsFromOpenssl(1, true, m); EQ(j["causes"][0]["cause"], "hostname_mismatch"); EQ(j["basis"], "message"); EQ(j["not_checked"].size(), 0u);
    }
    j = tlsFromOpenssl(1, true, "SSL: no certificate"); EQ(j["causes"].size(), 0u); EQ(j["basis"], nullptr); EQ(j["code"], nullptr);
    EQ(tlsFromOpenssl(10, true, "certificate subject name matches target")["causes"][0]["cause"], "expired");  // a number always wins
    j = tlsFromOpenssl(0, false); EQ(j["refused"], false); EQ(describeTls(j), "");
}
TEST("Schannel reports every problem it found") {
    const auto names = [](const char* line) { std::string s; const json j = tlsFromSchannel(line, true); for (const auto& c : j["causes"]) s += c["cause"].get<std::string>() + " "; return s; };
    EQ(names("SniffIHeartRadio chain: status=0x00000001 certificates=3 local=0 expired=1 early=0"), "expired "); EQ(names("x: status=0x00000001 certificates=3 local=0 expired=0 early=2"), "not_yet_valid ");
    EQ(names("x: status=0x00000021 certificates=1 local=0 expired=1 early=0"), "expired self_signed "); EQ(names("x: status=0x00000020 certificates=3 local=0 expired=0 early=0"), "untrusted_authority ");
    EQ(names("x: status=0x00010000 certificates=1 local=0 expired=0 early=0"), "issuer_not_found "); EQ(names("x: status=0x00000000 certificates=3 local=0 expired=0 early=0"), "hostname_mismatch "); EQ(names(""), "");
    json j = tlsFromSchannel("x: status=0x00000001 certificates=3 local=0 expired=2 early=0", true);
    EQ(j["causes"][0]["text"], "Certificate 2 of the chain has expired."); EQ(j["causes"][0]["place"], 2); EQ(j["code"], "0x00000001"); EQ(j["first_problem_only"], false); EQ(j["not_checked"], json({"hostname"}));
    EQ(tlsFromSchannel("x: status=0x00000000 certificates=4 local=1 first=3 expired=0 early=0", false)["issuer_sent"], true);  // another path to the root, not a gap
    j = tlsFromSchannel("x: status=0x00000000 certificates=3 local=1 first=2 expired=0 early=0", false); EQ(j["issuer_sent"], false); EQ(j["local_certificates"], 1); EQ(j["causes"].size(), 0u); EQ(j["refused"], false);
}
TEST("a certificate problem is shown with its limits") {
    HttpResponse r; r.phase = "tls"; r.tls = tlsFromOpenssl(20, true); r.error = {ErrorCode::Tls, describeTls(r.tls)};
    json d = open({{"/a", r}}, "https://h.example/a");
    EQ(d["error"]["code"], "tls"); EQ(d["exchanges"][0]["tls"]["causes"][0]["cause"], "issuer_not_found"); EQ(d["exchanges"][0]["outcome"], "no_response");
    for (const std::string& t : {renderText(d, 0), renderMarkdown(d)}) { CHECK(t.find("Possible explanation") != std::string::npos); CHECK(t.find("Only the first problem is reported") != std::string::npos); }
    r = answer(adts(9), "audio/aac"); r.tls = tlsFromSchannel("x: status=0x00000000 certificates=4 local=1 first=3 expired=0 early=0", false);
    EQ(open({{"/a", r}}, "https://h.example/a")["warnings"].size(), 0u);
    r.tls = tlsFromSchannel("x: status=0x00000000 certificates=3 local=1 first=2 expired=0 early=0", false);
    d = open({{"/a", r}}, "https://h.example/a");
    EQ(d["status"], "ok"); CHECK(d["warnings"].dump().find("This computer already had it, so nothing was downloaded") != std::string::npos); CHECK(renderText(d, 0).find("which the server did not send") != std::string::npos);
}
