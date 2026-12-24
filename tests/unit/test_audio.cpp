// Format detection on small synthetic frames. Only headers are real; the audio inside is filler.
#include "sniff/audio.h"
#include "sniff/diagnostics.h"
#include "test.h"
using namespace sniff;

namespace {
std::string be(unsigned v, int n) { std::string s; while (n-- > 0) s += static_cast<char>(v >> 8 * n & 255); return s; }
std::string adts(int n, int rate_index = 4, int channels = 2, size_t len = 371) {
    std::string out;
    for (int i = 0; i < n; ++i) {
        std::string f = {'\xFF', '\xF1', static_cast<char>(0x40 | rate_index << 2 | channels >> 2), static_cast<char>((channels & 3) << 6 | static_cast<int>(len >> 11)),
                         static_cast<char>(len >> 3 & 255), static_cast<char>((len & 7) << 5 | 0x1F), '\xFC'};
        out += f + std::string(len - 7, 'a');
    }
    return out;
}
std::string mpeg(int n, unsigned char second, unsigned char third, size_t len, unsigned char fourth = 0) {
    std::string out;
    for (int i = 0; i < n; ++i) out += std::string("\xFF") + static_cast<char>(second) + static_cast<char>(third) + static_cast<char>(fourth) + std::string(len - 4, 'a');
    return out;
}
std::string mp3(int n) { return mpeg(n, 0xFB, 0x90, 417); }  // MPEG-1 layer 3, 128 kbps, 44.1 kHz
std::string packet(int pid, bool start, std::string payload) {
    std::string p = "\x47" + be((start ? 0x4000u : 0u) | static_cast<unsigned>(pid), 2);
    const size_t room = 184;
    if (payload.size() < room) { const size_t pad = room - payload.size() - 1; p += '\x30'; p += static_cast<char>(pad); if (pad) p += '\0' + std::string(pad - 1, '\xFF'); } else p += '\x10';
    return p + payload.substr(0, room);
}
std::string transport(int type, const std::string& es) {
    const auto table = [](int id, const std::string& body) { return std::string(1, '\0') + static_cast<char>(id) + be(0xB000u | static_cast<unsigned>(body.size() + 4), 2) + body + "crc."; };
    std::string out = packet(0, true, table(0, be(1, 2) + "\xC1" + be(0, 2) + be(1, 2) + be(0xE100, 2)));
    out += packet(0x100, true, table(2, be(1, 2) + "\xC1" + be(0, 2) + be(0xE101, 2) + be(0xF000, 2) + static_cast<char>(type) + be(0xE101, 2) + be(0xF000, 2)));
    std::string pes = be(1, 3) + "\xC0" + be(0, 2) + "\x80" + be(0, 2) + es;
    for (size_t i = 0; i < pes.size(); i += 184) out += packet(0x101, i == 0, pes.substr(i, 184));
    return out;
}
std::string box(const char* type, const std::string& in) { return be(static_cast<unsigned>(in.size() + 8), 4) + type + in; }
std::string initSegment() {
    const std::string config = std::string("\x05\x02\x12\x10", 4), decoder = std::string("\x04\x11\x40\x15", 4) + std::string(11, '\0') + config;
    const std::string esds = box("esds", std::string(4, '\0') + "\x03" + static_cast<char>(decoder.size() + 3) + std::string(3, '\0') + decoder);
    const std::string entry = box("mp4a", std::string(6, '\0') + be(1, 2) + std::string(8, '\0') + be(2, 2) + be(16, 2) + be(0, 4) + be(44100, 2) + be(0, 2) + esds);
    return box("ftyp", "iso5") + box("moov", box("trak", box("mdia", box("minf", box("stbl", box("stsd", be(0, 4) + be(1, 4) + entry))))));
}
std::string name(const AudioFormat& f) { return f.codec + "/" + f.container + (f.certain ? "" : "?"); }
std::string means(const Claim& c) { return c.codec + "/" + c.container; }

struct Serve : Transport {  // one answer for each address ending
    std::vector<std::pair<std::string, HttpResponse>> by;
    int asked = 0;
    std::string range;
    HttpResponse fetchOnce(const HttpRequest& q, const NetPolicy&, const CancelToken&) override {
        ++asked;
        for (const auto& [k, v] : q.headers) if (k == "Range") range = v;
        for (const auto& [end, r] : by) if (q.url.size() >= end.size() && q.url.compare(q.url.size() - end.size(), end.size(), end) == 0) return r;
        HttpResponse none; none.status = 404; return none;
    }
};
HttpResponse answer(std::string body, const char* type, std::vector<std::pair<std::string, std::string>> extra = {}) {
    HttpResponse r; r.status = 200; r.body = std::move(body); r.headers = std::move(extra);
    if (*type) r.headers.emplace_back("content-type", type);
    return r;
}
json open(std::vector<std::pair<std::string, HttpResponse>> by, const char* url, const char* kind = "stream") {
    Serve t; t.by = std::move(by); CancelToken c;
    return runnerFor(kind)({t, [] { return 1000LL; }, c, [](int) {}, {}, {}, {}}, url, {});
}
std::string icy(const std::string& title) {
    std::string meta = "StreamTitle='" + title + "';", audio = adts(4);
    meta.resize((meta.size() + 15) / 16 * 16, '\0');
    return audio + static_cast<char>(meta.size() / 16) + meta + audio;
}
const char* const kList = "application/vnd.apple.mpegurl";
std::string playlist(const char* before, const char* seg) { return std::string("#EXTM3U\n#EXT-X-TARGETDURATION:9\n") + before + "#EXTINF:9,\n" + seg + "\n"; }
}  // namespace

TEST("frame formats are told apart from their headers") {
    AudioFormat f = detectAudio(adts(20));
    EQ(name(f), "aac/adts"); EQ(f.sample_rate, 44100); EQ(f.channels, 2); EQ(f.profile, "LC"); EQ(f.frames, 20); EQ(std::lround(f.kbps), 128); EQ(f.header_kbps, 0.0);
    f = detectAudio(mp3(20));
    EQ(name(f), "mp3/mpeg audio"); EQ(f.header_kbps, 128.0); EQ(f.sample_rate, 44100); EQ(f.channels, 2);
    EQ(name(detectAudio(mpeg(6, 0xFD, 0x80, 417))), "mp2/mpeg audio");           // layer 2, 128 kbps
    f = detectAudio(mpeg(6, 0xF3, 0x44, 96, 0xC0));                               // MPEG-2 layer 3, 32 kbps, 24 kHz, mono
    EQ(name(f), "mp3/mpeg audio"); EQ(f.sample_rate, 24000); EQ(f.channels, 1); EQ(f.header_kbps, 32.0);
    EQ(detectAudio(mpeg(6, 0xE3, 0x40, 208)).sample_rate, 11025);                 // MPEG-2.5
    EQ(name(detectAudio(mpeg(6, 0xFB, 0x90, 417).replace(417 * 2, 1, "x"))), "mp3/mpeg audio?");  // a chain that breaks early is only likely
    EQ(name(detectAudio(mp3(2) + adts(9))), "aac/adts");                          // and gives way to a certain one
}
TEST("a stream may start inside a frame, behind tags, or be too short to judge") {
    AudioFormat f = detectAudio(adts(20).substr(100));
    EQ(name(f), "aac/adts"); EQ(f.evidence, "19 consecutive ADTS frame headers from byte 271");
    EQ(name(detectAudio(std::string("ID3\x04\0\0\0\0\0\x05", 10) + "12345" + mp3(5))), "mp3/mpeg audio");
    EQ(name(detectAudio(adts(2))), "aac/adts?"); EQ(name(detectAudio(adts(1))), "/?"); EQ(name(detectAudio("x" + adts(3))), "/?");
    EQ(name(detectAudio("")), "/?"); EQ(name(detectAudio(std::string(5000, '\xFF'))), "/?");
}
TEST("headers that only look like a run are not one") {
    EQ(name(detectAudio(adts(2) + adts(2, 3) + adts(2) + adts(2, 3))), "aac/adts?");  // the sample rate never stays
    std::string odd = adts(8);
    for (size_t i = 1; i < odd.size(); i += 371) odd[i] = '\xF3';                    // layer bits that ADTS never sets
    EQ(name(detectAudio(odd)), "/?");
    const std::string big = std::string("ID3\x04\0\0", 6) + std::string("\0\1\x1C\x20", 4) + std::string(20000, 'j');
    EQ(name(detectAudio(big + adts(5))), "aac/adts");  // cover art longer than the search
}
TEST("containers name their codec") {
    AudioFormat f = detectAudio(transport(0x0F, adts(6)));
    EQ(name(f), "aac/mpeg-ts"); EQ(f.sample_rate, 44100); EQ(f.evidence, "the program map and 6 consecutive ADTS frame headers");
    EQ(name(detectAudio(transport(3, mp3(6)))), "mp3/mpeg-ts");
    f = detectAudio(transport(0x0F, std::string(900, 'a')));
    EQ(name(f), "aac/mpeg-ts"); CHECK(!f.codec_certain);  // the program map alone is a label
    f = detectAudio(transport(0x0F, adts(2)));
    CHECK(f.certain && f.codec_certain);                 // two frames that agree with it are enough
    f = detectAudio(transport(3, adts(2)));
    CHECK(f.certain && !f.codec_certain);
    f = detectAudio(initSegment());
    EQ(name(f), "aac/mp4"); EQ(f.sample_rate, 44100); EQ(f.channels, 2); EQ(f.profile, "LC");
    for (const char* b : {"styp", "moof", "sidx", "emsg", "prft"}) { f = detectAudio(box(b, "12345678")); EQ(name(f), "/mp4"); CHECK(f.needs_init); }
    const std::string page = std::string("OggS\0\2", 6) + std::string(20, '\0') + "\x01\x13";
    EQ(name(detectAudio(page + "OpusHead\x01\x02")), "opus/ogg"); EQ(name(detectAudio(page + "\x01vorbis" + std::string(20, '\0'))), "vorbis/ogg");
    EQ(name(detectAudio(page + "\x7F" "FLAC")), "flac/ogg"); EQ(name(detectAudio(std::string("fLaC\0\0\0\x22", 8) + std::string(34, '\0'))), "flac/flac");
}
TEST("cut and damaged data never reads out of bounds") {
    for (const std::string& s : {adts(6), mp3(6), transport(0x0F, adts(4)), initSegment(), std::string("OggS\0\2", 6) + std::string(20, '\0') + "\xFF"}) {
        for (size_t n = 0; n < s.size() && n < 900; ++n) detectAudio(std::string(s.substr(0, n)));
        for (size_t n = 0; n < s.size() && n < 900; ++n) { std::string x = s; x[n] = '\xFF'; detectAudio(x); }
    }
    CHECK(true);
}
TEST("protected transport streams are not taken for open ones") {
    AudioFormat f = detectAudio(transport(0xCF, adts(9)));
    CHECK(f.protection.sample_aes); CHECK(f.codec_certain); EQ(f.codec, "aac"); CHECK(!detectAudio(transport(0x0F, adts(9))).protection.sample_aes);
    std::string s = transport(0x0F, adts(9));
    for (size_t i = 2 * 188; i < s.size(); i += 188) s[i + 3] = static_cast<char>(s[i + 3] | 0x80);
    f = detectAudio(s); CHECK(f.protection.scrambled); CHECK(!f.codec_certain); EQ(f.container, "mpeg-ts");
}
TEST("text is not audio") {
    EQ(detectAudio("  <!DOCTYPE html><html>").other, "web page"); EQ(detectAudio("<HTML><body>").other, "web page");
    EQ(detectAudio("Not found\r\n").other, "text"); EQ(detectAudio(adts(5)).other, "");
}
TEST("declarations are reduced to what they claim") {
    EQ(means(claimFromContentType("Audio/AACP; charset=x")), "aac/"); EQ(means(claimFromContentType("audio/mpeg")), "mp3/"); EQ(means(claimFromContentType("application/ogg")), "/ogg");
    EQ(means(claimFromContentType("video/MP2T")), "/mpeg-ts"); EQ(means(claimFromContentType("application/octet-stream")), "/");
    EQ(means(claimFromCodecs("avc1.4d, mp4a.40.5")), "aac/"); EQ(means(claimFromCodecs("mp4a.40.34")), "mp3/"); EQ(means(claimFromCodecs("ec-3")), "e-ac-3/"); EQ(means(claimFromCodecs("")), "/");
    EQ(means(hintFromUrl("https://aac.example/radio.mp3?x=.aac")), "mp3/"); EQ(means(hintFromUrl("http://h/listen/station_aac")), "aac/"); EQ(means(hintFromUrl("http://h/isaac")), "/");
    EQ(means(hintFromUrl("http://h/mp3-to-aac")), "/"); EQ(means(hintFromUrl("http://h/seg1.ts")), "/mpeg-ts"); EQ(means(hintFromUrl("http://mp3.example/live")), "/");
    CHECK(agrees({"mp3", ""}, detectAudio(mpeg(6, 0xFD, 0x80, 417)))); CHECK(!agrees({"aac", ""}, detectAudio(mp3(5)))); CHECK(!agrees({"", "ogg"}, detectAudio(mp3(5)))); CHECK(agrees({}, detectAudio(mp3(5))));
}
TEST("ICY blocks are taken out before the data is judged") {
    const std::string a = adts(4);
    EQ(withoutIcy(icy("A - B"), a.size()), a + a); EQ(withoutIcy("abc", 0), "abc"); EQ(withoutIcy("abc", 9), "abc");
}
TEST("a stream document keeps declarations, facts and conclusions apart") {
    json d = open({{"/radio.mp3", answer(adts(40), "audio/mpeg", {{"icy-br", "320"}, {"icy-name", "X"}})}}, "http://h.example/radio.mp3");
    json a = d["stream"]["audio"];
    EQ(d["status"], "ok"); EQ(a["result"], "mismatch"); EQ(a["format"], "AAC in ADTS"); EQ(a["detected"]["codec"], "aac"); EQ(a["detected"]["confidence"], "confirmed");
    EQ(a["declared"].size(), 3u); EQ(a["declared"][0]["verdict"], "mismatch"); EQ(a["mismatched"], json({"format", "bitrate"})); EQ(a["declared"][2]["verdict"], "mismatch"); EQ(a["declared"][0]["kind"], "declaration"); EQ(a["declared"][1]["kind"], "hint");
    EQ(a["conflicts"].size(), 3u); EQ(a["conflicts"][0]["message"], "The server's Content-Type says audio/mpeg, but the data is AAC in ADTS.");
    EQ(a["conflicts"][1]["hint"], true); EQ(a["conflicts"][2]["field"], "bitrate"); EQ(a["conflicts"][2]["hint"], false);
    EQ(d["warnings"].size(), 2u);  // a misleading address alone is not worth a warning
    a = open({{"/radio.mp3", answer(adts(40), "audio/aac", {{"icy-br", "128"}})}}, "http://h.example/radio.mp3")["stream"]["audio"];
    EQ(a["result"], "match"); EQ(a["conflicts"].size(), 1u); EQ(a["conflicts"][0]["hint"], true);
    for (const char* f : {"text", "md", "csv"}) {
        const std::string s = *f == 't' ? renderText(d, 0) : *f == 'm' ? renderMarkdown(d) : renderCsv(d);
        CHECK(s.find("Confirmed mismatch: format, bitrate") != std::string::npos); CHECK(s.find("AAC in ADTS") != std::string::npos);
    }
}
TEST("HE-AAC is a conclusion, and the core rate is labeled") {
    json a = open({{"/a", answer(adts(40, 7), "audio/aacp", {{"ice-audio-info", "ice-samplerate=44100;ice-channels=2"}})}}, "http://h.example/a")["stream"]["audio"];
    EQ(a["detected"]["sample_rate"], 22050); EQ(a["detected"]["core_only"], true); EQ(a["inferred"].size(), 1u); EQ(a["inferred"][0]["value"], "HE-AAC, played at 44100 Hz"); EQ(a["conflicts"].size(), 0u);
    EQ(a["result"], "match"); EQ(a["declared"][1]["field"], "sample_rate"); EQ(a["declared"][1]["verdict"], "unverified");  // a conclusion confirms nothing
    a = open({{"/a", answer(adts(40, 7), "audio/aac", {{"icy-sr", "44100"}})}}, "http://h.example/a")["stream"]["audio"];
    EQ(a["inferred"].size(), 1u); EQ(a["conflicts"].size(), 0u);  // the declared rate alone shows it
    a = open({{"/a", answer(adts(40, 7), "audio/aac")}}, "http://h.example/a")["stream"]["audio"];
    EQ(a["inferred"].size(), 0u); CHECK(a["note"].get<std::string>().find("AAC core") != std::string::npos);
    a = open({{"/a", answer(adts(40), "audio/aac", {{"icy-sr", "48000"}})}}, "http://h.example/a")["stream"]["audio"];
    EQ(a["conflicts"][0]["field"], "sample_rate"); EQ(a["detected"]["core_only"], false); EQ(a["result"], "mismatch");
    a = open({{"/a", answer(adts(40, 7, 1), "audio/aac", {{"ice-audio-info", "channels=2"}})}}, "http://h.example/a")["stream"]["audio"];
    EQ(a["result"], "match"); CHECK(a["inferred"].empty());  // a mono core can still play in stereo, and nothing here says whether it does
    a = open({{"/a", answer(adts(40, 7, 1), "audio/aacp", {{"ice-audio-info", "samplerate=44100;channels=2;bitrate=64"}})}}, "http://h.example/a")["stream"]["audio"];
    EQ(a["inferred"][1]["value"], "stereo through HE-AAC v2"); EQ(a["declared"][2]["verdict"], "unverified"); EQ(a["declared"][3]["verdict"], "match");
}
TEST("data decides when nothing useful is declared") {
    json d = open({{"/a", answer(adts(20), "")}}, "http://h.example/a");
    EQ(d["status"], "ok"); EQ(d["stream"]["kind"], "audio"); EQ(d["stream"]["audio"]["result"], "undeclared");
    EQ(open({{"/a", answer(transport(0x0F, adts(9)), "video/mp2t")}}, "http://h.example/a")["stream"]["audio"]["result"], "match");
    d = open({{"/a", answer("<html>gone</html>", "audio/mpeg")}}, "http://h.example/a");
    EQ(d["status"], "failed"); EQ(d["error"]["message"], "The server announces audio (audio/mpeg), but it sent a web page.");
    EQ(open({{"/a", answer("some text", "text/plain")}}, "http://h.example/a")["error"]["code"], "unsupported");
}
TEST("HLS segments are identified, also through their initialization section") {
    const auto hls = [](const char* before, const char* seg, std::string body, const char* type = "") {
        return open({{"/m3u8", answer(playlist(before, seg), kList)}, {seg, answer(std::move(body), type)}, {"/init.mp4", answer(initSegment(), "")}}, "http://h.example/m3u8")["stream"];
    };
    json s = hls("", "s1.mp3", mp3(30));
    EQ(s["audio"]["format"], "MP3 in plain MPEG frames"); EQ(s["segment"]["container"], "packed audio");
    s = hls("#EXT-X-MAP:URI=\"init.mp4\"\n", "s1.m4s", box("moof", "12345678"));
    EQ(s["audio"]["format"], "AAC in MP4"); EQ(s["segment"]["container"], "fmp4");
    EQ(hls("", "s1.m4s", box("moof", "12345678"))["audio"]["detected"]["codec"], "");
    s = hls("#EXT-X-KEY:METHOD=AES-128,URI=\"k\"\n", "s1.aac", std::string(3000, '\x9C'));
    EQ(s["audio"]["encrypted"], "AES-128"); EQ(s["audio"]["result"], "unsupported"); EQ(s["audio"]["reason"], "encrypted");
    s = hls("#EXT-X-KEY:METHOD=AES-128,URI=\"k\"\n#EXT-X-KEY:METHOD=NONE\n", "s1.aac", adts(9));
    EQ(s["audio"]["result"], "undeclared"); CHECK(s["audio"]["encrypted"].is_null());
    Serve t; t.by = {{"/m3u8", answer(playlist("#EXT-X-BYTERANGE:900@7000\n", "s1"), kList)}, {"/s1", answer(mp3(30), "")}}; CancelToken c;
    runStream({t, [] { return 1000LL; }, c, [](int) {}, {}, {}, {}}, "http://h.example/m3u8", {}); EQ(t.range, "bytes=7000-7899");
    const json m = open({{"/top", answer("#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=99000,CODECS=\"mp4a.40.2\"\nm3u8\n", kList)}, {"/m3u8", answer(playlist("", "s1"), kList)}, {"/s1", answer(mp3(30), "")}}, "http://h.example/top")["stream"]["audio"];
    EQ(m["conflicts"].size(), 1u); EQ(m["conflicts"][0]["message"], "The master playlist says mp4a.40.2, but the data is MP3 in plain MPEG frames.");
}
TEST("a declaration is only confirmed by the audio itself") {
    struct { std::string data; const char* type; const char* result; const char* verdict; const char* reason; } cases[] = {
        {adts(9), "audio/aac", "match", "match", ""}, {mp3(9), "audio/aac", "mismatch", "mismatch", ""},
        {transport(0x0F, std::string(900, 'a')), "video/mp2t", "unverified", "unverified", "label_only"},   // the container fits, the codec was not seen
        {transport(0x1B, std::string(900, 'a')), "video/mp2t", "unverified", "unverified", "container_only"},  // video without sound
        {transport(0x1B, std::string(900, 'a')), "application/ogg", "mismatch", "mismatch", "container_only"},
        {adts(2), "audio/aac", "unverified", "unverified", "too_short"}, {adts(2), "audio/mpeg", "unverified", "unverified", "too_short"},
        {std::string(900, '\xAA'), "audio/aac", "unverified", "unverified", "unrecognized"},
        {adts(9), "application/octet-stream", "undeclared", "", ""}, {"Not found", "audio/aac", "mismatch", "mismatch", "not_audio"}};
    for (const auto& c : cases) {
        const json a = open({{"/a", answer(c.data, c.type)}}, "http://h.example/a")["stream"]["audio"];
        EQ(a["result"], c.result); EQ(a["declared"][0]["verdict"], *c.verdict ? json(c.verdict) : json(nullptr)); EQ(a["reason"], *c.reason ? json(c.reason) : json(nullptr));
        EQ(a["detected"]["confidence"] == "confirmed", *c.reason == 0);
    }
    const json none = open({{"/a", answer(std::string(900, '\xAA'), "", {{"icy-name", "X"}, {"icy-br", "128"}})}}, "http://h.example/a")["stream"]["audio"];
    EQ(none["result"], "insufficient"); EQ(none["declared"][0]["verdict"], "unverified");  // a declared bitrate names no format
}
TEST("sound in a separate track is judged by that track") {
    const auto top = [](const char* media, const char* attrs, const char* codecs = "avc1.4d401f,mp4a.40.2") { return std::string("#EXTM3U\n") + media + "#EXT-X-STREAM-INF:BANDWIDTH=99000,CODECS=\"" + codecs + "\"" + attrs + "\nvideo\n"; };
    const std::string video = transport(0x1B, std::string(900, 'a'));
    const auto look = [&](const std::string& master, std::vector<std::pair<std::string, HttpResponse>> more, const char* kind = "stream") {
        more.insert(more.begin(), {{"/top", answer(master, kList)}, {"/video", answer(playlist("", "v1.ts"), kList)}, {"/v1.ts", answer(video, "video/mp2t")}});
        return open(std::move(more), "http://h.example/top", kind)["stream"];
    };
    const char* const two = "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"b\",NAME=\"Other\",DEFAULT=YES,URI=\"other\"\n"
                            "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"a\",NAME=\"Deutsch\",LANGUAGE=\"de\",URI=\"de\"\n#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"a\",NAME=\"English\",LANGUAGE=\"en\",DEFAULT=YES,URI=\"en\"\n";
    json s = look(top(two, ",AUDIO=\"a\""), {{"/en", answer(playlist("", "e1.aac"), kList)}, {"/e1.aac", answer(adts(9), "audio/aac")}});
    json a = s["audio"];
    EQ(a["result"], "match"); EQ(a["format"], "AAC in ADTS"); EQ(a["track"]["name"], "English"); EQ(a["track"]["error"], nullptr); EQ(a["detected"]["video"], true);
    EQ(a["declared"].size(), 3u); EQ(a["declared"][1]["value"], "audio/aac"); EQ(s["segment"]["container"], "mpeg-ts"); EQ(s["master"]["audio_tracks"].size(), 3u);
    a = look(top(two, ",AUDIO=\"a\""), {{"/en", answer(playlist("", "e1.aac"), kList)}, {"/e1.aac", answer(mp3(9), "audio/aac")}})["audio"];
    EQ(a["result"], "mismatch"); EQ(a["format"], "MP3 in plain MPEG frames");
    for (const HttpResponse& bad : {answer("", ""), answer("<html>", "text/html"), answer(playlist("", "gone"), kList)}) {  // this was called a match once, because the video container fits
        a = look(top(two, ",AUDIO=\"a\""), {{"/en", bad}})["audio"];
        EQ(a["result"], "unverified"); EQ(a["reason"], "unreadable"); EQ(a["format"], ""); EQ(a["declared"][0]["verdict"], "unverified"); CHECK(!a["track"]["error"].is_null());
        EQ(a["conflicts"].size(), 0u); CHECK(a["note"].get<std::string>().rfind("The sound is in a separate track", 0) == 0);
    }
    a = look(top(two, ""), {})["audio"];                      // the variant names no group
    EQ(a["result"], "unverified"); EQ(a["track"], nullptr); EQ(a["reason"], "container_only");
    a = look(top("#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"a\",NAME=\"Main\",DEFAULT=YES\n#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"a\",NAME=\"Other\",URI=\"en\"\n", ",AUDIO=\"a\""), {})["audio"];
    EQ(a["track"], nullptr);                                    // the default sound is inside the variant
    a = look(top("#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"a\",NAME=\"Same\",URI=\"video\"\n", ",AUDIO=\"a\""), {})["audio"];
    EQ(a["track"], nullptr);
    a = look(top("#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID=\"a\",NAME=\"Text\",URI=\"text\"\n", ",AUDIO=\"a\""), {}, "metadata")["audio"];
    EQ(a["track"], nullptr);
}
TEST("what was not read is never a match") {
    const std::string top = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=99000,CODECS=\"mp4a.40.2\"\nm3u8\n";
    HttpResponse closed; closed.error = {ErrorCode::BrowserBlocked, "The browser could not read this address."};
    json a = open({{"/a", closed}}, "http://h.example/a")["stream"]["audio"];
    EQ(a["result"], "unsupported"); EQ(a["reason"], "browser_blocked"); EQ(a["declared"].size(), 0u);
    a = open({{"/top", answer(top, kList)}, {"/m3u8", closed}}, "http://h.example/top")["stream"]["audio"];
    EQ(a["result"], "unsupported"); EQ(a["declared"][0]["verdict"], "unverified");
    a = open({{"/top", answer(top, kList)}, {"/m3u8", answer(playlist("", "s1"), kList)}, {"/s1", closed}}, "http://h.example/top")["stream"]["audio"];
    EQ(a["result"], "unsupported"); EQ(a["declared"][0]["verdict"], "unverified");
    a = open({{"/top", answer(top, kList)}, {"/m3u8", answer(playlist("", "s1"), kList)}}, "http://h.example/top")["stream"]["audio"];
    EQ(a["result"], "unverified"); EQ(a["reason"], "unreadable");
    CHECK(open({}, "http://h.example/a")["stream"]["audio"].is_null());
    const char* const init = "#EXT-X-MAP:URI=\"init.mp4\",BYTERANGE=\"700@40\"\n";
    a = open({{"/m3u8", answer(playlist(init, "s1.m4s"), kList)}, {"/s1.m4s", answer(box("moof", "12345678"), "")}, {"/init.mp4", closed}}, "http://h.example/m3u8")["stream"];
    EQ(a["audio"]["reason"], "browser_blocked"); EQ(a["audio"]["result"], "unsupported"); EQ(a["protection"]["class"], "not_signaled"); EQ(a["protection"]["browser_blocked"], true);
    Serve r; r.by = {{"/m3u8", answer(playlist(init, "s1.m4s"), kList)}, {"/s1.m4s", answer(box("moof", "12345678"), "")}, {"/init.mp4", answer(initSegment(), "")}}; CancelToken k;
    EQ(runStream({r, [] { return 1000LL; }, k, [](int) {}, {}, {}, {}}, "http://h.example/m3u8", {})["stream"]["audio"]["reason"], "unreadable"); EQ(r.range, "bytes=40-739");  // a server that ignores the range
    a = open({{"/m3u8", answer(playlist("#EXT-X-MAP:URI=\"init.mp4\",BYTERANGE=\"700@0\"\n", "s1.m4s"), kList)}, {"/s1.m4s", answer(box("moof", "12345678"), "")}, {"/init.mp4", answer(initSegment() + std::string(400000, 'x'), "")}}, "http://h.example/m3u8")["stream"]["audio"];
    EQ(a["format"], "AAC in MP4");
    Serve t; t.by = {{"/top", answer(top, kList)}, {"/m3u8", answer(playlist("", "s1"), kList)}, {"/s1", answer(adts(9), "")}}; CancelToken c;
    Options o; o.inspect_id3 = false;
    const json d = runnerFor("stream")({t, [] { return 1000LL; }, c, [](int) {}, {}, {}, {}}, "http://h.example/top", o);
    EQ(d["stream"]["audio"]["result"], "unverified"); EQ(d["stream"]["audio"]["reason"], "not_inspected"); EQ(t.asked, 2);
    for (const std::string& s : {renderText(d, 0), renderMarkdown(d)}) { CHECK(s.find("Declared but not verified") != std::string::npos); CHECK(s.find("Confirmed match") == std::string::npos); }
}
TEST("encrypted data that looks like a container is not judged") {
    const std::string looks = std::string("\0\0\0\x18" "ftypiso6", 12) + std::string(900, '\xAA');
    HttpResponse refused = answer("no", "text/plain"); refused.status = 403;
    const json s = open({{"/a", answer(playlist("#EXT-X-KEY:METHOD=AES-128,URI=\"k\"\n", "s1"), kList)}, {"/s1", answer(looks, "video/mp4")}, {"/k", refused}}, "http://h.example/a")["stream"];
    EQ(s["audio"]["result"], "unsupported"); EQ(s["audio"]["reason"], "encrypted"); EQ(s["audio"]["format"], ""); EQ(s["audio"]["detected"]["container"], "");
    EQ(s["protection"]["class"], "encrypted"); EQ(s["protection"]["inspection"]["how"], "none");
}
TEST("numbers are not compared with audio that is only a guess") {
    const json a = open({{"/a", answer(adts(2), "audio/aac", {{"icy-sr", "32000"}})}}, "http://h.example/a")["stream"]["audio"];
    EQ(a["detected"]["confidence"], "heuristic"); EQ(a["conflicts"].size(), 0u);
    for (const auto& d : a["declared"]) EQ(d["verdict"], "unverified");
}
TEST("a separate track that cannot be read is a warning") {
    const json d = open({{"/top", answer("#EXTM3U\n#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"a\",NAME=\"X\",URI=\"en\"\n#EXT-X-STREAM-INF:BANDWIDTH=9,AUDIO=\"a\"\nvideo\n", kList)},
                         {"/video", answer(playlist("", "v1.ts"), kList)}, {"/v1.ts", answer(transport(0x1B, std::string(900, 'a')), "video/mp2t")}}, "http://h.example/top");
    CHECK(d["warnings"].dump().find("The sound is in a separate track") != std::string::npos);
}
TEST("a key is asked for only when the method is known, and a browser limit is named") {
    const auto key = [](const char* method, HttpResponse r) { return open({{"/a", answer(playlist((std::string("#EXT-X-KEY:METHOD=") + method + ",URI=\"k\"\n").c_str(), "s1"), kList)}, {"/s1", answer(std::string(900, '\xAA'), "")}, {"/k", r}}, "http://h.example/a")["stream"]["protection"]; };
    EQ(key("AES-999", answer(std::string(16, 'k'), ""))["key_endpoint"]["state"], "not_checked");
    EQ(key("AES-128", answer(std::string(16, 'k'), ""))["key_endpoint"]["state"], "accessible");
    HttpResponse closed; closed.error = {ErrorCode::BrowserBlocked, "The browser could not read this address."};
    const json p = key("AES-128", closed); EQ(p["key_endpoint"]["state"], "browser_blocked"); EQ(p["browser_blocked"], true); EQ(p["class"], "encrypted");
}
TEST("a manifest with license data is not kept") {
    const json d = open({{"/a.mpd", answer("<?xml version=\"1.0\"?><MPD><ContentProtection schemeIdUri=\"urn:uuid:9a04f079-9840-4286-ab92-e65be0885f95\"><pro>FIXTURELICENSE</pro></ContentProtection></MPD>", "application/dash+xml")}}, "http://h.example/a.mpd");
    CHECK(d.dump().find("FIXTURELICENSE") == std::string::npos); CHECK(d.dump().find("because it contains protection data") != std::string::npos);
}
TEST("the audio section always has the same fields") {
    std::string first;
    HttpResponse closed; closed.error = {ErrorCode::BrowserBlocked, "x"};
    for (const HttpResponse& r : {answer(adts(9), "audio/aac"), answer(std::string(900, '\xAA'), "audio/aac"), closed}) {
        const json a = open({{"/a", r}}, "http://h.example/a")["stream"]["audio"];
        std::string keys;
        for (const auto& [k, v] : a.items()) keys += k + " ";
        for (const auto& [k, v] : a["detected"].items()) keys += k + " ";
        if (first.empty()) first = keys;
        EQ(keys, first);
    }
    EQ(first, "conflicts declared declared_channels declared_kbps declared_sample_rate detected encrypted format headers_hidden inferred mismatched note reason result track "
              "channels codec confidence container core_only evidence frames header_kbps measured_kbps measured_seconds profile sample_rate video ");
}
TEST("iHeart fields in an ICY title are read, not shown") {
    const std::string every = std::to_string(adts(4).size());
    const auto now = [&](const char* t) { return open({{"/a", answer(icy(t), "audio/aac", {{"icy-metaint", every}})}}, "http://h.example/a")["now_playing"]; };
    json n = now("Mariah Carey - text=\"All I Want\" song_spot=\"M\" MediaBaseId=\"1\" length=\"00:04:01\" spotInstanceId=\"-1\"");
    EQ(n["state"], "song"); EQ(n["title"], "All I Want"); EQ(n["artist"], "Mariah Carey"); EQ(n["confidence"], "confirmed");
    EQ(now("Shop - text=\"Shop\" song_spot=\"T\" length=\"00:00:30\" spotInstanceId=\"78219589\"")["state"], "ad");
    EQ(now("- text=\"Spot Block End\" amgTrackId=\"9876543\" length=\"00:00:00\"")["state"], "boundary");
    n = now("title=\"Taste\",artist=\"SABRINA CARPENTER\",url=\"song_spot=\"F\" MediaBaseId=\"0\" length=\"00:02:34\" spotInstanceId=\"ee331a60-2447-4aed-b587-d83930c5ffeb\"\"");
    EQ(n["state"], "song"); EQ(n["title"], "Taste"); EQ(n["artist"], "SABRINA CARPENTER"); EQ(n["confidence"], "confirmed");
    n = now("Band - Don't text=\"x\"");
    EQ(n["title"], "Don't text=\"x\""); EQ(n["confidence"], "heuristic");
}
TEST("an API entry with an unusable title is not confirmed") {
    const auto now = [](const char* title) {
        const std::string b = std::string(R"({"data":[{"artist":"A","startTime":900,"endTime":1100,"title":)") + title + "}]}";
        return open({{"trackHistory", answer(b, "application/json")}}, "4366", "metadata")["now_playing"];
    };
    EQ(now("\"T\"")["confidence"], "confirmed"); EQ(now("5")["confidence"], "heuristic"); EQ(now("null")["confidence"], "heuristic");
}
TEST("title encodings are named") {
    const std::string every = std::to_string(adts(4).size());
    const auto enc = [&](const char* t) { const json d = open({{"/a", answer(icy(t), "audio/aac", {{"icy-metaint", every}})}}, "http://h.example/a"); return d["stream"]["icy"]["encoding"].get<std::string>() + " " + std::to_string(d["warnings"].size()); };
    EQ(enc("A - B"), "ascii 0"); EQ(enc("A - B\xC3\xB6"), "utf-8 0"); EQ(enc("Bj\xF6rk - J\xF3ga"), "not utf-8 1"); EQ(enc("Bj\xC3\xB6rk - J\xC3\xB3g\xC3 x"), "damaged utf-8 1");
}
