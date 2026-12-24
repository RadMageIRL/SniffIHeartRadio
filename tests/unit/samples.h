// Small synthetic audio and a transport that serves it. Only headers are real; the audio inside is filler.
#pragma once
#include "sniff/audio.h"
#include "sniff/diagnostics.h"
#include "test.h"

namespace {  // a copy for each test file, and not every file uses all of it
using namespace sniff;
[[maybe_unused]] std::string be(unsigned v, int n) { std::string s; while (n-- > 0) s += static_cast<char>(v >> 8 * n & 255); return s; }
[[maybe_unused]] std::string adts(int n, int rate_index = 4, int channels = 2, size_t len = 371) {
    std::string out;
    for (int i = 0; i < n; ++i) {
        std::string f = {'\xFF', '\xF1', static_cast<char>(0x40 | rate_index << 2 | channels >> 2), static_cast<char>((channels & 3) << 6 | static_cast<int>(len >> 11)),
                         static_cast<char>(len >> 3 & 255), static_cast<char>((len & 7) << 5 | 0x1F), '\xFC'};
        out += f + std::string(len - 7, 'a');
    }
    return out;
}
[[maybe_unused]] std::string mpeg(int n, unsigned char second, unsigned char third, size_t len, unsigned char fourth = 0) {
    std::string out;
    for (int i = 0; i < n; ++i) out += std::string("\xFF") + static_cast<char>(second) + static_cast<char>(third) + static_cast<char>(fourth) + std::string(len - 4, 'a');
    return out;
}
[[maybe_unused]] std::string mp3(int n) { return mpeg(n, 0xFB, 0x90, 417); }  // MPEG-1 layer 3, 128 kbps, 44.1 kHz
[[maybe_unused]] std::string packet(int pid, bool start, std::string payload) {
    std::string p = "\x47" + be((start ? 0x4000u : 0u) | static_cast<unsigned>(pid), 2);
    const size_t room = 184;
    if (payload.size() < room) { const size_t pad = room - payload.size() - 1; p += '\x30'; p += static_cast<char>(pad); if (pad) p += '\0' + std::string(pad - 1, '\xFF'); } else p += '\x10';
    return p + payload.substr(0, room);
}
[[maybe_unused]] std::string transport(int type, const std::string& es) {
    const auto table = [](int id, const std::string& body) { return std::string(1, '\0') + static_cast<char>(id) + be(0xB000u | static_cast<unsigned>(body.size() + 4), 2) + body + "crc."; };
    std::string out = packet(0, true, table(0, be(1, 2) + "\xC1" + be(0, 2) + be(1, 2) + be(0xE100, 2)));
    out += packet(0x100, true, table(2, be(1, 2) + "\xC1" + be(0, 2) + be(0xE101, 2) + be(0xF000, 2) + static_cast<char>(type) + be(0xE101, 2) + be(0xF000, 2)));
    std::string pes = be(1, 3) + "\xC0" + be(0, 2) + "\x80" + be(0, 2) + es;
    for (size_t i = 0; i < pes.size(); i += 184) out += packet(0x101, i == 0, pes.substr(i, 184));
    return out;
}
[[maybe_unused]] std::string box(const char* type, const std::string& in) { return be(static_cast<unsigned>(in.size() + 8), 4) + type + in; }
[[maybe_unused]] std::string initSegment() {
    const std::string config = std::string("\x05\x02\x12\x10", 4), decoder = std::string("\x04\x11\x40\x15", 4) + std::string(11, '\0') + config;
    const std::string esds = box("esds", std::string(4, '\0') + "\x03" + static_cast<char>(decoder.size() + 3) + std::string(3, '\0') + decoder);
    const std::string entry = box("mp4a", std::string(6, '\0') + be(1, 2) + std::string(8, '\0') + be(2, 2) + be(16, 2) + be(0, 4) + be(44100, 2) + be(0, 2) + esds);
    return box("ftyp", "iso5") + box("moov", box("trak", box("mdia", box("minf", box("stbl", box("stsd", be(0, 4) + be(1, 4) + entry))))));
}
[[maybe_unused]] std::string name(const AudioFormat& f) { return f.codec + "/" + f.container + (f.certain ? "" : "?"); }
[[maybe_unused]] std::string means(const Claim& c) { return c.codec + "/" + c.container; }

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
[[maybe_unused]] HttpResponse answer(std::string body, const char* type, std::vector<std::pair<std::string, std::string>> extra = {}) {
    HttpResponse r; r.status = 200; r.body = std::move(body); r.headers = std::move(extra);
    if (*type) r.headers.emplace_back("content-type", type);
    return r;
}
[[maybe_unused]] json open(std::vector<std::pair<std::string, HttpResponse>> by, const char* url, const char* kind = "stream") {
    Serve t; t.by = std::move(by); CancelToken c;
    return runnerFor(kind)({t, [] { return 1000LL; }, c, [](int) {}, {}, {}, {}}, url, {});
}
[[maybe_unused]] std::string icy(const std::string& title) {
    std::string meta = "StreamTitle='" + title + "';", audio = adts(4);
    meta.resize((meta.size() + 15) / 16 * 16, '\0');
    return audio + static_cast<char>(meta.size() / 16) + meta + audio;
}
[[maybe_unused]] const char* const kList = "application/vnd.apple.mpegurl";
[[maybe_unused]] std::string playlist(const char* before, const char* seg) { return std::string("#EXTM3U\n#EXT-X-TARGETDURATION:9\n") + before + "#EXTINF:9,\n" + seg + "\n"; }
}  // namespace
