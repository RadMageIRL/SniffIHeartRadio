#include "sniff/audio.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdint>

#include "sniff/parse.h"

namespace sniff {
namespace {

using View = std::string_view;
unsigned u8(View d, size_t i) { return i < d.size() ? static_cast<unsigned char>(d[i]) : 0; }
unsigned be(View d, size_t i, int n) { unsigned v = 0; while (n-- > 0) v = v << 8 | u8(d, i++); return v; }
unsigned le(View d, size_t i, int n) { unsigned v = 0; for (int k = n; k-- > 0;) v = v << 8 | u8(d, i + static_cast<size_t>(k)); return v; }

constexpr int kAacRate[13] = {96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350};
constexpr int kRun = 4;               // headers that must lead to each other
constexpr size_t kSearch = 16 * 1024;

struct Frame { size_t len = 0; int rate = 0, channels = 0, samples = 0, kbps = 0; const char* codec = ""; const char* profile = ""; };

Frame adts(View d) {
    Frame f;
    if (d.size() < 7 || u8(d, 0) != 0xFF || (u8(d, 1) & 0xF6) != 0xF0 || (u8(d, 2) >> 2 & 15) > 12) return f;
    static const char* const kProfile[4] = {"Main", "LC", "SSR", "LTP"};
    const size_t len = (u8(d, 3) & 3) << 11 | u8(d, 4) << 3 | u8(d, 5) >> 5;
    if (len <= 7) return f;
    const int ch = static_cast<int>((u8(d, 2) & 1) << 2 | u8(d, 3) >> 6);
    return {len, kAacRate[u8(d, 2) >> 2 & 15], ch == 7 ? 8 : ch, 1024 * static_cast<int>((u8(d, 6) & 3) + 1), 0, "aac", kProfile[u8(d, 2) >> 6]};
}
Frame loas(View d) {
    if (d.size() < 3 || u8(d, 0) != 0x56 || (u8(d, 1) & 0xE0) != 0xE0) return {};
    const size_t n = (u8(d, 1) & 31) << 8 | u8(d, 2);
    return n < 4 ? Frame{} : Frame{n + 3, 0, 0, 0, 0, "aac", ""};
}
Frame mpeg(View d) {
    static const int kV1L1[15] = {0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448};
    static const int kV1L2[15] = {0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384};
    static const int kV1L3[15] = {0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320};
    static const int kV2L1[15] = {0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256};
    static const int kV2[15] = {0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160};
    static const int kRate[3] = {44100, 48000, 32000};
    if (d.size() < 4 || u8(d, 0) != 0xFF || (u8(d, 1) & 0xE0) != 0xE0) return {};
    const unsigned ver = u8(d, 1) >> 3 & 3, lay = u8(d, 1) >> 1 & 3, br = u8(d, 2) >> 4, sr = u8(d, 2) >> 2 & 3;
    if (ver == 1 || lay == 0 || sr == 3 || br == 0 || br == 15) return {};
    const bool v1 = ver == 3;
    const int kbps = lay == 3 ? (v1 ? kV1L1 : kV2L1)[br] : !v1 ? kV2[br] : (lay == 2 ? kV1L2 : kV1L3)[br];
    const int rate = kRate[sr] >> (v1 ? 0 : ver == 2 ? 1 : 2), pad = static_cast<int>(u8(d, 2) >> 1 & 1);
    const int samples = lay == 3 ? 384 : lay == 1 && !v1 ? 576 : 1152;
    const int len = lay == 3 ? (12000 * kbps / rate + pad) * 4 : samples / 8 * kbps * 1000 / rate + pad;
    static const char* const kCodec[4] = {"", "mp3", "mp2", "mp1"};
    return {static_cast<size_t>(len), rate, u8(d, 3) >> 6 == 3 ? 1 : 2, samples, kbps, kCodec[lay], v1 ? "MPEG-1" : ver == 2 ? "MPEG-2" : "MPEG-2.5"};
}
Frame ac3(View d) {
    static const int kKbps[19] = {32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512, 576, 640};
    static const int kRate[3] = {48000, 44100, 32000}, kCh[8] = {2, 1, 2, 3, 3, 4, 4, 5};
    if (d.size() < 7 || u8(d, 0) != 0x0B || u8(d, 1) != 0x77) return {};
    const unsigned bsid = u8(d, 5) >> 3, sr = u8(d, 4) >> 6;
    if (bsid > 10 && bsid <= 16) {
        const size_t len = (((u8(d, 2) & 7) << 8 | u8(d, 3)) + 1) * 2;
        return {len, sr < 3 ? kRate[sr] : 0, kCh[u8(d, 4) >> 1 & 7], sr < 3 ? std::array{256, 512, 768, 1536}[u8(d, 4) >> 4 & 3] : 0, 0, "e-ac-3", ""};
    }
    const unsigned code = u8(d, 4) & 63;
    if (bsid > 10 || sr == 3 || code > 37) return {};
    const int kbps = kKbps[code >> 1];
    const int words = sr == 0 ? kbps * 2 : sr == 2 ? kbps * 3 : kbps * 320 / 147 + static_cast<int>(code & 1);
    return {static_cast<size_t>(words) * 2, kRate[sr], kCh[u8(d, 6) >> 5], 1536, kbps, "ac-3", ""};
}

// Two bytes that look like a frame header turn up by chance in any compressed
// audio, so only headers that lead to each other and describe one format count.
bool frames(View d, AudioFormat& f) {
    struct Kind { Frame (*read)(View); const char* container; const char* name; };
    static const Kind kinds[] = {{adts, "adts", "ADTS"}, {mpeg, "mpeg audio", "MPEG audio"}, {ac3, "ac-3", "AC-3"}, {loas, "loas", "LOAS"}};
    for (size_t i = 0; i + 4 <= std::min(d.size(), kSearch); ++i) {
        for (const Kind& k : kinds) {
            const Frame a = k.read(d.substr(i));
            if (!a.len) continue;
            size_t at = i, bytes = 0;
            double time = 0;
            int n = 0;
            bool fixed = a.kbps > 0;
            while (at < d.size()) {
                const Frame b = k.read(d.substr(at));
                if (!b.len || std::string_view(b.codec) != a.codec || b.rate != a.rate) break;
                ++n;
                fixed = fixed && b.kbps == a.kbps;
                if (at + b.len <= d.size() && b.rate) { bytes += b.len; time += static_cast<double>(b.samples) / b.rate; }
                at += b.len;
            }
            // Short pieces are accepted from their first byte only, and only as likely.
            if (n < kRun && !(i == 0 && n >= 2 && f.frames == 0)) continue;
            f = {};
            f.container = k.container; f.codec = a.codec; f.profile = a.profile;
            f.sample_rate = a.rate; f.channels = a.channels; f.frames = n; f.certain = f.codec_certain = n >= kRun;
            if (fixed) f.header_kbps = a.kbps;
            if (time > 0) { f.seconds = time; f.kbps = static_cast<double>(bytes) * 8 / time / 1000; }
            f.evidence = std::to_string(n) + " consecutive " + k.name + " frame headers" + (i ? " from byte " + std::to_string(i) : "");
            if (f.certain) return true;
        }
    }
    return f.frames > 0;
}

void streamInfo(View d, AudioFormat& f) {  // the 34 bytes of FLAC STREAMINFO
    if (d.size() < 14) return;
    f.sample_rate = static_cast<int>(be(d, 10, 3) >> 4);
    f.channels = static_cast<int>(u8(d, 12) >> 1 & 7) + 1;
}

void ogg(View d, AudioFormat& f) {
    f.container = "ogg";
    f.certain = true;
    const View p = d.substr(std::min(d.size(), 27 + static_cast<size_t>(u8(d, 26))));
    f.evidence = "an Ogg page whose first packet does not name a known codec";
    if (p.substr(0, 8) == "OpusHead") { f.codec = "opus"; f.channels = static_cast<int>(u8(p, 9)); f.sample_rate = 48000; }
    else if (p.substr(0, 7) == "\x01vorbis") { f.codec = "vorbis"; f.channels = static_cast<int>(u8(p, 11)); f.sample_rate = static_cast<int>(le(p, 12, 4)); }
    else if (p.substr(0, 5) == "\x7F" "FLAC") { f.codec = "flac"; streamInfo(p.substr(std::min<size_t>(17, p.size())), f); }
    else if (p.substr(0, 8) == "Speex   ") f.codec = "speex";
    f.codec_certain = !f.codec.empty();
    if (f.codec_certain) f.evidence = "the " + f.codec + " header in the first Ogg page";
}

// MPEG-TS: the program map names the codec, the audio packets confirm it.
bool transport(View d, AudioFormat& f) {
    size_t s = 0;
    while (s < 188 && !(u8(d, s) == 0x47 && u8(d, s + 188) == 0x47 && u8(d, s + 376) == 0x47)) ++s;
    if (s == 188 || d.size() < s + 377) return false;
    f.container = "mpeg-ts";
    f.certain = true;
    f.evidence = "transport stream packets";
    int map = -1, pid = -1, type = 0;
    std::string es;
    for (; s + 188 <= d.size(); s += 188) {
        const View p = d.substr(s, 188);
        if (u8(p, 0) != 0x47) break;
        const int id = static_cast<int>(be(p, 1, 2) & 0x1FFF);
        const bool start = u8(p, 1) & 0x40;
        if (id == pid && u8(p, 3) & 0xC0) { f.protection.scrambled = true; continue; }
        size_t at = 4;
        if (u8(p, 3) & 0x20) at += 1 + u8(p, 4);
        if (!(u8(p, 3) & 0x10) || at >= 188) continue;
        View b = p.substr(at);
        if (start && (id == 0 || id == map)) {
            b.remove_prefix(std::min<size_t>(1 + u8(b, 0), b.size()));
            const size_t end = std::min<size_t>(b.size(), 3 + (be(b, 1, 2) & 0xFFF));
            if (id == 0 && u8(b, 0) == 0) {
                for (size_t i = 8; i + 8 <= end && map < 0; i += 4)
                    if (be(b, i, 2)) map = static_cast<int>(be(b, i + 2, 2) & 0x1FFF);
            } else if (id == map && u8(b, 0) == 2 && pid < 0) {
                for (size_t i = 12 + (be(b, 10, 2) & 0xFFF); i + 9 <= end; i += 5 + (be(b, i + 3, 2) & 0xFFF)) {
                    const int t = static_cast<int>(u8(b, i));
                    if (t == 0x1B || t == 0x24 || t == 0x02 || t == 0xDB) f.video = true;
                    else if (pid < 0 && (t == 0xCF || t == 0xC1 || t == 0xC2 || t == 3 || t == 4 || t == 0x0F || t == 0x11 || t == 0x81 || t == 0x87 || t == 6)) { type = t; pid = static_cast<int>(be(b, i + 1, 2) & 0x1FFF); }
                }
            }
        } else if (id == pid) {
            if (start && be(b, 0, 3) == 1) b.remove_prefix(std::min<size_t>(9 + u8(b, 8), b.size()));
            es += b;
        }
    }
    f.protection.sample_aes = type == 0xCF || type == 0xC1 || type == 0xC2;  // the types Apple assigned to sample encryption
    f.codec = type == 0x0F || type == 0x11 || type == 0xCF ? "aac" : type == 0x81 || type == 0xC1 ? "ac-3" : type == 0x87 || type == 0xC2 ? "e-ac-3" : "";
    AudioFormat in;
    if (frames(es, in)) {
        in.container = f.container; in.video = f.video; in.protection = f.protection;
        in.evidence = "the program map and " + in.evidence;
        in.codec_certain = in.codec_certain || in.codec == f.codec;
        in.certain = true;
        f = in;
    } else if (!f.codec.empty()) f.evidence = "only the stream type in the program map, no audio frames";  // a label, not the audio
    return true;
}

// ---- MP4 ---------------------------------------------------------------------
void esds(View d, AudioFormat& f) {
    const auto open = [&](unsigned tag) {
        if (u8(d, 0) != tag || d.size() < 2) return false;
        size_t i = 1;
        while (i < 4 && u8(d, i) & 0x80) ++i;
        d.remove_prefix(std::min(i + 1, d.size()));
        return true;
    };
    d.remove_prefix(std::min<size_t>(4, d.size()));
    if (!open(3)) return;
    d.remove_prefix(std::min<size_t>(3, d.size()));
    if (!open(4)) return;
    const unsigned oti = u8(d, 0);
    if (oti == 0x69 || oti == 0x6B) { f.codec = "mp3"; return; }
    if (oti != 0x40 && (oti < 0x66 || oti > 0x68)) return;
    f.codec = "aac";
    d.remove_prefix(std::min<size_t>(13, d.size()));
    if (!open(5) || d.size() < 2) return;
    size_t bit = 0;
    const auto bits = [&](int n) { unsigned v = 0; while (n-- > 0) { v = v << 1 | (u8(d, bit / 8) >> (7 - bit % 8) & 1); ++bit; } return v; };
    const auto rate = [&] { const unsigned i = bits(4); return i == 15 ? static_cast<int>(bits(24)) : i < 13 ? kAacRate[i] : 0; };
    unsigned type = bits(5);
    if (type == 31) type = 32 + bits(6);
    if (const int r = rate()) f.sample_rate = r;
    if (const unsigned c = bits(4)) f.channels = c == 7 ? 8 : static_cast<int>(c);
    if (type == 5 || type == 29) { if (const int r = rate()) f.sample_rate = r; }
    f.profile = type == 2 ? "LC" : type == 5 ? "HE-AAC" : type == 29 ? "HE-AAC v2" : type == 42 ? "xHE-AAC" : type == 1 ? "Main" : "";
}
// An encrypted track keeps its real format, the scheme and the IV size in a "sinf" box.
void protectedTrack(View d, AudioFormat& f, int depth) {
    while (d.size() >= 8) {
        size_t n = be(d, 0, 4);
        if (n < 8 || n > d.size()) n = d.size();
        const View type = d.substr(4, 4), in = d.substr(8, n - 8);
        if (depth < 4 && (type == "sinf" || type == "schi")) protectedTrack(in, f, depth + 1);
        else if (type == "frma" && f.codec.empty()) { const View e = in.substr(0, 4); f.codec = e == "ac-3" ? "ac-3" : e == "ec-3" ? "e-ac-3" : e == "Opus" ? "opus" : e == "fLaC" ? "flac" : ""; }
        else if (type == "schm" && in.size() >= 8) f.protection.scheme = printable(in.substr(4, 4));
        else if (type == "tenc" && in.size() >= 8) { f.protection.encrypted = u8(in, 6) != 0; f.protection.iv_size = static_cast<int>(u8(in, 7)); }
        d.remove_prefix(n);
    }
}
void boxes(View d, AudioFormat& f, int depth) {
    while (d.size() >= 8) {
        size_t n = be(d, 0, 4);
        const View type = d.substr(4, 4);
        if (n < 8 || n > d.size()) n = d.size();
        const View in = d.substr(8, n - 8);
        if (type == "pssh" && in.size() >= 20) {
            static const char* const H = "0123456789abcdef";
            std::string id;
            for (size_t i = 4; i < 20; ++i) { if (i == 8 || i == 10 || i == 12 || i == 14) id += '-'; id += H[u8(in, i) >> 4]; id += H[u8(in, i) & 15]; }
            auto& s = f.protection.systems;
            if (s.size() < 16 && std::find(s.begin(), s.end(), id) == s.end()) s.push_back(id);
        } else if (depth < 8 && (type == "moof" || type == "moov" || type == "trak" || type == "mdia" || type == "minf" || type == "stbl")) boxes(in, f, depth + 1);
        else if (type == "stsd" && in.size() > 16) {
            const View e = in.substr(12, 4);
            if (e == "avc1" || e == "avc3" || e == "hvc1" || e == "hev1") f.video = true;
            else if (f.codec.empty() && (e == "mp4a" || e == "ac-3" || e == "ec-3" || e == "Opus" || e == "fLaC" || e == "enca") && in.size() >= 44) {
                f.channels = static_cast<int>(be(in, 32, 2));
                f.sample_rate = static_cast<int>(be(in, 40, 2));
                f.protection.encrypted = e == "enca";
                f.codec = e == "ac-3" ? "ac-3" : e == "ec-3" ? "e-ac-3" : e == "Opus" ? "opus" : e == "fLaC" ? "flac" : "";
                for (View c = in.substr(44); c.size() >= 8;) {
                    size_t m = be(c, 0, 4);
                    if (m < 8 || m > c.size()) m = c.size();
                    if (c.substr(4, 4) == "esds") esds(c.substr(8, m - 8), f);
                    c.remove_prefix(m);
                }
                if (e == "enca") protectedTrack(in.substr(44), f, 0);
                f.codec_certain = !f.codec.empty();
                f.evidence = "the sample description in the MP4 header";
            }
        }
        d.remove_prefix(n);
    }
}

bool startsText(View d, AudioFormat& f) {
    const std::string s = lower(trim(d.substr(0, 512)));
    if (s.rfind("<!doctype", 0) == 0 || s.rfind("<html", 0) == 0 || s.rfind("<head", 0) == 0 || s.rfind("<body", 0) == 0) f.other = "web page";
    else if (s.size() > 3 && std::all_of(s.begin(), s.end(), [](unsigned char c) { return (c >= 0x20 && c < 0x7F) || c == '\n' || c == '\r' || c == '\t'; })) f.other = "text";
    return !f.other.empty();
}

}  // namespace

AudioFormat detectAudio(View d) {
    AudioFormat f;
    for (int i = 0; i < 8 && d.size() >= 10 && d.substr(0, 3) == "ID3"; ++i) {
        const size_t n = 10 + ((u8(d, 6) & 127) << 21 | (u8(d, 7) & 127) << 14 | (u8(d, 8) & 127) << 7 | (u8(d, 9) & 127));
        d.remove_prefix(std::min(n, d.size()));
    }
    if (d.size() < 4 || startsText(d, f)) return f;
    if (d.substr(0, 4) == "OggS") { ogg(d, f); return f; }
    if (d.substr(0, 4) == "fLaC") {
        f.container = f.codec = "flac"; f.certain = f.codec_certain = true; f.evidence = "the FLAC stream marker";
        streamInfo(d.substr(std::min<size_t>(8, d.size())), f);
        return f;
    }
    const View box = d.size() >= 8 ? d.substr(4, 4) : View();
    for (const char* b : {"ftyp", "styp", "moof", "sidx", "moov", "emsg", "prft"})
        if (box == b) {
            f.container = "mp4"; f.certain = true; f.evidence = "MP4 boxes";
            boxes(d, f, 0);
            f.needs_init = f.codec.empty();
            return f;
        }
    if (transport(d, f) || frames(d, f)) return f;
    if (const size_t p = d.substr(0, kSearch).find(View("OggS\0", 5)); p != View::npos) {
        f.container = "ogg"; f.certain = true; f.evidence = "an Ogg page from byte " + std::to_string(p) + "; the codec is named only at the start of the stream";
    }
    return f;
}

// ---- Declarations --------------------------------------------------------------

Claim claimFromContentType(const std::string& type) {
    const std::string t = trim(lower(type.substr(0, type.find(';'))));
    static const struct { const char* type; Claim claim; } known[] = {
        {"audio/aac", {"aac", ""}}, {"audio/aacp", {"aac", ""}}, {"audio/x-aac", {"aac", ""}}, {"audio/mpeg", {"mp3", ""}}, {"audio/mp3", {"mp3", ""}},
        {"audio/x-mpeg", {"mp3", ""}}, {"audio/ogg", {"", "ogg"}}, {"application/ogg", {"", "ogg"}}, {"audio/opus", {"opus", ""}}, {"audio/flac", {"flac", ""}},
        {"audio/x-flac", {"flac", ""}}, {"audio/ac3", {"ac-3", ""}}, {"audio/eac3", {"e-ac-3", ""}}, {"video/mp2t", {"", "mpeg-ts"}}, {"audio/mp4", {"", "mp4"}}, {"video/mp4", {"", "mp4"}}};
    for (const auto& k : known) if (t == k.type) return k.claim;
    return {};
}
Claim claimFromCodecs(const std::string& codecs) {
    for (size_t i = 0; i < codecs.size();) {
        const size_t e = std::min(codecs.find(',', i), codecs.size());
        const std::string c = lower(trim(std::string_view(codecs).substr(i, e - i)));
        i = e + 1;
        if (c == "mp4a.40.34" || c == "mp4a.69" || c == "mp4a.6b" || c == "mp3") return {"mp3", ""};
        if (c.rfind("mp4a.40", 0) == 0 || c == "mp4a.66" || c == "mp4a.67" || c == "mp4a.68") return {"aac", ""};
        if (c == "ac-3") return {"ac-3", ""};
        if (c == "ec-3") return {"e-ac-3", ""};
        if (c == "opus" || c == "flac" || c == "vorbis") return {c, ""};
    }
    return {};
}
Claim hintFromUrl(const std::string& url) {
    std::string p = lower(url.substr(0, url.find_first_of("?#")));
    const size_t host = p.find("://");
    p = host == std::string::npos ? p : p.substr(std::min(p.find('/', host + 3), p.size()));
    const std::string file = p.substr(p.rfind('/') == std::string::npos ? 0 : p.rfind('/') + 1);
    const std::string ext = file.rfind('.') == std::string::npos ? "" : file.substr(file.rfind('.') + 1);
    if (ext == "ts") return {"", "mpeg-ts"};
    if (ext == "ogg") return {"", "ogg"};
    if (ext == "m4a" || ext == "m4s" || ext == "mp4") return {"", "mp4"};
    for (const char* c : {"mp3", "aac", "aacp", "opus", "flac"}) if (ext == c) return {std::string(c).substr(0, c[0] == 'a' ? 3 : 4), ""};
    const auto word = [&](const std::string& w) {  // "isaac" is not a codec
        for (size_t i = 0; (i = p.find(w, i)) != std::string::npos; ++i) {
            const auto letter = [&](size_t k) { return k < p.size() && std::isalpha(static_cast<unsigned char>(p[k])); };
            if (!(i > 0 && letter(i - 1)) && !letter(i + w.size())) return true;
        }
        return false;
    };
    const bool aac = word("aac") || word("aacp"), mp3 = word("mp3");
    return aac != mp3 ? Claim{aac ? "aac" : "mp3", ""} : Claim{};
}
bool agrees(const Claim& c, const AudioFormat& f) {
    if (!c.container.empty() && !f.container.empty() && c.container != f.container) return false;
    if (c.codec.empty() || f.codec.empty()) return true;
    return c.codec == f.codec || (c.codec == "mp3" && (f.codec == "mp2" || f.codec == "mp1"));  // audio/mpeg covers all layers
}

Verdict judge(const Claim& c, const AudioFormat& f) {
    if (c.codec.empty() && c.container.empty()) return Verdict::None;
    if (!f.other.empty()) return Verdict::Mismatch;  // a web page or text where audio was declared
    if (f.certain && !c.container.empty() && c.container != f.container) return Verdict::Mismatch;
    if (!f.codec_certain) return Verdict::Unverified;
    return agrees(c, f) ? Verdict::Match : Verdict::Mismatch;
}

std::string withoutIcy(View body, size_t metaint) {
    if (metaint == 0) return std::string(body);
    std::string out;
    for (size_t i = 0; i < body.size();) {
        out += body.substr(i, metaint);
        i += metaint;
        if (i < body.size()) i += 1 + u8(body, i) * size_t{16};
    }
    return out;
}

}  // namespace sniff
