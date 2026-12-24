#include "sniff/protect.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <set>

namespace sniff {
namespace {

using Block = std::array<std::uint8_t, 16>;

bool has(const std::vector<std::string>& v, const std::string& s) { return std::find(v.begin(), v.end(), s) != v.end(); }

std::uint8_t twice(std::uint8_t v) { return static_cast<std::uint8_t>(v << 1 ^ (v & 0x80 ? 0x1B : 0)); }

struct Boxes {  // the AES substitution table and its inverse, computed once
    std::array<std::uint8_t, 256> s{}, inv{};
    Boxes() {
        std::uint8_t p = 1, q = 1;
        do {
            p = static_cast<std::uint8_t>(p ^ twice(p));  // times 3
            q ^= static_cast<std::uint8_t>(q << 1);       // divided by 3
            q ^= static_cast<std::uint8_t>(q << 2);
            q ^= static_cast<std::uint8_t>(q << 4);
            if (q & 0x80) q ^= 0x09;
            const auto rot = [&](int n) { return static_cast<std::uint8_t>(q << n | q >> (8 - n)); };
            s[p] = static_cast<std::uint8_t>(q ^ rot(1) ^ rot(2) ^ rot(3) ^ rot(4) ^ 0x63);
        } while (p != 1);
        s[0] = 0x63;
        for (int i = 0; i < 256; ++i) inv[s[static_cast<size_t>(i)]] = static_cast<std::uint8_t>(i);
    }
};
const Boxes& boxes() { static const Boxes b; return b; }

std::array<Block, 11> expand(std::string_view key) {
    std::array<std::uint8_t, 176> w{};
    for (size_t i = 0; i < 16; ++i) w[i] = static_cast<std::uint8_t>(key[i]);
    std::uint8_t round = 1;
    for (size_t i = 16; i < 176; i += 4) {
        std::array<std::uint8_t, 4> t{w[i - 4], w[i - 3], w[i - 2], w[i - 1]};
        if (i % 16 == 0) {
            t = {static_cast<std::uint8_t>(boxes().s[t[1]] ^ round), boxes().s[t[2]], boxes().s[t[3]], boxes().s[t[0]]};
            round = twice(round);
        }
        for (size_t k = 0; k < 4; ++k) w[i + k] = w[i + k - 16] ^ t[k];
    }
    std::array<Block, 11> r{};
    for (size_t i = 0; i < 176; ++i) r[i / 16][i % 16] = w[i];
    return r;
}
Block decryptBlock(Block b, const std::array<Block, 11>& rk) {
    const auto add = [&](size_t n) { for (size_t i = 0; i < 16; ++i) b[i] ^= rk[n][i]; };
    add(10);
    for (size_t n = 10; n-- > 0;) {
        Block t;
        for (size_t i = 0; i < 16; ++i) t[(i + 4 * (i % 4)) % 16] = boxes().inv[b[i]];
        b = t;
        add(n);
        if (n == 0) break;
        for (size_t c = 0; c < 16; c += 4) {
            const std::array<std::uint8_t, 4> a{b[c], b[c + 1], b[c + 2], b[c + 3]};
            for (size_t i = 0; i < 4; ++i) {
                const auto mul = [&](size_t k, int f) { const std::uint8_t x = a[(i + k) % 4], x2 = twice(x), x4 = twice(x2), x8 = twice(x4); return static_cast<std::uint8_t>(x8 ^ (f & 4 ? x4 : 0) ^ (f & 2 ? x2 : 0) ^ (f & 1 ? x : 0)); };
                b[c + i] = mul(0, 6) ^ mul(1, 3) ^ mul(2, 5) ^ mul(3, 1);  // 14, 11, 13, 9
            }
        }
    }
    return b;
}

int hex(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }

}  // namespace

std::string aesCbcDecrypt(std::string_view data, std::string_view key, std::string_view iv) {
    if (key.size() != 16 || iv.size() != 16) return {};
    const auto rk = expand(key);
    std::string out(data.size() / 16 * 16, '\0');
    for (size_t i = 0; i < out.size(); i += 16) {
        Block b;
        for (size_t k = 0; k < 16; ++k) b[k] = static_cast<std::uint8_t>(data[i + k]);
        b = decryptBlock(b, rk);
        for (size_t k = 0; k < 16; ++k) out[i + k] = static_cast<char>(b[k] ^ static_cast<std::uint8_t>(i ? data[i + k - 16] : iv[k]));
    }
    return out;
}

std::string segmentIv(const KeyTag& key, long long number) {
    std::string iv(16, '\0');
    if (key.iv.empty()) {
        for (size_t i = 0; i < 8; ++i) iv[15 - i] = static_cast<char>(static_cast<unsigned long long>(number) >> 8 * i & 255);
        return iv;
    }
    std::string h = key.iv;
    if (h.size() < 3 || h.size() > 34 || h[0] != '0' || (h[1] != 'x' && h[1] != 'X')) return {};
    h = std::string(34 - h.size(), '0') + h.substr(2);
    for (size_t i = 0; i < 16; ++i) {
        const int a = hex(h[2 * i]), b = hex(h[2 * i + 1]);
        if (a < 0 || b < 0) return {};
        iv[i] = static_cast<char>(a << 4 | b);
    }
    return iv;
}

KeySystem keySystem(const std::string& format) {
    std::string f = lower(trim(format));
    if (f.empty() || f == "identity") return {"identity", "identity", false};
    if (f.rfind("urn:uuid:", 0) == 0) f = f.substr(9);
    static const struct { const char* value; KeySystem system; } known[] = {
        {"com.apple.streamingkeydelivery", {"fairplay", "Apple FairPlay", true}}, {"94ce86fb-07ff-4f43-adb8-93d2fa968ca2", {"fairplay", "Apple FairPlay", true}},
        {"com.widevine", {"widevine", "Google Widevine", true}}, {"com.widevine.alpha", {"widevine", "Google Widevine", true}}, {"edef8ba9-79d6-4ace-a3c8-27dcd51d21ed", {"widevine", "Google Widevine", true}},
        {"com.microsoft.playready", {"playready", "Microsoft PlayReady", true}}, {"9a04f079-9840-4286-ab92-e65be0885f95", {"playready", "Microsoft PlayReady", true}},
        {"org.w3.clearkey", {"clearkey", "W3C Clear Key", false}}, {"e2719d58-a985-b3c9-781a-b030af78d30e", {"clearkey", "W3C Clear Key", false}},
        {"1077efec-c0b2-4d02-ace3-3c1e52e2fb4b", {"common", "W3C common system id", false}}};  // names no system
    for (const auto& k : known) if (f == k.value) return k.system;
    return {};
}

std::string safeKeyUri(const std::string& address) {
    const std::string uri = trim(address);
    // Only web addresses and relative ones are shown. Any other scheme can hold the key or the asset itself.
    if (const size_t colon = uri.find_first_of(":/?#"); colon != std::string::npos && uri[colon] == ':') {
        const std::string l = lower(uri.substr(0, std::min<size_t>(colon, 16)));
        if (l == "data") return "data: (embedded, " + std::to_string(uri.size()) + " characters, not shown)";
        if (l == "skd") return "skd: (asset name not shown)";
        if (l.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789+-.") != std::string::npos) return "(address not shown)";
        if (l != "http" && l != "https") return l + ": (address not shown)";
    }
    const size_t q = uri.find_first_of("?#");
    std::string s = q == std::string::npos ? uri : uri.substr(0, q) + "?REDACTED";
    const size_t at = s.find('@'), host = s.find("://");
    if (at != std::string::npos && host != std::string::npos && at < s.find('/', host + 3)) s = s.substr(0, host + 3) + s.substr(at + 1);
    return redact(clip(toUtf8(s), 1024));
}

std::string hideKeyUris(const std::string& body) {
    if (body.find("#EXT-X-KEY") == std::string::npos && body.find("#EXT-X-SESSION-KEY") == std::string::npos) return body;
    std::string out;
    for (size_t i = 0; i < body.size();) {
        size_t e = body.find('\n', i);
        e = e == std::string::npos ? body.size() : e + 1;
        const std::string line = body.substr(i, e - i);
        i = e;
        if (line.find("KEY:") == std::string::npos) { out += line; continue; }
        size_t done = 0;
        for (size_t u; (u = line.find("URI=", done)) != std::string::npos;) {
            const bool quoted = u + 4 < line.size() && line[u + 4] == '"';
            const size_t from = u + (quoted ? 5 : 4);
            size_t to = line.find_first_of(quoted ? "\"\r\n" : ",\r\n", from);  // an unterminated value ends with its line
            if (to == std::string::npos) to = line.size();
            out += line.substr(done, from - done) + safeKeyUri(line.substr(from, to - from));
            done = to;
        }
        out += line.substr(done);
    }
    return out;
}

AddressTokens addressTokens(const std::string& url) {
    AddressTokens t;
    const size_t q = url.find('?');
    if (q == std::string::npos) return t;
    const std::string query = url.substr(q + 1, url.find('#', q) - q - 1);
    for (size_t i = 0; i < query.size();) {
        const size_t e = std::min(query.find('&', i), query.size());
        const std::string pair = query.substr(i, e - i), name = lower(pair.substr(0, pair.find('='))), value = pair.find('=') == std::string::npos ? "" : pair.substr(pair.find('=') + 1);
        i = e + 1;
        const bool token = !value.empty() && tokenName(name);
        if (token && t.names.size() < 8 && !has(t.names, name)) t.names.push_back(name);
        const auto number = [](const std::string& s) { return s.empty() || s.size() > 13 || s.find_first_not_of("0123456789") != std::string::npos ? 0LL : std::stoll(s); };
        const auto until = [&](long long n) { if (n > 100000000000LL) n /= 1000; if (n >= 1000000000LL) t.expires = n; };
        if (name == "rj-ttl" || name == "ttl" || name == "x-amz-expires") t.lifetime = number(value);
        else if (name == "exp" || name == "expires" || name == "expiry" || name == "expire" || name == "e") until(number(value));
        for (const char* mark : {"~exp=", "%7eexp=", "%7Eexp=", "~exp%3d", "~exp%3D"})  // Akamai puts its fields into one value
            if (const size_t p = value.find(mark); token && p != std::string::npos) { const size_t b = p + std::string_view(mark).size(); until(number(value.substr(b, value.find_first_not_of("0123456789", b) - b))); }
    }
    if (t.names.empty()) t.expires = t.lifetime = 0;  // a number alone is not a token
    return t;
}

Manifest readManifest(std::string_view body) {
    Manifest m;
    const std::string s(body);
    m.dash = s.substr(0, 4096).find("<MPD") != std::string::npos;
    if (!m.dash) return m;
    int tags = 0;
    for (size_t i = 0; (i = s.find("ContentProtection", i)) != std::string::npos && ++tags < 2000;) {
        i += 17;
        const size_t e = s.find('>', i);
        if (e == std::string::npos) break;
        const std::string tag = s.substr(i, std::min<size_t>(e - i, 4096));
        const bool closing = i >= 18 && s[i - 18] == '/';
        i = e;  // never look at the same text twice
        if (closing) continue;
        const auto attr = [&](const char* name) -> std::string {
            const size_t a = tag.find(name);
            if (a == std::string::npos) return {};
            const size_t q = a + std::string_view(name).size();
            if (q >= tag.size() || (tag[q] != '"' && tag[q] != '\'')) return {};
            const size_t z = tag.find(tag[q], q + 1);
            return z == std::string::npos ? std::string() : tag.substr(q + 1, z - q - 1);
        };
        const std::string id = lower(attr("schemeIdUri="));
        if (id.empty()) continue;
        ++m.protections;
        if (id == "urn:mpeg:dash:mp4protection:2011") { if (const std::string v = lower(attr("value=")); v == "cenc" || v == "cbcs" || v == "cens" || v == "cbc1") m.scheme = v; }
        else if (!has(m.systems, id) && m.systems.size() < 16) m.systems.push_back(clip(id, 128));
    }
    return m;
}

// ---- The section of the report --------------------------------------------------

json protectionJson(const ProtectionInput& in) {
    json evidence = json::array();
    const auto note = [&](const char* kind, const std::string& source, const std::string& text) { if (evidence.size() < 40) evidence.push_back({{"kind", kind}, {"source", source}, {"text", text}}); };
    struct Found { KeySystem system; std::string value; std::vector<std::string> via; bool data = false, address = false; };
    std::vector<Found> systems;
    const auto found = [&](const std::string& value, const char* via, bool data, bool address = false) {
        KeySystem k = keySystem(value);
        if (k.id == "identity" || k.id == "common") return;
        const std::string shown = clip(printable(value), 128);
        for (auto& s : systems) if (k.id.empty() ? s.value == shown : s.system.id == k.id) { if (!has(s.via, via)) s.via.push_back(via); s.data = s.data || data; s.address = s.address && address; return; }
        if (systems.size() < 16) systems.push_back({k, shown, {via}, data, address});
    };

    // Which keys are in force where.
    const Playlist* m = in.media;
    const auto& box = in.raw.protection;
    std::vector<KeyTag> active;
    long long encrypted = 0, clear = 0, key_changes = 0, method_changes = 0;
    std::set<std::string> distinct;
    if (m) {
        const Segment* before = nullptr;
        const auto method = [&](const Segment& s) { return s.keys.empty() ? std::string("NONE") : m->keys[static_cast<size_t>(s.keys.front())].method; };
        const auto uri = [&](const Segment& s) { return s.keys.empty() ? std::string() : m->keys[static_cast<size_t>(s.keys.front())].uri; };
        for (const auto& s : m->segments) {
            ++(s.keys.empty() ? clear : encrypted);
            if (!s.keys.empty()) distinct.insert(uri(s));
            if (before) {
                if (method(*before) != method(s)) ++method_changes;
                else if (uri(*before) != uri(s)) ++key_changes;
            }
            before = &s;
        }
        // The newest segment decides. When it is clear, the last encrypted one says what else the stream uses.
        for (auto s = m->segments.rbegin(); s != m->segments.rend(); ++s)
            if (!s->keys.empty()) { active.clear(); for (int k : s->keys) active.push_back(m->keys[static_cast<size_t>(k)]); break; }
    }
    const bool newest_clear = m && !m->segments.empty() && m->segments.back().keys.empty();
    if (active.empty() && !m && in.master) active = in.master->session_keys;  // the media playlist was not readable
    for (const auto& k : active) {
        const std::string format = k.format.empty() ? "identity" : printable(clip(k.format, 128));
        note("declaration", "playlist", "EXT-X-KEY: method " + printable(k.method) + ", key format " + format + (k.versions.empty() ? "" : ", version " + printable(k.versions)));
        const bool skd = lower(k.uri.substr(0, 4)) == "skd:";
        found(skd && keySystem(k.format).id == "identity" ? "com.apple.streamingkeydelivery" : k.format, skd && keySystem(k.format).id == "identity" ? "key address" : "EXT-X-KEY", false, skd && keySystem(k.format).id == "identity");
        if (skd && keySystem(k.format).id == "identity") note("inference", "playlist", "The key address uses the skd scheme of Apple FairPlay, although the key format does not say so.");
    }
    if (in.master) for (const auto& k : in.master->session_keys) {
        found(k.format, "EXT-X-SESSION-KEY", false);
        note("declaration", "master playlist", "EXT-X-SESSION-KEY: method " + printable(k.method) + ", key format " + (k.format.empty() ? "identity" : printable(clip(k.format, 128))));
    }
    for (const auto& s : in.manifest.systems) { found(s, "ContentProtection", false); note("declaration", "DASH manifest", "ContentProtection " + printable(s)); }
    if (!in.manifest.scheme.empty()) note("declaration", "DASH manifest", "Common Encryption, scheme " + in.manifest.scheme);
    for (const auto& s : box.systems) { found(s, "pssh box", true); note("observation", "MP4 data", "pssh box of " + (keySystem(s).id.empty() ? "an unknown system, " + s : keySystem(s).name)); }
    if (box.encrypted) note("observation", "MP4 data", "The audio is marked as encrypted" + (box.scheme.empty() ? std::string() : ", scheme " + printable(box.scheme)) + ".");
    if (box.sample_aes) note("observation", "MPEG-TS data", "The program map marks the audio as sample encrypted.");
    if (box.scrambled) note("observation", "MPEG-TS data", "Packets are marked as scrambled.");

    const bool observed = box.encrypted || box.sample_aes || box.scrambled;
    const bool whole = !active.empty() && active.front().method.rfind("AES-", 0) == 0;
    // Sample encryption leaves the headers readable. Whole segment encryption does not, so readable audio contradicts it.
    const bool readable = in.raw.codec_certain && !observed && (active.empty() || newest_clear || whole);
    const bool contradicts = readable && !newest_clear && !active.empty();
    if (readable) note("observation", "audio data", contradicts ? "The newest segment is readable without a key, although the playlist declares it as encrypted." : "Audio frames were readable without a key.");
    if (in.decrypted) note("observation", "audio data", in.heard ? "The key made audio out of the newest segment." : "The key made a readable container out of the newest segment. No audio was seen in the part that was read.");
    if (in.attempted && !in.decrypted) note("observation", "audio data", "The key was read, but the result is not audio this program recognizes.");

    const bool drm = std::any_of(systems.begin(), systems.end(), [](const Found& s) { return s.system.drm; });
    const bool unknown_system = std::any_of(systems.begin(), systems.end(), [](const Found& s) { return s.system.id.empty(); });
    const bool clear_key = std::any_of(systems.begin(), systems.end(), [](const Found& s) { return s.system.id == "clearkey"; });
    const auto ordinary = [](const std::string& x) { return x == "AES-128" || x == "SAMPLE-AES" || x == "SAMPLE-AES-CTR"; };
    const bool known_method = !active.empty() && std::all_of(active.begin(), active.end(), [&](const KeyTag& k) { return ordinary(k.method); });
    const bool any = !active.empty() || observed || in.manifest.protections > 0 || !systems.empty();

    std::string kind, confidence = "unavailable", text;
    if (contradicts && !drm) {
        kind = "clear"; confidence = "confirmed"; text = "The playlist declares encryption, but the newest segment is not encrypted.";
    } else if (drm) {
        kind = "drm";
        bool data = false, address = true;
        for (const auto& s : systems) if (s.system.drm) { data = data || s.data; address = address && s.address; }
        confidence = data ? "confirmed" : address ? "inferred" : "declared";
        text = std::string("DRM is ") + (data ? "signaled in the data." : address ? "suggested by the key address." : "declared.") + " This program does not ask for licenses and does not decrypt such streams.";
        if (std::any_of(active.begin(), active.end(), [](const KeyTag& k) { return keySystem(k.format).id == "identity" && lower(k.uri.substr(0, 4)) != "skd:"; })) text += " An ordinary key is offered beside it.";
    } else if (any) {
        // Common Encryption is a known method that DRM systems share, but on its own it names none of them.
        const auto common = [](const std::string& s) { return s == "cenc" || s == "cbcs" || s == "cens" || s == "cbc1"; };
        const bool shared = active.empty() && !clear_key && (common(box.scheme) || common(in.manifest.scheme));
        const bool ordinary_key = (known_method || clear_key || shared || (active.empty() && box.sample_aes)) && !unknown_system && !box.scrambled;
        kind = ordinary_key ? "encrypted" : "unidentified";
        confidence = in.decrypted || observed ? "confirmed" : "declared";
        text = ordinary_key ? (in.decrypted ? in.heard ? "Ordinary encryption. The key is available and opens the audio." : "Ordinary encryption. The key is available and opens the data." : shared ? "Common Encryption. No key system is named, so DRM is neither shown nor ruled out." : "Ordinary encryption. No DRM system is named.") : "The stream is protected in a way this program does not know. That alone is not evidence of DRM.";
    } else if (readable) {
        kind = "clear"; confidence = "confirmed"; text = "The audio is readable without a key.";
    } else if (!in.read && !in.blocked.empty()) {
        kind = "unchecked"; text = in.blocked;
    } else {
        kind = "not_signaled"; text = "No known sign of encryption or DRM was found, and no audio was confirmed. That does not prove that the stream is unprotected." + (in.blocked.empty() ? "" : " " + in.blocked);
    }
    if (in.by_browser) text += (text.empty() ? "" : " ") + std::string("The browser refused the request. That is a limit of web pages and says nothing about protection.");
    if (newest_clear && !active.empty()) text += " The newest segment itself is not encrypted.";

    json list = json::array(), methods = json::array(), keys = json::array(), auth = json::array(), tokens = json::array();
    for (const auto& s : systems)
        list.push_back({{"id", s.system.id.empty() ? json(nullptr) : json(s.system.id)}, {"name", s.system.id.empty() ? "Unknown system " + s.value : s.system.name}, {"drm", s.system.id.empty() ? json(nullptr) : json(s.system.drm)},
                        {"via", s.via}, {"confidence", s.data ? "confirmed" : s.address ? "inferred" : "declared"}});
    std::string iv;
    for (const auto& k : active) {
        const std::string id = keySystem(k.format).id;
        const std::string how = !k.iv.empty() ? (segmentIv(k, 0).empty() ? "invalid" : "explicit") : id == "identity" && k.method != "SAMPLE-AES-CTR" ? "derived" : box.iv_size >= 0 ? "in_container" : "not_stated";
        if (iv.empty()) iv = how;
        if (std::find(methods.begin(), methods.end(), json(printable(k.method))) == methods.end()) methods.push_back(printable(k.method));
        keys.push_back({{"method", printable(k.method)}, {"format", k.format.empty() ? "identity" : printable(clip(k.format, 128))}, {"format_stated", !k.format.empty()}, {"versions", k.versions.empty() ? json(nullptr) : json(printable(k.versions))},
                        {"system", id.empty() ? json(nullptr) : json(id)}, {"address", k.uri.empty() ? json(nullptr) : json(safeKeyUri(k.uri))}, {"iv", how}});
    }
    if (iv.empty() && box.iv_size >= 0) iv = "in_container";
    for (const auto& a : in.access)
        auth.push_back({{"where", a.where}, {"status", a.status}, {"scheme", a.scheme.empty() ? json(nullptr) : json(a.scheme)}, {"required", a.status == 401 ? json(true) : json(nullptr)}});
    for (const auto& t : in.tokens)
        tokens.push_back({{"where", t.where}, {"parameters", t.tokens.names}, {"lifetime_s", t.tokens.lifetime ? json(t.tokens.lifetime) : json(nullptr)}, {"expires_at", t.tokens.expires ? json(isoUtc(t.tokens.expires)) : json(nullptr)},
                          {"expiring", t.tokens.lifetime || t.tokens.expires ? json(true) : json(nullptr)}, {"confidence", "inferred"}});
    const bool headers = in.raw.codec_certain && !readable;
    const std::string how = readable ? "clear" : in.decrypted ? (in.heard ? "decrypted" : "container_only") : headers ? "headers_only" : "none";
    const std::string scheme = !box.scheme.empty() ? printable(box.scheme) : in.manifest.scheme;
    return {{"class", kind}, {"confidence", confidence}, {"note", text}, {"methods", methods}, {"scheme", scheme.empty() ? json(nullptr) : json(scheme)}, {"systems", list}, {"keys", keys}, {"iv", iv.empty() ? json(nullptr) : json(iv)},
            {"key_endpoint", {{"state", in.key.state}, {"status", in.key.status ? json(in.key.status) : json(nullptr)}, {"note", in.key.note}, {"exchange", in.key.exchange < 0 ? json(nullptr) : json(in.key.exchange)}}},
            {"decryption", {{"attempted", in.attempted}, {"verified", in.decrypted}, {"iv_fits", in.decrypted ? json(in.iv_fits) : json(nullptr)}}},
            {"segments", {{"encrypted", encrypted}, {"clear", clear}, {"distinct_keys", distinct.size()}, {"key_changes", key_changes}, {"encryption_changes", method_changes}, {"rotating", encrypted > 0 ? json(distinct.size() > 1) : json(nullptr)}}},
            {"inspection", {{"possible", how != "none"}, {"how", how}}},
            {"authorization", auth}, {"tokens", tokens}, {"evidence", evidence}, {"browser_blocked", in.by_browser}, {"headers_hidden", in.headers_hidden}};
}

}  // namespace sniff
