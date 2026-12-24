#include "sniff/result.h"

#include <array>
#include <cctype>
#include <cmath>
#include <cstring>
#include <ctime>
#include <stdexcept>

namespace sniff {

const char* errorName(ErrorCode c) {
    switch (c) {
        case ErrorCode::None: return "none";
        case ErrorCode::InvalidInput: return "invalid_input";
        case ErrorCode::BlockedDestination: return "blocked_destination";
        case ErrorCode::Dns: return "dns";
        case ErrorCode::Connect: return "connect";
        case ErrorCode::Tls: return "tls";
        case ErrorCode::Timeout: return "timeout";
        case ErrorCode::Cancelled: return "cancelled";
        case ErrorCode::Network: return "network";
        case ErrorCode::TooLarge: return "too_large";
        case ErrorCode::TooManyRedirects: return "too_many_redirects";
        case ErrorCode::BadRedirect: return "bad_redirect";
        case ErrorCode::HttpStatus: return "http_status";
        case ErrorCode::NoContent: return "no_content";
        case ErrorCode::ParseError: return "parse_error";
        case ErrorCode::UnexpectedShape: return "unexpected_shape";
        case ErrorCode::Unsupported: return "unsupported";
        case ErrorCode::NotFound: return "not_found";
        case ErrorCode::Io: return "io";
        case ErrorCode::Internal: return "internal";
        case ErrorCode::BrowserBlocked: return "browser_blocked";
    }
    return "internal";
}

json toJson(const Error& e) {
    if (!e) return nullptr;
    return {{"code", errorName(e.code)}, {"message", e.message}};
}

const char* confidenceName(Confidence c) {
    switch (c) {
        case Confidence::Confirmed: return "confirmed";
        case Confidence::Heuristic: return "heuristic";
        case Confidence::Stale: return "stale";
        case Confidence::Unavailable: return "unavailable";
    }
    return "unavailable";
}

long long systemNow() { return static_cast<long long>(std::time(nullptr)); }

static std::string stamp(long long epoch, bool utc, const char* fmt) {
    std::time_t t = static_cast<std::time_t>(epoch);
    std::tm tm{};
#ifdef _WIN32
    if ((utc ? gmtime_s(&tm, &t) : localtime_s(&tm, &t)) != 0) return {};
#else
    if (!(utc ? gmtime_r(&t, &tm) : localtime_r(&t, &tm))) return {};
#endif
    char b[40];
    return std::strftime(b, sizeof b, fmt, &tm) ? std::string(b) : std::string();
}
std::string isoUtc(long long epoch) { return stamp(epoch, true, "%Y-%m-%dT%H:%M:%SZ"); }
std::string isoLocal(long long epoch) { return stamp(epoch, false, "%Y-%m-%dT%H:%M:%S"); }

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string trim(std::string_view s) {
    auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!s.empty() && space(s.front())) s.remove_prefix(1);
    while (!s.empty() && space(s.back())) s.remove_suffix(1);
    return std::string(s);
}

// Length of the valid sequence at i, or 0.
static size_t utf8Len(std::string_view s, size_t i) {
    const auto at = [&](size_t k) { return static_cast<unsigned char>(s[k]); };
    const unsigned char c = at(i);
    if (c < 0x80) return 1;
    size_t n = c >= 0xC2 && c <= 0xDF ? 2 : c >= 0xE0 && c <= 0xEF ? 3 : c >= 0xF0 && c <= 0xF4 ? 4 : 0;
    if (n == 0 || i + n > s.size()) return 0;
    for (size_t k = 1; k < n; ++k)
        if ((at(i + k) & 0xC0) != 0x80) return 0;
    const unsigned char d = at(i + 1);
    if ((c == 0xE0 && d < 0xA0) || (c == 0xED && d > 0x9F) || (c == 0xF0 && d < 0x90) || (c == 0xF4 && d > 0x8F))
        return 0;
    return n;
}

bool isUtf8(std::string_view s) {
    for (size_t i = 0; i < s.size();) {
        const size_t n = utf8Len(s, i);
        if (n == 0) return false;
        i += n;
    }
    return true;
}

// Text that is not UTF-8 is either UTF-8 that was cut or damaged, or an older one byte
// encoding. When most of the bytes beyond ASCII form valid characters it is the former, and only
// the bad bytes are lost. Otherwise the text is read as Windows-1252, which contains Latin-1.
std::string toUtf8(std::string_view s) {
    if (isUtf8(s)) return std::string(s);
    static const unsigned short k1252[32] = {0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD,
                                             0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178};
    size_t good = 0, bad = 0;
    for (size_t i = 0; i < s.size();) {
        const size_t n = utf8Len(s, i);
        if (n > 1) ++good;
        i += n ? n : 1;
        if (n == 0) for (++bad; i < s.size() && (static_cast<unsigned char>(s[i]) & 0xC0) == 0x80;) ++i;  // one bad character, however many bytes are left of it
    }
    std::string out;
    for (size_t i = 0; i < s.size();) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        const size_t n = good >= bad ? utf8Len(s, i) : c < 0x80 ? 1 : 0;
        if (n) { out += s.substr(i, n); i += n; continue; }
        ++i;
        if (good >= bad) while (i < s.size() && (static_cast<unsigned char>(s[i]) & 0xC0) == 0x80) ++i;  // the rest of the same bad character
        const unsigned v = good >= bad ? 0xFFFD : c < 0xA0 ? k1252[c - 0x80] : c;
        if (good >= bad && i == s.size()) break;  // a character cut off at the end
        if (v >= 0x800) out += static_cast<char>(0xE0 | v >> 12);
        out += static_cast<char>(v >= 0x800 ? 0x80 | (v >> 6 & 0x3F) : 0xC0 | v >> 6);
        out += static_cast<char>(0x80 | (v & 0x3F));
    }
    return out;
}

std::string printable(std::string_view in) {
    const std::string s = toUtf8(in);
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x20 || c == 0x7F) { out += ' '; continue; }
        // U+0080 to U+009F are control characters that some terminals act on.
        if (c == 0xC2 && i + 1 < s.size() && static_cast<unsigned char>(s[i + 1]) < 0xA0) { out += ' '; ++i; continue; }
        // Marks that reorder text can make an address or title read as something else.
        if (c == 0xE2 && i + 2 < s.size()) {
            const unsigned char a = static_cast<unsigned char>(s[i + 1]), b = static_cast<unsigned char>(s[i + 2]);
            if ((a == 0x80 && (b == 0x8E || b == 0x8F || (b >= 0xAA && b <= 0xAE))) || (a == 0x81 && b >= 0xA6 && b <= 0xA9)) { i += 2; continue; }
        }
        out += static_cast<char>(c);
    }
    return out;
}

std::string clip(std::string s, size_t max) {
    if (s.size() <= max) return s;
    size_t n = max;
    while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xC0) == 0x80) --n;
    s.resize(n);
    return s;
}

static const std::array<const char*, 18> kSecretKeys = {
    "rj-tok", "token", "access_token", "auth", "authorization", "sig", "signature", "key", "apikey", "api_key",
    "password", "passwd", "secret", "session", "sessionid", "listenerid", "profileid", "aw_0_1st.skey"};

// Names of signed or expiring address parameters. Whatever is reported as a token is also hidden.
bool tokenName(const std::string& name) {
    const std::string n = lower(name);
    for (const char* k : {"rj-tok", "auth", "authorization", "sig", "hmac", "hdnts", "hdnea", "hdntl", "jwt", "policy", "key-pair-id", "x-amz-credential", "x-goog-credential", "session", "sessionid", "hash", "md5", "st", "wmsauthsign"})
        if (n == k) return true;
    return n.find("token") != std::string::npos || n.find("signature") != std::string::npos;
}

bool secretName(const std::string& name) {
    const std::string n = lower(name);
    for (const char* k : kSecretKeys) if (n == k) return true;
    for (const char* k : {"token", "secret", "session", "cookie", "authorization", "api-key", "listenerid", "profileid"})
        if (n.find(k) != std::string::npos) return true;
    return false;
}

// Hides the value in key=value, key="value", "key":"value" and the percent-encoded
// form key%3Dvalue. Quotes may be escaped, because iHeart nests one list in another.
std::string redact(std::string text) {
    const std::string& s = text;
    const auto keyChar = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.'; };
    const auto code = [&](size_t i, const char* two) { return i + 2 < s.size() && s[i] == '%' && lower(s.substr(i + 1, 2)) == two; };
    const auto quote = [&](size_t i) -> size_t {  // length of an optional quote at i
        size_t n = 0;
        while (i + n < s.size() && s[i + n] == '\\') ++n;
        return i + n < s.size() && s[i + n] == '"' ? n + 1 : 0;
    };
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        if (s[i] == '%' && i + 2 < s.size()) { out += s.substr(i, 3); i += 3; continue; }
        if (!keyChar(s[i])) { out += s[i++]; continue; }
        size_t e = i;
        while (e < s.size() && keyChar(s[e])) ++e;
        const std::string word = lower(s.substr(i, e - i));
        out += s.substr(i, e - i);
        i = e;
        bool hide = tokenName(word);
        for (const char* k : kSecretKeys) hide = hide || word == k;
        if (!hide) continue;
        size_t v = i + quote(i);
        const bool quoted_key = v > i;
        while (v < s.size() && s[v] == ' ') ++v;
        const bool encoded = code(v, "3d");
        if (encoded) v += 3;
        else if (v < s.size() && (s[v] == '=' || (s[v] == ':' && quoted_key))) ++v;
        else continue;
        while (v < s.size() && s[v] == ' ') ++v;
        const size_t q = quote(v);
        v += q;
        out += s.substr(i, v - i);
        i = v;
        while (v < s.size() && !std::strchr("&\"'\\\t\r\n#<>;,", s[v]) && (s[v] != ' ' || q) && !(!q && quoted_key && std::strchr("}]", s[v])) &&
               !code(v, "26") && !code(v, "23") && !code(v, "22")) ++v;
        if (v > i) out += quoted_key && !q ? "\"REDACTED\"" : "REDACTED";  // keeps JSON with bare numbers valid
        i = v;
    }
    return out;
}

bool parseJson(std::string_view text, json& out, std::string& why) {
    constexpr int kMaxDepth = 64;  // printing and searching recurse, so depth is bounded here
    try {
        out = json::parse(text.begin(), text.end(), [](int depth, json::parse_event_t, json&) {
            if (depth > kMaxDepth) throw std::length_error("JSON is nested too deeply");
            return true;
        });
        return true;
    } catch (const json::exception& e) {
        why = printable(clip(e.what(), 200));
    } catch (const std::exception& e) {
        why = e.what();
    }
    out = nullptr;
    return false;
}

std::string dumpJson(const json& j, int indent) {
    const std::string s = j.dump(indent, ' ', false, json::error_handler_t::replace);
    // JSON allows these control characters unescaped, but some terminals act on them.
    if (s.find('\x7F') == std::string::npos && s.find('\xC2') == std::string::npos) return s;
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]), n = i + 1 < s.size() ? static_cast<unsigned char>(s[i + 1]) : 0;
        char b[8];
        if (c == 0x7F) out += "\\u007f";
        else if (c == 0xC2 && n >= 0x80 && n < 0xA0) { std::snprintf(b, sizeof b, "\\u%04x", n); out += b; ++i; }
        else out += static_cast<char>(c);
    }
    return out;
}

std::string getString(const json& obj, const char* key) {
    if (!obj.is_object()) return {};
    const auto it = obj.find(key);
    return it != obj.end() && it->is_string() ? it->get<std::string>() : std::string();
}

bool getInt(const json& obj, const char* key, long long& out) {
    if (!obj.is_object()) return false;
    const auto it = obj.find(key);
    if (it == obj.end()) return false;
    if (it->is_number_unsigned()) {
        const auto v = it->get<unsigned long long>();
        if (v > 9000000000000000000ULL) return false;
        out = static_cast<long long>(v);
        return true;
    }
    if (it->is_number_integer()) { out = it->get<long long>(); return true; }
    if (it->is_number_float()) {
        const double d = it->get<double>();
        if (!std::isfinite(d) || std::fabs(d) > 9e15) return false;
        out = static_cast<long long>(d);
        return true;
    }
    if (it->is_string()) {  // some fields arrive as quoted numbers
        const std::string s = it->get<std::string>();
        if (s.empty() || s.size() > 18 || s.find_first_not_of("0123456789") != std::string::npos) return false;
        out = std::stoll(s);
        return true;
    }
    return false;
}

}  // namespace sniff
