#include "sniff/net.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace sniff {

std::string Url::origin() const {
    const bool standard = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
    return scheme + "://" + host + (standard ? "" : ":" + std::to_string(port));
}
std::string Url::str() const { return origin() + path + query; }

// Drops "." and ".." segments (RFC 3986 section 5.2.4).
static std::string cleanPath(const std::string& p) {
    std::vector<std::string> seg;
    bool dir = false;
    for (size_t i = 1; i <= p.size();) {
        size_t e = p.find('/', i);
        if (e == std::string::npos) e = p.size();
        const std::string s = p.substr(i, e - i);
        dir = false;
        if (s == "..") { if (!seg.empty()) seg.pop_back(); dir = true; }
        else if (s == ".") dir = true;
        else seg.push_back(s);
        i = e + 1;
    }
    std::string out;
    for (const auto& s : seg) out += "/" + s;
    if (dir && (out.empty() || out.back() != '/')) out += "/";
    return out.empty() ? "/" : out;
}

Error parseUrl(const std::string& text, Url& out) {
    const auto bad = [](const char* m) { return Error{ErrorCode::InvalidInput, m}; };
    out = {};
    if (text.empty()) return bad("The URL is empty.");
    if (text.size() > 4096) return bad("The URL is longer than 4096 characters.");
    for (unsigned char c : text)
        if (c <= 0x20 || c == 0x7F || c == '\\' || c == '"' || c == '<' || c == '>')
            return bad("The URL contains a space, quote, backslash or control character.");
        else if (c >= 0x80)
            return bad("The URL contains non-ASCII characters. Percent-encode the path and use punycode for the host.");
    const size_t s = text.find("://");
    if (s == std::string::npos) return bad("The URL needs a scheme, for example https://.");
    out.scheme = lower(text.substr(0, s));
    if (out.scheme != "http" && out.scheme != "https") return bad("Only http and https URLs are supported.");
    const size_t a = s + 3;
    size_t e = text.find_first_of("/?#", a);
    if (e == std::string::npos) e = text.size();
    std::string auth = text.substr(a, e - a);
    if (auth.find('@') != std::string::npos) return bad("URLs with embedded credentials are not accepted.");
    std::string port;
    if (!auth.empty() && auth[0] == '[') {
        const size_t c = auth.find(']');
        if (c == std::string::npos) return bad("The IPv6 address is missing its closing bracket.");
        out.host = lower(auth.substr(0, c + 1));
        if (c < 3 || out.host.find_first_not_of("0123456789abcdef:.[]") != std::string::npos)
            return bad("The IPv6 address is not valid.");
        const std::string rest = auth.substr(c + 1);
        if (!rest.empty() && rest[0] != ':') return bad("The host is not valid.");
        port = rest.empty() ? "" : rest.substr(1);
    } else {
        const size_t c = auth.find(':');
        out.host = lower(auth.substr(0, c));
        port = c == std::string::npos ? "" : auth.substr(c + 1);
        if (out.host.empty() || out.host.size() > 253) return bad("The URL has no valid host.");
        for (char ch : out.host)
            if (!std::isalnum(static_cast<unsigned char>(ch)) && ch != '.' && ch != '-' && ch != '_')
                return bad("The host contains a character that is not allowed.");
        if (out.host.front() == '.') return bad("The host is not valid.");
    }
    out.port = out.scheme == "https" ? 443 : 80;
    if (!port.empty()) {
        if (port.size() > 5 || port.find_first_not_of("0123456789") != std::string::npos)
            return bad("The port is not a number.");
        out.port = std::stoi(port);
        if (out.port < 1 || out.port > 65535) return bad("The port is out of range.");
    }
    std::string rest = text.substr(e);
    rest = rest.substr(0, rest.find('#'));
    const size_t q = rest.find('?');
    std::string path = rest.substr(0, q);
    out.path = path.empty() ? "/" : cleanPath(path);
    out.query = q == std::string::npos ? "" : rest.substr(q);
    return {};
}

Error resolveUrl(const Url& base, const std::string& ref, Url& out) {
    const size_t colon = ref.find(':');
    const size_t delim = ref.find_first_of("/?#");
    if (colon != std::string::npos && (delim == std::string::npos || colon < delim)) return parseUrl(ref, out);
    if (ref.rfind("//", 0) == 0) return parseUrl(base.scheme + ":" + ref, out);
    if (ref.empty() || ref[0] == '#') { out = base; return {}; }
    if (ref[0] == '/') return parseUrl(base.origin() + ref, out);
    if (ref[0] == '?') return parseUrl(base.origin() + base.path + ref, out);
    return parseUrl(base.origin() + base.path.substr(0, base.path.rfind('/') + 1) + ref, out);
}

bool isPublicV4(const std::uint8_t b[4]) {
    if (b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224) return false;
    if (b[0] == 100 && (b[1] & 0xC0) == 64) return false;                 // carrier grade NAT
    if (b[0] == 169 && b[1] == 254) return false;                         // link local, cloud metadata
    if (b[0] == 172 && (b[1] & 0xF0) == 16) return false;
    if (b[0] == 192 && b[1] == 168) return false;
    if (b[0] == 192 && b[1] == 0 && (b[2] == 0 || b[2] == 2)) return false;
    if (b[0] == 192 && b[1] == 88 && b[2] == 99) return false;
    if (b[0] == 198 && ((b[1] & 0xFE) == 18 || (b[1] == 51 && b[2] == 100))) return false;
    if (b[0] == 203 && b[1] == 0 && b[2] == 113) return false;
    return true;
}

bool isPublicV6(const std::uint8_t b[16]) {
    static const std::uint8_t zero[12] = {};
    static const std::uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    static const std::uint8_t nat64[12] = {0x00, 0x64, 0xFF, 0x9B};
    if (!std::memcmp(b, mapped, 12) || !std::memcmp(b, nat64, 12)) return isPublicV4(b + 12);
    if (!std::memcmp(b, zero, 12)) return false;
    if ((b[0] & 0xE0) != 0x20) return false;                              // only 2000::/3 is global unicast
    if (b[0] == 0x20 && b[1] == 0x02) return isPublicV4(b + 2);           // 6to4 embeds an IPv4 address
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] < 2) return false;           // protocol assignments: Teredo, ORCHID
    if (b[0] == 0x3F && b[1] == 0xFF && b[2] < 0x10) return false;        // documentation
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) return false;  // documentation
    return true;
}

bool NetPolicy::allowsV4(const std::uint8_t b[4]) const { return allow_private || isPublicV4(b); }
bool NetPolicy::allowsV6(const std::uint8_t b[16]) const { return allow_private || isPublicV6(b); }

Error NetPolicy::check(const Url& u) const {
    if (allow_private) return {};
    const auto ends = [&](const std::string& s) {
        std::string h = u.host;
        while (!h.empty() && h.back() == '.') h.pop_back();
        return h == s.substr(1) || (h.size() > s.size() && h.compare(h.size() - s.size(), s.size(), s) == 0);
    };
    if (ends(".localhost") || ends(".local") || ends(".internal") || ends(".home.arpa"))
        return {ErrorCode::BlockedDestination, "Local network names are blocked: " + u.host};
    // Plain address literals are refused here. Unusual spellings such as 0x7f.1 are
    // only understood by the resolver, and the check on the socket refuses those.
    std::uint8_t b[16];
    const bool v6 = u.host.front() == '[';
    if ((v6 && inet_pton(AF_INET6, u.host.substr(1, u.host.size() - 2).c_str(), b) == 1 && !isPublicV6(b)) ||
        (!v6 && inet_pton(AF_INET, u.host.c_str(), b) == 1 && !isPublicV4(b)))
        return {ErrorCode::BlockedDestination, "Private, local and reserved addresses are blocked: " + u.host};
    if (u.port != 80 && u.port != 443 && u.port < 1024)
        return {ErrorCode::BlockedDestination, "Port " + std::to_string(u.port) + " is not a web or streaming port."};
    return {};
}

std::string HttpResponse::header(const std::string& name) const {
    for (const auto& [k, v] : headers)
        if (k == name) return v;
    return {};
}

FetchResult fetch(Transport& t, HttpRequest req, const NetPolicy& policy, const CancelToken& cancel) {
    constexpr int kMaxRedirects = 5;
    FetchResult r;
    r.final_url = req.url;
    Url cur;
    if (Error e = parseUrl(req.url, cur)) { r.response.error = e; return r; }
    for (int n = 0;; ++n) {
        if (cancel.cancelled()) { r.response = {}; r.response.error = {ErrorCode::Cancelled, "Cancelled."}; return r; }
        if (Error e = policy.check(cur)) { r.response = {}; r.response.error = e; return r; }
        req.url = r.final_url = cur.str();
        r.response = t.fetchOnce(req, policy, cancel);
        if (!r.response.url.empty()) {  // also when the transfer broke off, since a part of the answer is kept
            // Only the end of the chain is visible, so the policy can judge it only now.
            Url end;
            Error e = parseUrl(r.response.url, end);
            if (!e) e = policy.check(end);
            if (e) { r.response = {}; r.response.error = e; return r; }
            r.final_url = end.str();
            r.hops.push_back({req.url, 0, r.final_url, {}});
            r.hops.push_back({r.final_url, r.response.status, "", r.response.timings});
            return r;
        }
        Hop hop{req.url, r.response.status, r.response.header("location"), r.response.timings};
        const bool redirect = (!r.response.error || r.response.interrupted()) && !hop.location.empty() &&
            (hop.status == 301 || hop.status == 302 || hop.status == 303 || hop.status == 307 || hop.status == 308);
        r.hops.push_back(hop);
        if (!redirect) return r;
        if (n == kMaxRedirects) {
            r.response.error = {ErrorCode::TooManyRedirects, "Stopped after " + std::to_string(kMaxRedirects) + " redirects."};
            return r;
        }
        Url next;
        if (Error e = resolveUrl(cur, hop.location, next)) {
            r.response.error = {ErrorCode::BadRedirect, "The redirect target is not usable. " + e.message};
            return r;
        }
        cur = next;
    }
}

const char* outcomeName(const HttpResponse& r) {
    switch (r.error.code) {
        case ErrorCode::None: return r.status >= 400 ? "http_error" : r.truncated ? "sampled" : "complete";
        case ErrorCode::Cancelled: return "cancelled";
        case ErrorCode::BlockedDestination: return "blocked";
        case ErrorCode::BrowserBlocked: return "browser_blocked";
        case ErrorCode::TooLarge: return "too_large";
        case ErrorCode::TooManyRedirects: case ErrorCode::BadRedirect: return "redirect_error";
        default: return r.interrupted() ? "interrupted" : r.phase == "headers" ? "incomplete_headers" : "no_response";
    }
}

// ---- Replay ---------------------------------------------------------------

std::unique_ptr<ReplayTransport> ReplayTransport::open(const std::string& dir, Error& err) {
    std::ifstream in(dir + "/index.json", std::ios::binary);
    if (!in) { err = {ErrorCode::Io, "Cannot read " + dir + "/index.json"}; return nullptr; }
    const std::string text((std::istreambuf_iterator<char>(in)), {});
    auto t = std::make_unique<ReplayTransport>();
    std::string why;
    if (!parseJson(text, t->doc_, why)) { err = {ErrorCode::ParseError, "Replay index is not valid JSON: " + why}; return nullptr; }
    if (!t->doc_.is_object() || !t->doc_.contains("routes") || !t->doc_["routes"].is_array()) {
        err = {ErrorCode::UnexpectedShape, "Replay index needs a routes array."};
        return nullptr;
    }
    getInt(t->doc_, "now", t->now_);
    t->hits_.assign(t->doc_["routes"].size(), 0);
    return t;
}

static std::string replayBody(const json& r) {
    if (r.contains("json")) return dumpJson(r["json"]);
    if (r.contains("lines") && r["lines"].is_array()) {
        std::string s;
        for (const auto& l : r["lines"])
            if (l.is_string()) s += l.get<std::string>() + "\n";
        return s;
    }
    const std::string h = getString(r, "hex");
    if (h.empty()) return getString(r, "body");
    const auto nib = [](char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; };
    std::string out;
    for (size_t i = 0; i + 1 < h.size(); i += 2) out += static_cast<char>((nib(h[i]) << 4 | nib(h[i + 1])) & 0xFF);
    return out;
}

HttpResponse ReplayTransport::fetchOnce(const HttpRequest& req, const NetPolicy&, const CancelToken& cancel) {
    HttpResponse res;
    if (cancel.cancelled()) { res.error = {ErrorCode::Cancelled, "Cancelled."}; return res; }
    const auto& routes = doc_["routes"];
    const json* hit = nullptr;
    for (size_t i = 0; i < routes.size() && !hit; ++i) {
        const json& r = routes[i];
        const std::string u = getString(r, "url");
        const bool prefix = r.is_object() && r.contains("prefix") && r["prefix"] == true;
        if (u.empty() || (prefix ? req.url.rfind(u, 0) != 0 : req.url != u)) continue;
        hit = &r;
        if (r.contains("sequence") && r["sequence"].is_array() && !r["sequence"].empty()) {
            const size_t n = hits_[i]++;
            hit = &r["sequence"][std::min(n, r["sequence"].size() - 1)];
        }
    }
    if (!hit) { res.error = {ErrorCode::Connect, "No recorded response for " + redact(req.url)}; return res; }
    const std::string err = getString(*hit, "error");
    if (!err.empty()) {
        const ErrorCode c = err == "timeout" ? ErrorCode::Timeout : err == "dns" ? ErrorCode::Dns
                          : err == "tls" ? ErrorCode::Tls : ErrorCode::Connect;
        res.error = {c, "Recorded failure: " + err};
        res.phase = err == "timeout" ? "request" : err == "dns" ? "name_lookup" : err == "tls" ? "tls" : "connect";
        if (hit->contains("tls")) res.tls = (*hit)["tls"];
        return res;
    }
    long long status = 200;
    getInt(*hit, "status", status);
    res.status = static_cast<long>(status);
    res.answered = true;
    if (hit->contains("tried") && (*hit)["tried"].is_array())
        for (const auto& a : (*hit)["tried"]) if (a.is_string()) res.tried.push_back(a.get<std::string>());
    if (hit->contains("headers") && (*hit)["headers"].is_object())
        for (const auto& [k, v] : (*hit)["headers"].items())
            if (v.is_string()) res.headers.emplace_back(lower(k), v.get<std::string>());
    const std::string full = replayBody(*hit);
    for (size_t i = 0; i < full.size(); i += 512) {  // chunked, so early stops behave as they do live
        res.body.append(full, i, 512);
        if (res.body.size() >= req.max_body) {
            res.truncated = res.body.size() < full.size() || res.body.size() > req.max_body;
            res.received = res.body.size();
            res.body.resize(req.max_body);
            if (res.truncated) res.stopped_by = "size_limit";
            if (res.truncated && !req.enough) {
                res.error = {ErrorCode::TooLarge, "The response exceeded " + std::to_string(req.max_body) + " bytes."};
                res.body.clear();
            }
            break;
        }
        if (req.enough && req.enough(res)) { if ((res.truncated = res.body.size() < full.size())) res.stopped_by = "enough"; break; }
    }
    if (!res.received) res.received = res.body.size();
    // "cut" plays a transfer that breaks off after the recorded bytes: short, reset, timeout or unknown.
    if (const std::string cut = getString(*hit, "cut"); !cut.empty() && !res.error && !res.truncated) {
        res.broke = cut;
        res.phase = "body";
        res.partial = std::move(res.body);
        res.body.clear();
        res.error = {cut == "timeout" ? ErrorCode::Timeout : ErrorCode::Network, "Recorded failure: the transfer broke off."};
    }
    return res;
}

}  // namespace sniff
