// libcurl implementation of Transport. One easy handle per object, so requests
// from the same diagnostic reuse connections.
#include <curl/curl.h>

#include <cerrno>
#include <cstring>
#include <mutex>

#include "sniff/net.h"
#include "sniff/tls.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace sniff {
namespace {

#ifdef _WIN32
constexpr long kReset = WSAECONNRESET;
#else
constexpr long kReset = ECONNRESET;
#endif

struct State {
    const HttpRequest* req = nullptr;
    const NetPolicy* policy = nullptr;
    const CancelToken* cancel = nullptr;
    HttpResponse res;
    std::string chain;  // the line about the certificates that the patched libcurl logs
    bool blocked = false, stopped = false, overflow = false;
};

size_t onBody(char* p, size_t s, size_t n, void* u) {
    auto& st = *static_cast<State*>(u);
    const size_t len = s * n;
    st.res.received += len;
    const size_t room = st.req->max_body - st.res.body.size();
    st.res.body.append(p, len < room ? len : room);
    if (len > room) { st.overflow = true; return CURL_WRITEFUNC_ERROR; }
    if (st.req->enough && st.req->enough(st.res)) { st.stopped = true; return CURL_WRITEFUNC_ERROR; }
    return len;
}

size_t onHeader(char* p, size_t s, size_t n, void* u) {
    auto& st = *static_cast<State*>(u);
    const std::string line(p, s * n);
    if (line.rfind("HTTP/", 0) == 0 || line.rfind("ICY ", 0) == 0) { st.res.headers.clear(); st.res.answered = false; return s * n; }
    if (line == "\r\n" || line == "\n") { st.res.answered = true; return s * n; }
    const size_t c = line.find(':');
    if (c != std::string::npos && st.res.headers.size() < 100)
        st.res.headers.emplace_back(lower(trim(line.substr(0, c))), toUtf8(trim(line.substr(c + 1))));
    return s * n;
}

#ifdef _WIN32
int onLog(CURL*, curl_infotype type, char* p, size_t n, void* u) {
    static constexpr std::string_view kMark = "SniffIHeartRadio chain:";
    if (type == CURLINFO_TEXT && std::string_view(p, n).substr(0, kMark.size()) == kMark) static_cast<State*>(u)->chain.assign(p, n);
    return 0;
}
#endif

int onProgress(void* u, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
    return static_cast<State*>(u)->cancel->cancelled() ? 1 : 0;
}

curl_socket_t onOpen(void* u, curlsocktype, struct curl_sockaddr* a) {
    auto& st = *static_cast<State*>(u);
    bool ok = false;
    if (a->family == AF_INET) {
        sockaddr_in s{};
        std::memcpy(&s, &a->addr, sizeof s);
        ok = st.policy->allowsV4(reinterpret_cast<const std::uint8_t*>(&s.sin_addr));
    } else if (a->family == AF_INET6) {
        sockaddr_in6 s{};
        std::memcpy(&s, &a->addr, sizeof s <= a->addrlen ? sizeof s : a->addrlen);
        ok = st.policy->allowsV6(reinterpret_cast<const std::uint8_t*>(&s.sin6_addr));
    }
    if (!ok) { st.blocked = true; return CURL_SOCKET_BAD; }
    char text[INET6_ADDRSTRLEN] = "";
    const void* raw = a->family == AF_INET ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(&a->addr)->sin_addr)
                                           : static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(&a->addr)->sin6_addr);
    if (st.res.tried.size() < 16 && inet_ntop(a->family, raw, text, sizeof text)) st.res.tried.push_back(text);
    return socket(a->family, a->socktype, a->protocol);
}

class CurlTransport : public Transport {
public:
    CurlTransport() {
        static std::once_flag once;
        std::call_once(once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
        h_ = curl_easy_init();
    }
    ~CurlTransport() override { if (h_) curl_easy_cleanup(h_); }

    HttpResponse fetchOnce(const HttpRequest& req, const NetPolicy& policy, const CancelToken& cancel) override {
        State st;
        if (!h_) { st.res.error = {ErrorCode::Internal, "libcurl did not start."}; return st.res; }
        st.req = &req; st.policy = &policy; st.cancel = &cancel;
        curl_easy_reset(h_);  // clears options, keeps open connections
        curl_slist* hdr = nullptr;
        for (const auto& [k, v] : req.headers) hdr = curl_slist_append(hdr, (k + ": " + v).c_str());
        curl_slist* icy = curl_slist_append(nullptr, "ICY 200 OK");
        char err[CURL_ERROR_SIZE] = "";
        curl_easy_setopt(h_, CURLOPT_URL, req.url.c_str());
        curl_easy_setopt(h_, CURLOPT_PROTOCOLS_STR, "http,https");
        curl_easy_setopt(h_, CURLOPT_FOLLOWLOCATION, 0L);
        curl_easy_setopt(h_, CURLOPT_PROXY, "");  // a proxy would hide the real destination from the policy
        curl_easy_setopt(h_, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(h_, CURLOPT_USERAGENT, req.user_agent.c_str());
        curl_easy_setopt(h_, CURLOPT_HTTPHEADER, hdr);
        curl_easy_setopt(h_, CURLOPT_HTTP200ALIASES, icy);
        curl_easy_setopt(h_, CURLOPT_CONNECTTIMEOUT_MS, static_cast<long>(req.connect_timeout_ms));
        curl_easy_setopt(h_, CURLOPT_TIMEOUT_MS, static_cast<long>(req.timeout_ms));
        curl_easy_setopt(h_, CURLOPT_ERRORBUFFER, err);
        curl_easy_setopt(h_, CURLOPT_WRITEFUNCTION, onBody);
        curl_easy_setopt(h_, CURLOPT_WRITEDATA, &st);
        curl_easy_setopt(h_, CURLOPT_HEADERFUNCTION, onHeader);
        curl_easy_setopt(h_, CURLOPT_HEADERDATA, &st);
        curl_easy_setopt(h_, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(h_, CURLOPT_XFERINFOFUNCTION, onProgress);
        curl_easy_setopt(h_, CURLOPT_XFERINFODATA, &st);
        curl_easy_setopt(h_, CURLOPT_OPENSOCKETFUNCTION, onOpen);
        curl_easy_setopt(h_, CURLOPT_OPENSOCKETDATA, &st);
#ifdef _WIN32
        // Certificates come from the Windows store. Revocation lists are not fetched, as on Linux: Windows would
        // request them outside the destination policy, and the wait would count as TLS time. For the same reason
        // the release's libcurl is patched not to fetch missing issuers (third_party/curl).
        curl_easy_setopt(h_, CURLOPT_SSL_OPTIONS, static_cast<long>(CURLSSLOPT_NATIVE_CA | CURLSSLOPT_NO_REVOKE));
        curl_easy_setopt(h_, CURLOPT_VERBOSE, 1L);  // onLog keeps the one line about the certificate chain
        curl_easy_setopt(h_, CURLOPT_DEBUGFUNCTION, onLog);
        curl_easy_setopt(h_, CURLOPT_DEBUGDATA, &st);
#endif
        const CURLcode rc = curl_easy_perform(h_);
        curl_slist_free_all(hdr);
        curl_slist_free_all(icy);
        finish(st, rc, err);
        return std::move(st.res);
    }

private:
    CURL* h_ = nullptr;

    void finish(State& st, CURLcode rc, const char* err) {
        auto& r = st.res;
        curl_easy_getinfo(h_, CURLINFO_RESPONSE_CODE, &r.status);
        char* ip = nullptr;
        if (curl_easy_getinfo(h_, CURLINFO_PRIMARY_IP, &ip) == CURLE_OK && ip) r.remote_ip = ip;
        curl_off_t dns = 0, con = 0, tls = 0, first = 0, total = 0;
        long fresh = 0;
        curl_easy_getinfo(h_, CURLINFO_NAMELOOKUP_TIME_T, &dns);
        curl_easy_getinfo(h_, CURLINFO_CONNECT_TIME_T, &con);
        curl_easy_getinfo(h_, CURLINFO_APPCONNECT_TIME_T, &tls);
        curl_easy_getinfo(h_, CURLINFO_STARTTRANSFER_TIME_T, &first);
        curl_easy_getinfo(h_, CURLINFO_TOTAL_TIME_T, &total);
        curl_easy_getinfo(h_, CURLINFO_NUM_CONNECTS, &fresh);
        // curl reports cumulative microseconds; convert to per phase milliseconds.
        const auto ms = [](curl_off_t us) { return static_cast<double>(us) / 1000.0; };
        r.timings.reused = fresh == 0 && r.status > 0;
        if (!r.timings.reused && con > 0) {
            r.timings.dns = ms(dns);
            r.timings.connect = ms(con - dns);
            if (tls > 0) r.timings.tls = ms(tls - con);
        }
        if (first > 0) r.timings.first_byte = ms(first);
        r.timings.total = ms(total);

        readTls(st, rc, err);
        long version = 0;
        curl_easy_getinfo(h_, CURLINFO_HTTP_VERSION, &version);
        // Without a length or chunk marks, HTTP/1 ends an answer by closing the connection, and a cut looks the same.
        if (rc == CURLE_OK) r.end_seen = version >= CURL_HTTP_VERSION_2_0 || !r.header("content-length").empty() || lower(r.header("transfer-encoding")).find("chunked") != std::string::npos;
        if (rc == CURLE_OK && (r.answered || r.status == 0)) return;
        if (st.cancel->cancelled()) { fail(r, ErrorCode::Cancelled, "Cancelled."); return; }
        if (st.stopped) { r.truncated = true; r.stopped_by = "enough"; return; }
        if (st.overflow || (rc == CURLE_OPERATION_TIMEDOUT && r.status > 0 && !r.body.empty())) {
            if (st.req->enough) { r.truncated = true; r.stopped_by = st.overflow ? "size_limit" : "time_limit"; return; }
            if (st.overflow) {
                fail(r, ErrorCode::TooLarge, "The response exceeded " + std::to_string(st.req->max_body) + " bytes.");
                return;
            }
        }
        if (st.blocked) {
            fail(r, ErrorCode::BlockedDestination, "The host resolves to a private, local or reserved address.");
            return;
        }
        const bool certificate = rc == CURLE_PEER_FAILED_VERIFICATION, secure = lower(st.req->url.substr(0, 6)) == "https:";
        r.phase = r.answered ? "body" : r.status > 0 ? "headers" : r.timings.reused ? "request" : rc == CURLE_COULDNT_RESOLVE_HOST || dns <= 0 ? "name_lookup" : con <= 0 ? "connect" : secure && tls <= 0 ? "tls" : "request";
        if (r.phase == "headers") { r.end_seen = -1; fail(r, rc == CURLE_OPERATION_TIMEDOUT ? ErrorCode::Timeout : ErrorCode::Network, "The connection ended inside the response headers."); return; }
        if (r.answered) {  // headers arrived, so this is an answer that broke off and not an unreachable server
            long code = 0;
            curl_easy_getinfo(h_, CURLINFO_OS_ERRNO, &code);
            r.broke = rc == CURLE_OPERATION_TIMEDOUT ? "timeout" : rc == CURLE_PARTIAL_FILE ? "short" : rc == CURLE_RECV_ERROR && code == kReset ? "reset" : "unknown";
            r.partial = std::move(r.body);
            fail(r, r.broke == "timeout" ? ErrorCode::Timeout : ErrorCode::Network, printable(redact(*err ? err : curl_easy_strerror(rc))));
            return;
        }
        ErrorCode c = ErrorCode::Network;
        if (rc == CURLE_COULDNT_RESOLVE_HOST) c = ErrorCode::Dns;
        else if (rc == CURLE_COULDNT_CONNECT) c = ErrorCode::Connect;
        else if (rc == CURLE_OPERATION_TIMEDOUT) c = ErrorCode::Timeout;
        else if (rc == CURLE_SSL_CONNECT_ERROR || rc == CURLE_PEER_FAILED_VERIFICATION || rc == CURLE_SSL_CACERT_BADFILE)
            c = ErrorCode::Tls;
        else if (rc == CURLE_URL_MALFORMAT) c = ErrorCode::InvalidInput;
        std::string text = printable(redact(*err ? err : curl_easy_strerror(rc)));
        if (certificate) text = describeTls(r.tls) + " (" + text + ")";
        else if ((r.phase == "connect") && r.tried.size() > 1) text += ". " + std::to_string(r.tried.size()) + " addresses were tried.";
        fail(r, c, std::move(text));
    }
    void readTls(State& st, CURLcode rc, const char* err) const {
        auto& r = st.res;
        const bool refused = rc == CURLE_PEER_FAILED_VERIFICATION;
        if (lower(st.req->url.substr(0, 6)) != "https:" || (r.timings.reused && !refused) || (r.timings.tls <= 0 && !refused)) return;
        const char* name = curl_version_info(CURLVERSION_NOW)->ssl_version;
        const std::string backend = name ? name : "";
        if (backend.rfind("OpenSSL", 0) == 0) {
            long verify = 1;
            curl_easy_getinfo(h_, CURLINFO_SSL_VERIFYRESULT, &verify);
            r.tls = tlsFromOpenssl(verify, refused, err);
        } else if (backend.find("Schannel") != std::string::npos) r.tls = tlsFromSchannel(st.chain, refused);
        else r.tls = tlsUnknown(clip(backend, 40), refused);
    }
    static void fail(HttpResponse& r, ErrorCode c, std::string m) {
        r.error = {c, std::move(m)};
        r.body.clear();
    }
};

}  // namespace

std::unique_ptr<Transport> makeCurlTransport() { return std::make_unique<CurlTransport>(); }

std::string transportVersion() {
    const auto* v = curl_version_info(CURLVERSION_NOW);
    return std::string("libcurl/") + v->version + (v->ssl_version ? std::string(" ") + v->ssl_version : "");
}

}  // namespace sniff
