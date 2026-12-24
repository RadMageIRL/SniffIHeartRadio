// URLs, destination policy, and the HTTP transport used by every diagnostic.
#pragma once
#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "sniff/result.h"

namespace sniff {

struct Url {
    std::string scheme, host, path, query;  // host is lower case, IPv6 keeps its brackets
    int port = 0;
    std::string str() const;
    std::string origin() const;
};
// Accepts absolute http and https URLs only. Rejects credentials, control
// characters, and hosts outside the ASCII host alphabet.
Error parseUrl(const std::string& text, Url& out);
Error resolveUrl(const Url& base, const std::string& ref, Url& out);  // RFC 3986 resolution

// Which destinations a request may reach. The address test also runs on the
// socket after DNS, so a public name that resolves to a private address is refused.
struct NetPolicy {
    bool allow_private = false;
    Error check(const Url& u) const;
    bool allowsV4(const std::uint8_t b[4]) const;
    bool allowsV6(const std::uint8_t b[16]) const;
};
bool isPublicV4(const std::uint8_t b[4]);
bool isPublicV6(const std::uint8_t b[16]);

class CancelToken {
public:
    void cancel() { flag_.store(true); }
    bool cancelled() const { return flag_.load(); }
private:
    std::atomic<bool> flag_{false};
};

struct Timings {  // milliseconds; negative means not measured
    double dns = -1, connect = -1, tls = -1, first_byte = -1, total = -1;
    bool reused = false;  // an existing connection served the request
};

struct HttpResponse {
    Error error;
    long status = 0;
    std::vector<std::pair<std::string, std::string>> headers;  // names are lower case
    std::string body;
    bool truncated = false;  // stopped before the end of the body on purpose
    std::string stopped_by;  // why: enough, size_limit or time_limit
    // A transfer that breaks off leaves `body` empty, so that no reader takes a part for the whole.
    std::string partial;       // what had arrived by then
    std::size_t received = 0;  // body bytes that arrived, also when the request failed
    bool answered = false;     // the status and all headers arrived
    std::string broke;         // how an answered transfer ended early: short, reset, timeout or unknown
    std::string phase;         // where a failed request ended: name_lookup, connect, tls, request, headers or body
    int end_seen = -1;         // 1: length or chunk marks prove the end, 0: only the connection ended, -1: not known
    std::vector<std::string> tried;  // addresses in the order in which connections were started
    json tls;                        // what the certificate check found, see sniff/tls.h
    Timings timings;
    std::string remote_ip;
    std::string url;  // set by a transport that followed redirects itself, as browsers do
    bool headers_hidden = false;  // a browser shows a page only the headers the server allows
    std::string header(const std::string& name) const;
    bool ok() const { return !error && status >= 200 && status < 300; }
    bool interrupted() const { return error && !broke.empty(); }
};
// One word for how a request ended: complete, sampled, http_error, interrupted, too_large, no_response,
// incomplete_headers, browser_blocked, blocked, redirect_error or cancelled.
const char* outcomeName(const HttpResponse& r);

struct HttpRequest {
    std::string url;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string user_agent;
    int connect_timeout_ms = 8000;
    int timeout_ms = 8000;
    std::size_t max_body = 4u * 1024u * 1024u;
    // For endless bodies. Called after each chunk; returning true ends the read
    // successfully. When set, reaching max_body or the time limit with some data
    // in hand is also a success, reported through `truncated`.
    std::function<bool(const HttpResponse&)> enough;
};

// One request, no redirects followed. Implementations are used by one thread at a time.
class Transport {
public:
    virtual ~Transport() = default;
    virtual HttpResponse fetchOnce(const HttpRequest& req, const NetPolicy& policy, const CancelToken& cancel) = 0;
};

std::unique_ptr<Transport> makeCurlTransport();
std::string transportVersion();

// Serves recorded responses from <dir>/index.json. Nothing touches the network.
class ReplayTransport : public Transport {
public:
    static std::unique_ptr<ReplayTransport> open(const std::string& dir, Error& err);
    HttpResponse fetchOnce(const HttpRequest& req, const NetPolicy& policy, const CancelToken& cancel) override;
    long long now() const { return now_; }
private:
    json doc_;
    long long now_ = 0;
    std::vector<std::size_t> hits_;
};

struct Hop {
    std::string url;
    long status = 0;  // 0 when a browser followed the redirect without showing it
    std::string location;
    Timings timings;
};
struct FetchResult {
    HttpResponse response;
    std::string final_url;
    std::vector<Hop> hops;  // every response, final one included
};
// Follows at most five redirects and applies the policy to every hop.
FetchResult fetch(Transport& t, HttpRequest req, const NetPolicy& policy, const CancelToken& cancel);

}  // namespace sniff
