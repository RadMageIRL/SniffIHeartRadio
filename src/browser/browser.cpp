// The browser edition: the same diagnostics, compiled to WebAssembly. Requests go
// through the page's own fetch, provided by web/browser/host.js. Runs in a worker.
#include <emscripten.h>

#include <cstdlib>
#include <cstring>
#include <functional>

#include "requests.h"
#include "version.h"

using namespace sniff;

// Text returned by JavaScript is allocated with malloc and freed by take().
EM_ASYNC_JS(char*, hostOpen, (const char* url, const char* headers, int timeout), {
    return stringToNewUTF8(await Module.host.open(UTF8ToString(url), UTF8ToString(headers), timeout));
});
EM_ASYNC_JS(int, hostRead, (unsigned char** out), {  // bytes read, 0 at the end, -1 after a failure
    const chunk = await Module.host.read();
    if (typeof chunk === 'number') return chunk;
    const p = _malloc(chunk.length);
    HEAPU8.set(chunk, p);
    HEAPU32[out >> 2] = p;
    return chunk.length;
});
EM_JS(char*, hostFinish, (), { return stringToNewUTF8(Module.host.finish()); });
EM_JS(int, hostCancelled, (), { return Module.host.cancelled ? 1 : 0; });
EM_ASYNC_JS(void, hostSleep, (int ms), { await Module.host.sleep(ms); });
EM_JS(void, hostEmit, (const char* type, const char* data), { Module.host.emit(UTF8ToString(type), JSON.parse(UTF8ToString(data))); });
EM_JS(double, hostNow, (), { return Module.host.now(); });

namespace {

std::string take(char* p) {
    std::string s = p ? p : "";
    std::free(p);
    return s;
}
char* give(const std::string& s) { return strdup(s.c_str()); }

ErrorCode codeFrom(const std::string& s) {
    return s == "timeout" ? ErrorCode::Timeout : s == "cancelled" ? ErrorCode::Cancelled
         : s == "browser_blocked" ? ErrorCode::BrowserBlocked : ErrorCode::Network;
}

// JavaScript hands header bytes over as Latin-1 characters. This restores the bytes.
std::string headerText(const std::string& s) {
    std::string bytes;
    for (size_t i = 0; i < s.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c >= 0xC0 && i + 1 < s.size()) bytes += static_cast<char>((c & 0x03) << 6 | (static_cast<unsigned char>(s[++i]) & 0x3F));
        else bytes += s[i];
    }
    return toUtf8(bytes);
}

class BrowserTransport : public Transport {
public:
    explicit BrowserTransport(std::function<void()> poll) : poll_(std::move(poll)) {}
    HttpResponse fetchOnce(const HttpRequest& req, const NetPolicy&, const CancelToken&) override {
        HttpResponse r;
        json headers = json::object(), head;
        for (const auto& [k, v] : req.headers) headers[k] = v;
        std::string why;
        const std::string opened = take(hostOpen(req.url.c_str(), dumpJson(headers).c_str(), req.timeout_ms));
        poll_();  // the page may have cancelled meanwhile
        if (!parseJson(opened, head, why)) {
            r.error = {ErrorCode::Internal, why};
            return r;
        }
        if (head.contains("error")) { fail(r, head["error"]); return r; }
        r.status = head["status"].get<long>();
        r.url = getString(head, "url");
        r.headers_hidden = true;
        r.answered = true;
        for (const auto& [k, v] : head["headers"].items()) r.headers.emplace_back(lower(k), headerText(v.get<std::string>()));
        int n;
        unsigned char* p = nullptr;
        while ((n = hostRead(&p)) > 0) {
            r.body.append(reinterpret_cast<char*>(p), static_cast<size_t>(n));
            r.received += static_cast<size_t>(n);
            std::free(p);
            if (r.body.size() > req.max_body) {
                r.body.resize(req.max_body);
                r.truncated = true;
                r.stopped_by = "size_limit";
                if (!req.enough) {
                    r.body.clear();
                    r.error = {ErrorCode::TooLarge, "The response exceeded " + std::to_string(req.max_body) + " bytes."};
                }
                break;
            }
            if (req.enough && req.enough(r)) { r.truncated = true; r.stopped_by = "enough"; break; }
        }
        poll_();
        json end;
        parseJson(take(hostFinish()), end, why);
        r.timings.first_byte = end["first_byte"].get<double>();
        r.timings.total = end["total"].get<double>();
        if (n < 0) {
            // As in the program, an endless body that hit the time limit is still useful.
            if (req.enough && !r.body.empty() && getString(end["error"], "code") == "timeout") { r.truncated = true; r.stopped_by = "time_limit"; }
            else {
                // The server did answer. A browser hides the reason for the break, but not that it came after the headers.
                fail(r, end["error"]);
                if (r.error.code != ErrorCode::Cancelled) {
                    r.broke = r.error.code == ErrorCode::Timeout ? "timeout" : "unknown";
                    r.phase = "body";
                    r.partial = std::move(r.body);
                }
                r.body.clear();
            }
        } else if (n == 0 && !r.header("content-length").empty() && r.header("content-encoding").empty()) r.end_seen = 1;
        return r;
    }

private:
    std::function<void()> poll_;
    static void fail(HttpResponse& r, const json& e) { r.error = {codeFrom(getString(e, "code")), getString(e, "message")}; }
};

json refuse(const std::string& why) { return {{"refused", why}}; }

}  // namespace

extern "C" {

// Every function takes JSON text and returns JSON text that the caller frees.
EMSCRIPTEN_KEEPALIVE char* sniff_info() {
    return give(dumpJson({{"name", kProductName}, {"version", kVersion}, {"schema", 1}}));
}

EMSCRIPTEN_KEEPALIVE char* sniff_check(const char* request) {  // the reason a job would be refused, or nothing
    json b;
    std::string why, kind, target;
    Options o;
    if (!parseJson(request, b, why) || !readJobRequest(b, false, kind, target, o, why)) return give(dumpJson(refuse(why)));
    return give(dumpJson({{"kind", kind}, {"target", redact(target)}}));
}

EMSCRIPTEN_KEEPALIVE char* sniff_run(const char* request) {
    json b;
    std::string why, kind, target;
    Options o;
    if (!parseJson(request, b, why) || !readJobRequest(b, false, kind, target, o, why)) return give(dumpJson(refuse(why)));
    CancelToken cancel;
    const auto poll = [&] { if (hostCancelled()) cancel.cancel(); };
    BrowserTransport http(poll);
    const auto now = [] { return static_cast<long long>(hostNow()); };
    const Env env{http, now, cancel,
                  [&](int ms) { poll(); if (!cancel.cancelled()) hostSleep(ms); poll(); },
                  [&](const std::string& stage, int done, int total) {
                      poll();
                      hostEmit("progress", dumpJson({{"stage", stage}, {"done", done}, {"total", total}}).c_str());
                  },
                  [&](const json& e) { hostEmit("event", dumpJson(e).c_str()); }, nullptr};
    json d = runnerFor(kind)(env, target, o);
    d["tool"]["edition"] = "browser";
    if (kind == "latency" || kind == "report")
        d["warnings"].push_back("The browser measured these times. It does not show DNS, connection and TLS times, so the first byte time can include them.");
    return give(dumpJson(d));
}

EMSCRIPTEN_KEEPALIVE char* sniff_station(const char* body) {
    json b;
    std::string why, name, target;
    if (!parseJson(body, b, why) || !readStation(b, name, target, why)) return give(dumpJson(refuse(why)));
    return give(dumpJson({{"name", name}, {"target", target}}));
}

EMSCRIPTEN_KEEPALIVE char* sniff_summary(const char* id, const char* doc) {
    json d;
    std::string why;
    return give(dumpJson(parseJson(doc, d, why) ? summarizeResult(id, d) : refuse(why)));
}

EMSCRIPTEN_KEEPALIVE char* sniff_export(const char* doc, const char* format) {  // plain text, not JSON
    json d;
    std::string why;
    return give(parseJson(doc, d, why) ? renderExport(d, format) : why);
}

}  // extern "C"
