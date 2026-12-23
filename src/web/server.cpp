#include "server.h"

#include "httplib.h"

#include <cstdio>
#include <filesystem>
#include <set>

#include "jobs.h"
#include "requests.h"
#include "version.h"
#include "web_assets.h"

namespace sniff {
namespace {

const char* const kCsp =
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

void send(httplib::Response& res, int status, const json& body) {
    res.status = status;
    res.set_content(dumpJson(body), "application/json");
}
void refuse(httplib::Response& res, int status, const char* code, const std::string& message) {
    send(res, status, {{"error", {{"code", code}, {"message", message}}}});
}
bool body(const httplib::Request& req, httplib::Response& res, json& out) {
    std::string why;
    if (req.get_header_value("Content-Type").rfind("application/json", 0) != 0) {
        refuse(res, 415, "unsupported_media_type", "Send JSON.");
        return false;
    }
    if (parseJson(req.body, out, why) && out.is_object()) return true;
    refuse(res, 400, "invalid_input", "The request body is not a JSON object.");
    return false;
}

void removed(httplib::Response& res, Removed r) {
    if (r == Removed::Yes) send(res, 200, {{"removed", 1}});
    else if (r == Removed::NotFound) refuse(res, 404, "not_found", "There is no item with that id.");
    else refuse(res, 500, "io", "The file could not be deleted. Another program may be using it.");
}

}  // namespace

struct WebService::Impl {
    ServeOptions o;
    ResultStore results;
    StationList stations;
    JobManager jobs;
    httplib::Server http;
    int port = 0;

    static std::string sub(const ServeOptions& o, const char* name) { return o.history ? o.data_dir + "/" + name : std::string(); }

    explicit Impl(const ServeOptions& so)
        : o(so), results(sub(so, "results")), stations(sub(so, "stations.json")), jobs(so.transports, results) {
        http.new_task_queue = [] { return new httplib::ThreadPool(8, 8, 64); };
        http.set_payload_max_length(Limits::kBody);
        http.set_keep_alive_timeout(5);
        http.set_read_timeout(5);
        http.set_write_timeout(10);
        http.set_socket_options([](socket_t s) {
            int on = 1;
#ifdef _WIN32  // stops another program from sharing the port
            setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&on), sizeof on);
#else
            setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
#endif
        });
        guard();
        routes();
    }

    bool hostAllowed(const std::string& h) const {
        const std::string p = port == 80 ? "" : ":" + std::to_string(port);  // browsers leave out :80
        const std::string bind = o.bind.find(':') == std::string::npos ? o.bind : "[" + o.bind + "]";
        return h == "localhost" + p || h == "127.0.0.1" + p || h == "[::1]" + p || h == bind + p;
    }

    static bool writeAllowed(const httplib::Request& req, httplib::Response& res) {
        if (req.method == "GET" || req.method == "HEAD" || req.get_header_value("X-Sniff-Request") == "1") return true;
        refuse(res, 403, "missing_header", "Requests that change something need the header X-Sniff-Request: 1.");
        return false;
    }

    void guard() {
        http.set_pre_routing_handler([this](const httplib::Request& req, httplib::Response& res) {
            const auto stop = httplib::Server::HandlerResponse::Handled;
            // A page on another site can point its own name at 127.0.0.1. The Host check defeats that.
            const std::string host = lower(req.get_header_value("Host"));
            if (!hostAllowed(host)) { refuse(res, 421, "wrong_host", "This service answers on its loopback address only."); return stop; }
            const std::string origin = lower(req.get_header_value("Origin"));
            if (!o.allow_origin.empty() && origin == o.allow_origin && req.path.rfind("/api/", 0) == 0) {
                res.set_header("Access-Control-Allow-Origin", origin);
                res.set_header("Vary", "Origin");
                if (req.method == "OPTIONS") {
                    res.set_header("Access-Control-Allow-Methods", "GET, POST, DELETE");
                    res.set_header("Access-Control-Allow-Headers", "Content-Type, X-Sniff-Request");
                    res.set_header("Access-Control-Allow-Private-Network", "true");  // asked by Chrome before a public page may reach this computer
                    res.status = 204;
                    return stop;
                }
                return writeAllowed(req, res) ? httplib::Server::HandlerResponse::Unhandled : stop;
            }
            if (!origin.empty() && origin != "http://" + host) { refuse(res, 403, "cross_origin", "Requests from other sites are refused."); return stop; }
            const std::string site = req.get_header_value("Sec-Fetch-Site");
            if (site == "cross-site" && req.path.rfind("/api/", 0) == 0) { refuse(res, 403, "cross_origin", "Requests from other sites are refused."); return stop; }
            return writeAllowed(req, res) ? httplib::Server::HandlerResponse::Unhandled : stop;
        });
        http.set_post_routing_handler([](const httplib::Request&, httplib::Response& res) {
            res.set_header("Content-Security-Policy", kCsp);
            res.set_header("X-Content-Type-Options", "nosniff");
            res.set_header("Referrer-Policy", "no-referrer");
            res.set_header("Cross-Origin-Resource-Policy", "same-origin");
            res.set_header("Cross-Origin-Opener-Policy", "same-origin");
            res.set_header("Cache-Control", "no-store");
        });
        http.set_error_handler([](const httplib::Request&, httplib::Response& res) {
            if (res.body.empty()) refuse(res, res.status, res.status == 404 ? "not_found" : "http_error",
                                         res.status == 404 ? "There is nothing at this address." : res.status == 413 ? "The request is too large." : "The request could not be handled.");
        });
        http.set_exception_handler([](const httplib::Request&, httplib::Response& res, std::exception_ptr) {
            refuse(res, 500, "internal", "The request failed inside the service.");
        });
        if (o.verbose)
            http.set_logger([](const httplib::Request& req, const httplib::Response& res) {
                std::fprintf(stderr, "%s %s %d\n", printable(req.method).c_str(), printable(redact(clip(req.path, 200))).c_str(), res.status);
            });
    }

    void routes() {
        using Req = httplib::Request;
        using Res = httplib::Response;
        const auto id = [](const Req& r, Res& res, std::string& out) {
            out = r.path_params.at("id");
            if (validId(out)) return true;
            refuse(res, 404, "not_found", "There is no item with that id.");
            return false;
        };
        for (const auto& [path, data] : webAssets()) {
            const std::string type = path.ends_with(".html") ? "text/html; charset=utf-8" : path.ends_with(".js") ? "text/javascript; charset=utf-8"
                                   : path.ends_with(".css") ? "text/css; charset=utf-8" : "image/svg+xml";
            const auto serve = [data = data, type](const Req&, Res& res) { res.set_content(data.data(), data.size(), type); };
            http.Get(path, serve);
            if (path == "/index.html") http.Get("/", serve);
        }
        http.Get("/api/v1/info", [this](const Req&, Res& res) {
            send(res, 200, {{"name", kProductName}, {"version", kVersion}, {"transport", transportVersion()},
                            {"replay", !o.transports.replay_dir.empty()}, {"history", o.history}, {"allow_private", o.allow_private},
                            {"cache_path", o.cache_path}, {"damaged_stations", stations.damagedCopy()},
                            {"limits", {{"workers", Limits::kWorkers}, {"monitors", Limits::kMonitors}, {"queue", Limits::kQueue},
                                        {"jobs_per_minute", Limits::kPerMinute}, {"results", Limits::kKeepResults}}}});
        });
        http.Get("/api/v1/jobs", [this](const Req&, Res& res) { send(res, 200, {{"jobs", jobs.list()}}); });
        http.Post("/api/v1/jobs", [this](const Req& req, Res& res) {
            json b;
            if (!body(req, res, b)) return;
            std::string kind, target, why, jid;
            Options opt;
            if (!readJobRequest(b, o.allow_private, kind, target, opt, why)) { refuse(res, 400, "invalid_input", why); return; }
            switch (jobs.submit(kind, target, opt, jid, why)) {
                case JobManager::Submit::Ok: res.set_header("Location", "/api/v1/jobs/" + jid); send(res, 202, {{"id", jid}}); return;
                case JobManager::Submit::RateLimited: res.set_header("Retry-After", "20"); refuse(res, 429, "rate_limited", why); return;
                case JobManager::Submit::Busy: res.set_header("Retry-After", "10"); refuse(res, 503, "busy", why); return;
                case JobManager::Submit::Failed: refuse(res, 503, "stopping", why); return;
            }
        });
        http.Get("/api/v1/jobs/:id", [this, id](const Req& req, Res& res) {
            std::string x;
            json j;
            if (!id(req, res, x)) return;
            if (jobs.get(x, j)) send(res, 200, j);
            else refuse(res, 404, "not_found", "There is no job with that id.");
        });
        http.Post("/api/v1/jobs/:id/cancel", [this, id](const Req& req, Res& res) {
            std::string x;
            if (!id(req, res, x)) return;
            if (jobs.cancel(x)) send(res, 202, {{"id", x}});
            else refuse(res, 404, "not_found", "There is no job with that id.");
        });
        http.Get("/api/v1/results", [this](const Req&, Res& res) { send(res, 200, {{"results", results.list()}}); });
        http.Delete("/api/v1/results", [this](const Req&, Res& res) { send(res, 200, {{"removed", results.clear()}}); });
        http.Get("/api/v1/results/:id", [this, id](const Req& req, Res& res) {
            std::string x;
            json d;
            if (!id(req, res, x)) return;
            if (results.get(x, d)) send(res, 200, d);
            else refuse(res, 404, "not_found", "There is no result with that id.");
        });
        http.Delete("/api/v1/results/:id", [this, id](const Req& req, Res& res) {
            std::string x;
            if (!id(req, res, x)) return;
            removed(res, results.remove(x));
        });
        http.Get("/api/v1/results/:id/export", [this, id](const Req& req, Res& res) {
            std::string x;
            json d;
            if (!id(req, res, x)) return;
            const std::string f = req.has_param("format") ? req.get_param_value("format") : "json";
            if (f != "json" && f != "csv" && f != "md" && f != "txt") { refuse(res, 400, "invalid_input", "format must be json, csv, md or txt."); return; }
            if (!results.get(x, d)) { refuse(res, 404, "not_found", "There is no result with that id."); return; }
            const std::string text = renderExport(d, f);
            const char* type = f == "json" ? "application/json" : f == "csv" ? "text/csv; charset=utf-8" : f == "md" ? "text/markdown; charset=utf-8" : "text/plain; charset=utf-8";
            res.set_header("Content-Disposition", "attachment; filename=\"sniff-" + getString(d, "kind") + "-" + x + "." + f + "\"");
            res.set_content(text, type);
        });
        http.Get("/api/v1/stations", [this](const Req&, Res& res) { send(res, 200, {{"stations", stations.list()}}); });
        http.Post("/api/v1/stations", [this](const Req& req, Res& res) {
            json b, out;
            if (!body(req, res, b)) return;
            std::string name, target, why;
            if (!readStation(b, name, target, why)) { refuse(res, 400, "invalid_input", why); return; }
            if (const Error e = stations.add(name, target, out)) { refuse(res, 507, errorName(e.code), e.message); return; }
            send(res, 201, out);
        });
        http.Delete("/api/v1/stations/:id", [this, id](const Req& req, Res& res) {
            std::string x;
            if (!id(req, res, x)) return;
            removed(res, stations.remove(x));
        });
        http.Get("/api/v1/cache", [this](const Req&, Res& res) {
            StationCache c(o.cache_path);
            send(res, 200, cacheDocument(c, systemNow()));
        });
        // Writes only what a stored result confirmed, never values supplied by the caller.
        http.Post("/api/v1/cache", [this](const Req& req, Res& res) {
            json b, d;
            if (!body(req, res, b)) return;
            const std::string x = getString(b, "result");
            if (!validId(x) || !results.get(x, d)) { refuse(res, 404, "not_found", "There is no result with that id."); return; }
            if (!d.contains("station") || !d["station"].is_object() || d["station"].value("id_confirmed", false) != true) {
                refuse(res, 409, "not_confirmed", "This result does not contain a confirmed station.");
                return;
            }
            static std::mutex m;
            std::lock_guard lock(m);
            StationCache c(o.cache_path);
            if (const Error e = c.put(d["station"]["id"].get<long long>(), getString(d["station"], "name"), isoLocal(systemNow()))) {
                refuse(res, 500, errorName(e.code), e.message);
                return;
            }
            send(res, 200, {{"saved", d["station"]["token"]}, {"path", o.cache_path}, {"damaged_copy", c.preserved()}});
        });
    }
};

WebService::WebService(const ServeOptions& o) : p_(std::make_unique<Impl>(o)) {}
WebService::~WebService() { stop(); }

Error WebService::bind(int& port) {
    if (port == 0) {
        port = p_->http.bind_to_any_port(p_->o.bind);
        if (port <= 0) return {ErrorCode::Io, "Cannot listen on " + p_->o.bind};
    } else if (!p_->http.bind_to_port(p_->o.bind, port)) {
        return {ErrorCode::Io, "Cannot listen on " + p_->o.bind + " port " + std::to_string(port) + ". It may be in use."};
    }
    p_->port = port;
    return {};
}
void WebService::run() { p_->http.listen_after_bind(); }
void WebService::stop() {
    p_->http.stop();
    p_->jobs.stop();
}

int runServer(const ServeOptions& given) {
    ServeOptions o = given;
    if (!o.allow_origin.empty()) {
        Url u;
        const Error e = parseUrl(o.allow_origin, u);
        const bool local = u.host == "localhost" || u.host == "127.0.0.1";
        if (e || (u.scheme != "https" && !local) || u.path != "/" || !u.query.empty()) {
            std::fprintf(stderr, "--allow-origin needs the address of one site without a path, such as https://example.org\n");
            return kUsage;
        }
        o.allow_origin = u.origin();
    }
    // Only loopback addresses are accepted, because the service has no accounts.
    const bool v4 = o.bind.rfind("127.", 0) == 0 && o.bind.find_first_not_of("0123456789.") == std::string::npos;
    if (!v4 && o.bind != "::1") {
        std::fprintf(stderr, "--bind accepts loopback addresses only (127.0.0.1 or ::1). To reach the service from another computer, use an SSH tunnel.\n");
        return kUsage;
    }
    if (!o.transports.replay_dir.empty()) {
        Clock c;
        Error e;
        if (!o.transports.open(c, e)) { std::fprintf(stderr, "%s\n", e.message.c_str()); return kUsage; }
    }
    if (o.history) {
        std::error_code ec;
        const bool fresh = std::filesystem::create_directories(o.data_dir, ec);
        if (!ec) std::filesystem::create_directories(o.data_dir + "/results", ec);
        if (ec) { std::fprintf(stderr, "Cannot create %s: %s\n", o.data_dir.c_str(), ec.message().c_str()); return kIo; }
#ifndef _WIN32
        if (fresh) std::filesystem::permissions(o.data_dir, std::filesystem::perms::owner_all, ec);
#else
        (void)fresh;
#endif
    }
    WebService s(o);
    int port = o.port;
    if (const Error e = s.bind(port)) { std::fprintf(stderr, "%s\n", e.message.c_str()); return kIo; }
    std::printf("SniffIHeartRadio %s is running at http://%s:%d/\nPress Ctrl+C to stop.\n", kVersion, o.bind == "::1" ? "[::1]" : o.bind.c_str(), port);
    if (!o.allow_origin.empty()) std::printf("Pages of %s may use this service.\n", o.allow_origin.c_str());
    std::fflush(stdout);
    std::atomic<bool> ended{false};
    std::thread watch([&] {
        while (!g_interrupt.cancelled() && !ended) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        s.stop();
    });
    s.run();
    ended = true;
    watch.join();
    return kOk;
}

}  // namespace sniff
