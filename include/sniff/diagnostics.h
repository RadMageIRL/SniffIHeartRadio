// The diagnostics. Each run_* function returns one JSON document, and both the
// CLI and the web service render that document, so they cannot disagree.
#pragma once
#include <functional>
#include <string>

#include "sniff/files.h"
#include "sniff/net.h"
#include "sniff/parse.h"

namespace sniff {

struct Options {
    int timeout_ms = 8000;
    int connect_timeout_ms = 8000;
    std::string user_agent;
    NetPolicy policy;
    bool all_endpoints = false;   // also try the alternates the original sniffer probed
    bool inspect_audio = true;  // read enough of the stream to identify its format
    bool inspect_id3 = true;      // read the start of the newest segment
    bool bodies = true;           // keep response text in the document
    bool player_params = false;   // handshake: also send the web player query string
    int samples = 5;
    int interval_ms = 5000;
    std::string compare_url;      // latency: second playlist to measure against
    int max_ticks = 0;            // monitor: 0 means no limit
    int max_seconds = 600;        // monitor: 0 means no limit
};

struct Env {
    Transport& http;
    Clock now;
    const CancelToken& cancel;
    std::function<void(int ms)> sleep;                                        // returns early when cancelled
    std::function<void(const std::string& stage, int done, int total)> progress;
    std::function<void(const json& event)> event;                             // monitor changes, as they happen
    std::function<void(const std::string& line)> log;
};
void sleepFor(int ms, const CancelToken& cancel);
std::string defaultUserAgent();

json runStation(const Env&, const std::string& input, const Options&);
json runMetadata(const Env&, const std::string& input, const Options&);
json runStream(const Env&, const std::string& input, const Options&);
json runLatency(const Env&, const std::string& input, const Options&);
json runHandshake(const Env&, const std::string& input, const Options&);
json runMonitor(const Env&, const std::string& input, const Options&);
json runReport(const Env&, const std::string& input, const Options&);

using Runner = json (*)(const Env&, const std::string&, const Options&);
Runner runnerFor(const std::string& kind);  // null for an unknown kind

// Random values for the handshake probe. They identify nobody.
std::string playerQuery(long long station, const std::string& listener, const std::string& profile);
std::string randomDigits(int n);
std::string randomHex(int n);

// ---- Rendering -------------------------------------------------------------
std::string renderText(const json& doc, int verbosity);
std::string renderMarkdown(const json& doc);
std::string renderCsv(const json& doc);
std::string describeEvent(const json& event);
std::string describeNow(const json& now_playing);

// ---- Station cache shared with RE-MOCT --------------------------------------
class StationCache {
public:
    struct Entry {
        std::string token, name, name_source, meta_url, resolved_at, problem;
        long long id = 0;
    };
    explicit StationCache(std::string path) : path_(std::move(path)) {}
    static std::string defaultPath();
    const std::string& path() const { return path_; }
    // NotFound when the file does not exist; ParseError when it is damaged.
    Error load();
    std::vector<Entry> entries() const;
    // Merges one station and replaces the file in a single step. Names marked as
    // user supplied are kept, and a damaged file is copied aside before it is replaced.
    Error put(long long id, const std::string& name, const std::string& resolved_at);
    const std::string& preserved() const { return preserved_; }  // where a damaged file was copied
private:
    std::string path_, preserved_;
    json root_ = json::object();
};
json cacheDocument(StationCache& cache, long long now);

}  // namespace sniff
