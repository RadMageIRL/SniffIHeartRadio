#include <chrono>
#include <thread>

#include "sniff/diagnostics.h"
#include "version.h"

namespace sniff {

std::string StationCache::defaultPath() { return tempDir() + "re-moct-iheart-stations.json"; }

Error StationCache::load() {
    root_ = json::object();
    json j;
    if (const Error e = readJsonFile(path_, 16u * 1024 * 1024, j)) return e;
    if (!j.is_object()) return {ErrorCode::UnexpectedShape, "The station cache is not a JSON object."};
    root_ = std::move(j);
    return {};
}

std::vector<StationCache::Entry> StationCache::entries() const {
    std::vector<Entry> v;
    for (const auto& [k, e] : root_.items()) {
        Entry x;
        x.token = k;
        getInt(e, "station_id", x.id);
        x.name = getString(e, "station_name");
        x.name_source = getString(e, "name_source");
        x.meta_url = getString(e, "meta_url");
        x.resolved_at = getString(e, "resolved_at");
        if (x.id <= 0 || x.meta_url.empty()) x.problem = "Incomplete entry. RE-MOCT will resolve the station again.";
        else if (x.meta_url.find("/trackHistory") == std::string::npos)
            x.problem = "meta_url is not a trackHistory endpoint. RE-MOCT cannot read now-playing data from it.";
        else if (x.name.empty()) x.problem = "No station name was stored.";
        v.push_back(std::move(x));
    }
    return v;
}

Error StationCache::put(long long id, const std::string& name, const std::string& resolved_at) {
    preserved_.clear();
    const FileLock lock(path_);
    if (!lock.held()) return {ErrorCode::Io, "The station cache is locked by another program."};
    Error e = load();
    // RE-MOCT up to 1.6.3 rewrites the file in place, so a damaged read may only be a write in progress.
    // On Windows a read also fails while another program has the file for itself.
    for (int i = 0; i < 8 && (e.code == ErrorCode::ParseError || e.code == ErrorCode::Io); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(60));
        e = load();
    }
    if (e.code == ErrorCode::ParseError || e.code == ErrorCode::UnexpectedShape) {
        if (const Error k = keepDamaged(path_, preserved_)) return k;
    } else if (e && e.code != ErrorCode::NotFound) {
        return e;
    }
    const std::string token = StationRef{id}.token();
    json entry = root_.contains(token) && root_[token].is_object() ? root_[token] : json::object();
    entry["station_id"] = id;
    entry["meta_url"] = historyUrl(id);
    entry["resolved_at"] = resolved_at;
    const bool user = getString(entry, "name_source") == "user" && !getString(entry, "station_name").empty();
    if (!user && !name.empty()) {
        entry["station_name"] = name;
        entry["name_source"] = "iheart";
    }
    root_[token] = std::move(entry);
    return writeFileAtomic(path_, dumpJson(root_, 2) + "\n");
}

json cacheDocument(StationCache& cache, long long now) {
    const Error e = cache.load();
    json list = json::array();
    int problems = 0;
    for (const auto& x : cache.entries()) {
        if (!x.problem.empty()) ++problems;
        list.push_back({{"token", x.token}, {"station_id", x.id}, {"name", x.name}, {"name_source", x.name_source},
                        {"meta_url", redact(x.meta_url)}, {"resolved_at", x.resolved_at}, {"problem", x.problem}});
    }
    const bool missing = e.code == ErrorCode::NotFound;
    return {{"schema", 1}, {"kind", "cache"}, {"tool", {{"name", kProductName}, {"version", kVersion}}},
            {"target", cache.path()}, {"started_at", isoUtc(now)},
            {"status", missing ? "no_data" : e ? "failed" : list.empty() ? "no_data" : "ok"},
            {"error", missing ? json(nullptr) : toJson(e)}, {"entries", list}, {"problems", problems}};
}

}  // namespace sniff
