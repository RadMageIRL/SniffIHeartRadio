// Background jobs and stored results for the web service. All limits live here.
#pragma once
#include <chrono>
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

#include "cli.h"

namespace sniff {

struct Limits {
    static constexpr int kWorkers = 3;        // jobs running at once
    static constexpr int kMonitors = 2;       // so a monitor never blocks every worker
    static constexpr int kQueue = 8;
    static constexpr int kPerMinute = 30;     // accepted jobs
    static constexpr size_t kKeepJobs = 50;
    static constexpr size_t kKeepResults = 200;
    static constexpr size_t kKeepBytes = 50u * 1024 * 1024;
    static constexpr size_t kStations = 200;
    static constexpr size_t kBody = 64u * 1024;
};

enum class Removed { Yes, NotFound, Failed };

// Finished documents, newest first. Kept on disk when a directory is given.
class ResultStore {
public:
    explicit ResultStore(std::string dir);
    Error add(const std::string& id, json doc);
    json list() const;
    bool get(const std::string& id, json& doc) const;
    Removed remove(const std::string& id);
    int clear();
private:
    struct Item { std::string id, sort; json summary, doc; size_t bytes = 0; };
    std::string file(const std::string& id) const;
    void prune();
    mutable std::mutex m_;
    std::string dir_;
    std::deque<Item> items_;
    size_t bytes_ = 0;
    unsigned long long counter_ = 0;
};

// Saved station bookmarks.
class StationList {
public:
    explicit StationList(std::string file);
    json list() const;
    Error add(const std::string& name, const std::string& target, json& out);
    Removed remove(const std::string& id);
    const std::string& damagedCopy() const { return copy_; }
private:
    Error save();
    mutable std::mutex m_;
    std::string file_, copy_;
    Error blocked_;  // set when a damaged file could not be copied aside
    json items_ = json::array();
};

class JobManager {
public:
    JobManager(Transports transports, ResultStore& results);
    ~JobManager();
    enum class Submit { Ok, Busy, RateLimited, Failed };
    Submit submit(const std::string& kind, const std::string& target, const Options& o, std::string& id, std::string& why);
    bool get(const std::string& id, json& out) const;
    json list() const;
    bool cancel(const std::string& id);
    void stop();
private:
    struct Job {
        std::string id, kind, target, state = "queued", stage, status;
        Options opt;
        int done = 0, total = 0;
        long long created = 0;
        CancelToken cancel;
        json events = json::array();
        Error error;
    };
    void work();
    void runJob(const std::shared_ptr<Job>& j);
    static json view(const Job& j, bool full);
    mutable std::mutex m_;
    std::condition_variable cv_;
    std::deque<std::shared_ptr<Job>> jobs_;  // newest first
    std::deque<std::shared_ptr<Job>> queue_;
    std::deque<std::chrono::steady_clock::time_point> accepted_;
    bool stopping_ = false;
    Transports transports_;
    ResultStore& results_;
    std::vector<std::thread> threads_;
};

bool validId(const std::string& id);  // sixteen hex digits, safe to use as a file name

}  // namespace sniff
