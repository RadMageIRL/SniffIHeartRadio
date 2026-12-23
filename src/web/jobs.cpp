#include "jobs.h"

#include "requests.h"

#include <algorithm>
#include <filesystem>

namespace sniff {
namespace fs = std::filesystem;

bool validId(const std::string& id) {
    return id.size() == 16 && id.find_first_not_of("0123456789abcdef") == std::string::npos;
}

static constexpr size_t kResultLimit = 8u * 1024 * 1024;

// ---- Results ---------------------------------------------------------------

ResultStore::ResultStore(std::string dir) : dir_(std::move(dir)) {
    if (dir_.empty()) return;
    std::error_code ec;
    for (const auto& f : fs::directory_iterator(dir_, ec)) try {
        const std::string id = f.path().stem().string();
        json d;
        if (f.path().extension() != ".json" || !validId(id) || readJsonFile(f.path().string(), kResultLimit, d) || !d.is_object()) continue;
        std::string sort = getString(d, "sort");  // written by add(): twenty digits
        if (sort.size() != 20 || sort[0] != '0' || sort.find_first_not_of("0123456789") != std::string::npos) sort = std::string(20, '0');
        Item it{id, sort, summarizeResult(id, d), nullptr, static_cast<size_t>(f.file_size(ec))};
        bytes_ += it.bytes;
        counter_ = std::max(counter_, std::strtoull(it.sort.c_str(), nullptr, 10));
        items_.push_back(std::move(it));
    } catch (const std::exception&) {
        continue;  // a file name or a document nobody here wrote
    }
    std::sort(items_.begin(), items_.end(), [](const Item& a, const Item& b) { return a.sort > b.sort; });
    prune();
}

std::string ResultStore::file(const std::string& id) const { return dir_ + "/" + id + ".json"; }

Error ResultStore::add(const std::string& id, json doc) {
    std::lock_guard lock(m_);
    char sort[24];
    std::snprintf(sort, sizeof sort, "%020llu", ++counter_);
    doc["sort"] = sort;
    std::string text = dumpJson(doc);
    if (text.size() > kResultLimit && doc.contains("exchanges")) {
        doc["exchanges"] = json::array();
        doc["warnings"].push_back("The requests were left out because the result was too large to store.");
        text = dumpJson(doc);
    }
    if (text.size() > kResultLimit) return {ErrorCode::TooLarge, "The result is too large to store."};
    Item it{id, sort, summarizeResult(id, doc), nullptr, text.size()};
    if (dir_.empty()) it.doc = std::move(doc);
    else if (const Error e = writeFileAtomic(file(id), text)) return e;
    bytes_ += it.bytes;
    items_.push_front(std::move(it));
    prune();
    return {};
}

void ResultStore::prune() {
    while (items_.size() > Limits::kKeepResults || (bytes_ > Limits::kKeepBytes && items_.size() > 1)) {
        std::error_code ec;
        if (!dir_.empty()) fs::remove(file(items_.back().id), ec);
        bytes_ -= items_.back().bytes;
        items_.pop_back();
    }
}

json ResultStore::list() const {
    std::lock_guard lock(m_);
    json a = json::array();
    for (const auto& i : items_) a.push_back(i.summary);
    return a;
}

bool ResultStore::get(const std::string& id, json& doc) const {
    std::lock_guard lock(m_);
    for (const auto& i : items_)
        if (i.id == id) {
            if (dir_.empty()) doc = i.doc;
            else if (readJsonFile(file(id), kResultLimit, doc)) return false;
            if (doc.is_object()) doc.erase("sort");
            return doc.is_object();
        }
    return false;
}

Removed ResultStore::remove(const std::string& id) {
    std::lock_guard lock(m_);
    for (auto it = items_.begin(); it != items_.end(); ++it)
        if (it->id == id) {
            std::error_code ec;
            if (!dir_.empty()) fs::remove(file(id), ec);
            if (ec) return Removed::Failed;  // still on disk, so it stays listed
            bytes_ -= it->bytes;
            items_.erase(it);
            return Removed::Yes;
        }
    return Removed::NotFound;
}

int ResultStore::clear() {
    std::lock_guard lock(m_);
    const size_t before = items_.size();
    std::erase_if(items_, [&](const Item& i) {
        std::error_code ec;
        if (!dir_.empty()) fs::remove(file(i.id), ec);
        if (!ec) bytes_ -= i.bytes;
        return !ec;
    });
    return static_cast<int>(before - items_.size());
}

// ---- Saved stations --------------------------------------------------------

StationList::StationList(std::string file) : file_(std::move(file)) {
    json d;
    if (file_.empty()) return;
    const Error e = readJsonFile(file_, 1024 * 1024, d);
    if (e.code == ErrorCode::NotFound) return;
    if (e || !d.is_array()) {  // keep the file, it may be recoverable by hand
        blocked_ = keepDamaged(file_, copy_);
        return;
    }
    for (auto& e : d)
        if (validId(getString(e, "id")) && !getString(e, "target").empty() && items_.size() < Limits::kStations) items_.push_back(e);
}

json StationList::list() const {
    std::lock_guard lock(m_);
    return items_;
}

Error StationList::save() { return blocked_ ? blocked_ : file_.empty() ? Error{} : writeFileAtomic(file_, dumpJson(items_, 2) + "\n"); }

Error StationList::add(const std::string& name, const std::string& target, json& out) {
    std::lock_guard lock(m_);
    const json before = items_;
    for (auto& e : items_)
        if (getString(e, "target") == target) {
            e["name"] = name;
            out = e;
            const Error err = save();
            if (err) items_ = before;
            return err;
        }
    if (items_.size() >= Limits::kStations) return {ErrorCode::TooLarge, "The saved station list is full."};
    out = {{"id", randomHex(16)}, {"name", name}, {"target", target}, {"created_at", isoUtc(systemNow())}};
    items_.push_back(out);
    const Error err = save();
    if (err) items_ = before;
    return err;
}

Removed StationList::remove(const std::string& id) {
    std::lock_guard lock(m_);
    const json before = items_;
    for (size_t i = 0; i < items_.size(); ++i)
        if (getString(items_[i], "id") == id) {
            items_.erase(i);
            if (!save()) return Removed::Yes;
            items_ = before;
            return Removed::Failed;
        }
    return Removed::NotFound;
}

// ---- Jobs ------------------------------------------------------------------

JobManager::JobManager(Transports t, ResultStore& r) : transports_(std::move(t)), results_(r) {
    for (int i = 0; i < Limits::kWorkers; ++i) threads_.emplace_back([this] { work(); });
}
JobManager::~JobManager() { stop(); }

void JobManager::stop() {
    {
        std::lock_guard lock(m_);
        if (stopping_) return;
        stopping_ = true;
        for (auto& j : jobs_) j->cancel.cancel();
    }
    cv_.notify_all();
    for (auto& t : threads_) t.join();
}

JobManager::Submit JobManager::submit(const std::string& kind, const std::string& target, const Options& o, std::string& id, std::string& why) {
    std::lock_guard lock(m_);
    if (stopping_) { why = "The service is stopping."; return Submit::Failed; }
    const auto now = std::chrono::steady_clock::now();
    while (!accepted_.empty() && now - accepted_.front() > std::chrono::minutes(1)) accepted_.pop_front();
    if (accepted_.size() >= static_cast<size_t>(Limits::kPerMinute)) {
        why = "Too many diagnostics were started in the last minute. Wait a moment and try again.";
        return Submit::RateLimited;
    }
    if (kind == "monitor") {
        int n = 0;
        for (const auto& j : jobs_) n += j->kind == "monitor" && (j->state == "queued" || j->state == "running");
        if (n >= Limits::kMonitors) { why = "Two monitors are already running. Stop one first."; return Submit::Busy; }
    }
    if (queue_.size() >= static_cast<size_t>(Limits::kQueue)) { why = "The queue is full. Wait for a diagnostic to finish."; return Submit::Busy; }
    auto j = std::make_shared<Job>();
    j->id = id = randomHex(16);
    j->kind = kind;
    j->target = target;
    j->opt = o;
    j->created = systemNow();
    accepted_.push_back(now);
    jobs_.push_front(j);
    queue_.push_back(j);
    while (jobs_.size() > Limits::kKeepJobs) {
        const auto old = std::find_if(jobs_.rbegin(), jobs_.rend(), [](const auto& x) { return x->state != "queued" && x->state != "running"; });
        if (old == jobs_.rend()) break;
        jobs_.erase(std::next(old).base());
    }
    cv_.notify_one();
    return Submit::Ok;
}

void JobManager::work() {
    for (;;) {
        std::shared_ptr<Job> j;
        {
            std::unique_lock lock(m_);
            cv_.wait(lock, [&] { return stopping_ || !queue_.empty(); });
            if (stopping_) return;
            j = queue_.front();
            queue_.pop_front();
            j->state = "running";
        }
        runJob(j);
    }
}

void JobManager::runJob(const std::shared_ptr<Job>& j) {
    json doc;
    Error error;
    try {
        Clock clock;
        const auto http = transports_.open(clock, error);
        if (http) {
            Env env{*http, clock, j->cancel,
                    [&](int ms) { sleepFor(ms, j->cancel); },
                    [&](const std::string& s, int d, int t) { std::lock_guard lock(m_); j->stage = s; j->done = d; j->total = t; },
                    [&](const json& e) { std::lock_guard lock(m_); j->events.push_back(e); }, {}};
            doc = runnerFor(j->kind)(env, j->target, j->opt);
            if (const Error e = results_.add(j->id, doc)) error = e;
        }
    } catch (const std::exception& e) {
        error = {ErrorCode::Internal, std::string("The diagnostic stopped unexpectedly: ") + e.what()};
    }
    std::lock_guard lock(m_);
    j->error = error;
    j->status = doc.is_object() ? getString(doc, "status") : "failed";
    j->state = error ? "failed" : j->status == "cancelled" ? "cancelled" : "done";
}

json JobManager::view(const Job& j, bool full) {
    json v = {{"id", j.id}, {"kind", j.kind}, {"target", redact(j.target)}, {"state", j.state}, {"status", j.status}, {"stage", j.stage},
              {"done", j.done}, {"total", j.total}, {"created_at", isoUtc(j.created)}, {"error", toJson(j.error)}};
    if (full) v["events"] = j.events;
    return v;
}

bool JobManager::get(const std::string& id, json& out) const {
    std::lock_guard lock(m_);
    for (const auto& j : jobs_)
        if (j->id == id) { out = view(*j, true); return true; }
    return false;
}

json JobManager::list() const {
    std::lock_guard lock(m_);
    json a = json::array();
    for (const auto& j : jobs_) a.push_back(view(*j, false));
    return a;
}

bool JobManager::cancel(const std::string& id) {
    std::lock_guard lock(m_);
    for (const auto& j : jobs_)
        if (j->id == id) {
            j->cancel.cancel();
            const auto q = std::find(queue_.begin(), queue_.end(), j);
            if (q != queue_.end()) {
                queue_.erase(q);
                j->state = j->status = "cancelled";
            }
            return true;
        }
    return false;
}

}  // namespace sniff
