#include <chrono>
#include <filesystem>
#include <fstream>
#include <thread>

#include "jobs.h"
#include "requests.h"
#include "server.h"
#include "test.h"
using namespace sniff;
namespace fs = std::filesystem;

static bool request(const char* body, std::string* why = nullptr, Options* out = nullptr) {
    json j; std::string w, kind, target; Options o;
    parseJson(body, j, w);
    const bool ok = readJobRequest(j, false, kind, target, o, w);
    if (why) *why = w;
    if (out) *out = o;
    return ok;
}
TEST("job requests are validated") {
    CHECK(request(R"({"kind":"metadata","target":"4366"})"));
    for (const char* b : {R"({"kind":"metadata"})", R"({"kind":"metadata","target":"  "})", R"({"kind":"nope","target":"1"})", R"({"kind":5,"target":"1"})",
                          R"({"kind":"latency","target":"1","extra":1})", R"({"kind":"latency","target":"1","options":[]})", R"({"kind":"latency","target":"1","options":{"samples":0}})",
                          R"({"kind":"latency","target":"1","options":{"samples":31}})", R"({"kind":"latency","target":"1","options":{"samples":"5"}})", R"({"kind":"latency","target":"1","options":{"samples":2.5}})",
                          R"({"kind":"latency","target":"1","options":{"interval":1}})", R"({"kind":"monitor","target":"1","options":{"interval":4}})", R"({"kind":"monitor","target":"1","options":{"duration":3601}})",
                          R"({"kind":"metadata","target":"1","options":{"id3":1}})", R"({"kind":"metadata","target":"1","options":{"allow_private":true}})", R"({"kind":"metadata","target":"1","options":{"timeout":31}})"})
        if (request(b)) { CHECK(false); std::cout << "    accepted " << b << "\n"; }
    CHECK(!request((R"({"kind":"metadata","target":")" + std::string(4097, 'a') + "\"}").c_str()));
    Options o;
    CHECK(request(R"({"kind":"monitor","target":"1","options":{"interval":5,"duration":3600}})", nullptr, &o));
    EQ(o.interval_ms, 5000); EQ(o.max_seconds, 3600); CHECK(!o.policy.allow_private);
}
TEST("ids that could be paths are refused") {
    CHECK(validId("0123456789abcdef"));
    for (const char* s : {"", "0123456789abcde", "0123456789ABCDEF", "../../../etc/pass", "0123456789abcde/"}) CHECK(!validId(s));
}

static std::string waitFor(JobManager& m, const std::string& id, int ms = 5000) {
    json j;
    for (int t = 0; t < ms; t += 10) {
        if (!m.get(id, j)) return "missing";
        if (j["state"] != "queued" && j["state"] != "running") return j["state"];
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return "timeout";
}
static Transports replay() { return {std::string(FIXTURES) + "/song"}; }

TEST("jobs run together and store their results") {
    ResultStore r("");
    JobManager m(replay(), r);
    std::vector<std::string> ids(8);
    std::string why;
    for (auto& id : ids) CHECK(m.submit("metadata", "4366", {}, id, why) == JobManager::Submit::Ok);
    for (auto& id : ids) EQ(waitFor(m, id), "done");
    EQ(r.list().size(), 8u);
    json d;
    CHECK(r.get(ids[0], d)); EQ(d["status"], "ok"); CHECK(!d.contains("sort"));
}
TEST("running and queued jobs can be cancelled, and limits hold") {
    ResultStore r("");
    JobManager m(replay(), r);
    Options slow; slow.interval_ms = 60000; slow.max_seconds = 0; slow.samples = 30;
    std::string id, why, a, b;
    using S = JobManager::Submit;
    CHECK(m.submit("monitor", "4366", slow, a, why) == S::Ok);
    CHECK(m.submit("monitor", "4366", slow, b, why) == S::Ok);
    CHECK(m.submit("monitor", "4366", slow, id, why) == S::Busy);  // two monitors at most
    std::string lat;
    CHECK(m.submit("latency", "4366", slow, lat, why) == S::Ok);   // the third worker
    for (int i = 0; i < 100; ++i) { json j; m.get(lat, j); if (j["state"] == "running") break; std::this_thread::sleep_for(std::chrono::milliseconds(10)); }
    std::vector<std::string> q(Limits::kQueue);
    for (auto& x : q) CHECK(m.submit("station", "4366", {}, x, why) == S::Ok);
    CHECK(m.submit("station", "4366", {}, id, why) == S::Busy);    // the queue is full
    CHECK(m.cancel(q[0])); EQ(waitFor(m, q[0], 100), "cancelled");
    json none; CHECK(!r.get(q[0], none));
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(m.cancel(a)); EQ(waitFor(m, a), "cancelled");
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(2));
    for (size_t i = 1; i < q.size(); ++i) EQ(waitFor(m, q[i]), "done");
    CHECK(!r.get(q[0], none)); EQ(waitFor(m, q[0]), "cancelled");  // it never ran
    CHECK(m.cancel(b) && m.cancel(lat) && !m.cancel("0000000000000000"));
}
TEST("limits are the ones the README states") {
    EQ(int(Limits::kWorkers), 3); EQ(int(Limits::kQueue), 8); EQ(int(Limits::kPerMinute), 30);
    EQ(size_t(Limits::kKeepResults), size_t(200)); EQ(size_t(Limits::kKeepBytes), size_t(50 * 1024 * 1024));
}
TEST("the rate limit counts accepted jobs") {
    ResultStore r("");
    JobManager m(replay(), r);
    std::string id, why;
    for (int i = 0; i < Limits::kPerMinute; ++i) { CHECK(m.submit("station", "4366", {}, id, why) == JobManager::Submit::Ok); waitFor(m, id); }
    CHECK(m.submit("station", "4366", {}, id, why) == JobManager::Submit::RateLimited);
}
TEST("stopping ends running jobs quickly") {
    ResultStore r("");
    const auto t0 = std::chrono::steady_clock::now();
    {
        JobManager m(replay(), r);
        Options o; o.interval_ms = 60000; o.max_seconds = 0;
        std::string id, why;
        m.submit("monitor", "4366", o, id, why);
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(2));
}

TEST("results survive a restart, stay in order and are pruned") {
    const fs::path dir = unitDir() / randomHex(8);
    fs::create_directories(dir);
    const auto id = [](int i) { char b[17]; std::snprintf(b, sizeof b, "%016x", i); return std::string(b); };
    {
        ResultStore r(dir.string());
        for (int i = 0; i < static_cast<int>(Limits::kKeepResults) + 5; ++i) CHECK(!r.add(id(i), {{"kind", "station"}, {"target", std::to_string(i)}, {"status", "ok"}}));
        EQ(r.list().size(), Limits::kKeepResults);
    }
    std::ofstream(dir / "ffffffffffffffff.json") << "{broken";
    std::ofstream(dir / "notes.json") << "{}";
    ResultStore r(dir.string());
    EQ(r.list().size(), Limits::kKeepResults);
    EQ(r.list()[0]["target"], std::to_string(Limits::kKeepResults + 4));
    json d;
    CHECK(!r.get(id(0), d)); CHECK(r.get(id(100), d));
    CHECK(r.remove(id(100)) == Removed::Yes); CHECK(r.remove(id(100)) == Removed::NotFound); CHECK(!r.get(id(100), d));
    EQ(r.clear(), static_cast<int>(Limits::kKeepResults) - 1);
    CHECK(fs::exists(dir / "notes.json"));  // other files are left alone
}
TEST("odd files in the result folder do not stop the service") {
    const fs::path dir = unitDir() / randomHex(8);
    fs::create_directories(dir);
    std::string many = R"({"kind":"latency","sort":"18446744073709551615","first_byte":{)";
    for (int i = 0; i < 20; ++i) many += "\"k" + std::to_string(i) + "\":1,";
    std::ofstream(dir / "00000000000000aa.json") << many + "\"z\":1}}";
    std::ofstream(dir / "00000000000000bb.json") << R"({"kind":5,"station":[],"now_playing":7,"error":{},"events":{}})";
#ifdef _WIN32
    std::ofstream(dir / std::wstring{0xD800, L'x', L'.', L'j', L's', L'o', L'n'}) << "{}";
#endif
    ResultStore r(dir.string());
    EQ(r.list().size(), 2u);
    CHECK(!r.add("00000000000000cc", {{"kind", "station"}}));
    EQ(r.list()[0]["id"], "00000000000000cc");
    EQ(ResultStore(dir.string()).list()[0]["id"], "00000000000000cc");  // still first after a restart
}
TEST("a result too large to store loses its requests, not its answer") {
    const fs::path dir = unitDir() / randomHex(8);
    fs::create_directories(dir);
    ResultStore r(dir.string());
    json d = {{"kind", "stream"}, {"status", "ok"}, {"warnings", json::array()}, {"exchanges", {{{"body", std::string(9000000, 'x')}}}}};
    CHECK(!r.add("00000000000000aa", d));
    CHECK(r.get("00000000000000aa", d)); EQ(d["exchanges"].size(), 0u); EQ(d["warnings"].size(), 1u);
    CHECK(r.add("00000000000000bb", {{"kind", std::string(9000000, 'x')}}).code == ErrorCode::TooLarge);
    CHECK(!fs::exists(dir / "00000000000000bb.json"));
}
TEST("a damaged station list is kept, not replaced") {
    const fs::path f = unitDir() / (randomHex(8) + ".json");
    std::ofstream(f) << R"([{"id":"0123456789abcdef","name":"Mine","target":"43)";
    StationList s(f.string());
    json out;
    CHECK(!s.add("New", "1", out));
    std::ifstream in(s.damagedCopy());
    const std::string kept((std::istreambuf_iterator<char>(in)), {});
    CHECK(kept.find("Mine") != std::string::npos);
}
TEST("saved stations persist and update in place") {
    const fs::path f = unitDir() / (randomHex(8) + ".json");
    json out;
    {
        StationList s(f.string());
        CHECK(!s.add("One", "4366", out)); CHECK(!s.add("Renamed", "4366", out)); CHECK(!s.add("Two", "http://h.example/", out));
    }
    StationList s(f.string());
    EQ(s.list().size(), 2u); EQ(s.list()[0]["name"], "Renamed");
    CHECK(s.remove(out["id"]) == Removed::Yes); CHECK(s.remove(out["id"]) == Removed::NotFound); EQ(s.list().size(), 1u);
    for (size_t i = 1; i < Limits::kStations; ++i) CHECK(!s.add("n", "http://h.example/" + std::to_string(i), out));
    CHECK(s.add("n", "http://h.example/over", out).code == ErrorCode::TooLarge);
}
