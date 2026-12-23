#include "requests.h"

namespace sniff {

bool readJobRequest(const json& b, bool allow_private, std::string& kind, std::string& target, Options& o, std::string& why) {
    for (const auto& [k, v] : b.items())
        if (k != "kind" && k != "target" && k != "options") { why = "Unknown field: " + printable(clip(k, 40)); return false; }
    kind = getString(b, "kind");
    target = trim(getString(b, "target"));
    if (!runnerFor(kind)) { why = "Unknown diagnostic kind."; return false; }
    if (target.empty()) { why = "Enter a station or stream address."; return false; }
    if (target.size() > 4096) { why = "The address is too long."; return false; }
    o = {};
    o.policy.allow_private = allow_private;
    o.samples = kind == "report" ? 3 : 5;
    o.interval_ms = kind == "monitor" ? 15000 : kind == "report" ? 2000 : 5000;
    const json opts = b.contains("options") ? b["options"] : json::object();
    if (!opts.is_object()) { why = "options must be an object."; return false; }
    for (const auto& [k, v] : opts.items()) {
        const auto whole = [&](int lo, int hi, int scale, int& out) {
            if (!v.is_number_integer() || v < lo || v > hi) {
                why = k + " must be a whole number from " + std::to_string(lo) + " to " + std::to_string(hi) + ".";
                return false;
            }
            out = v.get<int>() * scale;
            return true;
        };
        const auto flag = [&](bool& out) {
            if (!v.is_boolean()) { why = k + " must be true or false."; return false; }
            out = v.get<bool>();
            return true;
        };
        bool ok;
        if (k == "timeout") { ok = whole(1, 30, 1000, o.timeout_ms); o.connect_timeout_ms = o.timeout_ms; }
        else if (k == "samples") ok = whole(1, 30, 1, o.samples);
        else if (k == "interval") ok = whole(kind == "monitor" ? 5 : 2, 300, 1000, o.interval_ms);
        else if (k == "duration") ok = whole(10, 3600, 1, o.max_seconds);
        else if (k == "all_endpoints") ok = flag(o.all_endpoints);
        else if (k == "id3") ok = flag(o.inspect_id3);
        else if (k == "player_params") ok = flag(o.player_params);
        else if (k == "compare") {
            ok = v.is_string() && v.get_ref<const std::string&>().size() <= 4096;
            if (ok) o.compare_url = trim(v.get<std::string>());
            else why = "compare must be an address.";
        } else { why = "Unknown option: " + printable(clip(k, 40)); ok = false; }
        if (!ok) return false;
    }
    return true;
}

bool readStation(const json& b, std::string& name, std::string& target, std::string& why) {
    name = trim(printable(clip(getString(b, "name"), 120)));
    target = trim(getString(b, "target"));
    Url u;
    const bool usable = target.size() <= 4096 && (stationFromInput(target) || !parseUrl(target, u));
    if (name.empty() || !usable) { why = "Give the station a name and a valid address."; return false; }
    if (redact(target) != target) { why = "The address contains a session token, so it would stop working. Save the plain address."; return false; }
    return true;
}

json summarizeResult(const std::string& id, const json& d) {
    json s = {{"id", id}, {"kind", getString(d, "kind")}, {"target", getString(d, "target")}, {"status", getString(d, "status")},
              {"started_at", getString(d, "started_at")}, {"summary", ""}, {"station", ""}};
    if (d.contains("station")) s["station"] = getString(d["station"], "name");
    if (d.contains("now_playing") && !getString(d["now_playing"], "source").empty()) s["summary"] = describeNow(d["now_playing"]);
    if (d.contains("error") && d["error"].is_object()) s["summary"] = getString(d["error"], "message");
    if (d.contains("events") && d["events"].is_array() && s["summary"] == "")
        s["summary"] = std::to_string(d["events"].size()) + " changes";
    if (getString(d, "kind") == "latency" && d.contains("first_byte") && d["first_byte"].is_object())
        if (const auto m = d["first_byte"].find("median"); m != d["first_byte"].end() && m->is_number())
            s["summary"] = "Median first byte " + dumpJson(*m) + " ms";
    if (getString(d, "kind") == "handshake" && s["summary"] == "") s["summary"] = getString(d, "verdict");
    return s;
}

std::string renderExport(const json& d, const std::string& f) {
    return f == "json" ? dumpJson(d, 2) + "\n" : f == "csv" ? renderCsv(d) : f == "md" ? renderMarkdown(d) : renderText(d, 1);
}

}  // namespace sniff
