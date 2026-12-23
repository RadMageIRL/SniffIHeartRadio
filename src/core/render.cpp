// Text, Markdown and CSV views of a diagnostic document. Values come from the
// network, so each format removes or escapes what its reader would act on.
#include <algorithm>
#include <cstring>
#include <sstream>

#include "sniff/diagnostics.h"

namespace sniff {
namespace {

const json kNull = nullptr;
const json& at(const json& j, const char* k) {
    if (!j.is_object()) return kNull;
    const auto it = j.find(k);
    return it == j.end() ? kNull : *it;
}
std::string str(const json& j) {
    if (j.is_null()) return "";
    if (j.is_string()) return printable(j.get<std::string>());
    if (j.is_boolean()) return j.get<bool>() ? "yes" : "no";
    if (j.is_number_float()) {
        std::ostringstream o;
        o << j.get<double>();
        return o.str();
    }
    return dumpJson(j);
}
std::string str(const json& j, const char* k) { return str(at(j, k)); }
std::string known(const json& j, const char* k, const char* unit = "") {  // empty for the -1 that marks a missing number
    return at(j, k).is_number() && at(j, k) != -1 ? str(j, k) + unit : "";
}
std::string err(const json& e) { return e.is_object() ? str(e, "message") + " [" + str(e, "code") + "]" : ""; }

// A document reduced to headings, key and value lines, and tables. Both the text
// and Markdown renderers draw this, so they always hold the same facts.
struct Block {
    std::string heading;
    std::vector<std::pair<std::string, std::string>> facts;
    std::vector<std::string> columns;
    std::vector<std::vector<std::string>> rows;
    void fact(const std::string& k, const std::string& v) { if (!v.empty()) facts.emplace_back(k, v); }
};

Block nowBlock(const json& n) {
    Block b{"Now playing", {}, {}, {}};
    b.fact("Now", describeNow(n));
    b.fact("Album", str(n, "album"));
    b.fact("Confidence", str(n, "confidence"));
    b.fact("Source", str(n, "source"));
    b.fact("Follows the audio", at(n, "source").is_null() ? "" : str(n, "audio_aligned"));
    b.fact("Source agreement", str(n, "agreement"));
    b.fact("Note", str(n, "note"));
    return b;
}
Block stationBlock(const json& s) {
    Block b{"Station", {}, {}, {}};
    b.fact("Name", str(s, "name"));
    b.fact("Description", str(s, "description"));
    b.fact("Station id", str(s, "id") + (at(s, "id_confirmed") == true ? " (confirmed)" : " (not confirmed)"));
    b.fact("Call letters", str(s, "call_letters"));
    b.fact("Frequency", trim(str(s, "frequency") + " " + str(s, "band")));
    b.fact("Market", str(s, "city") + (str(s, "state").empty() ? "" : ", " + str(s, "state")));
    b.fact("Genre", str(s, "genre"));
    b.fact("Website", str(s, "website"));
    b.fact("Stream", str(s, "stream_url"));
    b.fact("Error", err(at(s, "error")));
    return b;
}
Block sourcesBlock(const json& list) {
    Block b{"Sources", {}, {"Source", "Result", "Confidence", "Title", "Note"}, {}};
    for (const auto& s : list) {
        const std::string e = err(at(s, "error"));
        b.rows.push_back({str(s, "label"), e.empty() ? str(s, "state") : "error", str(s, "confidence"),
                          str(s, "artist") + (str(s, "artist").empty() || str(s, "title").empty() ? "" : " - ") + str(s, "title"),
                          e.empty() ? str(s, "note") : e});
    }
    return b;
}
void streamBlocks(const json& s, std::vector<Block>& out) {
    Block b{"Stream", {}, {}, {}};
    b.fact("Type", str(s, "kind"));
    b.fact("Address", str(s, "url"));
    b.fact("Final address", str(s, "final_url"));
    b.fact("Content type", str(s, "content_type"));
    if (const json& i = at(s, "icy"); i.is_object()) {
        b.fact("ICY name", str(i, "name"));
        b.fact("ICY genre", str(i, "genre"));
        b.fact("Bitrate", str(i, "bitrate"));
        b.fact("Metadata interval", str(i, "metaint"));
        b.fact("StreamTitle", str(i, "stream_title"));
    }
    if (const json& g = at(s, "segment"); g.is_object()) {
        b.fact("Segment container", str(g, "container"));
        const json& id3 = at(g, "id3");
        if (at(id3, "present") == true) b.fact("ID3", str(id3, "tags") + " tags, title \"" + str(id3, "title") + "\", artist \"" + str(id3, "artist") + "\"");
        b.fact("Segment error", err(at(g, "error")));
    }
    out.push_back(b);
    if (const json& m = at(s, "media"); m.is_object()) {
        Block p{"Media playlist", {}, {"Sequence", "Class", "Seconds", "Artist", "Title", "Spot id"}, {}};
        p.fact("Live", str(m, "live"));
        p.fact("Target duration", known(m, "target_duration", " s"));
        p.fact("Media sequence", known(m, "media_sequence"));
        p.fact("Segments", str(m, "segment_count"));
        for (const auto& x : at(m, "segments"))
            p.rows.push_back({known(x, "sequence"), str(x, "class"), str(x, "duration"), str(x, "artist"), str(x, "title"), str(at(x, "attributes"), "spotInstanceId")});
        out.push_back(p);
    }
}
std::string stats(const json& s) {
    return s.is_object() ? "min " + str(s, "min") + ", median " + str(s, "median") + ", p95 " + str(s, "p95") + ", max " + str(s, "max") + " ms" : "";
}
Block latencyBlock(const json& d, const json& exchanges) {
    Block b{"Latency", {}, {"Sample", "DNS", "Connect", "TLS", "First byte", "Total", "Edge", "Offset s", "Error"}, {}};
    b.fact("First byte", stats(at(d, "first_byte")));
    b.fact("Total", stats(at(d, "total")));
    if (exchanges.is_array() && !exchanges.empty() && at(at(exchanges[0], "timings"), "connect_ms").is_number()) {
        const json& t = at(exchanges[0], "timings");
        b.fact("Connection setup", "DNS " + str(t, "dns_ms") + " ms, connect " + str(t, "connect_ms") + " ms" +
               (at(t, "tls_ms").is_number() ? ", TLS " + str(t, "tls_ms") + " ms" : "") + " on the first request");
    }
    if (const json& e = at(d, "live_edge"); e.is_object()) {
        b.fact("Seconds per segment", str(e, "seconds_per_segment"));
        b.fact("Live edge", at(e, "stalled") == true ? "stalled" : "advanced " + str(e, "advanced_s") + " s in " + str(e, "observed_s") + " s");
    }
    b.fact("Mean offset", at(d, "mean_offset_s").is_null() ? "" : str(d, "mean_offset_s") + " s");
    for (const auto& s : at(d, "samples")) {
        const json& t = at(s, "timings");
        b.rows.push_back({str(s, "index"), str(t, "dns_ms"), str(t, "connect_ms"), str(t, "tls_ms"), str(t, "first_byte_ms"), str(t, "total_ms"),
                          known(s, "edge_number"), str(s, "offset_s"), err(at(s, "error"))});
    }
    return b;
}
Block requestsBlock(const json& list) {
    Block b{"Requests", {}, {"Request", "Status", "Bytes", "First byte ms", "Address"}, {}};
    for (const auto& x : list)
        b.rows.push_back({str(x, "label"), at(x, "error").is_null() ? str(x, "status") : str(at(x, "error"), "code"), str(x, "bytes"),
                          str(at(x, "timings"), "first_byte_ms"), str(x, "final_url")});
    return b;
}

std::vector<Block> blocks(const json& d, bool requests) {
    std::vector<Block> v;
    const std::string kind = str(d, "kind");
    if (kind == "cache") {
        Block b{"Stations", {}, {"Token", "Name", "Name source", "Resolved", "Problem"}, {}};
        for (const auto& e : at(d, "entries"))
            b.rows.push_back({str(e, "token"), str(e, "name"), str(e, "name_source"), str(e, "resolved_at"), str(e, "problem")});
        v.push_back(b);
        return v;
    }
    if (at(d, "now_playing").is_object()) v.push_back(nowBlock(at(d, "now_playing")));
    if (at(d, "station").is_object()) v.push_back(stationBlock(at(d, "station")));
    if (at(d, "sources").is_array() && !at(d, "sources").empty()) v.push_back(sourcesBlock(at(d, "sources")));
    if (at(d, "stream").is_object()) streamBlocks(at(d, "stream"), v);
    if (kind == "latency") v.push_back(latencyBlock(d, at(d, "exchanges")));
    if (at(d, "latency").is_object()) v.push_back(latencyBlock(at(d, "latency"), at(d, "exchanges")));
    if (const json& c = at(d, "chains"); c.is_array() && !c.empty()) {
        for (const auto& x : c) {
            Block b{str(x, "label"), {}, {"Hop", "Status", "Address", "Redirects to"}, {}};
            b.fact("Reached the stream", str(x, "reached"));
            b.fact("Token issued", str(x, "token_issued"));
            b.fact("Error", err(at(x, "error")));
            int n = 0;
            for (const auto& h : at(x, "hops")) b.rows.push_back({std::to_string(n++), str(h, "status"), str(h, "url"), str(h, "location")});
            v.push_back(b);
        }
        Block b{"Verdict", {}, {}, {}};
        b.fact("Result", str(d, "verdict"));
        v.push_back(b);
    }
    if (const json& e = at(d, "events"); e.is_array()) {
        Block b{"Changes", {}, {"Time", "State", "Now", "Confidence", "Source"}, {}};
        b.fact("Checks", str(d, "ticks"));
        b.fact("Failed checks", str(d, "failed_ticks"));
        b.fact("Stopped by", str(d, "stopped_by"));
        for (const auto& x : e) b.rows.push_back({str(x, "at"), str(x, "state"), describeNow(x), str(x, "confidence"), str(x, "source")});
        v.push_back(b);
    }
    if (requests && at(d, "exchanges").is_array() && !at(d, "exchanges").empty()) v.push_back(requestsBlock(at(d, "exchanges")));
    return v;
}

size_t width(const std::string& s) {  // code points, close enough for alignment
    size_t n = 0;
    for (unsigned char c : s) n += (c & 0xC0) != 0x80;
    return n;
}

std::string mdCell(std::string s) {
    std::string o;
    for (char c : s) {
        if (std::strchr("\\`*_[]<>|#", c)) o += '\\';
        o += c;
    }
    return o;
}

std::string csvCell(const std::string& s) {
    std::string v = s;
    // A leading formula character would run when the file is opened in a spreadsheet.
    const bool number = !v.empty() && v.find_first_not_of("0123456789.-") == std::string::npos;
    if (!v.empty() && !number && std::strchr("=+-@", v[0])) v.insert(v.begin(), '\'');
    if (v.find_first_of(",\"\n\r") == std::string::npos) return v;
    std::string o = "\"";
    for (char c : v) { if (c == '"') o += '"'; o += c; }
    return o + "\"";
}

}  // namespace

std::string describeNow(const json& n) {
    const std::string s = str(n, "state");
    // Ads often carry the sponsor as both artist and title.
    const std::string d = s != "song" && str(n, "artist") == str(n, "title") ? str(n, "title") : str(n, "display");
    if (s == "song") return d;
    if (s == "ad") return "Commercial" + (d.empty() ? "" : " (" + d + ")");
    if (s == "promo") return "Station promo" + (d.empty() ? "" : " (" + d + ")");
    if (s == "boundary") return "Between items";
    if (s == "unavailable") return "Unavailable";
    return "Unknown";
}

std::string describeEvent(const json& e) {
    return str(e, "at") + "  " + describeNow(e) + "  [" + str(e, "confidence") + (at(e, "source").is_null() ? "" : ", " + str(e, "source")) + "]";
}

std::string renderText(const json& d, int verbosity) {
    std::ostringstream o;
    o << str(d, "kind") << ": " << str(d, "target") << "\nStatus: " << str(d, "status");
    if (at(d, "duration_ms").is_number()) o << " (" << str(d, "duration_ms") << " ms)";
    o << "\n";
    if (at(d, "error").is_object()) o << "Error: " << err(at(d, "error")) << "\n";
    for (auto& b : blocks(d, verbosity > 0)) {
        if (b.facts.empty() && b.rows.empty()) continue;
        if (verbosity == 0)  // long addresses make tables unreadable; -v shows them whole
            for (auto& r : b.rows)
                for (auto& c : r)
                    if (width(c) > 100) c = clip(c, 97) + "...";
        o << "\n" << b.heading << "\n";
        size_t w = 0;
        for (const auto& [k, v] : b.facts) w = std::max(w, k.size());
        for (const auto& [k, v] : b.facts) o << "  " << k << std::string(w - k.size() + 2, ' ') << v << "\n";
        if (b.rows.empty()) continue;
        std::vector<size_t> cw;
        for (const auto& c : b.columns) cw.push_back(c.size());
        for (const auto& r : b.rows)
            for (size_t i = 0; i < r.size(); ++i) cw[i] = std::max(cw[i], width(r[i]));
        const auto line = [&](const std::vector<std::string>& r) {
            std::string l = "  ";
            for (size_t i = 0; i < r.size(); ++i) l += r[i] + (i + 1 < r.size() ? std::string(cw[i] - width(r[i]) + 2, ' ') : "");
            while (!l.empty() && l.back() == ' ') l.pop_back();
            o << l << "\n";
        };
        line(b.columns);
        for (const auto& r : b.rows) line(r);
    }
    if (at(d, "warnings").is_array())
        for (const auto& w : at(d, "warnings")) o << "\nWarning: " << str(w);
    if (at(d, "warnings").is_array() && !at(d, "warnings").empty()) o << "\n";
    if (verbosity > 1 && at(d, "exchanges").is_array())
        for (const auto& x : at(d, "exchanges")) {
            if (!at(x, "body").is_string()) continue;
            o << "\n--- " << str(x, "label") << " ---\n";
            const std::string body = at(x, "body").get<std::string>();
            for (size_t i = 0; i < body.size();) {
                size_t e = std::min(body.find('\n', i), body.size());
                o << printable(std::string_view(body).substr(i, e - i)) << "\n";
                i = e + 1;
            }
        }
    return o.str();
}

std::string renderMarkdown(const json& d) {
    std::ostringstream o;
    o << "# Diagnostic report: " << mdCell(str(d, "kind")) << "\n\n"
      << "- Target: " << mdCell(str(d, "target")) << "\n- Status: " << str(d, "status") << "\n- Started: " << str(d, "started_at")
      << "\n- Tool: " << str(at(d, "tool"), "name") << " " << str(at(d, "tool"), "version") << "\n";
    if (at(d, "error").is_object()) o << "- Error: " << mdCell(err(at(d, "error"))) << "\n";
    for (const auto& b : blocks(d, true)) {
        if (b.facts.empty() && b.rows.empty()) continue;
        o << "\n## " << mdCell(b.heading) << "\n\n";
        for (const auto& [k, v] : b.facts) o << "- " << k << ": " << mdCell(v) << "\n";
        if (b.rows.empty()) continue;
        if (!b.facts.empty()) o << "\n";
        o << "|";
        for (const auto& c : b.columns) o << " " << c << " |";
        o << "\n|";
        for (size_t i = 0; i < b.columns.size(); ++i) o << " --- |";
        o << "\n";
        for (const auto& r : b.rows) {
            o << "|";
            for (const auto& c : r) o << " " << mdCell(c) << " |";
            o << "\n";
        }
    }
    if (at(d, "warnings").is_array() && !at(d, "warnings").empty()) {
        o << "\n## Warnings\n\n";
        for (const auto& w : at(d, "warnings")) o << "- " << mdCell(str(w)) << "\n";
    }
    return o.str();
}

std::string renderCsv(const json& d) {
    // The first table of the document's main section; documents without one become key and value rows.
    static const std::vector<std::pair<const char*, const char*>> main = {
        {"metadata", "Sources"}, {"report", "Sources"}, {"stream", "Media playlist"}, {"latency", "Latency"}, {"monitor", "Changes"}, {"cache", "Stations"}};
    std::ostringstream o;
    const auto row = [&](const std::vector<std::string>& r) {
        for (size_t i = 0; i < r.size(); ++i) o << (i ? "," : "") << csvCell(r[i]);
        o << "\r\n";
    };
    const auto all = blocks(d, false);
    for (const auto& [k, h] : main)
        if (str(d, "kind") == k)
            for (const auto& b : all)
                if (b.heading == h && !b.rows.empty()) {
                    row(b.columns);
                    for (const auto& r : b.rows) row(r);
                    return o.str();
                }
    if (str(d, "kind") == "handshake" && at(d, "chains").is_array()) {
        row({"Request", "Reached", "Token issued", "Hop", "Status", "Address"});
        for (const auto& c : at(d, "chains")) {
            int n = 0;
            for (const auto& x : at(c, "hops"))
                row({str(c, "id"), str(c, "reached"), str(c, "token_issued"), std::to_string(n++), str(x, "status"), str(x, "url")});
        }
        return o.str();
    }
    row({"Section", "Field", "Value"});
    row({"Result", "Target", str(d, "target")});
    row({"Result", "Status", str(d, "status")});
    if (at(d, "error").is_object()) row({"Result", "Error", err(at(d, "error"))});
    for (const auto& b : all)
        for (const auto& [k, v] : b.facts) row({b.heading, k, v});
    return o.str();
}

}  // namespace sniff
