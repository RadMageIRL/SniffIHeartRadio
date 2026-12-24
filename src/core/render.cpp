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
Block audioBlock(const json& a) {
    Block b{"Audio format", {}, {"Declared by", "Value", "Means", "Checked against the data"}, {}};
    static const std::vector<std::pair<const char*, const char*>> results = {{"match", "Confirmed match"}, {"mismatch", "Confirmed mismatch"}, {"unverified", "Declared but not verified"},
        {"insufficient", "Insufficient evidence"}, {"unsupported", "Inspection not supported"}, {"undeclared", "Identified from the data, no format was declared"}};
    static const std::vector<std::pair<const char*, const char*>> verdicts = {{"match", "match"}, {"mismatch", "mismatch"}, {"unverified", "not verified"}};
    const auto word = [](const auto& list, const std::string& key) -> std::string { for (const auto& [k, v] : list) if (key == k) return v; return key; };
    const json& f = at(a, "detected");
    std::string fields;
    for (const auto& m : at(a, "mismatched")) fields += (fields.empty() ? ": " : ", ") + word(std::vector<std::pair<const char*, const char*>>{{"sample_rate", "sample rate"}}, str(m));
    b.fact("Result", word(results, str(a, "result")) + fields);
    b.fact("Detected", str(a, "format").empty() ? "" : str(a, "format") + (str(f, "profile").empty() ? "" : ", " + str(f, "profile")) + (str(f, "confidence") == "confirmed" ? "" : " (audio not confirmed)"));
    if (str(f, "codec") == "aac") {
        const std::string p = str(f, "profile"), basis = str(f, "profile_basis");
        const json& q = at(a, "profile");
        const std::string said = word(verdicts, str(q, "verdict"));
        b.fact("AAC profile", (p.empty() ? "not known" : p + (basis == "core" ? " in the frame headers" : ", stated in the configuration")) + (said.empty() ? "" : ". Declared profile: " + said));
        b.fact("Profile note", str(q, "note"));
    }
    b.fact("Video", at(f, "video") == true ? "yes" : "");
    if (const json& t = at(a, "track"); t.is_object()) b.fact("Audio track", "separate playlist" + (str(t, "name").empty() ? "" : ", " + str(t, "name")) + (str(t, "language").empty() ? "" : ", " + str(t, "language")));
    b.fact("Sample rate", at(f, "sample_rate").is_number() ? str(f, "sample_rate") + (at(f, "core_only") == true ? " Hz (AAC core)" : " Hz") : "");
    b.fact("Channels", str(f, "channels"));
    b.fact("Bitrate in the frames", at(f, "header_kbps").is_number() ? str(f, "header_kbps") + " kbps" : "");
    b.fact("Bitrate measured", at(f, "measured_kbps").is_number() ? str(f, "measured_kbps") + " kbps over " + str(f, "measured_seconds") + " s of audio" : "");
    b.fact("Bitrate declared", at(a, "declared_kbps").is_number() ? str(a, "declared_kbps") + " kbps" : "");
    b.fact("Evidence", str(f, "evidence"));
    b.fact("Encryption", str(a, "encrypted"));
    for (const auto& i : at(a, "inferred")) b.fact("Inferred", str(i, "value") + ", because " + str(i, "basis"));
    for (const auto& c : at(a, "conflicts")) b.fact(at(c, "hint") == true ? "Misleading address" : "Mismatch", str(c, "message"));
    b.fact("Note", str(a, "note"));
    b.fact("Limit", at(a, "headers_hidden") == true ? "A browser hides some headers from web pages, so a declaration can be missing here." : "");
    for (const auto& d : at(a, "declared"))
        b.rows.push_back({str(d, "label") + (str(d, "kind") == "hint" ? " (hint)" : ""), str(d, "value"), str(d, "means"), at(d, "verdict").is_null() ? "names no format" : word(verdicts, str(d, "verdict"))});
    return b;
}
std::string word(const std::vector<std::pair<const char*, const char*>>& list, const std::string& key) {
    for (const auto& [k, v] : list) if (key == k) return v;
    return key;
}
std::string join(const json& list) {
    std::string s;
    if (list.is_array()) for (const auto& v : list) s += (s.empty() ? "" : ", ") + str(v);
    return s;
}
std::string protectionName(const json& p) {
    return word({{"clear", "Not encrypted"}, {"encrypted", "Ordinary encryption"}, {"drm", "DRM"}, {"unidentified", "Protected, kind not known"}, {"unchecked", "Not checked"},
                 {"not_signaled", "No sign of protection, which is not proof"}}, str(p, "class"));
}
std::string systemNames(const json& p) {
    std::string s;
    for (const auto& x : at(p, "systems")) s += (s.empty() ? "" : ", ") + str(x, "name") + " (" + str(x, "confidence") + ", " + join(at(x, "via")) + ")";
    return s;
}
std::string endpointName(const json& p) {
    return word({{"not_applicable", ""}, {"not_checked", "not checked"}, {"accessible", "answers without a login"}, {"authorization_required", "asks for a login"}, {"browser_blocked", "blocked by the browser"},
                 {"unusable", "answers, but not with a key"}}, str(at(p, "key_endpoint"), "state"));
}
Block protectionBlock(const json& p) {
    Block b{"Protection", {}, {"Evidence", "Source", "Details"}, {}};
    b.fact("Result", protectionName(p) + (str(p, "confidence") == "unavailable" ? "" : " (" + str(p, "confidence") + ")"));
    b.fact("Explanation", str(p, "note"));
    b.fact("Method", join(at(p, "methods")));
    b.fact("Common Encryption scheme", str(p, "scheme"));
    b.fact("Key system", systemNames(p));
    for (const auto& k : at(p, "keys")) {
        b.fact("Key format", str(k, "format") + (at(k, "format_stated") == true ? "" : " (default, not stated)") + (at(k, "versions").is_null() ? "" : ", version " + str(k, "versions")));
        b.fact("Key address", str(k, "address"));
    }
    b.fact("Initialization vector", word({{"explicit", "stated in the playlist"}, {"derived", "taken from the segment number"}, {"in_container", "inside the media data"}, {"not_stated", "not stated"}, {"invalid", "stated, but not usable"}}, str(p, "iv")));
    const json& e = at(p, "key_endpoint");
    b.fact("Key server", endpointName(p) + (at(e, "status").is_null() ? "" : " (HTTP " + str(e, "status") + ")"));
    b.fact("Key note", str(e, "note"));
    const json& d = at(p, "decryption");
    b.fact("Decryption", at(d, "attempted") != true ? "" : at(d, "verified") != true ? "tried, no known audio came out" : at(d, "iv_fits") == false ? "verified, but the start of the segment is damaged, so the initialization vector may not fit" : str(at(p, "inspection"), "how") == "container_only" ? "verified, a readable container came out" : "verified, audio came out");
    const json& g = at(p, "segments");
    if (at(g, "rotating").is_boolean()) {
        b.fact("Segments marked encrypted", str(g, "encrypted") + " of " + std::to_string(at(g, "encrypted").get<long long>() + at(g, "clear").get<long long>()) + " listed");
        b.fact("Key rotation", at(g, "rotating") == true ? str(g, "distinct_keys") + " keys, " + str(g, "key_changes") + " changes in the listed segments" : "none in the listed segments");
        b.fact("Encryption changes", at(g, "encryption_changes") == 0 ? "none in the listed segments" : str(g, "encryption_changes") + " in the listed segments");
    }
    b.fact("Audio inspection", word({{"clear", "possible, the data is readable"}, {"decrypted", "possible after decryption"}, {"container_only", "decryption works, but no audio was in the part that was read"}, {"headers_only", "only headers and labels are readable"}, {"none", "not possible"}}, str(at(p, "inspection"), "how")));
    for (const auto& a : at(p, "authorization")) b.fact("HTTP authorization", str(a, "where") + ": HTTP " + str(a, "status") + (at(a, "scheme").is_null() ? "" : ", " + str(a, "scheme")) + (at(a, "required") == true ? ", a login is required" : ", refused without a stated reason"));
    for (const auto& t : at(p, "tokens"))
        b.fact("Token in the address", str(t, "where") + ": " + join(at(t, "parameters")) + (at(t, "lifetime_s").is_null() ? "" : ", valid for " + str(t, "lifetime_s") + " s") + (at(t, "expires_at").is_null() ? "" : ", until " + str(t, "expires_at")) + ". A token is access control, not DRM.");
    b.fact("Limit", at(p, "browser_blocked") == true ? "The browser refused a request. This says nothing about the stream." : at(p, "headers_hidden") == true ? "A browser hides some headers from web pages." : "");
    for (const auto& x : at(p, "evidence")) b.rows.push_back({str(x, "kind"), str(x, "source"), str(x, "text")});
    return b;
}
std::string lifecycleName(const json& m) {
    return word({{"live", "Live"}, {"event", "Growing event"}, {"stalled", "Stalled"}, {"recording", "Probably a recording"}, {"final_window", "Probably the end of a stopped stream"},
                 {"ended", "Complete, kind not known"}, {"contradictory", "Contradictory"}}, str(at(m, "lifecycle"), "state"));
}
void lifecycleFacts(const json& m, Block& b) {
    const json &l = at(m, "lifecycle"), &d = at(m, "declared"), &o = at(m, "observed");
    if (!l.is_object()) return;
    b.fact("State", lifecycleName(m) + " (" + str(l, "basis") + ")");
    b.fact("State note", str(l, "note"));
    for (const auto& c : at(l, "contradictions")) b.fact("Contradiction", str(c));
    std::string said = at(d, "playlist_type").is_null() ? "no type" : "type " + str(d, "playlist_type");
    said += at(d, "end_tag") == true ? ", end tag" : ", no end tag";
    if (const json& s = at(d, "start"); s.is_object()) said += ", start at " + str(s, "time_offset") + " s" + (at(s, "precise") == true ? " (precise)" : "");
    b.fact("Declared", said);
    std::string seen = str(o, "segment_count") + " segments, " + str(o, "duration_s") + " s in total";
    if (at(o, "changed").is_boolean())
        seen += at(o, "changed") == true ? "; " + str(o, "segments_added") + " added and " + str(o, "segments_removed") + " removed in " + str(o, "seconds") + " s" : "; no change in " + str(o, "seconds") + " s";
    b.fact("Observed", seen + (at(o, "went_back") == true ? "; the numbering went back once" : ""));
}
// Certificates matter only when they stop a request, or when this computer had to help out.
Block certificateBlock(const json& exchanges) {
    Block b{"Certificate", {}, {}, {}};
    if (exchanges.is_array()) for (const auto& x : exchanges) {
        const json& t = at(x, "tls");
        const bool refused = at(t, "refused") == true, helped = at(t, "issuer_sent") == false;
        if (!refused && !helped) continue;
        b.fact("Result", refused ? "refused, nothing was requested" : "accepted");
        for (const auto& c : at(t, "causes")) b.fact("Cause", str(c, "text"));
        if (refused && at(t, "causes").empty()) b.fact("Cause", "could not be determined");
        for (const auto& c : at(t, "possible")) b.fact("Possible explanation", str(c, "text"));
        if (at(t, "first_problem_only") == true) b.fact("Limit", "Only the first problem is reported. There can be others.");
        std::string open;
        for (const auto& c : at(t, "not_checked")) open += str(c) == "hostname" ? "the host name" : str(c);
        b.fact("Not checked", open);
        b.fact("Added by this computer", helped ? "the certificate that issued the server's own, which the server did not send" : "");
        b.fact("Reported by", str(t, "backend") + (at(t, "code").is_null() ? "" : ", code " + str(t, "code")));
        break;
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
        b.fact("Declared bitrate", str(i, "bitrate"));
        b.fact("Metadata interval", str(i, "metaint"));
        b.fact("StreamTitle", str(i, "stream_title"));
        b.fact("Title encoding", str(i, "encoding"));
    }
    if (const json& p = at(s, "partial"); p.is_object())
        b.fact("Incomplete answer", str(p, "bytes") + " bytes arrived before the transfer broke off" + (str(p, "looks_like") == "unknown" ? "" : ". They look like " + std::string(str(p, "looks_like") == "playlist" ? "a playlist" : str(p, "looks_like") == "web page" ? "a web page" : str(p, "looks_like"))) +
               (at(p, "segments").is_number() ? " with " + str(p, "segments") + " segments so far" : ""));
    if (const json& g = at(s, "segment"); g.is_object()) {
        b.fact("Segment container", str(g, "container"));
        const json& id3 = at(g, "id3");
        if (at(id3, "present") == true) b.fact("ID3", str(id3, "tags") + " tags, title \"" + str(id3, "title") + "\", artist \"" + str(id3, "artist") + "\"");
        b.fact("Segment error", err(at(g, "error")));
    }
    out.push_back(b);
    if (at(s, "audio").is_object()) out.push_back(audioBlock(at(s, "audio")));
    if (at(s, "protection").is_object()) out.push_back(protectionBlock(at(s, "protection")));
    if (const json& m = at(s, "media"); m.is_object()) {
        Block p{"Media playlist", {}, {"Sequence", "Class", "Seconds", "Artist", "Title", "Spot id", "Encryption"}, {}};
        p.fact("Live", str(m, "live"));
        lifecycleFacts(m, p);
        p.fact("Target duration", known(m, "target_duration", " s"));
        p.fact("Media sequence", known(m, "media_sequence"));
        p.fact("Segments", str(m, "segment_count"));
        for (const auto& x : at(m, "segments"))
            p.rows.push_back({known(x, "sequence"), str(x, "class"), str(x, "duration"), str(x, "artist"), str(x, "title"), str(at(x, "attributes"), "spotInstanceId"), at(x, "encryption").is_null() ? "none" : str(x, "encryption")});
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
        b.fact("Live edge", at(e, "stalled") == true ? "stalled" : at(e, "complete") == true ? "none, the playlist is complete" : "advanced " + str(e, "advanced_s") + " s in " + str(e, "observed_s") + " s");
    }
    lifecycleFacts(at(d, "playlist"), b);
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
        b.rows.push_back({str(x, "label"), at(x, "error").is_null() ? str(x, "status") : str(x, "outcome") == "interrupted" ? str(x, "status") + ", interrupted" : str(at(x, "error"), "code"), str(x, "bytes"),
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
    v.push_back(certificateBlock(at(d, "exchanges")));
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
    // A table has no room for facts about the whole stream, so they repeat at the end of every row.
    std::vector<std::string> names, values;
    if (const json& s = at(d, "stream"); s.is_object() && (at(s, "protection").is_object() || at(s, "audio").is_object())) {
        const json &p = at(s, "protection"), &a = at(s, "audio");
        names = {"Stream format", "Format result", "Protection", "Protection confidence", "Key systems", "Key server", "Audio inspection", "Playlist state", "Newest segment"};
        const json& g = at(s, "segment");
        const std::string piece = !g.is_object() ? "not read" : at(g, "error").is_null() ? "read" : at(g, "partial_bytes").is_null() ? "failed" : "interrupted";
        std::string systems;
        for (const auto& x : at(p, "systems")) systems += (systems.empty() ? "" : "; ") + str(x, "name");
        values = {str(a, "format"), str(a, "result"), str(p, "class"), str(p, "confidence"), systems, str(at(p, "key_endpoint"), "state"), str(at(p, "inspection"), "how"),
                  str(at(at(s, "media"), "lifecycle"), "state"), piece};
    }
    const auto with = [](std::vector<std::string> r, const std::vector<std::string>& more) { r.insert(r.end(), more.begin(), more.end()); return r; };
    for (const auto& [k, h] : main)
        if (str(d, "kind") == k)
            for (const auto& b : all)
                if (b.heading == h && !b.rows.empty()) {
                    row(with(b.columns, names));
                    for (const auto& r : b.rows) row(with(r, values));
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
