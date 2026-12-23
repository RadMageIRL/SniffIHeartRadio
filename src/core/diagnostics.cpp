#include "sniff/diagnostics.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <random>
#include <thread>

#include "version.h"

namespace sniff {
namespace {

using Steady = std::chrono::steady_clock;
constexpr size_t kBodyKeep = 64 * 1024;

json num(double v) { return v < 0 ? json(nullptr) : json(std::round(v * 10.0) / 10.0); }
json timingsJson(const Timings& t) {
    return {{"dns_ms", num(t.dns)}, {"connect_ms", num(t.connect)}, {"tls_ms", num(t.tls)},
            {"first_byte_ms", num(t.first_byte)}, {"total_ms", num(t.total)}, {"reused", t.reused}};
}
json hopsJson(const std::vector<Hop>& hops) {
    json a = json::array();
    for (const auto& h : hops)
        a.push_back({{"url", redact(h.url)}, {"status", h.status}, {"location", redact(h.location)}, {"timings", timingsJson(h.timings)}});
    return a;
}
std::string squash(const std::string& s) {
    std::string o;
    for (unsigned char c : s)
        if (std::isalnum(c) || c >= 0x80) o += static_cast<char>(std::tolower(c));
    return o;
}

// Last pass over a finished document, so no field can carry a token out.
void hideSecrets(json& j) {
    if (j.is_string()) j = redact(clip(j.get<std::string>(), 8192));
    else if (j.is_structured()) for (auto& e : j) hideSecrets(e);
}

// Collects what every diagnostic shares: requests made, warnings, progress.
class Run {
public:
    Run(const Env& e, const Options& o, const char* kind, const std::string& input)
        : env(e), opt(o), kind_(kind), target_(redact(trim(input))), t0_(Steady::now()), started_(e.now()) {}

    const Env& env;
    const Options& opt;
    json exchanges = json::array(), warnings = json::array();

    FetchResult get(const std::string& label, HttpRequest req, int* index = nullptr) {
        req.user_agent = opt.user_agent.empty() ? defaultUserAgent() : opt.user_agent;
        req.timeout_ms = opt.timeout_ms;
        req.connect_timeout_ms = opt.connect_timeout_ms;
        FetchResult r = fetch(env.http, std::move(req), opt.policy, env.cancel);
        if (env.log) {
            std::string l = label + ": " + redact(r.final_url) + " -> ";
            env.log(l + (r.response.error ? std::string(errorName(r.response.error.code)) : "HTTP " + std::to_string(r.response.status)));
        }
        if (index) *index = static_cast<int>(exchanges.size());
        if (exchanges.size() < 60) exchanges.push_back(record(label, r));
        return r;
    }
    void step(const std::string& what, int done, int total) const { if (env.progress) env.progress(what, done, total); }
    bool cancelled() const { return env.cancel.cancelled(); }
    void warn(const std::string& w) { warnings.push_back(w); }

    json finish(json body, std::string status, const Error& error) const {
        if (cancelled()) status = "cancelled";
        json d = {{"schema", 1}, {"kind", kind_}, {"tool", {{"name", kProductName}, {"version", kVersion}}},
                  {"target", target_}, {"started_at", isoUtc(started_)},
                  {"duration_ms", std::chrono::duration_cast<std::chrono::milliseconds>(Steady::now() - t0_).count()},
                  {"status", status},
                  {"error", cancelled() ? toJson(Error{ErrorCode::Cancelled, "Cancelled."}) : toJson(error)},
                  {"warnings", warnings}, {"exchanges", exchanges}};
        d.update(body);
        for (auto& [k, v] : d.items())
            if (k != "exchanges") hideSecrets(v);  // exchanges are cleaned when they are recorded
        return d;
    }

private:
    std::string kind_, target_;
    Steady::time_point t0_;
    long long started_;

    json record(const std::string& label, const FetchResult& r) const {
        const auto& s = r.response;
        json h = json::object();
        for (const auto& [k, v] : s.headers)
            if (k != "set-cookie") h[clip(k, 100)] = secretName(k) ? "REDACTED" : redact(clip(v, 2048));
        json x = {{"label", label}, {"url", r.hops.empty() ? redact(r.final_url) : redact(r.hops.front().url)},
                  {"final_url", redact(r.final_url)}, {"status", s.status}, {"error", toJson(s.error)},
                  {"content_type", s.header("content-type")}, {"bytes", s.body.size()}, {"truncated", s.truncated},
                  {"remote_ip", s.remote_ip}, {"timings", timingsJson(s.timings)}, {"redirects", hopsJson(r.hops)},
                  {"headers", h}, {"body", nullptr}, {"body_hex", nullptr}};
        if (!opt.bodies || s.body.empty()) return x;
        if (s.body.find('\0') == std::string::npos && s.header("content-type").rfind("audio/aac", 0) != 0) {
            x["body"] = redact(clip(toUtf8(s.body.substr(0, kBodyKeep)), kBodyKeep));
            x["body_clipped"] = s.body.size() > kBodyKeep;
        } else {
            static const char* H = "0123456789abcdef";
            std::string hex;
            for (unsigned char c : s.body.substr(0, 256)) { hex += H[c >> 4]; hex += H[c & 15]; }
            x["body_hex"] = hex;
        }
        return x;
    }
};

// ---- Now-playing sources ---------------------------------------------------

struct Source {
    std::string id, label, state = "none", note;  // state: song, ad, promo, boundary, unknown, none
    Track track;
    Confidence confidence = Confidence::Unavailable;
    bool audio_aligned = false;
    int exchange = -1;
    Error error;
};

json sourceJson(const Source& s) {
    return {{"id", s.id}, {"label", s.label}, {"state", s.state}, {"title", s.track.title}, {"artist", s.track.artist},
            {"album", s.track.album}, {"art_url", s.track.art_url}, {"started_at", s.track.start ? json(isoUtc(s.track.start)) : json(nullptr)},
            {"ends_at", s.track.end ? json(isoUtc(s.track.end)) : json(nullptr)}, {"confidence", confidenceName(s.confidence)},
            {"audio_aligned", s.audio_aligned}, {"note", s.note}, {"exchange", s.exchange < 0 ? json(nullptr) : json(s.exchange)},
            {"error", toJson(s.error)}};
}

// Picks the answer. In-band sources describe the audio being served, so they
// outrank the API, which follows the web player's timeline.
json decide(const std::vector<Source>& all, bool* different_songs = nullptr) {
    const Source* pick = nullptr;
    const auto first = [&](auto&& want) {
        for (const auto& s : all)
            if (!pick && want(s)) pick = &s;
    };
    const auto fresh = [](const Source& s) { return s.confidence == Confidence::Confirmed || s.confidence == Confidence::Heuristic; };
    first([&](const Source& s) { return s.audio_aligned && s.state == "song" && fresh(s); });
    first([&](const Source& s) { return s.audio_aligned && s.state == "ad"; });
    // Some stations tag songs as promos, so a song the API says is still running beats
    // the promo tag. One that has already ended does not.
    first([&](const Source& s) { return s.state == "song" && s.confidence == Confidence::Confirmed; });
    first([&](const Source& s) { return s.state == "promo" || s.state == "boundary"; });
    first([&](const Source& s) { return s.state == "song" && fresh(s); });
    first([&](const Source& s) { return s.state == "song"; });

    std::vector<std::string> titles;
    for (const auto& s : all)
        if (s.state == "song" && fresh(s)) titles.push_back(squash(s.track.title));
    const bool same = std::all_of(titles.begin(), titles.end(), [&](const std::string& t) { return t == titles.front(); });
    if (different_songs) *different_songs = !same;
    const char* agreement = titles.empty() ? "none" : titles.size() == 1 ? "single" : same ? "all" : "mixed";

    if (!pick)
        return {{"state", "unknown"}, {"title", ""}, {"artist", ""}, {"display", ""}, {"confidence", "unavailable"},
                {"source", nullptr}, {"audio_aligned", false}, {"note", "No source reported what is playing."}, {"agreement", agreement}};
    json j = sourceJson(*pick);
    j.erase("id"); j.erase("label"); j.erase("error"); j.erase("exchange");
    j["source"] = pick->id;
    j["display"] = pick->track.display();
    j["agreement"] = agreement;
    // At the edge of a break the segment tag can still name the song while the playlist already lists the spot.
    const bool split = pick->audio_aligned && pick->state == "song" &&
        std::any_of(all.begin(), all.end(), [](const Source& s) { return s.audio_aligned && (s.state == "ad" || s.state == "promo"); });
    if (split) {
        j["agreement"] = "mixed";
        j["confidence"] = confidenceName(Confidence::Heuristic);
        j["note"] = "The tags in the stream disagree: one names a song, another a commercial or promo. This happens at the edge of a break.";
    }
    return j;
}

Error httpError(const HttpResponse& r) {
    if (r.error) return r.error;
    if (r.status == 204) return {ErrorCode::NoContent, "HTTP 204: the endpoint has no current track."};
    if (!r.ok()) return {ErrorCode::HttpStatus, "HTTP " + std::to_string(r.status)};
    return {};
}

HttpRequest jsonRequest(const std::string& url) {
    HttpRequest q;
    q.url = url;
    q.headers = {{"Accept", "application/json"}, {"Cache-Control", "no-cache"}};
    return q;
}

Source readTrackEndpoint(Run& run, const Endpoint& ep) {
    Source s;
    s.id = ep.id;
    s.label = ep.label;
    const FetchResult r = run.get(ep.label, jsonRequest(ep.url), &s.exchange);
    if ((s.error = httpError(r.response))) {
        // Outside a song this endpoint answers 204, or 410 without parameters.
        if (ep.kind == Endpoint::Kind::CurrentTrack && (r.response.status == 204 || r.response.status == 410)) {
            s.error = {};
            s.note = "The endpoint answered HTTP " + std::to_string(r.response.status) + ", which means no current track.";
        }
        return s;
    }
    json j;
    std::string why;
    if (!parseJson(r.response.body, j, why)) { s.error = {ErrorCode::ParseError, "Not valid JSON: " + why}; return s; }
    const long long now = run.env.now();
    if (ep.kind == Endpoint::Kind::History) {
        const History h = parseHistory(j);
        if (h.shape_ok) {
            if (h.unusable) run.warn(ep.label + ": " + std::to_string(h.unusable) + " of " + std::to_string(h.entries) + " entries were not usable.");
            if (const Track* t = newestAired(h.tracks, now)) {
                s.track = *t;
                s.state = "song";
                s.confidence = freshness(*t, now, s.note);
                if (t != &h.tracks.front()) run.warn(ep.label + ": the feed is out of order, so the newest entry was selected by start time.");
            } else {
                s.note = "The feed has no entry that has started.";
            }
            return s;
        }
    } else if (auto t = parseTrack(j)) {
        s.track = *t;
        s.state = "song";
        s.confidence = freshness(*t, now, s.note);
        return s;
    }
    if (auto t = findTrack(j)) {
        s.track = *t;
        s.state = "song";
        s.confidence = Confidence::Heuristic;
        s.note = "The response has an unfamiliar shape. The values were found by searching key names.";
    } else {
        s.error = {ErrorCode::UnexpectedShape, "The response has no track fields."};
    }
    return s;
}

struct StationResult {
    std::optional<StationInfo> info;
    Error error;
    int exchange = -1;
    std::string heuristic_name;
};

StationResult readStation(Run& run, long long id) {
    StationResult s;
    const Endpoint ep = stationEndpoints(id, false)[0];
    const FetchResult r = run.get(ep.label, jsonRequest(ep.url), &s.exchange);
    if ((s.error = httpError(r.response))) {
        if (r.response.status == 404) s.error = {ErrorCode::NotFound, "iHeart has no station with id " + std::to_string(id) + "."};
        return s;
    }
    json j;
    std::string why;
    if (!parseJson(r.response.body, j, why)) { s.error = {ErrorCode::ParseError, "Not valid JSON: " + why}; return s; }
    s.info = parseStation(j);
    if (s.info && s.info->id != id) {  // a reply without an id does not confirm anything
        run.warn(s.info->id == 0 ? "The station endpoint did not say which station it described."
                                 : "The station endpoint answered for id " + std::to_string(s.info->id) + " instead of " + std::to_string(id) + ".");
        s.info.reset();
    }
    if (!s.info) {
        s.heuristic_name = findString(j, {"name", "stationname", "description", "callletters"});
        s.error = {ErrorCode::UnexpectedShape, "The station response does not have the expected fields."};
    }
    return s;
}

json stationJson(long long id, const StationResult& s) {
    json j = {{"id", id}, {"token", StationRef{id}.token()}, {"id_confirmed", s.info.has_value()},
              {"confidence", confidenceName(s.info ? Confidence::Confirmed : s.heuristic_name.empty() ? Confidence::Unavailable : Confidence::Heuristic)},
              {"name", s.info ? s.info->name : s.heuristic_name}, {"error", toJson(s.error)}, {"exchange", s.exchange},
              {"stream_url", stationStreamUrl(id)}};
    const StationInfo i = s.info.value_or(StationInfo{});
    j.update({{"description", i.description}, {"call_letters", i.call_letters}, {"frequency", i.frequency}, {"band", i.band},
              {"city", i.city}, {"state", i.state}, {"genre", i.genre}, {"format", i.format}, {"website", i.website},
              {"logo", i.logo}, {"hls_url", i.hls_url}, {"shoutcast_url", i.shoutcast_url}});
    return j;
}

// ---- Stream inspection -----------------------------------------------------

struct Stream {
    std::string kind = "unknown";  // hls, icy, audio, unknown
    Error error;
    json doc = json::object();
    Playlist media;
    std::string media_url;
    std::vector<Source> sources;
};

json segmentJson(const Segment& s) {
    json a = json::object();
    for (const auto& [k, v] : s.attrs) a[k] = secretName(k) ? "REDACTED" : redact(v);
    return {{"uri", redact(s.uri)}, {"duration", s.duration}, {"sequence", s.sequence}, {"file_number", s.file_number},
            {"class", segmentClassName(s.cls)}, {"title", s.title}, {"artist", s.artist}, {"discontinuity", s.discontinuity},
            {"program_time", s.program_time}, {"attributes", a}};
}

json playlistJson(const Playlist& p, const std::string& url) {
    json seg = json::array(), var = json::array();
    const size_t from = p.segments.size() > 200 ? p.segments.size() - 200 : 0;  // the live edge is at the end
    for (size_t i = from; i < p.segments.size(); ++i) seg.push_back(segmentJson(p.segments[i]));
    for (const auto& v : p.variants) var.push_back({{"uri", redact(v.uri)}, {"bandwidth", v.bandwidth}, {"codecs", v.codecs}});
    json counts = {{"song", 0}, {"ad", 0}, {"promo", 0}, {"boundary", 0}, {"unknown", 0}};
    for (const auto& s : p.segments) counts[segmentClassName(s.cls)] = counts[segmentClassName(s.cls)].get<int>() + 1;
    return {{"url", redact(url)}, {"master", p.master}, {"live", !p.master && !p.ended}, {"media_sequence", p.media_sequence},
            {"target_duration", p.target_duration}, {"segment_count", p.segment_total}, {"variants", var},
            {"segments", seg}, {"class_counts", counts}};
}

Source manifestSource(const Playlist& p, int exchange) {
    Source s;
    s.id = "manifest";
    s.label = "Playlist (EXTINF)";
    s.audio_aligned = true;
    s.exchange = exchange;
    for (auto it = p.segments.rbegin(); it != p.segments.rend(); ++it) {
        if (it->attrs.empty() && it->artist.empty()) continue;  // plain EXTINF, or no metadata on this segment
        s.state = segmentClassName(it->cls);
        s.confidence = it->cls == SegmentClass::Unknown ? Confidence::Heuristic : Confidence::Confirmed;
        s.track.title = it->title;
        s.track.artist = it->artist;
        s.track.art_url = it->attr("amgArtworkURL");
        if (it->cls == SegmentClass::Promo) s.note = "Tagged as a station promo. Some stations tag songs this way too.";
        return s;
    }
    s.note = "The playlist has no title or artist fields.";
    return s;
}

Source id3Source(const Id3Info& id3, int exchange) {
    Source s;
    s.id = "id3";
    s.label = "Segment ID3 tags";
    s.audio_aligned = true;
    s.exchange = exchange;
    if (id3.title.empty() && id3.artist.empty()) {
        s.note = id3.present ? "The segment has ID3 tags but no title or artist." : "The segment has no ID3 tags.";
        return s;
    }
    s.track.title = id3.title;
    s.track.artist = id3.artist;
    s.track.album = id3.album;
    s.state = "song";
    s.confidence = Confidence::Confirmed;
    if (id3.url_text.find("song_spot=") != std::string::npos) {
        // Same fields as the playlist, so reuse its rules.
        std::string esc;
        for (char c : id3.url_text) { if (c == '"' || c == '\\') esc += '\\'; if (c != '\n' && c != '\r') esc += c; }
        std::string title = id3.title, artist = id3.artist;
        std::erase_if(title, [](char c) { return c == '"' || c == '\\' || c == '\n' || c == '\r'; });
        std::erase_if(artist, [](char c) { return c == '"' || c == '\\' || c == '\n' || c == '\r'; });
        const Playlist p = parsePlaylist("#EXTM3U\n#EXTINF:1,title=\"" + title + "\",artist=\"" + artist + "\",url=\"" + esc + "\"\nx\n");
        if (!p.segments.empty()) s.state = segmentClassName(p.segments[0].cls);
    }
    return s;
}

std::string containerOf(const std::string& b) {
    const auto at = [&](size_t i) { return i < b.size() ? static_cast<unsigned char>(b[i]) : 0; };
    if (b.rfind("ID3", 0) == 0 || (at(0) == 0xFF && (at(1) & 0xF0) == 0xF0)) return "packed audio";
    if (at(0) == 0x47) return "mpeg-ts";
    if (b.size() > 8 && (b.substr(4, 4) == "ftyp" || b.substr(4, 4) == "styp" || b.substr(4, 4) == "moof")) return "fmp4";
    return "unknown";
}

void inspectSegment(Run& run, Stream& st) {
    if (st.media.segments.empty()) return;
    Url base, u;
    if (parseUrl(st.media_url, base) || resolveUrl(base, st.media.segments.back().uri, u)) {
        st.doc["segment"] = {{"error", toJson(Error{ErrorCode::InvalidInput, "The segment address is not usable."})}};
        return;
    }
    HttpRequest q;
    q.url = u.str();
    q.headers = {{"Accept", "*/*"}, {"Range", "bytes=0-16383"}};  // iHeart ignores Range, so the read is also capped
    q.max_body = 64 * 1024;
    q.enough = [](const HttpResponse& r) { return r.body.size() >= 8192 && parseId3(r.body).complete; };
    int x = -1;
    const FetchResult r = run.get("Newest segment (start only)", q, &x);
    if (const Error e = httpError(r.response)) { st.doc["segment"] = {{"error", toJson(e)}, {"exchange", x}}; return; }
    const Id3Info id3 = parseId3(r.response.body);
    const std::string box = containerOf(r.response.body);
    st.doc["segment"] = {{"error", nullptr}, {"exchange", x}, {"container", box},
        {"id3", {{"present", id3.present}, {"complete", id3.complete}, {"tags", id3.tags}, {"frames", id3.frames}, {"title", id3.title},
                 {"artist", id3.artist}, {"album", id3.album}, {"url_text", redact(id3.url_text)},
                 {"timestamp_90khz", id3.timestamp90k ? json(*id3.timestamp90k) : json(nullptr)}}}};
    Source s = id3Source(id3, x);
    if (!id3.present && box != "packed audio") s.note = "ID3 inspection covers packed audio segments. This segment is " + box + ".";
    st.sources.insert(st.sources.begin(), std::move(s));
}

HttpRequest streamRequest(const std::string& url) {
    HttpRequest q;
    q.url = url;
    q.headers = {{"Accept", "*/*"}, {"Icy-MetaData", "1"}};
    q.enough = [](const HttpResponse& r) {
        const std::string ct = lower(r.header("content-type"));
        const bool list = r.body.rfind("#EXT", 0) == 0 || lower(r.body.substr(0, 16)).find("[playlist]") != std::string::npos ||
                          ct.find("mpegurl") != std::string::npos || ct.find("scpls") != std::string::npos;
        if (list) return false;
        const long long mi = std::strtoll(r.header("icy-metaint").c_str(), nullptr, 10);
        if (mi <= 0 || mi > 262144) return r.body.size() >= 16384;
        if (r.body.size() >= 1024 * 1024) return true;
        const IcyInfo i = parseIcy(r.body, static_cast<size_t>(mi));
        return !i.stream_title.empty() || i.blocks >= 3;
    };
    return q;
}

Stream inspectStream(Run& run, const std::string& url, int depth = 0) {
    Stream st;
    int x = -1;
    const FetchResult r = run.get(depth == 0 ? "Stream address" : depth == 1 ? "Playlist entry" : "Nested entry", streamRequest(url), &x);
    st.doc = {{"url", redact(url)}, {"final_url", redact(r.final_url)}, {"exchange", x}, {"kind", "unknown"},
              {"content_type", r.response.header("content-type")}, {"redirects", hopsJson(r.hops)}};
    if ((st.error = httpError(r.response))) return st;
    const std::string& body = r.response.body;
    if (body.empty()) { st.error = {ErrorCode::NoContent, "The address returned no data."}; return st; }

    Playlist p = parsePlaylist(body);
    if (p.valid && r.response.truncated) {
        st.error = {ErrorCode::TooLarge, "The playlist was still arriving at the size or time limit, so it was not used."};
        return st;
    }
    const bool hls = p.valid && (body.find("#EXT-X-") != std::string::npos);
    if (hls) {
        st.kind = "hls";
        st.doc["kind"] = "hls";
        for (const auto& w : p.warnings) run.warn("Playlist: " + w);
        std::string purl = r.final_url;
        int px = x;
        if (p.master) {
            st.doc["master"] = playlistJson(p, purl);
            Url base, u;
            if (p.variants.empty()) { st.error = {ErrorCode::UnexpectedShape, "The master playlist lists no variants."}; return st; }
            if (Error e = parseUrl(purl, base)) { st.error = e; return st; }
            if (Error e = resolveUrl(base, p.variants[0].uri, u)) { st.error = {ErrorCode::BadRedirect, "The variant address is not usable. " + e.message}; return st; }
            HttpRequest q;
            q.url = u.str();
            q.headers = {{"Accept", "*/*"}};
            const FetchResult v = run.get("Media playlist", q, &px);
            if ((st.error = httpError(v.response))) return st;
            p = parsePlaylist(v.response.body);
            purl = v.final_url;
            for (const auto& w : p.warnings) run.warn("Media playlist: " + w);
            if (!p.valid || p.master) { st.error = {ErrorCode::UnexpectedShape, "The variant address did not return a media playlist."}; return st; }
        }
        st.media = p;
        st.media_url = purl;
        st.doc["media"] = playlistJson(p, purl);
        if (p.segments.empty()) { st.error = {ErrorCode::UnexpectedShape, "The media playlist has no usable segments."}; return st; }
        st.sources.push_back(manifestSource(p, px));
        if (run.opt.inspect_id3 && !run.cancelled()) inspectSegment(run, st);
        return st;
    }
    const std::string entry = r.response.truncated ? "" : firstPlaylistEntry(body);
    const std::string ct = lower(r.response.header("content-type"));
    const bool list = p.valid || lower(body.substr(0, 64)).find("[playlist]") != std::string::npos ||
                      ((ct.find("mpegurl") != std::string::npos || ct.find("scpls") != std::string::npos) && entry.rfind("http", 0) == 0);
    if (list) {
        Url base, u;
        if (entry.empty()) { st.error = {ErrorCode::UnexpectedShape, "The playlist has no entries."}; return st; }
        if (depth >= 2) { st.error = {ErrorCode::Unsupported, "Playlists are nested too deeply."}; return st; }
        if (Error e = parseUrl(r.final_url, base)) { st.error = e; return st; }
        if (Error e = resolveUrl(base, entry, u)) { st.error = e; return st; }
        run.warn("The address is a playlist file. Its first entry was inspected.");
        const std::string outer = redact(url);
        st = inspectStream(run, u.str(), depth + 1);
        st.doc["playlist_url"] = outer;
        return st;
    }
    const auto& h = r.response;
    const bool icy = !h.header("icy-name").empty() || !h.header("icy-metaint").empty() || !h.header("icy-br").empty();
    if (icy || ct.rfind("audio/", 0) == 0 || ct == "application/ogg") {
        st.kind = icy ? "icy" : "audio";
        const long long mi = std::strtoll(h.header("icy-metaint").c_str(), nullptr, 10);
        const IcyInfo i = parseIcy(body, mi > 0 && mi <= 262144 ? static_cast<size_t>(mi) : 0);
        st.doc["kind"] = st.kind;
        st.doc["icy"] = {{"name", h.header("icy-name")}, {"genre", h.header("icy-genre")}, {"bitrate", h.header("icy-br")},
                         {"url", h.header("icy-url")}, {"metaint", mi}, {"blocks", i.blocks}, {"empty_blocks", i.empty_blocks},
                         {"stream_title", i.stream_title}, {"stream_url", i.stream_url}, {"raw", redact(clip(i.raw, 4080))}};
        st.doc["bytes_read"] = body.size();
        Source s;
        s.id = "icy";
        s.label = "ICY metadata";
        s.audio_aligned = true;
        s.exchange = x;
        if (!i.stream_title.empty()) {
            s.track = splitDisplay(i.stream_title);
            s.state = "song";
            s.confidence = Confidence::Heuristic;
            s.note = "StreamTitle is free text. It may name a show or an ad, and the artist split is a guess.";
        } else {
            s.note = mi > 0 ? "No StreamTitle arrived in the data that was read."
                   : h.headers_hidden ? "The server does not offer ICY metadata, or does not let web pages see it."
                                      : "The server does not offer ICY metadata.";
        }
        st.sources.push_back(std::move(s));
        return st;
    }
    st.error = {ErrorCode::Unsupported, "The address did not return a playlist or an audio stream" + (ct.empty() ? std::string(".") : " (" + ct + ").")};
    return st;
}

// Turns user input into the address to inspect and, for iHeart, the station id.
struct Target { std::string url; std::optional<StationRef> station; Error error; };
Target resolveTarget(const std::string& input) {
    Target t;
    const std::string s = trim(input);
    t.station = stationFromInput(s);
    if (s.find("://") == std::string::npos) {
        if (t.station) t.url = stationStreamUrl(t.station->id);
        else t.error = {ErrorCode::InvalidInput, "Enter a stream URL, a station id such as 4366, or a token such as zc4366."};
        return t;
    }
    Url u;
    if ((t.error = parseUrl(s, u))) return t;
    t.url = u.str();
    if (t.station && !isIHeartStreamUrl(s)) {
        if (u.host == "www.iheart.com" || u.host == "iheart.com") t.url = stationStreamUrl(t.station->id);
        else t.station.reset();  // "/zc123" on an unrelated host is not an iHeart station
    }
    return t;
}

json sourcesJson(const std::vector<Source>& v) {
    json a = json::array();
    for (const auto& s : v) a.push_back(sourceJson(s));
    return a;
}

std::string metadataStatus(const std::vector<Source>& v, const json& now, Error& error) {
    int failed = 0;
    for (const auto& s : v) failed += s.error ? 1 : 0;
    if (now["confidence"] != "unavailable" && now["confidence"] != "stale") return failed ? "partial" : "ok";
    if (failed && failed == static_cast<int>(v.size())) { error = v.front().error; return "failed"; }
    return "no_data";
}

json statsJson(std::vector<double> v) {
    if (v.empty()) return nullptr;
    std::sort(v.begin(), v.end());
    double sum = 0, sq = 0;
    for (double x : v) sum += x;
    const double mean = sum / static_cast<double>(v.size());
    for (double x : v) sq += (x - mean) * (x - mean);
    const auto pct = [&](double p) { return v[static_cast<size_t>(std::ceil(p * static_cast<double>(v.size()))) - 1]; };
    return {{"count", v.size()}, {"min", num(v.front())}, {"median", num(pct(0.5))}, {"mean", num(mean)}, {"p95", num(pct(0.95))},
            {"max", num(v.back())}, {"stddev", num(std::sqrt(sq / static_cast<double>(v.size())))}};
}

double meanDuration(const Playlist& p) {
    double sum = 0;
    int n = 0;
    for (const auto& s : p.segments) if (s.duration > 0) { sum += s.duration; ++n; }
    return n ? sum / n : p.target_duration > 0 ? static_cast<double>(p.target_duration) : 0;
}

}  // namespace

void sleepFor(int ms, const CancelToken& cancel) {
    const auto end = Steady::now() + std::chrono::milliseconds(ms);
    while (!cancel.cancelled() && Steady::now() < end)
        std::this_thread::sleep_for(std::min<Steady::duration>(std::chrono::milliseconds(50), end - Steady::now()));
}

std::string defaultUserAgent() { return std::string(kProductName) + "/" + kVersion; }

json runStation(const Env& env, const std::string& input, const Options& opt) {
    Run run(env, opt, "station", input);
    const auto ref = stationFromInput(input);
    if (!ref) return run.finish({{"station", nullptr}}, "failed",
        {ErrorCode::InvalidInput, "No iHeart station id was found. Use a zc stream URL, an iheart.com/live page, a token such as zc4366, or an id."});
    run.step("Station details", 0, 1);
    const StationResult s = readStation(run, ref->id);
    run.step("Station details", 1, 1);
    const std::string status = s.info ? "ok" : !s.heuristic_name.empty() ? "partial" : s.error.code == ErrorCode::NotFound ? "no_data" : "failed";
    return run.finish({{"station", stationJson(ref->id, s)}}, status, s.info ? Error{} : s.error);
}

static json metadataBody(Run& run, const Target& t, Stream st, std::string& status, Error& error) {
    std::vector<Source> sources = std::move(st.sources);
    json station = nullptr;
    if (st.error) {
        Source s;
        s.id = "stream";
        s.label = "Stream";
        s.audio_aligned = true;
        s.error = st.error;
        sources.push_back(std::move(s));
    }
    if (t.station) {
        const auto eps = stationEndpoints(t.station->id, run.opt.all_endpoints);
        const int total = static_cast<int>(eps.size()) + 1;
        for (int i = 0; i < static_cast<int>(eps.size()) && !run.cancelled(); ++i) {
            run.step(eps[static_cast<size_t>(i)].label, i + 1, total);
            if (eps[static_cast<size_t>(i)].kind == Endpoint::Kind::Station) {
                const StationResult s = readStation(run, t.station->id);
                station = stationJson(t.station->id, s);
            } else {
                sources.push_back(readTrackEndpoint(run, eps[static_cast<size_t>(i)]));
            }
        }
        run.step("Done", total, total);
    }
    bool different = false;
    const json now = decide(sources, &different);
    if (different)
        run.warn("Sources name different songs. The iHeart API follows the web player timeline, which can run ahead of the broadcast stream.");
    status = metadataStatus(sources, now, error);
    st.doc.erase("master");
    return {{"station", station}, {"now_playing", now}, {"sources", sourcesJson(sources)}, {"stream", st.doc}};
}

json runMetadata(const Env& env, const std::string& input, const Options& opt) {
    Run run(env, opt, "metadata", input);
    const Target t = resolveTarget(input);
    if (t.error) return run.finish({{"station", nullptr}, {"sources", json::array()}, {"now_playing", decide({})}}, "failed", t.error);
    run.step("Stream", 0, 4);
    std::string status;
    Error error;
    json body = metadataBody(run, t, inspectStream(run, t.url), status, error);
    return run.finish(std::move(body), status, error);
}

json runStream(const Env& env, const std::string& input, const Options& opt) {
    Run run(env, opt, "stream", input);
    const Target t = resolveTarget(input);
    if (t.error) return run.finish({{"stream", nullptr}}, "failed", t.error);
    run.step("Stream", 0, 1);
    Stream st = inspectStream(run, t.url);
    run.step("Stream", 1, 1);
    json src = sourcesJson(st.sources);
    return run.finish({{"stream", st.doc}, {"sources", src}, {"now_playing", decide(st.sources)}}, st.error ? "failed" : "ok", st.error);
}

static json latencyBody(Run& run, const std::string& url, std::string& status, Error& error) {
    const int n = run.opt.samples;
    json samples = json::array();
    std::vector<double> first, total, offsets;
    std::string media[2];
    long long edge0 = -1, edge1 = -1;
    double secs = 0;
    int failures = 0;
    bool hls = true;
    const auto t0 = Steady::now();
    double e0 = 0, e1 = 0;
    struct Edge { Error error; long long number = -1, sequence = -1; double seconds = 0; Timings timings; bool hls = false; };
    // The media playlist address is reused between samples, so sampling does not
    // open a new listening session each time.
    const auto sample = [&](const std::string& start, std::string& cached) {
        Edge e;
        for (int attempt = 0; attempt < 2; ++attempt) {
            const bool was_cached = !cached.empty();
            HttpRequest q = streamRequest(was_cached ? cached : start);
            FetchResult r = run.get(was_cached ? "Media playlist" : "Stream address", q);
            Playlist p = parsePlaylist(r.response.body);
            if (!httpError(r.response) && p.master && !p.variants.empty()) {
                Url b, u;
                if ((e.error = parseUrl(r.final_url, b)) || (e.error = resolveUrl(b, p.variants[0].uri, u))) return e;
                r = run.get("Media playlist", streamRequest(u.str()));
                p = parsePlaylist(r.response.body);
            }
            e.error = httpError(r.response);
            e.timings = r.response.timings;
            if (e.error) {
                cached.clear();
                if (was_cached && !run.cancelled()) continue;  // the session expired, so start again once
                return e;
            }
            e.hls = p.valid;
            if (!p.valid) return e;
            cached = r.final_url;
            if (p.segments.empty()) { e.error = {ErrorCode::UnexpectedShape, "The playlist has no usable segments."}; return e; }
            e.number = p.segments.back().file_number;
            e.sequence = p.segments.back().sequence;
            e.seconds = meanDuration(p);
            return e;
        }
        return e;
    };
    for (int i = 0; i < n && !run.cancelled(); ++i) {
        run.step("Sample " + std::to_string(i + 1), i, n);
        const Edge a = sample(url, media[0]);
        json s = {{"index", i + 1}, {"error", toJson(a.error)}, {"timings", timingsJson(a.timings)}, {"edge_number", a.number},
                  {"edge_sequence", a.sequence}, {"compare_edge", nullptr}, {"offset_s", nullptr}, {"compare_error", nullptr}};
        if (a.error) {
            ++failures;
            if (!error) error = a.error;
        } else {
            hls = hls && a.hls;
            first.push_back(a.timings.first_byte);
            total.push_back(a.timings.total);
            if (a.seconds > 0) secs = a.seconds;
            const double at = std::chrono::duration<double>(Steady::now() - t0).count();
            if (a.sequence >= 0) { if (edge0 < 0) { edge0 = a.sequence; e0 = at; } edge1 = a.sequence; e1 = at; }
        }
        if (!run.opt.compare_url.empty() && !run.cancelled()) {
            const Edge b = sample(run.opt.compare_url, media[1]);
            s["compare_error"] = toJson(b.error);
            s["compare_edge"] = b.number;
            if (!a.error && !b.error && a.number >= 0 && b.number >= 0 && secs > 0) {
                const double off = static_cast<double>(b.number - a.number) * secs;
                s["offset_s"] = std::round(off * 10) / 10;
                offsets.push_back(off);
            }
        }
        samples.push_back(std::move(s));
        if (i + 1 < n) run.env.sleep(run.opt.interval_ms);
    }
    run.step("Done", n, n);
    if (!run.opt.compare_url.empty())
        run.warn("The offset assumes both playlists number their segments on one shared timeline, which holds for renditions of one iHeart station.");
    status = failures == static_cast<int>(samples.size()) ? "failed" : failures ? "partial" : "ok";
    if (status != "failed") error = {};
    const auto drop = [](std::vector<double> v) { std::erase_if(v, [](double x) { return x < 0; }); return v; };
    json edge = nullptr;
    if (hls && edge0 >= 0)
        edge = {{"seconds_per_segment", secs}, {"first_sequence", edge0}, {"last_sequence", edge1},
                {"advanced_s", static_cast<double>(edge1 - edge0) * secs}, {"observed_s", num(e1 - e0)},
                {"stalled", secs > 0 && edge1 == edge0 && e1 - e0 > 3 * secs}};
    double mean = 0;
    for (double o : offsets) mean += o;
    return {{"samples", samples}, {"failures", failures}, {"first_byte", statsJson(drop(first))}, {"total", statsJson(drop(total))},
            {"live_edge", edge}, {"compare_url", run.opt.compare_url.empty() ? json(nullptr) : json(redact(run.opt.compare_url))},
            {"mean_offset_s", offsets.empty() ? json(nullptr) : json(std::round(mean / static_cast<double>(offsets.size()) * 10) / 10)}};
}

json runLatency(const Env& env, const std::string& input, const Options& opt) {
    Run run(env, opt, "latency", input);
    const Target t = resolveTarget(input);
    Error error = t.error;
    Url u;
    if (!error && !opt.compare_url.empty()) error = parseUrl(opt.compare_url, u);
    if (error) return run.finish({{"samples", json::array()}}, "failed", error);
    std::string status;
    json body = latencyBody(run, t.url, status, error);
    return run.finish(std::move(body), status, error);
}

// ---- Handshake -------------------------------------------------------------

std::string randomHex(int n) {
    static thread_local std::random_device rd;
    std::string s;
    while (n-- > 0) s += "0123456789abcdef"[rd() & 15];
    return s;
}
std::string randomDigits(int n) {
    static thread_local std::random_device rd;
    std::string s(1, static_cast<char>('1' + rd() % 9));
    while (--n > 0) s += static_cast<char>('0' + rd() % 10);
    return s;
}

std::string playerQuery(long long station, const std::string& listener, const std::string& profile) {
    const std::string id = std::to_string(station);
    return "streamid=" + id + "&zip=&aw_0_1st.playerid=iHeartRadioWebPlayer" + (profile.empty() ? "" : "&aw_0_1st.skey=" + profile) +
           "&clientType=web&companionAds=false&deviceName=web-mobile&dist=iheart&host=webapp.US&listenerId=" + listener +
           "&playedFrom=157&pname=live_profile" + (profile.empty() ? "" : "&profileId=" + profile) + "&stationid=" + id +
           "&terminalId=159&territory=US&us_privacy=1-N-";
}

json runHandshake(const Env& env, const std::string& input, const Options& opt) {
    Run run(env, opt, "handshake", input);
    const Target t = resolveTarget(input);
    if (t.error) return run.finish({{"chains", json::array()}}, "failed", t.error);
    if (opt.player_params && !t.station)
        return run.finish({{"chains", json::array()}}, "failed", {ErrorCode::InvalidInput, "Player parameters apply to iHeart station streams only."});

    struct Variant { const char* id; const char* label; std::string url; };
    std::vector<Variant> list = {{"raw", "Plain request", t.url}};
    if (opt.player_params) {
        const std::string sep = t.url.find('?') == std::string::npos ? "?" : "&", listener = randomHex(32);
        list.push_back({"digital", "Web player parameters, random ids", t.url + sep + playerQuery(t.station->id, listener, randomDigits(11))});
        list.push_back({"no_profile", "Web player parameters, no profile id", t.url + sep + playerQuery(t.station->id, listener, "")});
    }
    json chains = json::array();
    Error first_error;
    int reached = 0, done = 0;
    for (const auto& v : list) {
        if (run.cancelled()) break;
        run.step(v.label, done++, static_cast<int>(list.size()));
        int x = -1;
        const FetchResult r = run.get(v.label, streamRequest(v.url), &x);
        bool token = false;
        for (const auto& h : r.hops) token = token || h.location.find("rj-tok=") != std::string::npos;
        const Playlist p = parsePlaylist(r.response.body);
        const Error e = httpError(r.response);
        if (e && !first_error) first_error = e;
        const bool ok = !e && !r.response.body.empty();
        reached += ok ? 1 : 0;
        chains.push_back({{"id", v.id}, {"label", v.label}, {"reached", ok}, {"playlist", p.valid}, {"token_issued", token},
                          {"first_status", r.hops.empty() ? 0 : r.hops.front().status}, {"final_status", r.response.status},
                          {"error", toJson(e)}, {"exchange", x}, {"hops", hopsJson(r.hops)}});
    }
    run.step("Done", static_cast<int>(list.size()), static_cast<int>(list.size()));
    std::string verdict;
    const auto got = [&](size_t i) { return i < chains.size() && chains[i]["reached"] == true; };
    if (!opt.player_params) verdict = got(0) ? "The plain request reached the stream." : "The plain request did not reach the stream.";
    else if (!got(0) && !got(1)) verdict = "Neither request reached the stream, so this says nothing about the parameters.";
    else if (got(1) && got(2)) verdict = "The edge accepted random identifiers, and accepted the request without a profile id.";
    else if (got(1)) verdict = "The edge accepted random identifiers but refused the request without a profile id.";
    else verdict = "The plain request works and the web player parameters do not.";
    if (opt.player_params) verdict += " A token is issued to plain requests too, so a token alone does not show that a different rendition was served.";
    const std::string status = reached == static_cast<int>(chains.size()) ? "ok" : reached ? "partial" : "failed";
    return run.finish({{"chains", chains}, {"verdict", verdict}}, status, reached ? Error{} : first_error);
}

// ---- Monitor ---------------------------------------------------------------

json runMonitor(const Env& env, const std::string& input, const Options& opt) {
    Run run(env, opt, "monitor", input);
    const Target t = resolveTarget(input);
    if (t.error) return run.finish({{"events", json::array()}, {"ticks", 0}}, "failed", t.error);
    json events = json::array();
    // Replay does not really wait, so requested waits count toward the time limit too.
    const auto t0 = Steady::now();
    long long waited = 0;
    const auto remaining = [&]() -> long long {
        const long long real = std::chrono::duration_cast<std::chrono::milliseconds>(Steady::now() - t0).count();
        return opt.max_seconds * 1000LL - std::max(real, waited);
    };
    std::string last, media_url, kind;
    int ticks = 0, failures = 0;
    bool any = false;
    Error error;
    const char* stopped = "limit";
    Options quiet = opt;
    quiet.bodies = false;
    quiet.inspect_id3 = false;
    while (true) {
        if (run.cancelled()) { stopped = "cancelled"; break; }
        if (opt.max_ticks > 0 && ticks >= opt.max_ticks) break;
        if (opt.max_seconds > 0 && remaining() <= 0) break;
        Run tick(env, quiet, "monitor", input);
        std::vector<Source> src;
        if (kind == "hls" && !media_url.empty()) {
            HttpRequest q;
            q.url = media_url;
            q.headers = {{"Accept", "*/*"}};
            const FetchResult r = tick.get("Media playlist", q);
            const Playlist p = parsePlaylist(r.response.body);
            if (httpError(r.response) || p.segments.empty()) media_url.clear();  // session ended, reopen below
            else src.push_back(manifestSource(p, -1));
        }
        if (src.empty() && !run.cancelled()) {
            Stream st = inspectStream(tick, t.url);
            kind = st.kind;
            media_url = st.media_url;
            src = std::move(st.sources);
            if (st.error) {
                Source s;
                s.id = "stream";
                s.label = "Stream";
                s.error = st.error;
                src.push_back(std::move(s));
            }
        }
        if (t.station)
            for (const auto& ep : stationEndpoints(t.station->id, false))
                if (ep.kind != Endpoint::Kind::Station && !run.cancelled()) src.push_back(readTrackEndpoint(tick, ep));
        if (run.cancelled()) { stopped = "cancelled"; break; }
        ++ticks;
        int bad = 0;
        for (const auto& s : src) bad += s.error ? 1 : 0;
        const bool lost = !src.empty() && bad == static_cast<int>(src.size());
        json now = decide(src);
        if (lost) {
            ++failures;
            if (!error) error = src.front().error;
            now["state"] = "unavailable";
            now["note"] = src.front().error.message;
        } else {
            any = true;
        }
        const std::string key = now["state"].get<std::string>() + "|" + squash(now["display"].get<std::string>()) + "|" +
                                now["confidence"].get<std::string>();
        if (key != last) {
            last = key;
            now["at"] = isoUtc(env.now());
            now["tick"] = ticks;
            hideSecrets(now);
            if (events.size() < 1000) events.push_back(now);
            if (env.event) env.event(now);
        }
        run.step("Watching", ticks, opt.max_ticks);
        if (opt.max_ticks > 0 && ticks >= opt.max_ticks) break;
        const int pause = opt.max_seconds > 0 ? static_cast<int>(std::clamp<long long>(remaining(), 0, opt.interval_ms)) : opt.interval_ms;
        env.sleep(pause);
        waited += pause;
    }
    if (events.size() >= 1000) run.warn("Only the first 1000 changes were kept.");
    return run.finish({{"events", events}, {"ticks", ticks}, {"failed_ticks", failures}, {"stopped_by", stopped}, {"interval_ms", opt.interval_ms}},
                      any ? failures ? "partial" : "ok" : "failed", any ? Error{} : error);
}

json runReport(const Env& env, const std::string& input, const Options& opt) {
    Run run(env, opt, "report", input);
    const Target t = resolveTarget(input);
    if (t.error) return run.finish(json::object(), "failed", t.error);
    run.step("Stream", 0, 6);
    Stream st = inspectStream(run, t.url);
    const Error stream_error = st.error;
    json stream = st.doc;
    std::string ms, ls;
    Error me, le;
    json meta = metadataBody(run, t, std::move(st), ms, me);
    json lat = nullptr;
    if (!stream_error && !run.cancelled()) lat = latencyBody(run, t.url, ls, le);
    meta["stream"] = stream;
    meta["latency"] = lat;
    std::string status = stream_error && ms == "failed" ? "failed" : stream_error || ms != "ok" || ls != "ok" ? "partial" : "ok";
    return run.finish(std::move(meta), status, status == "failed" ? stream_error : Error{});
}

Runner runnerFor(const std::string& k) {
    if (k == "station") return runStation;
    if (k == "metadata") return runMetadata;
    if (k == "stream") return runStream;
    if (k == "latency") return runLatency;
    if (k == "handshake") return runHandshake;
    if (k == "monitor") return runMonitor;
    if (k == "report") return runReport;
    return nullptr;
}

}  // namespace sniff
