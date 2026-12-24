#include "sniff/diagnostics.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <random>
#include <thread>

#include "sniff/audio.h"
#include "sniff/protect.h"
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

// "Basic realm=..." gives "Basic". The rest can hold a challenge or name an account system.
std::string schemeOf(const std::string& challenge) {
    return clip(challenge.substr(0, challenge.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-")), 32);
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
    std::vector<AccessNote> access;  // refusals and tokens seen since inspectStream began
    std::vector<TokenNote> tokens;

    // `secret` marks the answer as a key: its bytes and the details of its address are not kept.
    FetchResult get(const std::string& label, HttpRequest req, int* index = nullptr, bool secret = false) {
        req.user_agent = opt.user_agent.empty() ? defaultUserAgent() : opt.user_agent;
        req.timeout_ms = opt.timeout_ms;
        req.connect_timeout_ms = opt.connect_timeout_ms;
        FetchResult r = fetch(env.http, std::move(req), opt.policy, env.cancel);
        if (env.log) {
            std::string l = label + ": " + (secret ? safeKeyUri(r.final_url) : redact(r.final_url)) + " -> ";
            env.log(l + (r.response.error ? std::string(errorName(r.response.error.code)) : "HTTP " + std::to_string(r.response.status)));
        }
        if (index) *index = static_cast<int>(exchanges.size());
        if (const long s = r.response.status; (s == 401 || s == 403 || s == 407) && access.size() < 10) {
            access.push_back({label, schemeOf(r.response.header("www-authenticate")), s});
        }
        for (const auto& h : r.hops)
            if (AddressTokens t = addressTokens(h.url); !t.names.empty() && tokens.size() < 10 && (tokens.empty() || tokens.back().where != label)) tokens.push_back({label, std::move(t)});
        if (exchanges.size() < 60) exchanges.push_back(record(label, r, secret));
        noteConnection(r.response);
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
    bool told_slow_ = false, told_local_ = false;

    // Two facts about the connection that explain a delay here, or a refusal elsewhere.
    void noteConnection(const HttpResponse& r) {
        if (!told_slow_ && !r.error && r.tried.size() > 1 && r.timings.connect >= 1000) {
            told_slow_ = true;
            warn("Connecting took " + dumpJson(num(r.timings.connect / 1000)) + " s. " + std::to_string(r.tried.size()) + " addresses were tried, and " + r.remote_ip + " accepted. An address before it did not answer in time.");
        }
        if (!told_local_ && !r.error && r.tls.is_object() && r.tls.contains("issuer_sent") && r.tls["issuer_sent"] == false) {
            told_local_ = true;
            warn("The server did not send the certificate that issued its own. This computer already had it, so nothing was downloaded. A computer without it can refuse this server.");
        }
    }

    std::string kind_, target_;
    Steady::time_point t0_;
    long long started_;

    json record(const std::string& label, const FetchResult& r, bool secret) const {
        const auto& s = r.response;
        const auto text = [](const std::string& v) { return v.empty() ? json(nullptr) : json(v); };
        // After an interruption the beginning is shown, marked as a part.
        const std::string& body = s.interrupted() ? s.partial : s.body;
        json h = json::object();
        for (const auto& [k, v] : s.headers)
            if (k == "www-authenticate" || k == "proxy-authenticate") h[k] = schemeOf(v) + " REDACTED";
            else if (k != "set-cookie") h[clip(k, 100)] = secretName(k) ? "REDACTED" : redact(clip(v, 2048));
        json x = {{"label", label}, {"url", r.hops.empty() ? redact(r.final_url) : redact(r.hops.front().url)},
                  {"final_url", redact(r.final_url)}, {"status", s.status}, {"error", toJson(s.error)},
                  {"content_type", s.header("content-type")}, {"bytes", std::max(s.received, s.body.size())}, {"truncated", s.truncated},
                  {"outcome", outcomeName(s)}, {"stopped_by", text(s.stopped_by)}, {"interruption", text(s.broke)}, {"failed_during", text(s.phase)},
                  {"end_seen", s.end_seen < 0 ? json(nullptr) : json(s.end_seen == 1)}, {"addresses_tried", s.tried}, {"tls", s.tls.is_object() ? s.tls : json(nullptr)},
                  {"remote_ip", s.remote_ip}, {"timings", timingsJson(s.timings)}, {"redirects", hopsJson(r.hops)},
                  {"headers", h}, {"body", nullptr}, {"body_hex", nullptr}};
        if (secret) {
            x["url"] = safeKeyUri(r.hops.empty() ? r.final_url : r.hops.front().url);
            x["final_url"] = safeKeyUri(r.final_url);
            for (auto& p : x["redirects"]) for (const char* k : {"url", "location"}) p[k] = safeKeyUri(p[k].get<std::string>());
            if (x["headers"].contains("location")) x["headers"]["location"] = safeKeyUri(s.header("location"));
            return x;
        }
        if (!opt.bodies || body.empty()) return x;
        x["body_partial"] = s.interrupted();
        const std::string ct = lower(s.header("content-type"));
        // Playlists, manifests and MP4 headers can carry keys or license data in forms that no pattern finds reliably.
        const std::string start = trim(body.substr(0, 64));
        if (body.find("ContentProtection") != std::string::npos || body.find("ProtectionHeader") != std::string::npos || (start.rfind("<", 0) == 0 && body.find("pssh") != std::string::npos)) {
            x["body"] = "(not shown, because it contains protection data)";
            x["body_clipped"] = false;
            return x;
        }
        const bool audio = ct.rfind("audio/", 0) == 0 && ct.find("mpegurl") == std::string::npos && ct.find("scpls") == std::string::npos;
        if (body.find('\0') == std::string::npos && (!audio || isUtf8(body))) {
            // A cut can fall inside an address and leave a token without its end, so the last line of a part is left out.
            const std::string shown = s.interrupted() ? body.substr(0, body.rfind('\n') == std::string::npos ? 0 : body.rfind('\n') + 1) : body;
            x["body"] = redact(clip(hideKeyUris(toUtf8(clip(shown, kBodyKeep))), kBodyKeep));  // cut between characters
            x["body_clipped"] = body.size() > kBodyKeep;
        } else if (start.find("#EXT") == std::string::npos && body.substr(0, 320).find("pssh") == std::string::npos && body.substr(0, 320).find("uuid") == std::string::npos && body.substr(0, 320).find("URI=") == std::string::npos) {
            static const char* H = "0123456789abcdef";
            std::string hex;
            for (unsigned char c : body.substr(0, 256)) { hex += H[c >> 4]; hex += H[c & 15]; }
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
    bool historical = false;     // from a playlist that is over, so it names what was last, not what is on
    int exchange = -1;
    Error error;
    std::vector<Track> history;  // other songs the endpoint listed
};

json sourceJson(const Source& s) {
    return {{"id", s.id}, {"label", s.label}, {"state", s.state}, {"title", s.track.title}, {"artist", s.track.artist},
            {"album", s.track.album}, {"art_url", s.track.art_url}, {"started_at", s.track.start ? json(isoUtc(s.track.start)) : json(nullptr)},
            {"ends_at", s.track.end ? json(isoUtc(s.track.end)) : json(nullptr)}, {"confidence", confidenceName(s.confidence)},
            {"audio_aligned", s.audio_aligned}, {"historical", s.historical}, {"note", s.note}, {"exchange", s.exchange < 0 ? json(nullptr) : json(s.exchange)},
            {"error", toJson(s.error)}};
}

// Picks the answer. In-band sources describe the audio being served, so they
// outrank the API, which follows the web player's timeline.
json decide(const std::vector<Source>& all, bool* different_songs = nullptr) {
    const Source* pick = nullptr;
    const auto first = [&](auto&& want) {
        for (const auto& s : all)
            if (!pick && !s.historical && want(s)) pick = &s;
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
        if (s.state == "song" && fresh(s) && !s.historical) titles.push_back(squash(s.track.title));
    const bool same = std::all_of(titles.begin(), titles.end(), [&](const std::string& t) { return t == titles.front(); });
    if (different_songs) *different_songs = !same;
    const char* agreement = titles.empty() ? "none" : titles.size() == 1 ? "single" : same ? "all" : "mixed";

    const bool past = std::any_of(all.begin(), all.end(), [](const Source& s) { return s.historical; });
    if (!pick)
        return {{"state", "unknown"}, {"title", ""}, {"artist", ""}, {"display", ""}, {"confidence", "unavailable"},
                {"source", nullptr}, {"audio_aligned", false}, {"note", past ? "The playlist is complete, so nothing is on air here. The titles in it are history." : "No source reported what is playing."}, {"agreement", agreement}};
    json j = sourceJson(*pick);
    for (const char* k : {"id", "label", "error", "exchange", "historical"}) j.erase(k);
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
    } else if (pick->audio_aligned && pick->state == "song" && std::any_of(all.begin(), all.end(), [&](const Source& s) {
                   return s.audio_aligned && s.state == "song" && fresh(s) && squash(s.track.title) != squash(pick->track.title); })) {
        j["confidence"] = confidenceName(Confidence::Heuristic);
        j["note"] = "The segment tags and the playlist name different songs.";
    }
    return j;
}

// Segment tags carry no time. When the playlist has moved on from the song they name, the API
// can show that the song is over: then the tags are old, not evidence of what is playing.
void checkId3Age(Run& run, std::vector<Source>& all) {
    Source* id3 = nullptr;
    const Source* list = nullptr;
    for (auto& s : all) {
        if (s.id == "id3" && s.state == "song") id3 = &s;
        if (s.id == "manifest") list = &s;
    }
    if (!id3 || !list || list->state == "none" || list->state == "unknown") return;
    const std::string title = squash(id3->track.title);
    if (title.empty() || (list->state == "song" && squash(list->track.title) == title)) return;
    long long end = 0;
    std::string where;
    for (const auto& s : all) {
        if (s.audio_aligned) continue;
        const auto look = [&](const Track& t) { if (t.end > end && squash(t.title) == title) { end = t.end; where = s.label; } };
        if (s.state == "song") look(s.track);
        for (const auto& t : s.history) look(t);
    }
    const long long ago = run.env.now() - end;
    if (end == 0 || ago <= kHistoryGrace) return;
    id3->confidence = Confidence::Stale;
    id3->note = "Ended " + std::to_string(ago) + " s ago according to \"" + where + "\", and the playlist has moved on. The station did not update its segment tags.";
    run.warn("The segment ID3 tags are out of date. They still name \"" + id3->track.display() + "\", which ended " + std::to_string(ago) + " s ago.");
}

Error httpError(const HttpResponse& r) {
    if (r.interrupted() && r.status >= 400) return {ErrorCode::HttpStatus, "HTTP " + std::to_string(r.status) + ". The rest of the answer did not arrive."};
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

Confidence trackConfidence(const Track& t, long long now, std::string& note) {
    const Confidence c = freshness(t, now, note);
    if (!t.odd || c != Confidence::Confirmed) return c;
    note = "The title or the artist was null or not text, so this entry is incomplete.";
    return Confidence::Heuristic;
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
            if (h.odd) run.warn(ep.label + ": " + std::to_string(h.odd) + " of " + std::to_string(h.entries) + " entries have a title or artist that is null or not text.");
            s.history = h.tracks;
            if (const Track* t = newestAired(h.tracks, now)) {
                s.track = *t;
                s.state = "song";
                s.confidence = trackConfidence(*t, now, s.note);
                if (t != &h.tracks.front()) run.warn(ep.label + ": the feed is out of order, so the newest entry was selected by start time.");
            } else {
                s.note = "The feed has no entry that has started.";
            }
            return s;
        }
    } else if (auto t = parseTrack(j)) {
        s.track = *t;
        s.state = "song";
        s.confidence = trackConfidence(*t, now, s.note);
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
    std::string media_url, master_url, codecs;  // codecs: CODECS of the variant that was opened
    std::optional<AudioTrack> track;            // set when its sound has a playlist of its own
    std::vector<Source> sources;
    Playlist master, track_list;                // track_list: the playlist of that track
    PlaylistWatch watch;                        // every read of the media playlist
    int media_exchange = -1;
    bool broken = false;                        // the newest segment broke off
    ProtectionInput seen;                       // what protectionJson needs; the lists are filled in at the end
};

json segmentJson(const Segment& s) {
    json a = json::object();
    for (const auto& [k, v] : s.attrs) a[k] = secretName(k) ? "REDACTED" : redact(v);
    return {{"uri", redact(s.uri)}, {"duration", s.duration}, {"sequence", s.sequence}, {"file_number", s.file_number},
            {"class", segmentClassName(s.cls)}, {"title", s.title}, {"artist", s.artist}, {"discontinuity", s.discontinuity},
            {"program_time", s.program_time}, {"encryption", s.key_method.empty() ? json(nullptr) : json(printable(s.key_method))}, {"attributes", a}};
}

json playlistJson(const Playlist& p, const std::string& url) {
    json seg = json::array(), var = json::array();
    const size_t from = p.segments.size() > 200 ? p.segments.size() - 200 : 0;  // the live edge is at the end
    for (size_t i = from; i < p.segments.size(); ++i) seg.push_back(segmentJson(p.segments[i]));
    for (const auto& v : p.variants) var.push_back({{"uri", redact(v.uri)}, {"bandwidth", v.bandwidth}, {"codecs", v.codecs}, {"audio_group", v.audio}});
    json tracks = json::array();
    for (const auto& t : p.audio_tracks) tracks.push_back({{"group", t.group}, {"name", t.name}, {"language", t.language}, {"uri", redact(t.uri)}, {"default", t.preset}});
    json counts = {{"song", 0}, {"ad", 0}, {"promo", 0}, {"boundary", 0}, {"unknown", 0}};
    for (const auto& s : p.segments) counts[segmentClassName(s.cls)] = counts[segmentClassName(s.cls)].get<int>() + 1;
    return {{"url", redact(url)}, {"master", p.master}, {"live", !p.master && !p.ended}, {"media_sequence", p.media_sequence},
            {"target_duration", p.target_duration}, {"segment_count", p.segment_total}, {"variants", var}, {"audio_tracks", tracks},
            {"segments", seg}, {"class_counts", counts}};
}

// Declarations, observations and the conclusion stay apart, so a reader can judge the conclusion.
void addLifecycle(json& media, const Playlist& p, const PlaylistWatch& w, const Lifecycle& l) {
    const auto known = [](long long v) { return v < 0 ? json(nullptr) : json(v); };
    const auto seconds = [](double v) { return std::round(v * 1000) / 1000; };
    media["declared"] = {{"playlist_type", p.type.empty() ? json(nullptr) : json(p.type)}, {"end_tag", p.ended}, {"media_sequence", known(p.media_sequence)}, {"target_duration", known(p.target_duration)},
                         {"start", p.start_offset ? json({{"time_offset", *p.start_offset}, {"precise", p.start_precise}}) : json(nullptr)}};
    media["observed"] = {{"reads", w.reads}, {"seconds", num(w.seconds)}, {"changed", w.reads > 1 ? json(w.changed()) : json(nullptr)}, {"segment_count", w.end.count}, {"duration_s", seconds(w.end.duration)},
                         {"segments_added", w.reads > 1 ? json(w.end.first + w.end.count - w.start.first - w.start.count) : json(nullptr)},
                         {"segments_removed", w.reads > 1 ? json(w.end.first - w.start.first) : json(nullptr)}, {"went_back", w.went_back}};
    media["lifecycle"] = {{"state", l.state}, {"basis", l.basis}, {"note", l.note}, {"contradictions", l.contradictions}};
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

// The titles of a playlist that is over are history, and one that contradicts itself confirms nothing.
void applyLifecycle(std::vector<Source>& sources, const Lifecycle& l) {
    for (auto& s : sources) {
        if (!s.audio_aligned || s.state == "none") continue;
        if (l.over) {
            s.historical = true;
            s.confidence = Confidence::Stale;
            s.note = "The playlist is complete. This is the title of its last tagged segment, not what is playing now.";
        } else if (!l.contradictions.empty() && s.confidence == Confidence::Confirmed) {
            s.confidence = Confidence::Heuristic;
            s.note = "The playlist contradicts itself, so it is not certain that this title is current.";
        }
    }
}

// Replaces a plain reading with the iHeart fields, when the text has them.
bool takeTagged(const Tagged& t, Source& s) {
    if (!t.fields) return false;
    s.track.title = t.item.title;
    s.track.artist = t.item.artist;
    s.state = segmentClassName(t.item.cls);
    s.confidence = t.item.cls == SegmentClass::Unknown ? Confidence::Heuristic : Confidence::Confirmed;
    s.note = t.item.cls == SegmentClass::Promo ? "Tagged as a station promo. Some stations tag songs this way too." : "";
    return true;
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
    takeTagged(readTagged(id3.title, id3.artist, id3.url_text), s);  // same fields as the playlist, so the same rules
    return s;
}

std::string segmentContainer(const AudioFormat& f, bool id3) {
    if (f.container == "mpeg-ts") return "mpeg-ts";
    if (f.container == "mp4") return "fmp4";
    return !f.container.empty() || (id3 && f.other.empty()) ? "packed audio" : "unknown";
}

// What was declared, what the data shows, and whether they fit. Three kinds of statement are kept
// apart: declarations of the server or playlist, facts read from the data, and conclusions.
struct Declared { std::string source, label, value; Claim claim; bool hint = false; };
// Why the codec could not be observed. `beyond` marks what this program or a browser cannot do at all.
struct Obstacle { std::string reason, note; bool beyond = false; };

std::string formatName(const std::string& codec, const std::string& container) {
    static const std::vector<std::pair<std::string, std::string>> names = {{"aac", "AAC"}, {"mp3", "MP3"}, {"mp2", "MP2"}, {"mp1", "MP1"}, {"ac-3", "AC-3"}, {"e-ac-3", "E-AC-3"},
        {"opus", "Opus"}, {"vorbis", "Vorbis"}, {"flac", "FLAC"}, {"speex", "Speex"}, {"adts", "ADTS"}, {"loas", "LOAS"}, {"mpeg audio", "plain MPEG frames"}, {"ogg", "Ogg"},
        {"mpeg-ts", "MPEG-TS"}, {"mp4", "MP4"}};
    const auto name = [&](const std::string& k) { for (const auto& [a, b] : names) if (a == k) return b; return k; };
    if (codec.empty()) return container.empty() ? "" : name(container);
    return name(codec) + (container.empty() || container == codec ? "" : " in " + name(container));
}
const char* verdictName(Verdict v) { return v == Verdict::Match ? "match" : v == Verdict::Mismatch ? "mismatch" : "unverified"; }

std::string profileName(const std::string& p) { return p.empty() || p.find("AAC") != std::string::npos ? p : "AAC " + p; }

json audioJson(Run& run, const AudioFormat& f, const std::vector<Declared>& declared, const HttpResponse& head, const std::string& encrypted, Obstacle why = {}, bool opened = false) {
    const std::string other = f.other == "text" ? "text" : "a " + f.other, seen = f.other.empty() ? formatName(f.codec, f.container) : other;
    json list = json::array(), conflicts = json::array(), inferred = json::array();
    bool claimed = false, fits = false;
    const bool part = head.interrupted();  // the format can still be clear, but the transfer stays a failed one
    std::vector<std::string> wrong;
    Verdict profile = Verdict::None;
    std::string profile_note;
    const auto conflict = [&](const char* field, const std::string& source, const std::string& message, bool hint) {
        conflicts.push_back({{"field", field}, {"source", source}, {"hint", hint}, {"message", message}});
        if (hint) return;
        run.warn(message);
        if (std::find(wrong.begin(), wrong.end(), field) == wrong.end()) wrong.push_back(field);
    };
    for (const auto& d : declared) {
        if (d.value.empty()) continue;
        const Verdict v = judge(d.claim, f);
        list.push_back({{"field", "format"}, {"source", d.source}, {"label", d.label}, {"value", d.value}, {"kind", d.hint ? "hint" : "declaration"},
                        {"means", formatName(d.claim.codec, d.claim.container)}, {"verdict", v == Verdict::None ? json(nullptr) : json(verdictName(v))}});
        if (!d.hint) claimed = claimed || v != Verdict::None;
        if (!d.hint) fits = fits || v == Verdict::Match;
        if (v == Verdict::Mismatch) conflict("format", d.source, d.label + (d.hint ? " suggests " : " says ") + d.value + ", but the data is " + seen + ".", d.hint);
        // The profile has its own verdict: AAC that really is AAC can still be the wrong kind for a player.
        std::string open;
        const Verdict q = judgeProfile(d.claim, f, open);
        if (q == Verdict::None || d.hint) continue;
        list.push_back({{"field", "profile"}, {"source", d.source}, {"label", d.label}, {"value", d.value}, {"kind", "declaration"}, {"means", profileName(d.claim.profile)}, {"verdict", verdictName(q)}});
        if (q == Verdict::Mismatch) conflict("profile", d.source, d.label + " says " + d.value + ", which is " + profileName(d.claim.profile) + ", but the data is " + profileName(f.profile) + (f.profile_basis == "core" && f.channels > 1 && d.claim.profile == "HE-AAC v2" ? " with " + std::to_string(f.channels) + " channels in the core, which rules out HE-AAC v2" : "") + ".", false);
        if (q == Verdict::Mismatch || profile == Verdict::None || (q == Verdict::Match && profile == Verdict::Unverified)) { profile = q; profile_note = open; }
    }
    if (profile == Verdict::None && f.codec == "aac" && f.codec_certain && f.profile.empty()) profile_note = "AAC was confirmed, but the data that was read does not name the profile.";
    // Numbers the server advertises. HLS BANDWIDTH is a peak with overhead, so it is not compared.
    const auto number = [](const std::string& s) { const double v = std::strtod(s.c_str(), nullptr); return v > 0 && v < 1e6 ? v : 0; };
    double kbps = number(head.header("icy-br")), rate = number(head.header("icy-sr")), channels = 0;
    const std::string info = head.header("ice-audio-info");
    for (size_t i = 0; i < info.size();) {
        const size_t e = std::min(info.find_first_of(";,", i), info.size());
        const std::string kv = lower(trim(std::string_view(info).substr(i, e - i)));
        const size_t q = kv.find('=');
        i = e + 1;
        if (q == std::string::npos) continue;
        const std::string k = kv.substr(0, q), v = kv.substr(q + 1);
        const auto ends = [&](std::string_view t) { return k.size() >= t.size() && k.compare(k.size() - t.size(), t.size(), t) == 0; };
        if (ends("samplerate")) rate = number(v);
        else if (ends("channels")) channels = number(v);
        else if (ends("bitrate") && kbps == 0) kbps = number(v);
    }
    const auto whole = [](double v) { return std::to_string(static_cast<long long>(std::lround(v))); };
    const bool aac = f.codec == "aac";
    // ADTS names only the AAC core. A declared rate of twice the core is how HE-AAC looks from outside.
    const bool core = aac && f.profile_basis == "core" && f.sample_rate > 0 && f.sample_rate <= 24000;
    bool he = core && rate == 2 * f.sample_rate;
    std::string basis = he ? "the server declares twice the sample rate of the AAC core" : "";
    for (const auto& d : declared) {
        const std::string v = lower(d.value);
        if (core && !he && (d.claim.profile == "HE-AAC" || (d.claim.profile == "HE-AAC v2" && f.channels < 2) || v.rfind("audio/aacp", 0) == 0)) { he = true; basis = d.label + " says " + d.value; }
    }
    if (he) inferred.push_back({{"field", "profile"}, {"value", "HE-AAC, played at " + std::to_string(2 * f.sample_rate) + " Hz"}, {"basis", basis + ", and the core runs at " + std::to_string(f.sample_rate) + " Hz"}});
    const std::string caveat = core && !he ? "The sample rate and channels describe the AAC core. HE-AAC would play at " + std::to_string(2 * f.sample_rate) + " Hz, possibly in stereo, and these headers do not show it." : "";
    // A number is compared only with one that was observed. What HE-AAC adds to the core is a conclusion, so it verifies nothing.
    const auto compare = [&](const char* field, const char* label, double said, const char* unit, double real, bool comparable, bool same, const std::string& message) {
        if (said <= 0) return;
        const Verdict v = !f.codec_certain || real <= 0 || !comparable ? Verdict::Unverified : same ? Verdict::Match : Verdict::Mismatch;
        list.push_back({{"field", field}, {"source", "server headers"}, {"label", label}, {"value", whole(said) + unit}, {"kind", "declaration"}, {"means", ""}, {"verdict", verdictName(v)}});
        if (v == Verdict::Mismatch) conflict(field, "server headers", message, false);
    };
    compare("sample_rate", "The server's sample rate", rate, " Hz", f.sample_rate, !(he && rate != f.sample_rate) && f.codec != "opus", rate == f.sample_rate,
            "The server declares " + whole(rate) + " Hz, but the data is " + std::to_string(f.sample_rate) + " Hz.");
    const bool ps = he && f.channels == 1 && channels == 2;
    if (ps) inferred.push_back({{"field", "channels"}, {"value", "stereo through HE-AAC v2"}, {"basis", "the server declares 2 channels and the core has 1"}});
    compare("channels", "The server's channels", channels, "", f.channels, !(core && f.channels == 1 && channels == 2), channels == f.channels,
            "The server declares " + whole(channels) + " channels, but the data has " + std::to_string(f.channels) + ".");
    // A short sample of a variable bitrate says little, so only clear differences count.
    const double real = f.header_kbps > 0 ? f.header_kbps : f.seconds >= 0.9 ? f.kbps : 0;
    compare("bitrate", "The server's bitrate", kbps, " kbps", real, true, std::fabs(real - kbps) <= kbps * (f.header_kbps > 0 ? 0.05 : 0.3),
            "The server declares " + whole(kbps) + " kbps, but the data runs at " + (f.header_kbps > 0 ? "" : "about ") + whole(real) + " kbps.");

    if (f.codec_certain) why = {};
    else if (!encrypted.empty() && !opened) why = {"encrypted", "The segments are encrypted (" + encrypted + "), so the format cannot be read." + (why.note.empty() ? "" : " " + why.note), true};
    else if (part) why = {"interrupted", "The transfer broke off " + (head.received ? "after " + std::to_string(head.received) + " bytes, and they do not" : std::string("before any data arrived, so it does not")) + " identify the audio format."};
    else if (!f.other.empty()) why = {"not_audio", "The data is not audio. It looks like " + other + "."};
    else if (!why.reason.empty()) {}
    else if (f.container.empty()) why = {"unrecognized", "The data that was read does not show a known format."};
    else if (f.codec.empty()) why = {"container_only", "The container was recognized, but the data that was read does not name the audio codec."};
    else if (f.frames > 0) why = {"too_short", "Too few frames were read to be sure of the format."};
    else why = {"label_only", "The container says " + formatName(f.codec, "") + ", but no audio frames were in the data that was read."};
    // The format is confirmed only by the audio itself. A fitting container, a hint or a hidden header is no confirmation.
    const char* result = !wrong.empty() ? "mismatch" : f.codec_certain ? (fits ? "match" : "undeclared") : why.beyond ? "unsupported" : claimed ? "unverified" : "insufficient";
    const auto some = [](double v) { return v > 0 ? json(std::round(v * 10) / 10) : json(nullptr); };
    const std::string cut = part && f.codec_certain ? "The transfer broke off after " + std::to_string(head.received) + " bytes. The format was read from what had arrived." : "";
    return {{"result", result}, {"reason", why.reason.empty() ? json(nullptr) : json(why.reason)}, {"note", !why.note.empty() ? why.note : cut + (cut.empty() || caveat.empty() ? "" : " ") + caveat}, {"mismatched", wrong}, {"from_partial", part && f.codec_certain},
            {"profile", {{"verdict", profile == Verdict::None ? json(nullptr) : json(verdictName(profile))}, {"note", profile_note}}},
            {"format", formatName(f.codec, f.container)}, {"encrypted", encrypted.empty() ? json(nullptr) : json(encrypted)}, {"track", nullptr},
            {"detected", {{"codec", f.codec}, {"container", f.container}, {"profile", f.profile}, {"profile_basis", f.profile_basis}, {"core_only", core}, {"sample_rate", some(f.sample_rate)}, {"channels", some(f.channels)},
                          {"header_kbps", some(f.header_kbps)}, {"measured_kbps", f.seconds >= 0.2 ? some(f.kbps) : json(nullptr)}, {"measured_seconds", some(f.seconds)},
                          {"frames", f.frames}, {"video", f.video}, {"evidence", f.evidence},
                          {"confidence", f.codec_certain ? "confirmed" : f.container.empty() ? "unavailable" : "heuristic"}}},
            {"declared", list}, {"declared_kbps", some(kbps)}, {"declared_sample_rate", some(rate)}, {"declared_channels", some(channels)},
            {"headers_hidden", head.headers_hidden}, {"inferred", inferred}, {"conflicts", conflicts}};
}

std::string hintText(const std::string& url) {  // the part of an address that names a format
    const Claim c = hintFromUrl(url);
    return formatName(c.codec, c.container);
}

Obstacle unreadable(const Error& e, const std::string& what) {
    if (e.code == ErrorCode::BrowserBlocked) return {"browser_blocked", what + " could not be read, so the audio format was not checked. " + e.message, true};
    return {"unreadable", what + " could not be read, so the audio format was not checked. " + e.message};
}

struct SegmentRead {
    Error error;
    int exchange = -1;
    HttpResponse response;
    AudioFormat format, raw;  // raw: before any decryption
    std::string uri, key_method, plain;
    KeyCheck key;
    Error init_error;         // the initialization section was needed and could not be read
    bool elsewhere = false;   // another part of the file arrived than the playlist names
    bool attempted = false, decrypted = false, iv_fits = true;
};

std::string decodeBase64(std::string_view s) {
    std::string out;
    unsigned v = 0;
    int bits = 0;
    for (char c : s) {
        const size_t i = std::string_view("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/").find(c);
        if (i == std::string_view::npos) break;
        v = (v << 6 | static_cast<unsigned>(i)) & 0xFFFFFF;
        if ((bits += 6) >= 8) out += static_cast<char>(v >> (bits -= 8) & 255);
    }
    return out;
}

// Asks for an ordinary key the way a player does. When any other key system is named, nothing is asked for:
// licenses are not this program's business. The key itself is returned only to the caller.
std::string readKey(Run& run, const Playlist& p, const Segment& seg, const std::string& playlist_url, bool named, KeyCheck& check) {
    const KeyTag* key = nullptr;
    check.state = "not_checked";
    const auto other = [](const KeyTag& k) { return keySystem(k.format).id != "identity"; };
    if (named || std::any_of(p.keys.begin(), p.keys.end(), other)) { check.note = "A key system other than a plain key is named, so no key was asked for."; return {}; }
    for (int i : seg.keys) key = &p.keys[static_cast<size_t>(i)];
    if (!key || key->uri.empty()) { check.note = "The playlist gives no key address."; return {}; }
    if (key->method != "AES-128" && key->method != "SAMPLE-AES" && key->method != "SAMPLE-AES-CTR") { check.note = "The method is not known, so no key was asked for."; return {}; }
    if (lower(key->uri.substr(0, 5)) == "data:") {
        const size_t at = key->uri.find(";base64,");
        std::string k = at == std::string::npos ? "" : decodeBase64(std::string_view(key->uri).substr(at + 8));
        check.state = k.size() == 16 ? "accessible" : "unusable";
        check.note = k.size() == 16 ? "The key is embedded in the playlist." : "The playlist embeds something that is not a 16 byte key.";
        return k.size() == 16 ? k : "";
    }
    Url base, u;
    if (parseUrl(playlist_url, base) || resolveUrl(base, key->uri, u)) { check.note = "The key address is not a web address."; return {}; }
    if (run.cancelled()) return {};
    HttpRequest q;
    q.url = u.str();
    q.headers = {{"Accept", "*/*"}};
    q.max_body = 4096;
    const FetchResult r = run.get("Decryption key", q, &check.exchange, true);
    check.status = r.response.status;
    const Error e = httpError(r.response);
    if (e.code == ErrorCode::BrowserBlocked) { check.state = "browser_blocked"; check.note = "The browser does not let this page ask for the key."; }
    else if (check.status == 401 || check.status == 407) { check.state = "authorization_required"; check.note = "The key server asks for a login. That is access control, not DRM by itself."; }
    else if (check.status == 403) { check.state = "refused"; check.note = "The key server refused the request. That can be a token, a region or an account rule, and is not DRM by itself."; }
    else if (e && e.code != ErrorCode::TooLarge) { check.state = "unreachable"; check.note = "The key could not be read. " + e.message; }
    else if (r.response.body.size() != 16) { check.state = "unusable"; check.note = "The address answered, but not with a 16 byte key."; }
    else { check.state = "accessible"; check.note = "The address answered with 16 bytes. Only a successful decryption shows that they are the key."; return r.response.body; }
    return {};
}

bool startsRight(std::string_view d, const AudioFormat& f) { return d.substr(0, 3) == "ID3" || (f.codec_certain && f.evidence.find(" from byte ") == std::string::npos); }

SegmentRead readNewestSegment(Run& run, const Playlist* master, const Playlist& p, const std::string& playlist_url, const char* label, bool with_key) {
    SegmentRead s;
    if (p.segments.empty()) { s.error = {ErrorCode::UnexpectedShape, "The playlist has no usable segments."}; return s; }
    const Segment& seg = p.segments.back();
    s.uri = seg.uri;
    s.key_method = seg.key_method;
    Url base, u;
    if (parseUrl(playlist_url, base) || resolveUrl(base, seg.uri, u)) { s.error = {ErrorCode::InvalidInput, "The segment address is not usable."}; return s; }
    const long long from = seg.range_from;
    const auto read = [&](const std::string& name, long long bytes) {
        HttpRequest q;
        q.url = u.str();
        const long long size = seg.range_length > 0 ? std::min(seg.range_length, bytes) : bytes;
        q.headers = {{"Accept", "*/*"}, {"Range", "bytes=" + std::to_string(from) + "-" + std::to_string(from + size - 1)}};  // iHeart ignores Range, so the read is also capped
        q.max_body = static_cast<size_t>(bytes) + 48 * 1024;
        q.enough = [bytes](const HttpResponse& r) { return r.body.size() >= static_cast<size_t>(bytes) && parseId3(r.body).complete; };
        return run.get(name, q, &s.exchange).response;
    };
    s.key.state = seg.keys.empty() ? "not_applicable" : "not_checked";
    s.response = read(label, 16384);
    if ((s.error = httpError(s.response))) {
        // What arrived before a transfer broke off can still name the format. Protected or misplaced data cannot.
        if (s.response.interrupted() && s.response.status < 400 && seg.keys.empty() && (from <= 0 || s.response.status == 206))
            if (AudioFormat f = detectAudio(s.response.partial); f.codec_certain) s.format = std::move(f);
        return s;
    }
    // A server that ignores the range, or a browser that cannot ask for one, sends the start of the file. That is an earlier segment.
    s.elsewhere = from > 0 && s.response.status != 206;
    s.raw = s.format = detectAudio(s.response.body);
    // Encrypted bytes can look like the start of something. Only a full run of audio frames counts as readable.
    const bool whole = seg.key_method.rfind("AES-", 0) == 0;
    if (whole && !s.raw.codec_certain) s.raw = s.format = {};
    // An earlier part can be open while the newest one is encrypted, so it does not show that the newest one is open.
    const bool open_start = s.elsewhere && !seg.keys.empty() && s.raw.codec_certain;
    if (open_start) s.raw = s.format = {};
    // Read before any key is asked for, because it can name a DRM system.
    HttpResponse init_data;
    bool init_read = false;
    const auto readInit = [&] {
        Url v;
        if (init_read || seg.map_uri.empty() || run.cancelled() || resolveUrl(base, seg.map_uri, v)) return;
        init_read = true;
        HttpRequest m;
        m.url = v.str();
        m.headers = {{"Accept", "*/*"}};
        const size_t most = seg.map_length > 0 ? static_cast<size_t>(std::min(seg.map_length, 256LL * 1024)) : 256 * 1024;
        if (seg.map_length > 0) m.headers.push_back({"Range", "bytes=" + std::to_string(seg.map_from) + "-" + std::to_string(seg.map_from + static_cast<long long>(most) - 1)});
        m.max_body = most + 48 * 1024;
        m.enough = [most](const HttpResponse& r) { return r.body.size() >= most; };
        init_data = run.get("Initialization segment", m).response;
        s.init_error = httpError(init_data);
        if (!s.init_error && seg.map_from > 0 && init_data.status != 206) s.init_error = {ErrorCode::UnexpectedShape, "The server sent another part of the file."};
        if (s.init_error) init_data.body.clear();
    };
    if (!seg.keys.empty()) readInit();
    const auto adopt = [&](const AudioFormat& f) {
        for (const auto& id : f.protection.systems)
            if (auto& all = s.raw.protection.systems; std::find(all.begin(), all.end(), id) == all.end()) all.push_back(id);
    };
    if (init_read && !s.raw.codec_certain) adopt(detectAudio(init_data.body));
    const auto drm = [](const std::string& id) { const KeySystem k = keySystem(id); return k.id != "common"; };
    const bool named = std::any_of(s.raw.protection.systems.begin(), s.raw.protection.systems.end(), drm) ||
                       (master && std::any_of(master->session_keys.begin(), master->session_keys.end(), [](const KeyTag& k) { return keySystem(k.format).id != "identity"; }));
    std::string key;
    if (with_key && !seg.keys.empty() && !s.raw.codec_certain) key = readKey(run, p, seg, playlist_url, named, s.key);
    else if (with_key && !seg.keys.empty() && !whole) readKey(run, p, seg, playlist_url, named, s.key);  // only whether it is available
    else if (!seg.keys.empty()) { s.key.state = "not_checked"; s.key.note = "The data is readable without the key."; }
    std::string iv;
    const auto open = [&] {
        s.attempted = true;
        iv = segmentIv(p.keys[static_cast<size_t>(seg.keys.front())], seg.sequence >= 0 ? seg.sequence : p.segment_total - 1);
        const bool usable = !iv.empty();
        s.plain = aesCbcDecrypt(s.response.body, key, usable ? iv : std::string(16, '\0'));
        s.format = detectAudio(s.plain);
        s.iv_fits = usable && (s.format.certain ? startsRight(s.plain, s.format) || s.format.container == "mp4" || s.format.container == "mpeg-ts" : true);
        if (!s.format.certain && s.plain.size() > 188) {  // a wrong IV spoils only the first block, which is all of a transport stream's first packet
            s.format = detectAudio(std::string_view(s.plain).substr(188));
            s.iv_fits = false;
        }
        if (!s.format.certain) { s.format = {}; s.plain.clear(); s.iv_fits = true; }
        if (s.elsewhere) s.iv_fits = true;  // the IV belongs to another place, so the start says nothing about it
    };
    const bool use_key = !key.empty() && seg.key_method == "AES-128" && !open_start;
    if (use_key) open();
    // With video, the first 16 KB often hold no sound. The program map promises some, so more is read once.
    if (s.format.container == "mpeg-ts" && !s.format.codec.empty() && !s.format.codec_certain && !s.format.protection.scrambled && s.response.body.size() >= 16384 && !run.cancelled()) {
        const int first = s.exchange;
        HttpResponse more = read("More of the segment", 512 * 1024);
        if (!httpError(more) && more.body.size() > s.response.body.size()) {
            s.response = std::move(more);
            if (use_key) open();
            else s.raw = s.format = detectAudio(s.response.body);
        } else s.exchange = first;
    }
    if (s.format.needs_init) readInit();
    if (s.format.needs_init && !init_data.body.empty()) {
        AudioFormat init = detectAudio(init_data.body);
        if (s.attempted && init.container != "mp4") init = detectAudio(aesCbcDecrypt(init_data.body, key, iv));  // it can be encrypted like the segments
        if (init.container == "mp4") {
            for (const auto& id : s.format.protection.systems)
                if (auto& all = init.protection.systems; std::find(all.begin(), all.end(), id) == all.end()) all.push_back(id);
            s.format = init;
            if (!s.attempted) s.raw = init;
        }
    }
    // Random bytes do not turn into a program map or MP4 boxes, so these prove the key as well. They do not prove the audio.
    s.decrypted = s.attempted && (s.format.codec_certain || s.format.container == "mp4" || (s.format.container == "mpeg-ts" && (s.format.video || !s.format.codec.empty())));
    if (s.decrypted) s.format.evidence = "after decryption, " + s.format.evidence;
    return s;
}

// Players take the sound of such a variant from its own playlist, so that is what has to be observed.
SegmentRead readAudioTrack(Run& run, Stream& st) {
    SegmentRead s;
    Url base, u;
    if (parseUrl(st.master_url, base) || resolveUrl(base, st.track->uri, u)) { s.error = {ErrorCode::InvalidInput, "The address of the audio track is not usable."}; return s; }
    if (run.cancelled()) { s.error = {ErrorCode::Cancelled, "Cancelled."}; return s; }
    HttpRequest q;
    q.url = u.str();
    q.headers = {{"Accept", "*/*"}};
    const FetchResult r = run.get("Audio track playlist", q, &s.exchange);
    if ((s.error = httpError(r.response))) return s;
    const Playlist p = parsePlaylist(r.response.body);
    if (!p.valid || p.master || r.response.truncated) { s.error = {ErrorCode::UnexpectedShape, "The audio track address did not return a media playlist."}; return s; }
    st.track_list = p;
    return readNewestSegment(run, &st.master, p, r.final_url, "Newest audio track segment (start only)", true);
}

void keepProtection(Stream& st, const SegmentRead& s) {
    st.seen.raw = s.raw;
    st.seen.read = !s.error;
    st.seen.decrypted = s.decrypted;
    st.seen.heard = s.format.codec_certain;
    st.seen.iv_fits = s.iv_fits;
    st.seen.attempted = s.attempted;
    st.seen.key = s.key;
    st.seen.headers_hidden = s.response.headers_hidden;
    if (s.key.state == "browser_blocked") st.seen.by_browser = true;
    if (!s.error) {
        if (s.init_error && !s.format.codec_certain) {
            st.seen.blocked = "The initialization section could not be read. " + s.init_error.message;
            if (s.init_error.code == ErrorCode::BrowserBlocked) st.seen.by_browser = true;
        }
        return;
    }
    st.seen.blocked = "The newest audio segment could not be read, so protection in the data was not checked. " + s.error.message;
    st.seen.by_browser = s.error.code == ErrorCode::BrowserBlocked;
}

const char* const kElsewhere = "The start of the file arrived, not the newest part that the playlist names. Some servers do that, and a web page cannot ask for a part.";

json segmentAudio(Run& run, const Stream& st, const SegmentRead& s, Obstacle why = {}) {
    const std::string type = s.response.header("content-type"), hint = hintText(s.uri);
    if (why.reason.empty() && s.init_error && !s.format.codec_certain) why = unreadable(s.init_error, "The initialization section");
    if (why.reason.empty() && s.elsewhere && !s.key_method.empty() && !s.decrypted) why.note = kElsewhere;
    else if (why.reason.empty() && !s.key_method.empty()) why.note = s.decrypted ? "" : s.attempted ? "The key was read, but it did not make known audio out of the data." : s.key.note;
    return audioJson(run, s.format, {{"codecs", "The master playlist", st.codecs, claimFromCodecs(st.codecs)}, {"segment_type", "The segment's Content-Type", type, claimFromContentType(type)},
                                     {"url", "The segment address", hint, hintFromUrl(s.uri), true}}, s.response, s.key_method, std::move(why), s.decrypted);
}

void inspectSegment(Run& run, Stream& st) {
    if (st.media.segments.empty()) return;
    const SegmentRead main = readNewestSegment(run, &st.master, st.media, st.media_url, "Newest segment (start only)", !st.track);
    if (!st.track) keepProtection(st, main);
    if (st.track) {
        SegmentRead a = readAudioTrack(run, st);
        keepProtection(st, a);
        if (a.error) {
            st.doc["audio"] = segmentAudio(run, st, a, unreadable(a.error, "The sound is in a separate track that"));
            run.warn(st.doc["audio"]["note"]);
        } else {
            a.format.video = main.format.video;
            st.doc["audio"] = segmentAudio(run, st, a);
        }
        st.doc["audio"]["track"] = {{"name", st.track->name}, {"language", st.track->language}, {"url", redact(st.track->uri)}, {"exchange", a.exchange < 0 ? json(nullptr) : json(a.exchange)}, {"error", toJson(a.error)}};
    }
    if (main.error) {
        st.doc["segment"] = {{"error", toJson(main.error)}, {"exchange", main.exchange < 0 ? json(nullptr) : json(main.exchange)}, {"partial_bytes", main.response.interrupted() ? json(main.response.received) : json(nullptr)}};
        if (main.response.interrupted()) {
            st.broken = true;
            run.warn("The newest segment broke off after " + std::to_string(main.response.received) + " bytes. " + main.error.message);
        }
        if (!st.track) st.doc["audio"] = segmentAudio(run, st, main, unreadable(main.error, "The newest segment"));
        return;
    }
    if (!st.track) st.doc["audio"] = segmentAudio(run, st, main);
    if (main.elsewhere) run.warn(kElsewhere);
    const Id3Info id3 = main.elsewhere ? Id3Info{} : parseId3(main.plain.empty() ? main.response.body : main.plain);  // tags of an earlier part are not from the newest segment
    const std::string box = segmentContainer(main.format, id3.present);
    st.doc["segment"] = {{"error", nullptr}, {"exchange", main.exchange}, {"container", box},
        {"id3", {{"present", id3.present}, {"complete", id3.complete}, {"tags", id3.tags}, {"frames", id3.frames}, {"title", id3.title},
                 {"artist", id3.artist}, {"album", id3.album}, {"url_text", redact(id3.url_text)},
                 {"timestamp_90khz", id3.timestamp90k ? json(*id3.timestamp90k) : json(nullptr)}}}};
    Source s = id3Source(id3, main.exchange);
    if (main.elsewhere) s.note = std::string(kElsewhere) + " So its tags were not used.";
    else if (!id3.present && box == "unknown" && main.key_method.rfind("AES-", 0) == 0) s.note = "The segment is encrypted, so tags in it cannot be read.";
    else if (!id3.present && box != "packed audio") s.note = "ID3 inspection covers packed audio segments. This segment is " + box + ".";
    st.sources.insert(st.sources.begin(), std::move(s));
}

HttpRequest streamRequest(const std::string& url, bool audio = false) {
    HttpRequest q;
    q.url = url;
    q.headers = {{"Accept", "*/*"}, {"Icy-MetaData", "1"}};
    q.enough = [audio](const HttpResponse& r) {
        const std::string ct = lower(r.header("content-type"));
        const bool list = r.body.rfind("#EXT", 0) == 0 || lower(r.body.substr(0, 16)).find("[playlist]") != std::string::npos ||
                          ct.find("mpegurl") != std::string::npos || ct.find("scpls") != std::string::npos || r.body.substr(0, 1024).find("<MPD") != std::string::npos;
        if (list) return false;
        const long long mi = std::strtoll(r.header("icy-metaint").c_str(), nullptr, 10);
        if (mi <= 0 || mi > 262144) return r.body.size() >= 16384;
        if (r.body.size() >= 1024 * 1024) return true;
        if (audio && r.body.size() < 16384) return false;
        const IcyInfo i = parseIcy(r.body, static_cast<size_t>(mi));
        return !i.stream_title.empty() || i.blocks >= 3;
    };
    return q;
}

// Keeps what an interrupted first answer shows. The stream stays failed: a part is evidence, not a result.
void keepPart(Run& run, Stream& st, const HttpResponse& r, const std::string& url) {
    const Playlist p = parsePlaylist(r.partial);
    const long long every = std::strtoll(r.header("icy-metaint").c_str(), nullptr, 10);
    const AudioFormat f = p.valid ? AudioFormat{} : detectAudio(withoutIcy(r.partial, every > 0 && every <= 262144 ? static_cast<size_t>(every) : 0));
    const std::string like = p.valid ? "playlist" : !f.other.empty() ? f.other : f.codec_certain ? "audio" : "unknown";
    st.doc["partial"] = {{"bytes", r.received}, {"looks_like", like}, {"segments", p.valid && !p.master ? json(p.segment_total) : json(nullptr)}};
    if (!run.opt.inspect_audio) return;
    const std::string type = r.header("content-type"), hint = hintText(url);
    if (p.valid) st.doc["audio"] = segmentAudio(run, st, {}, {"interrupted", "The playlist broke off after " + std::to_string(r.received) + " bytes, so no segment was read and the audio format was not checked."});
    else st.doc["audio"] = audioJson(run, f.codec_certain ? f : AudioFormat{}, {{"content_type", "The server's Content-Type", type, claimFromContentType(type)}, {"url", "The address", hint, hintFromUrl(url), true}}, r, "");
}

Stream openStream(Run& run, const std::string& url, int depth = 0) {
    Stream st;
    int x = -1;
    const FetchResult r = run.get(depth == 0 ? "Stream address" : depth == 1 ? "Playlist entry" : "Nested entry", streamRequest(url, run.opt.inspect_audio), &x);
    st.doc = {{"url", redact(url)}, {"final_url", redact(r.final_url)}, {"exchange", x}, {"kind", "unknown"},
              {"content_type", r.response.header("content-type")}, {"redirects", hopsJson(r.hops)}, {"audio", nullptr}};
    // Without data there is no verdict. The section says so where a reader could take silence for a pass.
    const auto notRead = [&](const Obstacle& why) { if (run.opt.inspect_audio) st.doc["audio"] = segmentAudio(run, st, {}, why); };
    if ((st.error = httpError(r.response))) {
        if (st.error.code == ErrorCode::BrowserBlocked) notRead(unreadable(st.error, "The stream"));
        if (r.response.interrupted() && r.response.status < 400) keepPart(run, st, r.response, url);
        st.seen.blocked = "The stream could not be read, so its protection is not known. " + st.error.message;
        st.seen.by_browser = st.error.code == ErrorCode::BrowserBlocked;
        return st;
    }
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
            st.master = p;
            st.doc["master"] = playlistJson(p, purl);
            Url base, u;
            if (p.variants.empty()) { st.error = {ErrorCode::UnexpectedShape, "The master playlist lists no variants."}; return st; }
            if (Error e = parseUrl(purl, base)) { st.error = e; return st; }
            if (Error e = resolveUrl(base, p.variants[0].uri, u)) { st.error = {ErrorCode::BadRedirect, "The variant address is not usable. " + e.message}; return st; }
            HttpRequest q;
            q.url = u.str();
            q.headers = {{"Accept", "*/*"}};
            st.codecs = p.variants[0].codecs;
            st.master_url = purl;
            if (const AudioTrack* t = audioTrackFor(p, p.variants[0])) st.track = *t;
            const FetchResult v = run.get("Media playlist", q, &px);
            if ((st.error = httpError(v.response))) {
                notRead(unreadable(st.error, "The media playlist"));
                st.seen.blocked = "The media playlist could not be read, so protection was not checked. " + st.error.message;
                st.seen.by_browser = st.error.code == ErrorCode::BrowserBlocked;
                return st;
            }
            p = parsePlaylist(v.response.body);
            purl = v.final_url;
            for (const auto& w : p.warnings) run.warn("Media playlist: " + w);
            if (!p.valid || p.master) { st.error = {ErrorCode::UnexpectedShape, "The variant address did not return a media playlist."}; return st; }
        }
        st.media = p;
        st.media_url = purl;
        st.media_exchange = px;
        st.doc["media"] = playlistJson(p, purl);
        if (p.segments.empty()) { st.error = {ErrorCode::UnexpectedShape, "The media playlist has no usable segments."}; return st; }
        st.sources.push_back(manifestSource(p, px));
        if (run.opt.inspect_id3 && !run.cancelled()) inspectSegment(run, st);
        else {
            notRead({"not_inspected", "The newest segment was not read, so the audio format was not checked."});
            st.seen.blocked = "The newest segment was not read, so protection in the data was not checked.";
            st.seen.key.state = "not_checked";
        }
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
        st = openStream(run, u.str(), depth + 1);
        st.doc["playlist_url"] = outer;
        return st;
    }
    st.seen.manifest = readManifest(body);
    if (st.seen.manifest.dash) { st.error = {ErrorCode::Unsupported, "This is a DASH manifest. Only its protection entries were read; this program does not follow DASH streams."}; return st; }
    const auto& h = r.response;
    const bool icy = !h.header("icy-name").empty() || !h.header("icy-metaint").empty() || !h.header("icy-br").empty();
    const long long every = std::strtoll(h.header("icy-metaint").c_str(), nullptr, 10);
    const AudioFormat f = detectAudio(withoutIcy(body, every > 0 && every <= 262144 ? static_cast<size_t>(every) : 0));
    st.seen.raw = f;
    st.seen.read = true;
    st.seen.headers_hidden = h.headers_hidden;
    const auto addAudio = [&] {
        const std::string type = h.header("content-type"), hint = hintText(url);
        st.doc["audio"] = audioJson(run, f, {{"content_type", "The server's Content-Type", type, claimFromContentType(type)}, {"url", "The address", hint, hintFromUrl(url), true}}, h, "");
    };
    const bool declared = icy || ct.rfind("audio/", 0) == 0 || ct == "application/ogg";
    if (declared && f.other == "web page") {
        addAudio();
        st.error = {ErrorCode::UnexpectedShape, "The server announces audio" + (ct.empty() ? std::string() : " (" + ct + ")") + ", but it sent a web page."};
        return st;
    }
    if (declared || f.certain) {
        st.kind = icy ? "icy" : "audio";
        const long long mi = std::strtoll(h.header("icy-metaint").c_str(), nullptr, 10);
        const IcyInfo i = parseIcy(body, mi > 0 && mi <= 262144 ? static_cast<size_t>(mi) : 0);
        st.doc["kind"] = st.kind;
        st.doc["icy"] = {{"name", h.header("icy-name")}, {"genre", h.header("icy-genre")}, {"bitrate", h.header("icy-br")},
                         {"url", h.header("icy-url")}, {"metaint", mi}, {"blocks", i.blocks}, {"empty_blocks", i.empty_blocks},
                         {"stream_title", i.stream_title}, {"stream_url", i.stream_url}, {"raw", redact(clip(i.raw, 4080))}};
        st.doc["icy"]["encoding"] = i.encoding;
        if (std::string_view(i.encoding) == "not utf-8") run.warn("The station sends titles that are not UTF-8. They were read as Windows-1252. Programs that expect UTF-8 can show them wrong or fail.");
        if (std::string_view(i.encoding) == "damaged utf-8") run.warn("A title contained damaged UTF-8.");
        st.doc["bytes_read"] = body.size();
        if (run.opt.inspect_audio) addAudio();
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
            if (takeTagged(readTaggedIcy(i.stream_title), s) && s.note.empty()) s.note = "Read from the iHeart fields in the title.";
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

double meanDuration(const Playlist& p) {
    double sum = 0;
    int n = 0;
    for (const auto& s : p.segments) if (s.duration > 0) { sum += s.duration; ++n; }
    return n ? sum / n : p.target_duration > 0 ? static_cast<double>(p.target_duration) : 0;
}

// A playlist with an end tag is read a second time, because the tag alone does not show that nothing follows.
void watchPlaylist(Run& run, Stream& st, bool again) {
    if (st.media.segments.empty()) return;
    const Playlist& p = st.media;
    const auto t0 = Steady::now();
    st.watch.add(p, 0);
    Playlist latest = p;
    if (again && p.ended && !run.cancelled()) {
        const double wait = std::clamp(std::max(meanDuration(p), static_cast<double>(p.target_duration)), 1.0, 12.0);
        run.step("Checking whether the playlist still changes", 0, 1);
        run.env.sleep(static_cast<int>(wait * 1000) + 100);
        if (!run.cancelled()) {
            HttpRequest q;
            q.url = st.media_url;
            q.headers = {{"Accept", "*/*"}};
            const HttpResponse r = run.get("Media playlist, second read", q).response;
            Playlist next = parsePlaylist(r.body);
            // Replay does not really wait, so the requested time counts.
            if (!httpError(r) && !next.segments.empty()) { st.watch.add(next, std::max(wait, std::chrono::duration<double>(Steady::now() - t0).count())); latest = std::move(next); }
        }
    }
    const Lifecycle l = lifecycleOf(latest, st.watch);
    if (st.watch.changed()) st.doc["media"] = playlistJson(latest, st.media_url);
    addLifecycle(st.doc["media"], latest, st.watch, l);
    for (const auto& c : l.contradictions) run.warn(c);
    // Titles of a list that moved on come from its newest state.
    if (st.watch.changed()) for (auto& s : st.sources) if (s.id == "manifest") s = manifestSource(latest, st.media_exchange);
    applyLifecycle(st.sources, l);
}

Stream inspectStream(Run& run, const std::string& url, bool again = true) {
    run.access.clear();
    run.tokens.clear();
    Stream st = openStream(run, url);
    watchPlaylist(run, st, again);
    ProtectionInput in = std::move(st.seen);
    in.master = st.master.valid ? &st.master : nullptr;
    in.media = st.track_list.valid ? &st.track_list : st.media.valid ? &st.media : nullptr;
    in.access = run.access;
    in.tokens = run.tokens;
    st.doc["protection"] = protectionJson(in);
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
    checkId3Age(run, sources);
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
    return run.finish({{"stream", st.doc}, {"sources", src}, {"now_playing", decide(st.sources)}}, st.error ? "failed" : st.broken ? "partial" : "ok", st.error);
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
    struct Edge { Error error; long long number = -1, sequence = -1; double seconds = 0; Timings timings; bool hls = false; Playlist list; };
    PlaylistWatch watch;
    Playlist latest;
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
            e.list = std::move(p);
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
            if (a.hls) { watch.add(a.list, std::max(at, i * run.opt.interval_ms / 1000.0)); latest = a.list; }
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
    const Lifecycle life = lifecycleOf(latest, watch);
    json edge = nullptr, playlist = nullptr;
    if (watch.reads) {
        playlist = json::object();
        addLifecycle(playlist, latest, watch, life);
        for (const auto& c : life.contradictions)
            if (std::find(run.warnings.begin(), run.warnings.end(), json(c)) == run.warnings.end()) run.warn(c);
    }
    if (hls && edge0 >= 0)
        edge = {{"seconds_per_segment", secs}, {"first_sequence", edge0}, {"last_sequence", edge1},
                {"advanced_s", static_cast<double>(edge1 - edge0) * secs}, {"observed_s", num(e1 - e0)},
                {"complete", life.over}, {"stalled", !latest.ended && secs > 0 && edge1 == edge0 && e1 - e0 > 3 * secs}};  // a complete list has nothing left to move
    double mean = 0;
    for (double o : offsets) mean += o;
    return {{"samples", samples}, {"failures", failures}, {"first_byte", statsJson(drop(first))}, {"total", statsJson(drop(total))},
            {"live_edge", edge}, {"playlist", playlist}, {"compare_url", run.opt.compare_url.empty() ? json(nullptr) : json(redact(run.opt.compare_url))},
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
    PlaylistWatch watch;
    const auto clock = [&] { return std::max(std::chrono::duration<double>(Steady::now() - t0).count(), static_cast<double>(waited) / 1000); };
    int ticks = 0, failures = 0;
    bool any = false;
    Error error;
    const char* stopped = "limit";
    Options quiet = opt;
    quiet.bodies = false;
    quiet.inspect_id3 = false;
    quiet.inspect_audio = false;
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
            else {
                watch.add(p, clock());
                src.push_back(manifestSource(p, -1));
                applyLifecycle(src, lifecycleOf(p, watch));
            }
        }
        if (src.empty() && !run.cancelled()) {
            Stream st = inspectStream(tick, t.url, false);  // the next checks are the second read
            watch = {};
            if (!st.media.segments.empty()) watch.add(st.media, clock());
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
    // The samples watched the playlist for longer than the first look did.
    if (lat.is_object() && lat["playlist"].is_object() && stream["media"].is_object() && lat["playlist"]["observed"]["reads"] > 1)
        for (const char* k : {"declared", "observed", "lifecycle"}) stream["media"][k] = lat["playlist"][k];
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
