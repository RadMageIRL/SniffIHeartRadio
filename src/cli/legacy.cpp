// The original sniff (-S), module test (-M) and playlist dump (-P) modes. Output
// follows the original line for line. README.md lists the corrected behavior.
#include <algorithm>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <ctime>
#include <filesystem>

#include "cli.h"

namespace sniff {
namespace {

constexpr size_t kLogLimit = 8u * 1024 * 1024;
const char* const kLine = "==================================================================";
const char* const kRule = "------------------------------------------------------------------";

struct Session {
    std::unique_ptr<Transport> http;
    Clock now;
    std::string log_path;
    FILE* log_file = nullptr;
    Options opt;
    Session() = default;
    Session(const Session&) = delete;
    ~Session() { if (log_file) std::fclose(log_file); }

    void log(const std::string& s) const {
        // Session tokens are hidden, and control characters cannot reach the terminal.
        std::string out;
        const std::string r = redact(toUtf8(s));
        for (size_t i = 0; i <= r.size();) {
            const size_t e = std::min(r.find('\n', i), r.size());
            out += printable(std::string_view(r).substr(i, e - i)) + "\n";
            i = e + 1;
        }
        std::fputs(out.c_str(), stdout);
        std::fflush(stdout);
        if (log_file) {
            std::fputs(out.c_str(), log_file);
            std::fflush(log_file);
        }
    }
    void logf(const char* fmt, ...) const {
        char b[8192];
        va_list ap;
        va_start(ap, fmt);
        std::vsnprintf(b, sizeof b, fmt, ap);
        va_end(ap);
        log(b);
    }
    FetchResult get(const std::string& url, int timeout, const char* accept = "application/json") const {
        HttpRequest q;
        q.url = url;
        q.headers = {{"Accept", accept}, {"Pragma", "no-cache"}};
        q.user_agent = defaultUserAgent();
        q.timeout_ms = q.connect_timeout_ms = timeout;
        return fetch(*http, q, opt.policy, g_interrupt);
    }
};

// The log starts fresh on a new day, and also when it passes the size limit.
FILE* startLog(const std::string& path) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::exists(path, ec)) return openLog(path, true);
    const auto size = fs::file_size(path, ec);
    const auto age = fs::file_time_type::clock::now() - fs::last_write_time(path, ec);
    const long long wrote = systemNow() - std::chrono::duration_cast<std::chrono::seconds>(age).count();
    return openLog(path, size > kLogLimit || isoLocal(wrote).substr(0, 10) != isoLocal(systemNow()).substr(0, 10));
}

int sniffMode(const Session& s, const std::string& url) {
    s.log(kLine);
    s.log("SniffIHeartRadio  run=" + isoLocal(s.now()));
    s.log("input url: " + url);
    const auto ref = stationFromUrl(url);
    if (!ref) { s.log("ERROR: could not extract a zc#### token from the URL."); return kNoData; }
    s.logf("extracted token: %s   candidate station_id (numeric part): %lld", ref->token().c_str(), ref->id);
    s.log("NOTE: whether the zc number equals iHeart's station id is exactly what");
    s.log("      this probe is here to confirm -- watch the [1] liveStations result.");

    std::string station, working;
    std::optional<Track> playing;
    bool confirmed = false, history_ok = false;
    for (const auto& ep : legacyEndpoints(ref->id)) {
        const bool track = ep.kind != Endpoint::Kind::Station;
        s.log(kRule);
        s.log(ep.label);
        s.log("    GET " + ep.url);
        const FetchResult r = s.get(ep.url, 8000);
        const auto& res = r.response;
        if (res.error) {
            if (res.error.code == ErrorCode::Cancelled) { s.log("cancelled"); return kInterrupted; }
            s.log("    (request failed: " + res.error.message + ")");
            continue;
        }
        s.logf("    HTTP %ld   final_url=%s", res.status, r.final_url.c_str());
        s.logf("    body bytes: %zu", res.body.size());
        s.log("    raw: " + clip(toUtf8(res.body), 1200) + (res.body.size() > 1200 ? " ...[truncated]" : ""));
        json j;
        std::string why;
        if (!parseJson(res.body, j, why)) { s.log("    (body is not valid JSON)"); continue; }
        const std::string pretty = dumpJson(j, 2);
        s.log("    pretty:\n" + clip(pretty, 3000) + (pretty.size() > 3000 ? "\n    ...[pretty truncated]" : ""));
        const std::string name = findString(j, {"name", "stationname", "description", "callletters", "calllettersleft"});
        if (!name.empty()) s.log("    >> spotted station name-ish: \"" + name + "\"");
        const auto t = findTrack(j);
        if (track) {
            if (t) s.log("    >> spotted now-playing: artist=\"" + t->artist + "\" title=\"" + t->title + "\"");
            else s.log("    >> no artist/title fields spotted");
        }
        if (res.status != 200) continue;
        if (!track) {
            const auto info = parseStation(j);
            confirmed = info && info->id == ref->id;
            station = confirmed && !info->name.empty() ? info->name : findString(j, {"name", "description"});
        } else if (t) {
            if (ep.url == historyUrl(ref->id) && parseHistory(j).shape_ok) history_ok = true;
            if (working.empty()) { working = ep.url; playing = t; }
        }
    }
    s.log(kLine);
    s.log("RESULT SUMMARY");
    s.logf("  token: %s   numeric id tried: %lld", ref->token().c_str(), ref->id);
    s.logf("  station id confirmed via liveStations: %s", confirmed ? "YES" : "no");
    if (!station.empty()) s.log("  station name: " + station);
    if (!working.empty()) {
        s.log("  WORKING now-playing endpoint: " + working);
        s.log("  current now-playing: artist=\"" + playing->artist + "\" title=\"" + playing->title + "\"");
        if (history_ok) {
            // The cache always names trackHistory, the only endpoint RE-MOCT can read.
            StationCache cache(StationCache::defaultPath());
            const Error e = cache.put(ref->id, station, isoLocal(s.now()));
            if (!cache.preserved().empty()) s.log("damaged sidecar kept as: " + cache.preserved());
            s.log(e ? "sidecar WRITE FAILED: " + e.message : "sidecar written: " + cache.path());
        } else {
            s.log("sidecar not written: trackHistory did not work, and RE-MOCT cannot read the other endpoints.");
        }
    } else {
        s.log("  no now-playing endpoint produced artist/title.");
        s.log("  -> none of the guessed endpoints worked as-is. The dumps above");
        s.log("     show what each returned; we adjust the candidate list from those.");
    }
    s.log("log file: " + s.log_path);
    s.log(kLine);
    return working.empty() ? kNoData : kOk;
}

int moduleMode(const Session& s, const std::string& url) {
    s.log(kLine);
    s.log("SniffIHeartRadio MODULE TEST (-M)  run=" + isoLocal(s.now()));
    s.log("input url: " + url);
    s.logf("isIHeartUrl: %s", isIHeartStreamUrl(url) ? "yes" : "no");
    s.log("--- resolve() ---");
    const auto ref = stationFromUrl(url);
    if (!ref) {
        s.log("    iheart: resolve - not an iHeart url");
        s.log("resolved=false station_id=0 name=\"\"");
        s.log("resolve failed; nothing to poll.");
        return kNoData;
    }
    const std::string token = ref->token(), id = std::to_string(ref->id);
    StationCache cache(StationCache::defaultPath());
    std::string name;
    bool hit = false;
    cache.load();
    for (const auto& e : cache.entries())
        if (e.token == token && e.id > 0 && !e.meta_url.empty()) { hit = true; name = e.name; }
    if (hit) {
        s.log("    iheart: sidecar hit " + token + " id=" + id + " name=\"" + name + "\"");
    } else {
        const FetchResult r = s.get(stationEndpoints(ref->id, false)[0].url, 5000);
        json j;
        std::string why;
        std::optional<StationInfo> info;
        if (r.response.ok() && parseJson(r.response.body, j, why)) info = parseStation(j);
        if (!r.response.ok()) s.log("    iheart: liveStations HTTP " + std::to_string(r.response.status) + " (continuing; id from zc)");
        if (info && info->id != ref->id) info.reset();
        if (info) name = info->name;
        s.log("    iheart: self-resolved " + token + " id=" + id + " name=\"" + name + "\"");
        if (info) {
            const Error e = cache.put(ref->id, name, isoLocal(s.now()));
            if (!cache.preserved().empty()) s.log("    iheart: damaged sidecar kept as " + cache.preserved());
            s.log(e ? "    iheart: sidecar WRITE FAILED " + e.message : "    iheart: sidecar written " + token);
        } else {
            s.log("    iheart: sidecar not written, the station was not confirmed");
        }
    }
    s.log("resolved=true station_id=" + id + " name=\"" + name + "\"");
    s.log("--- pollNowPlaying() ---");
    const FetchResult r = s.get(historyUrl(ref->id), 5000);
    std::string playing;
    json j;
    std::string why;
    if (!r.response.ok()) {
        s.log("    iheart: trackHistory HTTP " + std::to_string(r.response.status));
    } else if (parseJson(r.response.body, j, why)) {
        const History h = parseHistory(j);
        const long long now = s.now();
        if (const Track* t = newestAired(h.tracks, now)) {
            if (t->end > 0 && now > t->end + kHistoryGrace)
                s.log("    iheart: data[" + std::to_string(t - h.tracks.data()) + "] stale (ended " + std::to_string(now - t->end) + "s ago) -> live stream");
            else playing = t->display();
        }
    }
    if (playing.empty()) s.log("now-playing: (empty - ad/talk break, or error; caller shows live stream)");
    else s.log("now-playing: " + playing);
    s.log("sidecar: " + cache.path());
    s.log(kLine);
    return playing.empty() ? kNoData : kOk;
}

int playlistMode(const Session& s, const std::string& url) {
    s.log(kLine);
    s.log("SniffIHeartRadio PLAYLIST DUMP (-P)  run=" + isoLocal(s.now()));
    s.log("input url: " + url);
    s.log("--- master playlist ---");
    FetchResult m = s.get(url, 8000);
    const auto failed = [&](const char* what, const HttpResponse& r) {
        s.logf("%s GET failed status=%ld%s", what, r.status, r.error ? (" " + r.error.message).c_str() : "");
        if (r.interrupted()) s.logf("%s broke off after %zu bytes. An incomplete playlist is not used.", what, r.received);
        return r.error.code == ErrorCode::Cancelled ? static_cast<int>(kInterrupted) : static_cast<int>(kNoData);
    };
    if (m.response.error || m.response.status != 200) return failed("master", m.response);
    s.log("master final_url: " + m.final_url);
    std::string body = m.response.body;
    if (body.find("#EXT-X-STREAM-INF") != std::string::npos) {
        const Playlist p = parsePlaylist(body);
        if (p.variants.empty()) { s.log("no variant URI found in master"); return kNoData; }
        Url base, u;
        if (parseUrl(m.final_url, base) || resolveUrl(base, p.variants[0].uri, u)) { s.log("variant URI is not usable"); return kNoData; }
        s.log("variant uri: " + p.variants[0].uri);
        s.log("--- media playlist ---");
        s.log("media url: " + u.str());
        const FetchResult v = s.get(u.str(), 8000);
        if (v.response.error || v.response.status != 200) return failed("variant", v.response);
        body = v.response.body;
    } else if (body.find("#EXTINF") != std::string::npos) {
        s.log("(master is already a media playlist)");
    } else {
        s.log("unrecognized playlist (no STREAM-INF, no EXTINF):");
        s.log(clip(toUtf8(body), 1200));
        return kNoData;
    }
    s.log("--- EXTINF lines ---");
    int extinf = 0, title = 0, artist = 0, spot_t = 0, spot_f = 0, ad = 0, songs = 0;
    for (size_t i = 0; i < body.size();) {
        const size_t e = std::min(body.find('\n', i), body.size());
        const std::string line = trim(std::string_view(body).substr(i, e - i));
        i = e + 1;
        if (g_interrupt.cancelled()) return kInterrupted;
        if (line.rfind("#EXTINF", 0) != 0) continue;
        ++extinf;
        s.log("  " + line);
        const auto has = [&](const char* t) { return line.find(t) != std::string::npos; };
        title += has("title=");
        artist += has("artist=");
        spot_t += has("song_spot=\\\"T") || has("song_spot=\"T");
        spot_f += has("song_spot=\\\"F") || has("song_spot=\"F");
        ad += has("adContext");
        const Playlist one = parsePlaylist("#EXTM3U\n" + line + "\nx\n");
        songs += !one.segments.empty() && one.segments[0].cls == SegmentClass::Song && !one.segments[0].artist.empty() &&
                 one.segments[0].attr("length") != "00:00:00";
    }
    s.log(kRule);
    s.log("VERDICT");
    s.logf("  EXTINF segments: %d   with title=: %d   with artist=: %d", extinf, title, artist);
    s.logf("  real song lines: %d   song_spot=T (ads): %d   song_spot=F (songs): %d   adContext: %d", songs, spot_t, spot_f, ad);
    if (songs > 0)
        s.log("  => RICH: this station embeds REAL song metadata IN THE MANIFEST. Inline now-playing is viable.");
    else if (title > 0 && artist > 0)
        s.log("  => MARKERS-ONLY (this capture): manifest carries title=/artist= but only ad/boundary "
              "markers -- song_spot=\"T\" spots, Spot Block End, blank artist, or zero length. NO song data "
              "right now; trackHistory is the source. (Re-run during music: a rich station will show song lines.)");
    else if (ad > 0)
        s.log("  => BARE+adContext: ads flagged via adContext but NO inline title/artist. Manifest can't supply song names.");
    else
        s.log("  => BARE: no inline song metadata. trackHistory JSON is the only now-playing source.");
    if (parsePlaylist(body).ended)
        s.log("  NOTE: this playlist is marked as complete (EXT-X-ENDLIST). Its titles are history, not what is playing now.");
    s.log(kLine);
    return songs > 0 ? kOk : kNoData;
}

}  // namespace

int runLegacy(const std::string& mode, const std::string& url, const Transports& transports) {
    Session s;
    Error e;
    s.http = transports.open(s.now, e);
    if (!s.http) { std::fprintf(stderr, "%s\n", e.message.c_str()); return kUsage; }
    s.log_path = tempDir() + "re-moct-iheartbeat.log";
    s.log_file = startLog(s.log_path);
    return mode == "-M" ? moduleMode(s, url) : mode == "-P" ? playlistMode(s, url) : sniffMode(s, url);
}

}  // namespace sniff
