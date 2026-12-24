#include "sniff/parse.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>

#include "sniff/net.h"

namespace sniff {

// Limits on text from upstream. Real titles are far shorter.
static constexpr size_t kText = 512, kUri = 4096, kKeyUri = 64 * 1024, kListLimit = 5000;  // a key can be embedded in its address

static bool digits(std::string_view s) {
    return !s.empty() && s.size() <= 9 &&
           std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isdigit(c) != 0; });
}

// ---- Station references ----------------------------------------------------

std::optional<StationRef> stationFromUrl(const std::string& url) {
    Url u;
    if (parseUrl(url, u)) return std::nullopt;
    for (size_t i = 0; i < u.path.size();) {
        size_t e = u.path.find('/', i + 1);
        if (e == std::string::npos) e = u.path.size();
        const std::string seg = u.path.substr(i + 1, e - i - 1);
        if (seg.rfind("zc", 0) == 0 && digits(std::string_view(seg).substr(2))) {
            const long long id = std::stoll(seg.substr(2));
            if (id > 0) return StationRef{id};
        }
        i = e;
    }
    return std::nullopt;
}

std::optional<StationRef> stationFromInput(const std::string& text) {
    std::string t = trim(text);
    if (t.find("://") != std::string::npos) {
        if (auto s = stationFromUrl(t)) return s;
        Url u;
        if (parseUrl(t, u) || (u.host != "www.iheart.com" && u.host != "iheart.com")) return std::nullopt;
        if (u.path.rfind("/live/", 0) != 0) return std::nullopt;
        std::string slug = u.path.substr(6);
        slug = slug.substr(0, slug.find('/'));
        slug = slug.substr(slug.rfind('-') == std::string::npos ? 0 : slug.rfind('-') + 1);
        t = slug;
    }
    if (lower(t).rfind("zc", 0) == 0) t = t.substr(2);
    if (!digits(t) || std::stoll(t) <= 0) return std::nullopt;
    return StationRef{std::stoll(t)};
}

bool isIHeartStreamUrl(const std::string& url) {
    Url u;
    if (parseUrl(url, u)) return false;
    static const std::string d = ".revma.ihrhls.com";
    const bool host = u.host == d.substr(1) ||
        (u.host.size() > d.size() && u.host.compare(u.host.size() - d.size(), d.size(), d) == 0);
    return host && stationFromUrl(url).has_value();
}

std::string stationStreamUrl(long long id) {
    return "https://stream.revma.ihrhls.com/zc" + std::to_string(id) + "/hls.m3u8";
}

static std::string metaBase(long long id, const char* host) {
    return std::string("https://") + host + "/api/v3/live-meta/stream/" + std::to_string(id);
}
std::string historyUrl(long long id) { return metaBase(id, "api.iheart.com") + "/trackHistory"; }

std::vector<Endpoint> stationEndpoints(long long id, bool all) {
    using K = Endpoint::Kind;
    std::vector<Endpoint> v = {
        {"station", "Station details", "https://api.iheart.com/api/v2/content/liveStations/" + std::to_string(id), K::Station},
        {"current_track", "Current track", metaBase(id, "us.api.iheart.com") + "/currentTrackMeta?defaultMetadata=true", K::CurrentTrack},
        {"track_history", "Track history", historyUrl(id), K::History},
    };
    if (all) {
        v.push_back({"current_track_plain", "Current track, no parameters", metaBase(id, "api.iheart.com") + "/currentTrackMeta", K::CurrentTrack});
        v.push_back({"current_track_us", "Current track, us.api host", metaBase(id, "us.api.iheart.com") + "/currentTrackMeta", K::CurrentTrack});
        v.push_back({"track_history_alt", "Track history, alternate spelling", metaBase(id, "api.iheart.com") + "/track-history", K::History});
    }
    return v;
}

std::vector<Endpoint> legacyEndpoints(long long id) {
    using K = Endpoint::Kind;
    return {
        {"1", "[1] liveStations (validates id + station name)", "https://api.iheart.com/api/v2/content/liveStations/" + std::to_string(id), K::Station},
        {"2", "[2] currentTrackMeta (the now-playing)", metaBase(id, "api.iheart.com") + "/currentTrackMeta", K::CurrentTrack},
        {"3", "[3] trackHistory (recent songs)", historyUrl(id), K::History},
        {"4", "[4] currentTrackMeta on us.api host", metaBase(id, "us.api.iheart.com") + "/currentTrackMeta", K::CurrentTrack},
        {"5", "[5] track-history (alt path spelling)", metaBase(id, "api.iheart.com") + "/track-history", K::History},
    };
}

// ---- iHeart API payloads ---------------------------------------------------

std::optional<StationInfo> parseStation(const json& j) {
    if (!j.is_object() || !j.contains("hits") || !j["hits"].is_array() || j["hits"].empty()) return std::nullopt;
    const json& h = j["hits"][0];
    if (!h.is_object()) return std::nullopt;
    StationInfo s;
    const auto field = [](const json& o, const char* k) { return clip(trim(getString(o, k)), kText); };
    getInt(h, "id", s.id);
    s.name = field(h, "name");
    s.description = field(h, "description");
    s.call_letters = field(h, "callLetters");
    s.frequency = field(h, "freq");
    s.band = field(h, "band");
    s.format = field(h, "format");
    s.website = field(h, "website");
    s.logo = field(h, "logo");
    const auto primary = [&](const char* list) -> const json* {
        if (!h.contains(list) || !h[list].is_array()) return nullptr;
        const json* first = nullptr;
        for (const auto& e : h[list]) {
            if (!e.is_object()) continue;
            if (!first) first = &e;
            if (e.contains("primary") && e["primary"] == true) return &e;
        }
        return first;
    };
    if (const json* m = primary("markets")) { s.city = field(*m, "city"); s.state = field(*m, "stateAbbreviation"); }
    if (const json* g = primary("genres")) s.genre = field(*g, "name");
    if (h.contains("streams")) {
        s.hls_url = field(h["streams"], "secure_hls_stream");
        s.shoutcast_url = field(h["streams"], "secure_shoutcast_stream");
    }
    if (s.id == 0 && s.name.empty()) return std::nullopt;
    return s;
}

std::string Track::display() const {
    return artist.empty() ? title : title.empty() ? artist : artist + " - " + title;
}

std::optional<Track> parseTrack(const json& o) {
    if (!o.is_object()) return std::nullopt;
    Track t;
    t.title = clip(trim(getString(o, "title")), kText);
    t.artist = clip(trim(getString(o, "artist")), kText);
    if (t.title.empty() && t.artist.empty()) return std::nullopt;
    for (const char* k : {"title", "artist"}) t.odd = t.odd || (o.contains(k) && !o[k].is_string());
    t.album = clip(getString(o, "album"), kText);
    t.art_url = clip(getString(o, "imagePath"), kText);
    t.data_source = clip(getString(o, "dataSource"), kText);
    // currentTrackMeta reports milliseconds, trackHistory reports seconds.
    const auto sec = [](long long v) { return v > 100000000000LL ? v / 1000 : v; };
    long long dur = 0;
    getInt(o, "startTime", t.start);
    getInt(o, "endTime", t.end);
    getInt(o, "trackDuration", dur);
    t.start = std::max(0LL, sec(t.start));
    t.end = std::max(0LL, sec(t.end));
    if (t.end == 0 && t.start > 0 && dur > 0 && dur < 86400) t.end = t.start + dur;
    return t;
}

History parseHistory(const json& j) {
    History h;
    if (!j.is_object() || !j.contains("data") || !j["data"].is_array()) return h;
    h.shape_ok = true;
    for (const auto& e : j["data"]) {
        ++h.entries;
        if (auto t = parseTrack(e)) { h.odd += t->odd ? 1 : 0; h.tracks.push_back(std::move(*t)); }
        else ++h.unusable;
    }
    return h;
}

const Track* newestAired(const std::vector<Track>& v, long long now) {
    const Track* best = nullptr;
    for (const auto& t : v)
        if (t.start > 0 && t.start <= now + 60 && (!best || t.start > best->start)) best = &t;
    return best;
}

Confidence freshness(const Track& t, long long now, std::string& note) {
    if (t.end == 0) { note = "No end time was reported."; return Confidence::Heuristic; }
    if (now <= t.end) { note.clear(); return Confidence::Confirmed; }
    const long long ago = now - t.end;
    note = "Ended " + std::to_string(ago) + " s ago.";
    if (ago > kHistoryGrace) return Confidence::Stale;
    note += " Within the lag this feed normally shows.";
    return Confidence::Heuristic;
}

static const json* child(const json& o, const std::string& key) {
    for (auto it = o.begin(); it != o.end(); ++it)
        if (lower(it.key()) == key) return &it.value();
    return nullptr;
}

std::string findString(const json& j, const std::vector<std::string>& keys) {
    if (j.is_object())
        for (const auto& k : keys)
            if (const json* v = child(j, k); v && v->is_string() && !v->get_ref<const std::string&>().empty())
                return clip(v->get<std::string>(), kText);
    if (j.is_object() || j.is_array())
        for (const auto& e : j)
            if (std::string s = findString(e, keys); !s.empty()) return s;
    return {};
}

std::optional<Track> findTrack(const json& j) {
    if (j.is_object()) {
        const auto pick = [&](std::initializer_list<const char*> keys) -> std::string {
            for (const char* k : keys)
                if (const json* v = child(j, k); v && v->is_string())
                    if (std::string s = clip(trim(v->get<std::string>()), kText); !s.empty()) return s;
            return {};
        };
        Track t;
        t.artist = pick({"artist", "artistname", "artist_name"});
        t.title = pick({"title", "tracktitle", "songtitle", "track_title", "song"});
        if (!t.artist.empty() || !t.title.empty()) return t;
    }
    if (j.is_object() || j.is_array())
        for (const auto& e : j)
            if (auto t = findTrack(e)) return t;
    return std::nullopt;
}

// ---- HLS -------------------------------------------------------------------

const char* segmentClassName(SegmentClass c) {
    switch (c) {
        case SegmentClass::Song: return "song";
        case SegmentClass::Ad: return "ad";
        case SegmentClass::Promo: return "promo";
        case SegmentClass::Boundary: return "boundary";
        case SegmentClass::Unknown: break;
    }
    return "unknown";
}

std::string Segment::attr(const std::string& key) const {
    for (const auto& [k, v] : attrs)
        if (k == key) return v;
    return {};
}

// Reads key="value" pairs. A backslash escapes the next character, which is how
// iHeart nests a second attribute list inside the first.
static std::vector<std::pair<std::string, std::string>> readAttrs(std::string_view s) {
    std::vector<std::pair<std::string, std::string>> out;
    size_t i = 0;
    while (i < s.size() && out.size() < 32) {
        const size_t eq = s.find('=', i);
        if (eq == std::string_view::npos) break;
        size_t k = eq;
        while (k > i && (std::isalnum(static_cast<unsigned char>(s[k - 1])) || s[k - 1] == '_' || s[k - 1] == '-')) --k;
        std::string key(s.substr(k, eq - k)), val;
        i = eq + 1;
        if (i < s.size() && s[i] == '"') {
            for (++i; i < s.size() && s[i] != '"'; ++i) {
                if (s[i] == '\\' && i + 1 < s.size()) ++i;
                val += s[i];
            }
            if (i < s.size()) ++i;
        } else {
            size_t e = s.find_first_of(", ", i);
            if (e == std::string_view::npos) e = s.size();
            val = std::string(s.substr(i, e - i));
            i = e;
        }
        if (!key.empty() && key.size() <= 64) out.emplace_back(std::move(key), std::move(val));
    }
    return out;
}

static std::string lookup(const std::vector<std::pair<std::string, std::string>>& v, const char* key) {
    for (const auto& [k, x] : v)
        if (k == key) return x;
    return {};
}

static SegmentClass classify(const Segment& s) {
    const std::string spot = s.attr("song_spot"), inst = s.attr("spotInstanceId");
    const bool block = s.title.find("Spot Block") != std::string::npos;
    const bool block_end = s.title.find("Spot Block End") != std::string::npos;
    if (block_end) return SegmentClass::Boundary;
    if (spot != "T" && !block) {
        if (!s.artist.empty()) return SegmentClass::Song;
        // Sponsor promos and empty entries carry M or F as well, but never an artist.
        return spot.empty() || (!trim(s.title).empty() && s.attr("length") != "00:00:00") ? SegmentClass::Unknown : SegmentClass::Boundary;
    }
    if (s.attr("length") == "00:00:00") return SegmentClass::Boundary;
    // An instance id of -1 marks station promos and liners; a real id marks a paid spot.
    if (spot == "T" && inst == "-1") return SegmentClass::Promo;
    return SegmentClass::Ad;
}

Tagged readTagged(const std::string& title, const std::string& artist, const std::string& text) {
    Tagged t;
    t.item.title = title;
    t.item.artist = trim(artist);
    t.item.attrs = readAttrs(text);
    if (title.rfind("text=\"", 0) == 0) {
        const auto more = readAttrs(title);
        t.item.title = trim(lookup(more, "text"));
        t.fields = true;
        for (const auto& kv : more) if (kv.first != "text" && t.item.attr(kv.first).empty()) t.item.attrs.push_back(kv);
    }
    for (const char* k : {"song_spot", "spotInstanceId", "length"}) t.fields = t.fields || !t.item.attr(k).empty();
    for (auto& [k, x] : t.item.attrs) x = clip(std::move(x), kText);
    if (t.fields) t.item.cls = classify(t.item);
    return t;
}
Tagged readTaggedIcy(const std::string& s) {
    const size_t a = s.find("\",artist=\""), u = s.find("\",url=\"");  // the inner quotes are not escaped here
    if (s.rfind("title=\"", 0) == 0 && a != std::string::npos && u != std::string::npos && a < u) {
        Tagged t = readTagged(s.substr(7, a - 7), s.substr(a + 10, u - a - 10), s.substr(u + 7));
        t.item.title = clip(t.item.title, kText);
        return t;
    }
    const size_t p = s.rfind("text=\"", 0) == 0 ? 0 : s.find("- text=\"");
    if (p == std::string::npos || (p > 0 && s[p - 1] != ' ')) return {};
    const std::string rest = s.substr(s[p] == '-' ? p + 2 : p);
    Tagged t = readTagged(rest, s.substr(0, p), "");
    t.item.title = clip(t.item.title, kText);
    return t;
}

long long trailingNumber(const std::string& uri) {
    std::string u = uri.substr(0, uri.find_first_of("?#"));
    const size_t slash = u.rfind('/');
    if (slash != std::string::npos) u = u.substr(slash + 1);
    const size_t dot = u.rfind('.');
    if (dot != std::string::npos) u = u.substr(0, dot);
    size_t s = u.size();
    while (s > 0 && std::isdigit(static_cast<unsigned char>(u[s - 1]))) --s;
    const std::string d = u.substr(s);
    return d.empty() || d.size() > 18 ? -1 : std::stoll(d);
}

Playlist parsePlaylist(std::string_view body) {
    Playlist p;
    if (body.substr(0, 3) == "\xEF\xBB\xBF") body.remove_prefix(3);
    if (body.substr(0, 7) != "#EXTM3U") return p;
    p.valid = true;
    Segment seg;
    Variant var;
    std::string map;
    long long map_from = 0, map_length = 0;
    std::vector<int> active;  // a key tag stays in force until the next one with the same key format
    bool have_seg = false, have_var = false;
    const auto warn = [&](std::string m) { if (p.warnings.size() < 10) p.warnings.push_back(std::move(m)); };
    const auto number = [&](std::string_view v, const char* what) -> long long {
        const std::string t = trim(v);
        if (t.empty() || t.size() > 18 || t.find_first_not_of("0123456789") != std::string::npos) {
            warn(std::string(what) + " is not a number.");
            return -1;
        }
        return std::stoll(t);
    };
    constexpr long long kFar = 1LL << 53;  // no file is larger, and sums stay far from an overflow
    const auto range = [&](const std::string& r, const char* what, long long& from, long long& length) {  // length[@start]; -1 when there is no start
        const size_t at = r.find('@');
        length = std::max(0LL, number(std::string_view(r).substr(0, at), what));
        from = at == std::string::npos ? -1 : std::max(0LL, number(std::string_view(r).substr(at + 1), what));
        if (length > kFar || from > kFar) { warn(std::string(what) + " is not usable."); from = length = 0; }
    };
    for (size_t i = 0; i < body.size();) {
        size_t e = body.find('\n', i);
        if (e == std::string_view::npos) e = body.size();
        const std::string line = trim(body.substr(i, e - i));
        i = e + 1;
        if (line.empty()) continue;
        const auto tag = [&](const char* t) { return line.rfind(t, 0) == 0; };
        const auto val = [&] { return std::string_view(line).substr(line.find(':') + 1); };
        if (tag("#EXT-X-STREAM-INF:")) {
            p.master = have_var = true;
            const auto a = readAttrs(val());
            var = {};
            var.codecs = clip(toUtf8(lookup(a, "CODECS")), 128);
            var.audio = clip(toUtf8(lookup(a, "AUDIO")), 128);
            var.bandwidth = std::max(0LL, number(lookup(a, "BANDWIDTH"), "BANDWIDTH"));
        } else if (tag("#EXT-X-MEDIA:")) {
            const auto a = readAttrs(val());
            AudioTrack t{clip(toUtf8(lookup(a, "GROUP-ID")), 128), clip(toUtf8(lookup(a, "NAME")), 128), clip(toUtf8(lookup(a, "LANGUAGE")), 32), lookup(a, "URI"), lookup(a, "DEFAULT") == "YES"};
            if (lookup(a, "TYPE") == "AUDIO" && t.uri.size() <= kUri && p.audio_tracks.size() < 100) p.audio_tracks.push_back(std::move(t));
        } else if (tag("#EXT-X-MEDIA-SEQUENCE:")) {
            p.media_sequence = number(val(), "EXT-X-MEDIA-SEQUENCE");
        } else if (tag("#EXT-X-TARGETDURATION:")) {
            p.target_duration = number(val(), "EXT-X-TARGETDURATION");
        } else if (tag("#EXT-X-DISCONTINUITY") && !tag("#EXT-X-DISCONTINUITY-SEQUENCE")) {
            seg.discontinuity = true;
        } else if (tag("#EXT-X-PROGRAM-DATE-TIME:")) {
            seg.program_time = clip(toUtf8(val()), 64);
        } else if (tag("#EXT-X-MAP:")) {
            const auto a = readAttrs(val());
            map = lookup(a, "URI");
            if (map.size() > kUri) map.clear();
            map_from = map_length = 0;
            if (const std::string r = trim(lookup(a, "BYTERANGE")); !r.empty()) range(r, "The BYTERANGE of EXT-X-MAP", map_from, map_length);
            map_from = std::max(0LL, map_from);
        } else if (tag("#EXT-X-KEY:") || tag("#EXT-X-SESSION-KEY:")) {
            const auto a = readAttrs(val());
            const auto text = [&](const char* k, size_t max) { return clip(toUtf8(lookup(a, k)), max); };
            KeyTag k{text("METHOD", 32), trim(lookup(a, "URI")), text("IV", 64), text("KEYFORMAT", 128), text("KEYFORMATVERSIONS", 64)};
            if (k.method.empty()) { warn("A key tag has no METHOD."); k.method = "not stated"; }
            if (k.uri.size() > kKeyUri) { warn("A key address was too long and was left out."); k.uri.clear(); }
            if (tag("#EXT-X-SESSION-KEY:")) {
                if (k.method != "NONE" && p.session_keys.size() < 100) p.session_keys.push_back(std::move(k));
            } else if (k.method == "NONE") {
                active.clear();
            } else if (p.keys.size() >= 2 * kListLimit) {
                warn("The playlist has more key tags than are kept.");
            } else {
                const auto format = [](const KeyTag& t) { return t.format.empty() ? std::string("identity") : lower(t.format); };
                const int at = static_cast<int>(p.keys.size());
                const auto same = std::find_if(active.begin(), active.end(), [&](int i) { return format(p.keys[static_cast<size_t>(i)]) == format(k); });
                if (same != active.end()) *same = at;
                else if (active.size() < 16) active.push_back(at);
                p.keys.push_back(std::move(k));
            }
        } else if (tag("#EXT-X-BYTERANGE:")) {  // without a start it follows the range before it
            range(trim(val()), "EXT-X-BYTERANGE", seg.range_from, seg.range_length);
        } else if (tag("#EXT-X-ENDLIST")) {
            p.ended = true;
        } else if (tag("#EXT-X-PLAYLIST-TYPE:")) {
            const std::string t = trim(val());
            if (t == "EVENT" || t == "VOD") p.type = t;
            else warn("EXT-X-PLAYLIST-TYPE is neither EVENT nor VOD.");
        } else if (tag("#EXT-X-START:")) {
            const auto a = readAttrs(val());
            const std::string t = trim(lookup(a, "TIME-OFFSET"));
            char* end = nullptr;
            const double at = std::strtod(t.c_str(), &end);
            if (t.empty() || *end || !(at > -1e9 && at < 1e9)) warn("EXT-X-START has no usable TIME-OFFSET.");
            else { p.start_offset = at; p.start_precise = lookup(a, "PRECISE") == "YES"; }
        } else if (tag("#EXTINF:")) {
            have_seg = true;
            const std::string_view v = val();
            const size_t comma = v.find(',');
            const std::string d = trim(v.substr(0, comma));
            char* end = nullptr;
            const double sec = std::strtod(d.c_str(), &end);
            if (d.empty() || *end || !(sec >= 0) || sec > 86400) warn("EXTINF duration is not usable.");
            else seg.duration = sec;
            if (comma == std::string_view::npos) continue;
            const std::string rest = toUtf8(trim(v.substr(comma + 1)));
            const auto a = readAttrs(rest);
            const bool attrs = rest.rfind("title=\"", 0) == 0 || rest.find(",title=\"") != std::string::npos;
            seg.title = clip(trim(attrs ? lookup(a, "title") : rest), kText);
            if (attrs) {
                Tagged t = readTagged(trim(lookup(a, "title")), clip(trim(lookup(a, "artist")), kText), lookup(a, "url"));
                seg.title = clip(std::move(t.item.title), kText);
                seg.artist = std::move(t.item.artist);
                seg.attrs = std::move(t.item.attrs);
                seg.cls = classify(seg);
            }
        } else if (line[0] != '#') {
            if (line.size() > kUri) {
                warn("An entry with an overlong address was skipped.");
                have_var = false;
                if (have_seg) { ++p.segment_total; p.duration += std::max(0.0, seg.duration); }
                seg = {};
                have_seg = false;
            } else if (have_var) {
                var.uri = line;
                if (p.variants.size() < 100) p.variants.push_back(var);
                have_var = false;
            } else if (have_seg) {
                seg.uri = line;
                if (seg.range_from < 0) seg.range_from = !p.segments.empty() && p.segments.back().uri == line ? p.segments.back().range_from + p.segments.back().range_length : 0;
                if (seg.range_from > kFar) { warn("EXT-X-BYTERANGE is not usable."); seg.range_from = seg.range_length = 0; }
                seg.file_number = trailingNumber(line);
                seg.map_uri = map;
                seg.map_from = map_from;
                seg.map_length = map_length;
                seg.keys = active;
                if (!active.empty()) seg.key_method = p.keys[static_cast<size_t>(active.front())].method;
                if (p.media_sequence >= 0) seg.sequence = p.media_sequence + p.segment_total;
                ++p.segment_total;
                p.duration += std::max(0.0, seg.duration);
                p.segments.push_back(seg);
                // The live edge is at the end, so the oldest entries are the ones to drop.
                if (p.segments.size() >= 2 * kListLimit) p.segments.erase(p.segments.begin(), p.segments.end() - kListLimit);
                seg = {};
                have_seg = false;
            }
        }
    }
    if (have_seg) warn("The last EXTINF has no segment URI.");
    if (p.segments.size() > kListLimit) p.segments.erase(p.segments.begin(), p.segments.end() - kListLimit);
    return p;
}

void PlaylistWatch::add(const Playlist& p, double at) {
    Read r;
    r.first = p.media_sequence >= 0 ? p.media_sequence : 0;  // RFC 8216: without the tag it is 0
    r.count = p.segment_total;
    r.duration = p.duration;
    r.ended = p.ended;
    if (!p.segments.empty()) {  // only the file name, because the rest can carry a new token each time
        const std::string u = p.segments.back().uri.substr(0, p.segments.back().uri.find_first_of("?#"));
        r.last = u.substr(u.rfind('/') + 1);
    }
    if (reads++ == 0) { start = r; began_ = at; }
    else if (r.first < end.first) went_back = true;
    end = std::move(r);
    seconds = at - began_;
}

Lifecycle lifecycleOf(const Playlist& p, const PlaylistWatch& w) {
    Lifecycle l;
    const bool changed = w.changed(), kept = w.reads > 1 && !changed;
    const long long first = std::max(0LL, p.media_sequence);
    const double piece = p.segment_total > 0 ? p.duration / static_cast<double>(p.segment_total) : 0;
    const double wait = std::max(piece, static_cast<double>(std::max(0LL, p.target_duration)));
    const auto odd = [&](const char* text) { l.contradictions.push_back(text); };
    if (w.start.ended && changed) odd("The playlist is marked as complete, but it changed between two reads.");
    if (p.type == "VOD" && !p.ended) odd("The playlist says VOD, which never changes, but it has no end tag.");
    if (p.type == "VOD" && !w.start.ended && changed) odd("The playlist says VOD, which never changes, but it changed between two reads.");
    if (p.type == "EVENT" && w.moved()) odd("The playlist says EVENT, which keeps every segment, but old segments were removed.");
    if (!l.contradictions.empty()) {
        l.state = "contradictory";
        l.basis = changed ? "observed" : "declared";
        l.note = "What the playlist declares does not fit together, or does not fit what it did.";
        return l;
    }
    if (!p.ended) {
        const bool stalled = kept && wait > 0 && w.seconds > 3 * wait;
        const bool event = p.type == "EVENT";
        if (stalled) { l.state = "stalled"; l.basis = "observed"; l.note = "The playlist has no end tag, but no new segment arrived for more than three segment durations."; }
        else if (event || w.grew()) {
            l.state = "event";
            l.basis = w.grew() ? "observed" : "declared";
            l.note = w.grew() ? "New segments were added and none was removed." : "The playlist says EVENT. Growth was not observed.";
        } else {
            l.basis = changed ? "observed" : "declared";
            l.note = changed ? "The list of segments moved on." : "The playlist has no end tag. Movement was not observed.";
        }
        return l;
    }
    l.over = true;
    l.basis = "inferred";
    if (first > 1 && p.type != "VOD") {
        l.state = "final_window";
        l.note = "The playlist is marked as complete, and its first segment has number " + std::to_string(first) + ". It is probably the last part of a stream that has stopped.";
    } else if (!p.type.empty() || (kept && w.seconds >= wait)) {
        l.state = "recording";
        l.note = "The playlist is marked as complete" + std::string(p.type.empty() ? "" : " and says " + p.type) + (kept ? ", and it did not change between two reads" : "") + ". It is probably a recording.";
    } else {
        l.state = "ended";
        l.basis = "declared";
        l.note = "The playlist is marked as complete. Whether it is a recording or what is left of a stopped stream is not known.";
    }
    return l;
}

const AudioTrack* audioTrackFor(const Playlist& master, const Variant& v) {
    const AudioTrack* pick = nullptr;
    for (const auto& t : master.audio_tracks)
        if (!v.audio.empty() && t.group == v.audio && (!pick || (t.preset && !pick->preset))) pick = &t;
    return pick && !pick->uri.empty() && pick->uri != v.uri ? pick : nullptr;
}

// ---- ID3 -------------------------------------------------------------------

static void appendUtf8(std::string& out, std::uint32_t c) {
    if (c >= 0xD800 && c <= 0xDFFF) c = 0xFFFD;
    if (c < 0x80) out += static_cast<char>(c);
    else if (c < 0x800) { out += static_cast<char>(0xC0 | c >> 6); out += static_cast<char>(0x80 | (c & 63)); }
    else if (c < 0x10000) {
        out += static_cast<char>(0xE0 | c >> 12);
        out += static_cast<char>(0x80 | (c >> 6 & 63));
        out += static_cast<char>(0x80 | (c & 63));
    } else {
        out += static_cast<char>(0xF0 | c >> 18);
        out += static_cast<char>(0x80 | (c >> 12 & 63));
        out += static_cast<char>(0x80 | (c >> 6 & 63));
        out += static_cast<char>(0x80 | (c & 63));
    }
}

// Splits an ID3 text payload at terminators and converts each part to UTF-8.
static std::vector<std::string> id3Strings(int enc, std::string_view d) {
    std::vector<std::string> out(1);
    if (enc == 1 || enc == 2) {
        bool le = false;
        for (size_t i = 0; i + 1 < d.size(); i += 2) {
            const auto a = static_cast<unsigned char>(d[i]), b = static_cast<unsigned char>(d[i + 1]);
            std::uint32_t c = le ? static_cast<std::uint32_t>(b << 8 | a) : static_cast<std::uint32_t>(a << 8 | b);
            if (enc == 1 && c == 0xFEFF) continue;
            if (enc == 1 && c == 0xFFFE) { le = !le; continue; }
            if (c == 0) { out.emplace_back(); continue; }
            if (c >= 0xD800 && c < 0xDC00 && i + 3 < d.size()) {
                const auto x = static_cast<unsigned char>(d[i + 2]), y = static_cast<unsigned char>(d[i + 3]);
                const std::uint32_t lo = le ? static_cast<std::uint32_t>(y << 8 | x) : static_cast<std::uint32_t>(x << 8 | y);
                if (lo >= 0xDC00 && lo < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00); i += 2; }
            }
            appendUtf8(out.back(), c);
        }
        return out;
    }
    for (size_t i = 0;;) {
        const size_t e = std::min(d.find('\0', i), d.size());
        const std::string_view part = d.substr(i, e - i);
        if (enc == 3) out.back() = toUtf8(part);
        else for (unsigned char c : part) appendUtf8(out.back(), c);
        if (e >= d.size()) break;
        out.emplace_back();
        i = e + 1;
    }
    return out;
}

static std::string unsync(std::string_view s) {
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        out += s[i];
        if (s[i] == '\xFF' && i + 1 < s.size() && s[i + 1] == '\0') ++i;
    }
    return out;
}

Id3Info parseId3(std::string_view data) {
    Id3Info r;
    const auto u8 = [](std::string_view s, size_t i) { return static_cast<std::uint32_t>(static_cast<unsigned char>(s[i])); };
    const auto syncsafe = [&](std::string_view s, size_t i) {
        return (u8(s, i) & 127) << 21 | (u8(s, i + 1) & 127) << 14 | (u8(s, i + 2) & 127) << 7 | (u8(s, i + 3) & 127);
    };
    const auto plain = [&](std::string_view s, size_t i) {
        return u8(s, i) << 24 | u8(s, i + 1) << 16 | u8(s, i + 2) << 8 | u8(s, i + 3);
    };
    while (r.tags < 8 && data.size() >= 10 && data.substr(0, 3) == "ID3") {
        const std::uint32_t ver = u8(data, 3), flags = u8(data, 5), size = syncsafe(data, 6);
        r.present = true;
        ++r.tags;
        const bool fits = data.size() - 10 >= size;
        std::string body(data.substr(10, size));
        if (ver < 3 || ver > 4) {  // ID3v2.2 uses a different frame layout and is not used by HLS
            if (!fits) { r.complete = false; break; }
            data.remove_prefix(10 + size);
            continue;
        }
        if ((flags & 0x80) && ver == 3) body = unsync(body);
        std::string_view b = body;
        if ((flags & 0x40) && b.size() >= 4) {
            const std::uint32_t ext = ver == 4 ? syncsafe(b, 0) : plain(b, 0) + 4;
            b.remove_prefix(std::min<size_t>(ext, b.size()));
        }
        while (b.size() >= 10 && b[0] != '\0' && r.frames.size() < 128) {
            const std::string id(b.substr(0, 4));
            if (!std::all_of(id.begin(), id.end(), [](unsigned char c) { return std::isupper(c) || std::isdigit(c); })) break;
            const std::uint32_t n = ver == 4 ? syncsafe(b, 4) : plain(b, 4);
            const std::uint32_t ff = u8(b, 9);
            if (n > b.size() - 10) { if (fits) r.frames.push_back(id + " (damaged)"); break; }
            std::string f(b.substr(10, n));
            b.remove_prefix(10 + n);
            r.frames.push_back(id);
            if (ver == 4 && (ff & 0x0C)) continue;  // compressed or encrypted
            if (ver == 4 && (ff & 0x01) && f.size() >= 4) f.erase(0, 4);
            if (ver == 4 && (ff & 0x02)) f = unsync(f);
            if (f.empty()) continue;
            const std::string_view fv = f;
            const int enc = static_cast<int>(u8(fv, 0));
            if (id == "TIT2") r.title = clip(trim(id3Strings(enc, fv.substr(1))[0]), kText);
            else if (id == "TPE1") r.artist = clip(trim(id3Strings(enc, fv.substr(1))[0]), kText);
            else if (id == "TALB") r.album = clip(trim(id3Strings(enc, fv.substr(1))[0]), kText);
            else if (id == "WXXX") {  // description in the declared encoding, then a Latin-1 URL
                const auto parts = id3Strings(enc == 1 || enc == 2 ? 0 : enc, fv.substr(1));
                if (parts.size() > 1) r.url_text = clip(parts[1], 2048);
            } else if (id == "PRIV") {
                static const std::string_view owner("com.apple.streaming.transportStreamTimestamp\0", 45);
                if (fv.substr(0, 45) == owner && fv.size() >= 53) {
                    std::uint64_t t = 0;
                    for (size_t i = 45; i < 53; ++i) t = t << 8 | u8(fv, i);
                    r.timestamp90k = t & 0x1FFFFFFFFULL;
                }
            }
        }
        if (!fits) { r.complete = false; break; }
        data.remove_prefix(10 + size + ((ver == 4 && (flags & 0x10)) ? std::min<size_t>(10, data.size() - 10 - size) : 0));
    }
    return r;
}

// ---- ICY and simple playlists ----------------------------------------------

IcyInfo parseIcy(std::string_view body, std::size_t metaint) {
    IcyInfo r;
    if (metaint == 0) return r;
    for (size_t i = metaint; i < body.size();) {
        const size_t n = static_cast<size_t>(static_cast<unsigned char>(body[i])) * 16;
        ++i;
        if (n > body.size() - i) break;
        ++r.blocks;
        if (n == 0) {
            ++r.empty_blocks;
        } else {
            std::string_view b = body.substr(i, n);
            b = b.substr(0, b.find('\0'));
            r.raw = toUtf8(b);
            const bool plain = std::all_of(b.begin(), b.end(), [](char c) { return static_cast<unsigned char>(c) < 0x80; });
            r.encoding = plain ? "ascii" : isUtf8(b) ? "utf-8" : r.raw.find("\xEF\xBF\xBD") != std::string::npos || r.raw.size() <= b.size() ? "damaged utf-8" : "not utf-8";
            const auto field = [&](const char* key) -> std::string {
                const size_t s = r.raw.find(std::string(key) + "='");
                if (s == std::string::npos) return {};
                const size_t v = s + std::strlen(key) + 2;
                size_t e = r.raw.find("';", v);  // titles may contain apostrophes
                if (e == std::string::npos) e = r.raw.size() > v && r.raw.back() == '\'' ? r.raw.size() - 1 : r.raw.size();
                return trim(r.raw.substr(v, e - v));
            };
            r.stream_title = field("StreamTitle");
            r.stream_url = field("StreamUrl");
        }
        i += n + metaint;
    }
    return r;
}

Track splitDisplay(const std::string& text) {
    Track t;
    const size_t d = text.find(" - ");
    if (d == std::string::npos) { t.title = trim(text); return t; }
    t.artist = clip(trim(text.substr(0, d)), kText);
    t.title = clip(trim(text.substr(d + 3)), kText);
    return t;
}

std::string firstPlaylistEntry(std::string_view body) {
    const bool pls = lower(std::string(body.substr(0, 64))).find("[playlist]") != std::string::npos;
    for (size_t i = 0; i < body.size();) {
        size_t e = body.find('\n', i);
        if (e == std::string_view::npos) e = body.size();
        const std::string line = trim(body.substr(i, e - i));
        i = e + 1;
        if (line.empty()) continue;
        if (pls) {
            if (lower(line.substr(0, 4)) == "file")
                if (const size_t q = line.find('='); q != std::string::npos) return trim(line.substr(q + 1));
        } else if (line[0] != '#') {
            return line;
        }
    }
    return {};
}

}  // namespace sniff
