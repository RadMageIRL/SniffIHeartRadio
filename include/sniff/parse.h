// Pure parsers. No I/O and no exceptions; every function accepts hostile input.
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "sniff/result.h"

namespace sniff {

// ---- Station references ----------------------------------------------------
struct StationRef {
    long long id = 0;
    std::string token() const { return "zc" + std::to_string(id); }
};
// Finds a "/zc<digits>" path segment in a URL.
std::optional<StationRef> stationFromUrl(const std::string& url);
// Accepts a stream URL, "zc4366", "4366", or an iheart.com/live page URL.
std::optional<StationRef> stationFromInput(const std::string& text);
bool isIHeartStreamUrl(const std::string& url);
std::string stationStreamUrl(long long id);

struct Endpoint {
    std::string id, label, url;
    enum class Kind { Station, CurrentTrack, History } kind;
};
// Endpoints the diagnostics use. `all` adds the alternates the original sniffer tried.
std::vector<Endpoint> stationEndpoints(long long id, bool all);
std::vector<Endpoint> legacyEndpoints(long long id);  // original list and order
std::string historyUrl(long long id);

// ---- iHeart API payloads ---------------------------------------------------
struct StationInfo {
    long long id = 0;
    std::string name, description, call_letters, frequency, band, city, state, genre, format, website, logo;
    std::string hls_url, shoutcast_url;
};
std::optional<StationInfo> parseStation(const json& j);

struct Track {
    std::string title, artist, album, art_url, data_source;
    long long start = 0, end = 0;  // epoch seconds, 0 when unknown
    std::string display() const;   // "Artist - Title"
};
std::optional<Track> parseTrack(const json& obj);  // requires an artist or a title
struct History {
    bool shape_ok = false;
    int entries = 0, unusable = 0;
    std::vector<Track> tracks;
};
History parseHistory(const json& j);
// Newest entry that has started, tolerating 60 s of clock skew. The feed is
// sometimes out of order, so position 0 is not trusted.
const Track* newestAired(const std::vector<Track>& tracks, long long now);

// trackHistory registers a new song 75 to 110 s after it starts, so an entry
// that ended recently may still be the best answer.
inline constexpr long long kHistoryGrace = 150;
Confidence freshness(const Track& t, long long now, std::string& note);

// Key search for payloads with an unknown shape. Keys are tried in the order given.
std::string findString(const json& j, const std::vector<std::string>& keys);
// First object that itself holds an artist or a title, so the two never come from different records.
std::optional<Track> findTrack(const json& j);

// ---- HLS -------------------------------------------------------------------
enum class SegmentClass { Unknown, Song, Ad, Promo, Boundary };
const char* segmentClassName(SegmentClass c);

struct Segment {
    std::string uri, title, artist, program_time;
    std::vector<std::pair<std::string, std::string>> attrs;  // fields nested in the iHeart url attribute
    double duration = 0;
    long long sequence = -1, file_number = -1;
    bool discontinuity = false;
    SegmentClass cls = SegmentClass::Unknown;
    std::string attr(const std::string& key) const;
};
struct Variant { std::string uri, codecs; long long bandwidth = 0; };
struct Playlist {
    bool valid = false, master = false, ended = false;
    long long media_sequence = -1, target_duration = -1;
    long long segment_total = 0;    // segments listed; only the newest 5000 are kept
    std::vector<Variant> variants;
    std::vector<Segment> segments;
    std::vector<std::string> warnings;
};
Playlist parsePlaylist(std::string_view body);
long long trailingNumber(const std::string& uri);  // ".../178534035.aac?x" gives 178534035, else -1

// ---- In-band metadata ------------------------------------------------------
struct Id3Info {
    bool present = false, complete = true;  // incomplete when the data ends inside a tag
    int tags = 0;
    std::string title, artist, album, url_text;  // url_text is the WXXX "URL" payload
    std::optional<std::uint64_t> timestamp90k;   // Apple HLS transport timestamp
    std::vector<std::string> frames;
};
// Reads every consecutive tag at the start of the data. iHeart segments carry a
// timestamp tag followed by a second tag with the song.
Id3Info parseId3(std::string_view data);

struct IcyInfo {
    int blocks = 0, empty_blocks = 0;
    std::string raw, stream_title, stream_url;
};
IcyInfo parseIcy(std::string_view body, std::size_t metaint);
// Splits "Artist - Title". Free text, so the result is always a guess.
Track splitDisplay(const std::string& text);

// First playable entry of a PLS or plain M3U playlist.
std::string firstPlaylistEntry(std::string_view body);

}  // namespace sniff
