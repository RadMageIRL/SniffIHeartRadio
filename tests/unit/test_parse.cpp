#include "sniff/parse.h"
#include "test.h"
using namespace sniff;

static long long fromUrl(const char* s) { const auto r = stationFromUrl(s); return r ? r->id : 0; }
static long long fromInput(const char* s) { const auto r = stationFromInput(s); return r ? r->id : 0; }
static json J(const char* s) { json j; std::string why; parseJson(s, j, why); return j; }

TEST("the station id is read from the path only") {
    EQ(fromUrl("https://stream.revma.ihrhls.com/zc4366/hls.m3u8"), 4366);
    EQ(fromUrl("https://stream.revma.ihrhls.com/zc4366?x=99"), 4366);
    EQ(fromUrl("https://h.example/a/zc12"), 12);
    EQ(fromUrl("https://h.example/xzc12/"), 0);
    EQ(fromUrl("https://h.example/zc12a/"), 0);
    EQ(fromUrl("https://h.example/?u=/zc12/"), 0);
    EQ(fromUrl("https://h.example/zc0/"), 0);
    EQ(fromUrl("https://h.example/zc99999999999999999999/"), 0);
}
TEST("station input accepts ids, tokens and page addresses") {
    EQ(fromInput(" 4366 "), 4366); EQ(fromInput("ZC4366"), 4366);
    EQ(fromInput("https://www.iheart.com/live/925-the-breeze-4366/"), 4366);
    EQ(fromInput("https://www.iheart.com/podcast/x-4366/"), 0);
    EQ(fromInput("https://other.example/live/x-4366/"), 0);
    EQ(fromInput("-5"), 0); EQ(fromInput("zc"), 0); EQ(fromInput("the breeze"), 0); EQ(fromInput(""), 0);
}
TEST("only iHeart stream hosts count as iHeart streams") {
    CHECK(isIHeartStreamUrl("https://stream.revma.ihrhls.com/zc1/hls.m3u8"));
    CHECK(!isIHeartStreamUrl("https://revma.ihrhls.com.evil.example/zc1/hls.m3u8"));
    CHECK(!isIHeartStreamUrl("https://evilrevma.ihrhls.com.example/zc1/"));
    CHECK(!isIHeartStreamUrl("https://stream.revma.ihrhls.com/other"));
}
TEST("station details come from their own fields") {
    const auto s = parseStation(J(R"({"hits":[{"id":4366,"callLetters":"KBEB-FM","description":"Slogan","name":"92.5 The Breeze",
        "markets":[{"city":"A"},{"city":"Sacramento","stateAbbreviation":"CA","primary":true}]}]})"));
    CHECK(s.has_value());
    EQ(s->name, "92.5 The Breeze"); EQ(s->description, "Slogan"); EQ(s->city, "Sacramento"); EQ(s->id, 4366);
    for (const char* bad : {"{}", "[]", "null", R"({"hits":[]})", R"({"hits":{}})", R"({"hits":[null]})", R"({"hits":[{}]})", R"({"hits":[{"id":"x","name":null}]})"})
        CHECK(!parseStation(J(bad)));
}
TEST("tracks accept seconds and milliseconds and survive wrong types") {
    const auto ms = parseTrack(J(R"({"artist":"A","title":"T","startTime":1798037400000,"endTime":1798037600000})"));
    EQ(ms->start, 1798037400); EQ(ms->end, 1798037600);
    const auto dur = parseTrack(J(R"({"title":"T","startTime":1000,"trackDuration":200})"));
    EQ(dur->end, 1200);
    const auto odd = parseTrack(J(R"({"artist":"A","title":null,"startTime":null,"endTime":"soon"})"));
    CHECK(odd && odd->start == 0 && odd->end == 0);
    EQ(odd->display(), "A");
    CHECK(!parseTrack(J(R"({"artist":"","title":"  "})")));
    CHECK(!parseTrack(J("[1]")));
}
TEST("history counts unusable entries") {
    const History h = parseHistory(J(R"({"data":[{"title":"T"},null,5,{"x":1}]})"));
    CHECK(h.shape_ok); EQ(h.entries, 4); EQ(h.unusable, 3); EQ(h.tracks.size(), 1u);
    CHECK(!parseHistory(J(R"({"data":{}})")).shape_ok);
    CHECK(parseHistory(J(R"({"data":[]})")).shape_ok);
}
TEST("the newest started track is chosen regardless of order") {
    std::vector<Track> v(4);
    v[0].start = 100; v[1].start = 300; v[2].start = 200; v[3].start = 1000;
    EQ(newestAired(v, 500)->start, 300);
    EQ(newestAired(v, 940)->start, 1000);  // 60 seconds of clock skew
    EQ(newestAired(v, 939)->start, 300);
    CHECK(newestAired(v, 30) == nullptr);
    CHECK(newestAired({}, 500) == nullptr);
}
TEST("freshness follows the grace period") {
    Track t; t.end = 1000; std::string note;
    CHECK(freshness(t, 1000, note) == Confidence::Confirmed); EQ(note, "");
    CHECK(freshness(t, 1001, note) == Confidence::Heuristic);
    CHECK(freshness(t, 1150, note) == Confidence::Heuristic);
    CHECK(freshness(t, 1151, note) == Confidence::Stale);
    t.end = 0;
    CHECK(freshness(t, 5000, note) == Confidence::Heuristic);
}
TEST("key search honors the order of the keys, not of the document") {
    EQ(findString(J(R"({"callLetters":"KBEB","description":"D","name":"N"})"), {"name", "description", "callletters"}), "N");
    EQ(findString(J(R"({"a":[{"NAME":"deep"}]})"), {"name"}), "deep");
    EQ(findString(J(R"({"name":5})"), {"name"}), "");
}
TEST("artist and title are never mixed from two records") {
    const auto t = findTrack(J(R"({"data":[{"artist":"A1"},{"artist":"A2","title":"T2"}]})"));
    EQ(t->artist, "A1"); EQ(t->title, "");
    CHECK(!findTrack(J(R"({"data":[]})")));
}

static const char* seg(const char* spot, const char* inst, const char* artist, const char* title, const char* len) {
    static std::string s;
    s = std::string("#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:7\n#EXTINF:10,title=\"") + title + "\",artist=\"" + artist + "\",url=\"song_spot=\\\"" + spot +
        "\\\" spotInstanceId=\\\"" + inst + "\\\" length=\\\"" + len + "\\\"\"\nhttps://h.example/x/178534035.aac?a=1\n";
    return s.c_str();
}
static std::string cls(const char* p) { return segmentClassName(parsePlaylist(p).segments.at(0).cls); }

TEST("segments are classified from the nested fields") {
    EQ(cls(seg("M", "-1", "A", "T", "00:03:00")), "song");
    EQ(cls(seg("F", "-1", "A", "T", "00:03:00")), "song");
    EQ(cls(seg("T", "77", "S", "S", "00:00:30")), "ad");
    EQ(cls(seg("T", "-1", "", "LINER", "00:00:05")), "promo");
    EQ(cls(seg("T", "77", "", "x", "00:00:00")), "boundary");
    EQ(cls(seg("T", "77", "", "Spot Block End", "00:00:30")), "boundary");
    EQ(cls("#EXTM3U\n#EXTINF:10,\na.aac\n"), "unknown");
}
TEST("segment fields and numbers are read") {
    const Playlist p = parsePlaylist(seg("M", "-1", "Art, ist", "Say \\\"Hi\\\"", "00:03:00"));
    const Segment& s = p.segments.at(0);
    EQ(s.artist, "Art, ist"); EQ(s.title, "Say \"Hi\""); EQ(s.sequence, 7); EQ(s.file_number, 178534035); EQ(s.duration, 10.0);
    EQ(s.attr("spotInstanceId"), "-1");
    CHECK(p.warnings.empty() && !p.master && !p.ended);
}
TEST("a master playlist lists its variants") {
    const Playlist p = parsePlaylist("\xEF\xBB\xBF#EXTM3U\r\n#EXT-X-STREAM-INF:BANDWIDTH=48000,CODECS=\"mp4a.40.5\"\r\nlow.m3u8\r\n");
    CHECK(p.valid && p.master);
    EQ(p.variants.at(0).uri, "low.m3u8"); EQ(p.variants[0].bandwidth, 48000); EQ(p.variants[0].codecs, "mp4a.40.5");
}
TEST("damaged playlists give warnings, not failures") {
    CHECK(!parsePlaylist("<html>").valid);
    CHECK(!parsePlaylist("").valid);
    const Playlist p = parsePlaylist("#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:x\n#EXTINF:nan,\na\n#EXTINF:-1,t\nb\n#EXTINF:5,title=\"open\n");
    EQ(p.warnings.size(), 4u); EQ(p.segments.size(), 2u); EQ(p.media_sequence, -1); EQ(p.segments[0].sequence, -1);
}
TEST("a long playlist keeps its live edge") {
    std::string s = "#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:100\n";
    for (int i = 0; i < 12000; ++i) s += "#EXTINF:1,\n" + std::to_string(i) + ".aac\n";
    const Playlist p = parsePlaylist(s);
    EQ(p.segment_total, 12000); EQ(p.segments.size(), 5000u); EQ(p.segments.back().uri, "11999.aac"); EQ(p.segments.back().sequence, 12099); EQ(p.segments.front().sequence, 7100);
}
TEST("trailing numbers come from the file name") {
    EQ(trailingNumber("a/b/178.aac?x=9"), 178); EQ(trailingNumber("a9/main.aac"), -1); EQ(trailingNumber("12345678901234567890.aac"), -1);
    EQ(trailingNumber("s_42.ts"), 42);
}

static std::string sync(size_t n) { return {char(n >> 21 & 127), char(n >> 14 & 127), char(n >> 7 & 127), char(n & 127)}; }
static std::string frame(const char* id, const std::string& d) { return id + sync(d.size()) + std::string(2, '\0') + d; }
static std::string tag(const std::string& frames) { return std::string("ID3\x04\0\0", 6) + sync(frames.size()) + frames; }

TEST("every consecutive ID3 tag is read") {
    const std::string priv = std::string("com.apple.streaming.transportStreamTimestamp\0", 45) + std::string("\0\0\0\x01\0\0\0\x05", 8);
    const std::string data = tag(frame("PRIV", priv)) + tag(frame("TIT2", "\x03Song") + frame("TPE1", "\x03" "Band")) + "\xFF\xF1rest";
    const Id3Info r = parseId3(data);
    CHECK(r.present && r.complete);
    EQ(r.tags, 2); EQ(r.title, "Song"); EQ(r.artist, "Band"); EQ(*r.timestamp90k, 0x100000005ULL); EQ(r.frames.size(), 3u);
}
TEST("frame sizes over 127 bytes follow the tag version") {
    const std::string text = "\x03" + std::string(299, 'x');
    EQ(parseId3(tag(frame("TIT2", text) + frame("TPE1", "\x03" "Band"))).artist, "Band");  // version 4: seven bits per byte
    const std::string f3 = std::string("TIT2\0\0\x01\x2C\0\0", 10) + text + std::string("TPE1\0\0\0\x05\0\0", 10) + "\x03" "Band";
    const Id3Info v3 = parseId3(std::string("ID3\x03\0\0", 6) + sync(f3.size()) + f3);  // version 3: plain
    EQ(v3.artist, "Band"); EQ(v3.title.size(), 299u);
}
TEST("ID3 text encodings become UTF-8") {
    EQ(parseId3(tag(frame("TIT2", std::string("\0\xE9t\xE9", 4)))).title, "\xC3\xA9t\xC3\xA9");
    EQ(parseId3(tag(frame("TIT2", std::string("\x01\xFF\xFEh\0i\0", 7)))).title, "hi");
    EQ(parseId3(tag(frame("TIT2", std::string("\x02\0h\0i", 5)))).title, "hi");
    EQ(parseId3(tag(frame("TIT2", std::string("\x02\xD8\x3D\xDE\x00", 5)))).title, "\xF0\x9F\x98\x80");
}
TEST("cut off and damaged ID3 data is safe") {
    const std::string whole = tag(frame("TIT2", "\x03Song") + frame("TPE1", "\x03" "Band"));
    for (size_t n = 0; n < whole.size(); ++n) CHECK(!(parseId3(std::string_view(whole).substr(0, n)).complete && n >= 10));
    CHECK(!parseId3("").present);
    const Id3Info big = parseId3(std::string("ID3\x04\0\0\x7F\x7F\x7F\x7F", 10) + frame("TIT2", "\x03ok"));
    CHECK(!big.complete); EQ(big.title, "ok");
    const Id3Info over = parseId3(tag(std::string("TIT2\x7F\x7F\x7F\x7F\0\0x", 11)));
    EQ(over.frames.at(0), "TIT2 (damaged)");
}
TEST("ICY blocks are read at the metadata interval") {
    std::string meta = "StreamTitle='Band - Don't Stop';StreamUrl='http://x';";
    meta.resize(64, '\0');
    const std::string body = std::string(10, 'a') + '\0' + std::string(10, 'b') + char(4) + meta + std::string(10, 'c') + '\0';
    const IcyInfo i = parseIcy(body, 10);
    EQ(i.blocks, 3); EQ(i.empty_blocks, 2); EQ(i.stream_title, "Band - Don't Stop"); EQ(i.stream_url, "http://x");
    EQ(parseIcy(body, 0).blocks, 0);
    EQ(parseIcy(body.substr(0, 40), 10).blocks, 1);  // the second block is cut off
}
TEST("free text titles are split at the first separator") {
    const Track t = splitDisplay("A - B - C");
    EQ(t.artist, "A"); EQ(t.title, "B - C");
    EQ(splitDisplay("Morning Show").artist, ""); EQ(splitDisplay("Morning Show").title, "Morning Show");
}
TEST("simple playlists give their first entry") {
    EQ(firstPlaylistEntry("[playlist]\r\nNumberOfEntries=1\r\nFile1=http://h.example/a\r\n"), "http://h.example/a");
    EQ(firstPlaylistEntry("#comment\nhttp://h.example/b\n"), "http://h.example/b");
    EQ(firstPlaylistEntry("[playlist]\nTitle1=x\n"), "");
}
TEST("iHeart fields inside a title are read as fields") {
    Tagged t = readTagged("text=\"Spot Block End\" amgTrackId=\"9876543\"", " ", "length=\"00:00:00\"");  // seen live on 1165
    CHECK(t.fields); EQ(t.item.title, "Spot Block End"); EQ(std::string(segmentClassName(t.item.cls)), "boundary");
    t = readTagged("Animal", "KATSEYE", "song_spot=\"F\" length=\"00:02:45\" spotInstanceId=\"9d8be41f-1a7a-4049-b767-b5f4bcac869f\"");
    CHECK(t.fields); EQ(std::string(segmentClassName(t.item.cls)), "song");
    CHECK(!readTagged("Song", "Band", "").fields); CHECK(!readTaggedIcy("Band - Song").fields); CHECK(!readTaggedIcy("Band- text=\"x\"").fields);
    const Playlist p = parsePlaylist("#EXTM3U\n#EXTINF:9,title=\"text=\\\"Spot Block End\\\" amgTrackId=\\\"9876543\\\"\",artist=\" \",url=\"length=\\\"00:00:00\\\"\"\nx.aac\n");
    EQ(p.segments[0].title, "Spot Block End"); EQ(std::string(segmentClassName(p.segments[0].cls)), "boundary");
}
TEST("M or F without an artist is not a song") {  // seen live on 4257 and 1481
    const Playlist p = parsePlaylist("#EXTM3U\n#EXTINF:9,title=\"TikTok Radio State Farm Promo\",artist=\" \",url=\"song_spot=\\\"F\\\" length=\\\"00:00:30\\\" spotInstanceId=\\\"9d8be41f-1a7a-4049-b767-b5f4bcac869f\\\"\"\nx.aac\n");
    EQ(std::string(segmentClassName(p.segments[0].cls)), "unknown");
    EQ(std::string(segmentClassName(readTagged("", " ", "song_spot=\"M\" length=\"00:00:00\" spotInstanceId=\"-1\"").item.cls)), "boundary");
}
TEST("track entries with a wrong type are marked") {
    json j = json::parse(R"({"artist":null,"title":"T","startTime":1,"endTime":2})");
    CHECK(parseTrack(j)->odd); j["artist"] = "A"; CHECK(!parseTrack(j)->odd); j["title"] = 5; CHECK(parseTrack(j)->odd); j.erase("title"); CHECK(!parseTrack(j)->odd);
}
TEST("byte ranges follow each other") {
    const Playlist p = parsePlaylist("#EXTM3U\n#EXTINF:1,\n#EXT-X-BYTERANGE:100@50\na\n#EXTINF:1,\n#EXT-X-BYTERANGE:70\na\n#EXTINF:1,\n#EXT-X-BYTERANGE:9\nb\n#EXTINF:1,\nc\n#EXTINF:1,\n#EXT-X-BYTERANGE:x@y\nd\n");
    EQ(p.segments[0].range_from, 50); EQ(p.segments[0].range_length, 100); EQ(p.segments[1].range_from, 150); EQ(p.segments[1].range_length, 70); EQ(p.segments[2].range_from, 0); EQ(p.segments[3].range_length, 0); EQ(p.segments[4].range_from, 0); EQ(p.warnings.size(), 2u);
    const Playlist m = parsePlaylist("#EXTM3U\n#EXT-X-MAP:URI=\"i\",BYTERANGE=\"700@40\"\n#EXTINF:1,\na\n#EXT-X-MAP:URI=\"i\"\n#EXTINF:1,\nb\n");
    EQ(m.segments[0].map_from, 40); EQ(m.segments[0].map_length, 700); EQ(m.segments[1].map_length, 0);
    const Playlist big = parsePlaylist("#EXTM3U\n#EXTINF:1,\n#EXT-X-BYTERANGE:999999999999999999\na\n"); EQ(big.segments[0].range_length, 0); EQ(big.warnings.size(), 1u);
    std::string far = "#EXTM3U\n"; for (int i = 0; i < 12; ++i) far += "#EXTINF:1,\n#EXT-X-BYTERANGE:999999999999999999\na\n"; for (int i = 0; i < 12; ++i) far += "#EXTINF:1,\n#EXT-X-BYTERANGE:9007199254740992\nb\n";
    for (const auto& s : parsePlaylist(far).segments) CHECK(s.range_from >= 0 && s.range_length >= 0 && s.range_from <= 1LL << 53);
}
