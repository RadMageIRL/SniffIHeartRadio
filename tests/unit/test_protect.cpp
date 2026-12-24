// Encryption, DRM signals and access conditions, on recorded answers with invented keys.
#include "sniff/protect.h"
#include "sniff/diagnostics.h"
#include "test.h"
#include <chrono>
using namespace sniff;

namespace {
std::string unhex(std::string_view h) {
    std::string s;
    const auto v = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (size_t i = 0; i + 1 < h.size(); i += 2) s += static_cast<char>(v(h[i]) << 4 | v(h[i + 1]));
    return s;
}
std::string be(unsigned v, int n) { std::string s; while (n-- > 0) s += static_cast<char>(n > 3 ? 0 : v >> 8 * n & 255); return s; }
std::string box(const char* type, const std::string& in) { return be(static_cast<unsigned>(in.size() + 8), 4) + type + in; }
json look(const char* name, Options o = {}) {
    Error e; CancelToken c;
    auto t = ReplayTransport::open(std::string(FIXTURES) + "/protected", e);
    return runStream({*t, [] { return 1798037400LL; }, c, [](int) {}, {}, {}, {}}, std::string("https://key.example/") + name, o);
}
json seen(const char* name) { return look((std::string(name) + ".m3u8").c_str())["stream"]["protection"]; }
bool asked(const json& d) { for (const auto& x : d["exchanges"]) if (x["label"] == "Decryption key") return true; return false; }
Playlist list(const std::string& s) { return parsePlaylist("#EXTM3U\n" + s); }
json judgeList(const std::string& s, ProtectionInput in = {}) { const Playlist p = list(s); in.media = &p; return protectionJson(in); }
std::string systemsOf(const json& p) { std::string s; for (const auto& x : p["systems"]) s += (x["id"].is_null() ? "?" : x["id"].get<std::string>()) + ":" + x["confidence"].get<std::string>() + " "; return s; }
}  // namespace

TEST("AES-128 CBC matches the published vectors") {  // NIST SP 800-38A, F.2.2
    const std::string key = unhex("2b7e151628aed2a6abf7158809cf4f3c"), iv = unhex("000102030405060708090a0b0c0d0e0f");
    const std::string in = unhex("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7");
    EQ(aesCbcDecrypt(in, key, iv), unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"));
    EQ(aesCbcDecrypt(in + "abc", key, iv).size(), 64u); EQ(aesCbcDecrypt("short", key, iv), ""); EQ(aesCbcDecrypt(in, key + "x", iv), ""); EQ(aesCbcDecrypt(in, key, ""), "");
}
TEST("the IV comes from the tag, or else from the segment number") {
    const auto iv = [](const char* text, long long n) { return segmentIv({"AES-128", "", text, "", ""}, n); };
    EQ(iv("", 258), std::string(14, '\0') + "\1\2"); EQ(iv("0x0102", 9), std::string(14, '\0') + "\1\2"); EQ(iv("0X000102030405060708090a0B0c0D0e0F", 9), unhex("000102030405060708090a0b0c0d0e0f"));
    for (const char* bad : {"0x", "12", "0xZZ", "x0", "0x000102030405060708090a0b0c0d0e0f00", "0"}) EQ(iv(bad, 9), "");
}
TEST("key systems are known by name and by id, and nothing else is") {
    EQ(keySystem("").id, "identity"); EQ(keySystem("Identity").id, "identity"); EQ(keySystem("com.apple.streamingkeydelivery").id, "fairplay"); EQ(keySystem("urn:uuid:EDEF8BA9-79D6-4ACE-A3C8-27DCD51D21ED").id, "widevine");
    EQ(keySystem("com.microsoft.playready").id, "playready"); EQ(keySystem("9a04f079-9840-4286-ab92-e65be0885f95").id, "playready"); EQ(keySystem("com.example").id, ""); EQ(keySystem("com.widevine.alphabet").id, "");
    CHECK(keySystem("com.widevine").drm); CHECK(!keySystem("identity").drm); CHECK(!keySystem("org.w3.clearkey").drm); CHECK(!keySystem("com.example").drm);
}
TEST("key tags stay in force until the next one with the same format") {
    const Playlist p = list("#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"a\"\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"b\",KEYFORMAT=\"com.widevine\"\n#EXTINF:1,\n1\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"c\",KEYFORMAT=\"identity\"\n#EXTINF:1,\n2\n#EXT-X-KEY:METHOD=NONE\n#EXTINF:1,\n3\n#EXT-X-KEY:URI=\"d\"\n#EXTINF:1,\n4\n#EXT-X-SESSION-KEY:METHOD=AES-128,URI=\"e\"\n");
    EQ(json(p.segments[0].keys), json({0, 1})); EQ(json(p.segments[1].keys), json({2, 1})); CHECK(p.segments[2].keys.empty()); EQ(p.segments[2].key_method, "");
    EQ(p.segments[3].key_method, "not stated"); EQ(p.warnings.size(), 1u); EQ(p.session_keys.size(), 1u); EQ(p.keys.size(), 4u);
}
TEST("an ordinary key is used, and only audio proves it") {
    json d = look("open.m3u8"), p = d["stream"]["protection"];
    EQ(p["class"], "encrypted"); EQ(p["confidence"], "confirmed"); EQ(p["key_endpoint"]["state"], "accessible"); EQ(p["decryption"]["verified"], true); EQ(p["iv"], "derived"); EQ(p["inspection"]["how"], "decrypted"); EQ(p["systems"].size(), 0u);
    EQ(d["now_playing"]["title"], "Christmas Canon"); EQ(d["stream"]["audio"]["result"], "match");
    p = seen("stated"); EQ(p["iv"], "explicit"); EQ(p["decryption"]["iv_fits"], true); EQ(p["keys"][0]["versions"], "1"); EQ(p["keys"][0]["format_stated"], true);
    p = seen("offset"); EQ(p["decryption"]["verified"], true); EQ(p["decryption"]["iv_fits"], false);
    EQ(seen("ranged")["decryption"]["iv_fits"], true);  // another part of the file arrived, so its start says nothing about the IV
    d = look("wrongkey.m3u8"); p = d["stream"]["protection"];
    EQ(p["key_endpoint"]["state"], "accessible"); EQ(p["decryption"]["attempted"], true); EQ(p["decryption"]["verified"], false); EQ(p["confidence"], "declared"); EQ(p["inspection"]["possible"], false); EQ(d["stream"]["audio"]["result"], "unsupported");
}
TEST("a key that opens a container without sound proves the key, not the audio") {
    json s = look("picture.m3u8")["stream"], p = s["protection"];
    EQ(p["confidence"], "confirmed"); EQ(p["decryption"]["verified"], true); EQ(p["inspection"]["how"], "container_only"); CHECK(p["note"].get<std::string>().find("opens the data") != std::string::npos);
    EQ(s["audio"]["result"], "unverified"); EQ(s["audio"]["reason"], "label_only"); CHECK(s["audio"]["note"].get<std::string>().find("cannot be read") == std::string::npos);
}
TEST("sound that starts late is found with one more request") {
    struct Cut : Transport {  // a server that honors ranges
        std::unique_ptr<ReplayTransport> in; std::vector<std::string> ranges;
        HttpResponse fetchOnce(const HttpRequest& q, const NetPolicy& n, const CancelToken& c) override {
            HttpRequest whole = q; whole.max_body = 1 << 20; whole.enough = nullptr;
            HttpResponse r = in->fetchOnce(whole, n, c);
            for (const auto& [k, v] : q.headers) if (k == "Range") { ranges.push_back(v); r.status = 206; r.body.resize(std::min<size_t>(r.body.size(), std::stoul(v.substr(8)) + 1)); }
            return r;
        }
    } t;
    Error e; CancelToken c; t.in = ReplayTransport::open(std::string(FIXTURES) + "/protected", e);
    const auto run = [&](const char* name) { t.ranges.clear(); return runStream({t, [] { return 1798037400LL; }, c, [](int) {}, {}, {}, {}}, std::string("https://key.example/") + name, {})["stream"]; };
    json s = run("late.m3u8");
    EQ(json(t.ranges), json({"bytes=0-16383", "bytes=0-524287"})); EQ(s["audio"]["result"], "match"); EQ(s["audio"]["format"], "AAC in MPEG-TS"); EQ(s["protection"]["inspection"]["how"], "decrypted"); EQ(s["protection"]["decryption"]["iv_fits"], true);
    run("open.m3u8"); EQ(t.ranges.size(), 1u);
    run("picture.m3u8"); EQ(t.ranges.size(), 1u);  // a short segment has nothing more to read
}
TEST("no key is asked for when DRM is named anywhere") {
    json d = look("session.m3u8"); EQ(d["stream"]["protection"]["class"], "drm"); CHECK(!asked(d)); EQ(d["stream"]["protection"]["key_endpoint"]["state"], "not_checked");
    d = look("boxed.m3u8"); EQ(systemsOf(d["stream"]["protection"]), "widevine:confirmed playready:confirmed "); CHECK(!asked(d));
}
TEST("an open start says nothing about an encrypted newest part") {
    const json d = look("halfopen.m3u8"), s = d["stream"];
    EQ(s["protection"]["class"], "encrypted"); EQ(s["protection"]["confidence"], "declared"); EQ(s["protection"]["decryption"]["attempted"], false); EQ(s["audio"]["result"], "unsupported");
    CHECK(s["audio"]["note"].get<std::string>().find("start of the file") != std::string::npos); EQ(s["segment"]["id3"]["present"], false); CHECK(d["now_playing"]["title"] != "Christmas Canon"); CHECK(!d["warnings"].empty());
}
TEST("a missing initialization section is mentioned") {
    const json s = look("noinit.m3u8")["stream"];
    EQ(s["protection"]["class"], "not_signaled"); CHECK(s["protection"]["note"].get<std::string>().find("initialization section") != std::string::npos); EQ(s["audio"]["reason"], "unreadable"); EQ(s["audio"]["result"], "unverified");
}
TEST("license data and keys stay out of kept bodies") {
    for (const char* name : {"multi.m3u8", "boxed.m3u8", "manifest.mpd", "session.m3u8", "open.m3u8"}) {
        const std::string all = look(name).dump();
        for (const char* x : {"FIXTURE", "46495854555245", "RklYVFVSRV", "46495854", "46697874"}) CHECK(all.find(x) == std::string::npos);
    }
}
TEST("a closed key server is access control, not DRM") {
    json p = seen("login");
    EQ(p["class"], "encrypted"); EQ(p["key_endpoint"]["state"], "authorization_required"); EQ(p["authorization"][0]["required"], true); EQ(p["authorization"][0]["scheme"], "Basic"); CHECK(p.dump().find("FIXTUREREALM") == std::string::npos);
    p = seen("refused"); EQ(p["class"], "encrypted"); EQ(p["key_endpoint"]["state"], "refused"); CHECK(p["authorization"][0]["required"].is_null());
    p = seen("page"); EQ(p["class"], "encrypted"); EQ(p["key_endpoint"]["state"], "unusable"); EQ(p["decryption"]["attempted"], false);
    p = look("members?exp=1798040000&sig=FIXTURESIGNATURE")["stream"]["protection"];
    EQ(p["class"], "unchecked"); EQ(p["authorization"][0]["scheme"], "Bearer"); EQ(p["tokens"][0]["parameters"], json({"sig"})); EQ(p["tokens"][0]["expires_at"], isoUtc(1798040000)); CHECK(p.dump().find("FIXTURE") == std::string::npos);
}
TEST("DRM is named only on evidence, and no license is asked for") {
    json d = look("fairplay.m3u8");
    EQ(d["stream"]["protection"]["class"], "drm"); EQ(systemsOf(d["stream"]["protection"]), "fairplay:declared "); CHECK(!asked(d)); CHECK(d.dump().find("FIXTUREASSET") == std::string::npos);
    d = look("multi.m3u8");
    EQ(systemsOf(d["stream"]["protection"]), "widevine:confirmed playready:confirmed "); EQ(d["stream"]["protection"]["scheme"], "cenc"); EQ(d["stream"]["protection"]["iv"], "in_container"); EQ(d["stream"]["protection"]["confidence"], "confirmed"); CHECK(!asked(d));
    CHECK(d.dump().find("RklYVFVSRV") == std::string::npos);
    d = look("unknown.m3u8");
    EQ(d["stream"]["protection"]["class"], "unidentified"); CHECK(d["stream"]["protection"]["systems"][0]["drm"].is_null()); CHECK(!asked(d));
    d = look("manifest.mpd");
    EQ(d["error"]["code"], "unsupported"); EQ(systemsOf(d["stream"]["protection"]), "widevine:declared "); EQ(d["stream"]["protection"]["scheme"], "cbcs");
    EQ(systemsOf(judgeList("#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://x\"\n#EXTINF:1,\n1\n")), "fairplay:inferred ");
    const json mixed = judgeList("#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"k\"\n#EXT-X-KEY:METHOD=SAMPLE-AES,KEYFORMAT=\"com.widevine\"\n#EXTINF:1,\n1\n");
    EQ(mixed["class"], "drm"); CHECK(mixed["note"].get<std::string>().find("ordinary key is offered") != std::string::npos);
}
TEST("nothing found is not the same as nothing there") {
    ProtectionInput in; in.read = true;
    EQ(protectionJson(in)["class"], "not_signaled"); EQ(protectionJson(in)["confidence"], "unavailable");
    in = {}; in.blocked = "x"; in.by_browser = true;
    const json p = protectionJson(in); EQ(p["class"], "unchecked"); EQ(p["browser_blocked"], true); CHECK(p["note"].get<std::string>().find("says nothing about protection") != std::string::npos);
    Options o; o.inspect_id3 = false;
    const json d = look("open.m3u8", o); EQ(d["stream"]["protection"]["class"], "encrypted"); EQ(d["stream"]["protection"]["confidence"], "declared"); CHECK(!asked(d));
}
TEST("a playlist can be wrong about encryption") {
    const json d = look("untrue.m3u8"), p = d["stream"]["protection"];
    EQ(p["class"], "clear"); EQ(p["inspection"]["how"], "clear"); EQ(d["stream"]["audio"]["result"], "match"); CHECK(!asked(d));
    EQ(seen("sample")["inspection"]["how"], "headers_only"); EQ(seen("sample")["class"], "encrypted"); EQ(seen("sample")["key_endpoint"]["state"], "accessible"); EQ(seen("sample")["decryption"]["attempted"], false);
}
TEST("rotation and changes are counted") {
    const json g = seen("rotating")["segments"];
    EQ(g["encrypted"], 3); EQ(g["clear"], 1); EQ(g["distinct_keys"], 2); EQ(g["key_changes"], 1); EQ(g["encryption_changes"], 2); EQ(g["rotating"], true);
    EQ(seen("open")["segments"]["rotating"], false);
    const json p = judgeList("#EXT-X-KEY:METHOD=AES-128,URI=\"k\"\n#EXTINF:1,\n1\n#EXT-X-KEY:METHOD=NONE\n#EXTINF:1,\n2\n");
    CHECK(p["note"].get<std::string>().find("newest segment itself is not encrypted") != std::string::npos); EQ(judgeList("#EXTINF:1,\n1\n")["segments"]["rotating"], json(nullptr));
}
TEST("marks in the media data are found") {
    const std::string pssh = box("pssh", be(0, 4) + unhex("edef8ba979d64acea3c827dcd51d21ed") + be(0, 4));
    const auto init = [&](const std::string& scheme, int on) {
        const std::string sinf = box("sinf", box("frma", "ac-3") + box("schm", be(0, 4) + scheme + be(0, 4)) + box("schi", box("tenc", be(0, 6) + static_cast<char>(on) + '\0' + std::string(16, 'k'))));
        const std::string entry = box("enca", std::string(16, '\0') + be(2, 2) + be(16, 2) + be(0, 4) + be(48000, 2) + be(0, 2) + sinf);
        return box("ftyp", "iso6") + box("moov", pssh + box("trak", box("mdia", box("minf", box("stbl", box("stsd", be(0, 4) + be(1, 4) + entry))))));
    };
    AudioFormat f = detectAudio(init("cbcs", 1));
    CHECK(f.protection.encrypted); EQ(f.protection.scheme, "cbcs"); EQ(f.protection.iv_size, 0); EQ(f.codec, "ac-3"); EQ(json(f.protection.systems), json({"edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"}));
    CHECK(!detectAudio(init("cenc", 0)).protection.encrypted);
    const std::string whole = init("cbcs", 1);
    for (size_t n = 0; n < whole.size(); ++n) { detectAudio(std::string(whole.substr(0, n))); std::string x = whole; x[n] = '\xFF'; detectAudio(x); }
    ProtectionInput in; in.raw = f; in.read = true;
    EQ(protectionJson(in)["class"], "drm"); in.raw.protection.systems = {"1077efec-c0b2-4d02-ace3-3c1e52e2fb4b"}; EQ(protectionJson(in)["class"], "encrypted"); EQ(protectionJson(in)["confidence"], "confirmed");
    in.raw = {}; in.raw.protection.scrambled = true; EQ(protectionJson(in)["class"], "unidentified");
}
TEST("addresses keep their token names and lose the values") {
    AddressTokens t = addressTokens("https://a/x.m3u8?rj-ttl=5&rj-tok=SECRET&user=1"); EQ(json(t.names), json({"rj-tok"})); EQ(t.lifetime, 5); EQ(t.expires, 0);
    t = addressTokens("https://a/x?hdnts=st=1~exp=1798040000~acl=/*~hmac=ab"); EQ(json(t.names), json({"hdnts"})); EQ(t.expires, 1798040000);
    EQ(addressTokens("https://a/x?token=a&expires=1798040000000").expires, 1798040000); EQ(addressTokens("https://a/x?expires=1798040000").expires, 0); CHECK(addressTokens("https://a/x?token=").names.empty()); CHECK(addressTokens("https://a/token=1").names.empty());
    EQ(safeKeyUri("https://u:p@h/k?token=1"), "https://h/k?REDACTED"); EQ(safeKeyUri("skd://asset"), "skd: (asset name not shown)"); CHECK(safeKeyUri("DATA:;base64,QUJD").find("QUJD") == std::string::npos); EQ(safeKeyUri("https://h/k"), "https://h/k"); EQ(safeKeyUri("k:1"), "k: (address not shown)"); EQ(safeKeyUri("data:,ab"), "data: (embedded, 8 characters, not shown)"); EQ(safeKeyUri("a/b:c"), "a/b:c");
    for (const char* bad : {" data:;base64,SECRET", "\tskd://SECRET", "\x01" "data:SECRET", "blob:SECRET", "com.example+x:SECRET"}) CHECK(safeKeyUri(bad).find("SECRET") == std::string::npos);
    CHECK(hideKeyUris("#EXT-X-KEY:X-URI=\"a\",URI=\"data:;base64,SECRET\"\n").find("SECRET") == std::string::npos); CHECK(hideKeyUris("#EXTM3U\r#EXT-X-KEY:METHOD=AES-128,URI=\"data:SECRET\"").find("SECRET") == std::string::npos);
    const std::string signed_url = "https://a/s?hdnts=st=1~exp=2~acl=/*~hmac=SECRET&X-Amz-Signature=SECRET&policy=SECRET&jwt=SECRET&md5=SECRET&st=SECRET&playtoken=SECRET&Key-Pair-Id=SECRET&hash=SECRET&auth_token=SECRET&n=1";
    CHECK(redact(signed_url).find("SECRET") == std::string::npos); CHECK(redact(signed_url).find("&n=1") != std::string::npos); EQ(addressTokens(signed_url).names.size(), 8u);
    EQ(hideKeyUris("#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"k?a=1\",IV=0x1\r\nseg?a=1\n"), "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"k?REDACTED\",IV=0x1\r\nseg?a=1\n");
    for (const char* bad : {"#EXT-X-KEY:URI=\"data:SECRET", "#EXT-X-KEY:URI=data:SECRET\n", "#EXT-X-SESSION-KEY:URI=\"skd://SECRET\n\"", "#EXT-X-KEY:URI="}) CHECK(hideKeyUris(bad).find("SECRET") == std::string::npos);
}
TEST("a manifest full of tags is read once") {
    std::string s = "<MPD>"; while (s.size() < 4000000) s += "ContentProtection "; s += ">";
    EQ(readManifest("<MPD><ContentProtection schemeIdUri=\"urn:uuid:1\" note=\"ContentProtection schemeIdUri='urn:uuid:2'\">").protections, 1);
    const auto t = std::chrono::steady_clock::now(); EQ(readManifest(s).protections, 0); CHECK(std::chrono::steady_clock::now() - t < std::chrono::seconds(5));
}
TEST("damaged playlists and manifests are survived") {
    for (const std::string& s : {std::string("#EXT-X-KEY:\n"), std::string("#EXT-X-KEY:METHOD=\n"), std::string("#EXT-X-KEY:METHOD=AES-128\n"), std::string("#EXT-X-KEY:METHOD=AES-128,URI=\"\n"), std::string("#EXT-X-KEY:METHOD=AES-128,IV=0xQQ,URI=\"data:;base64,!!\"\n"),
                                 "#EXT-X-KEY:METHOD=AES-128,URI=\"" + std::string(70000, 'u') + "\"\n", std::string("#EXT-X-KEY:METHOD=\xFF\xFE\x1b[2J,KEYFORMAT=\"\x01\"\n")}) {
        const json p = judgeList(s + "#EXTINF:1,\n1\n");
        EQ(p["keys"].size(), 1u); CHECK(p["class"] != "drm"); CHECK(p["class"] != "clear"); CHECK(p.dump(-1, ' ', false, json::error_handler_t::replace).find('\x1b') == std::string::npos);
    }
    EQ(judgeList("#EXT-X-KEY:METHOD=AES-128,IV=0xQQ,URI=\"k\"\n#EXTINF:1,\n1\n")["iv"], "invalid");
    std::string many;
    for (int i = 0; i < 12000; ++i) many += "#EXT-X-KEY:METHOD=AES-128,URI=\"" + std::to_string(i) + "\"\n#EXTINF:1,\n" + std::to_string(i) + "\n";
    const Playlist p = list(many); EQ(p.keys.size(), 10000u); EQ(p.segments.size(), 5000u); CHECK(!p.warnings.empty());
    const std::string mpd = "<MPD><ContentProtection schemeIdUri='urn:uuid:9A04F079-9840-4286-AB92-E65BE0885F95' value='x'></ContentProtection><ContentProtection schemeIdUri=\"urn:mpeg:dash:mp4protection:2011\" value=\"cenc\"/></MPD>";
    const Manifest m = readManifest(mpd); EQ(m.protections, 2); EQ(m.scheme, "cenc"); EQ(m.systems.size(), 1u); CHECK(!readManifest("<html>ContentProtection").dash);
    for (size_t n = 0; n < mpd.size(); ++n) readManifest(std::string(mpd.substr(0, n)));
}
TEST("the protection section always has the same fields") {
    std::string first;
    for (const char* n : {"open.m3u8", "fairplay.m3u8", "manifest.mpd", "members?exp=1798040000&sig=FIXTURESIGNATURE", "nothing"}) {
        const json p = look(n)["stream"]["protection"];
        std::string keys;
        for (const auto& [k, v] : p.items()) keys += k + " ";
        if (first.empty()) first = keys;
        EQ(keys, first);
    }
    EQ(first, "authorization browser_blocked class confidence decryption evidence headers_hidden inspection iv key_endpoint keys methods note scheme segments systems tokens ");
}
TEST("keys and tokens reach no report") {
    for (const char* n : {"open", "stated", "wrongkey", "login", "page", "multi", "fairplay"}) {
        const json d = look((std::string(n) + ".m3u8").c_str());
        for (const std::string& s : {d.dump(), renderText(d, 2), renderMarkdown(d), renderCsv(d)})
            for (const char* secret : {"fixture-key-000", "666978747572652d6b6579", "FIXTURE", "RklYVFVSRV"}) CHECK(s.find(secret) == std::string::npos);
    }
    const std::string csv = renderCsv(look("multi.m3u8")); CHECK(csv.find("Google Widevine; Microsoft PlayReady") != std::string::npos); CHECK(csv.find(",drm,confirmed,") != std::string::npos);
}
