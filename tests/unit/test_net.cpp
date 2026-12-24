#include "sniff/net.h"
#include "test.h"
using namespace sniff;

static std::string norm(const std::string& s) { Url u; return parseUrl(s, u) ? "refused" : u.str(); }
static std::string join(const std::string& base, const std::string& ref) {
    Url b, u;
    parseUrl(base, b);
    return resolveUrl(b, ref, u) ? "refused" : u.str();
}
static bool blocked(const std::string& s, bool allow = false) {
    Url u;
    CHECK(!parseUrl(s, u));
    return NetPolicy{allow}.check(u).code == ErrorCode::BlockedDestination;
}

TEST("usable addresses are normalized") {
    EQ(norm("HTTPS://Example.COM:443/a"), "https://example.com/a");
    EQ(norm("http://example.com"), "http://example.com/");
    EQ(norm("http://example.com:8000/live?x=1#frag"), "http://example.com:8000/live?x=1");
    EQ(norm("http://example.com/a/../b/./c"), "http://example.com/b/c");
    EQ(norm("http://[2001:4860::8888]/"), "http://[2001:4860::8888]/");
}
TEST("unusable addresses are refused") {
    for (const char* s : {"", "example.com", "ftp://example.com/", "file:///etc/passwd", "http://", "http://user:pw@example.com/",
                          "http://example.com:0/", "http://example.com:70000/", "http://example.com:x/", "http://exa mple.com/",
                          "http://example.com/a\r\nHost: x", "http://ex\xC3\xA4mple.com/", "javascript:alert(1)", "http:///path", "http://[::1/"})
        EQ(std::string(s) + " -> " + norm(s), std::string(s) + " -> refused");
}
TEST("references resolve against the base address") {
    const std::string b = "http://h.example/a/b/c.m3u8?q=1";
    EQ(join(b, "d.aac"), "http://h.example/a/b/d.aac");
    EQ(join(b, "../d.aac?z"), "http://h.example/a/d.aac?z");
    EQ(join(b, "/d.aac"), "http://h.example/d.aac");
    EQ(join(b, "?y=2"), "http://h.example/a/b/c.m3u8?y=2");
    EQ(join(b, "//other.example/d"), "http://other.example/d");
    EQ(join(b, "https://other.example/d"), "https://other.example/d");
    EQ(join(b, "file:///etc/passwd"), "refused");
}
TEST("private and reserved IPv4 ranges are not public") {
    const auto pub = [](int a, int b, int c, int d) { const std::uint8_t x[4] = {std::uint8_t(a), std::uint8_t(b), std::uint8_t(c), std::uint8_t(d)}; return isPublicV4(x); };
    CHECK(!pub(0, 0, 0, 0)); CHECK(!pub(10, 1, 2, 3)); CHECK(!pub(127, 0, 0, 1)); CHECK(!pub(169, 254, 169, 254));
    CHECK(!pub(172, 16, 0, 1)); CHECK(!pub(172, 31, 255, 255)); CHECK(!pub(192, 168, 1, 1)); CHECK(!pub(100, 64, 0, 1)); CHECK(!pub(100, 127, 0, 1));
    CHECK(!pub(192, 0, 0, 1)); CHECK(!pub(192, 0, 2, 1)); CHECK(!pub(198, 18, 0, 1)); CHECK(!pub(198, 19, 0, 1)); CHECK(!pub(198, 51, 100, 1));
    CHECK(!pub(203, 0, 113, 1)); CHECK(!pub(224, 0, 0, 1)); CHECK(!pub(255, 255, 255, 255));
    CHECK(pub(8, 8, 8, 8)); CHECK(pub(172, 15, 0, 1)); CHECK(pub(172, 32, 0, 1)); CHECK(pub(100, 63, 0, 1)); CHECK(pub(100, 128, 0, 1));
    CHECK(pub(192, 167, 0, 1)); CHECK(pub(169, 253, 0, 1)); CHECK(pub(198, 17, 0, 1)); CHECK(pub(198, 20, 0, 1)); CHECK(pub(223, 1, 1, 1));
}
TEST("private and reserved IPv6 forms are refused") {
    for (const char* s : {"http://[::1]/", "http://[::]/", "http://[fe80::1]/", "http://[fc00::1]/", "http://[ff02::1]/", "http://[::ffff:127.0.0.1]/",
                          "http://[::ffff:10.0.0.1]/", "http://[64:ff9b::7f00:1]/", "http://[2002:7f00:1::]/", "http://[2001:db8::1]/", "http://[2001:0:1::1]/", "http://[2001:10::1]/", "http://[2001:20::1]/", "http://[3fff::1]/", "http://[3fff:fff::1]/"})
        if (!blocked(s)) { CHECK(false); std::cout << "    " << s << "\n"; }
    CHECK(!blocked("http://[2606:4700::1111]/"));
    CHECK(!blocked("http://[::ffff:8.8.8.8]/"));
    CHECK(!blocked("http://[2001:200::1]/"));
    CHECK(!blocked("http://[3fff:1000::1]/"));
}
TEST("the destination policy refuses local names and service ports") {
    CHECK(blocked("http://localhost/")); CHECK(blocked("http://localhost./")); CHECK(blocked("http://a.localhost/"));
    CHECK(blocked("http://nas.local/")); CHECK(blocked("http://metadata.google.internal/")); CHECK(blocked("http://router.home.arpa/"));
    CHECK(blocked("http://127.0.0.1/")); CHECK(blocked("http://192.168.1.1:8080/"));
    CHECK(blocked("http://example.com:22/")); CHECK(blocked("http://example.com:1023/"));
    CHECK(!blocked("http://example.com/")); CHECK(!blocked("https://example.com/")); CHECK(!blocked("http://example.com:1024/"));
    CHECK(!blocked("http://notlocal/")); CHECK(!blocked("http://8.8.8.8/"));
    CHECK(!blocked("http://127.0.0.1:22/", true));
}

namespace {
struct Script : Transport {
    std::vector<HttpResponse> replies;
    std::vector<std::string> asked;
    HttpResponse fetchOnce(const HttpRequest& r, const NetPolicy&, const CancelToken&) override {
        asked.push_back(r.url);
        return replies[std::min(asked.size() - 1, replies.size() - 1)];
    }
};
HttpResponse to(const char* loc) { HttpResponse r; r.status = 302; r.headers = {{"location", loc}}; return r; }
HttpResponse ok() { HttpResponse r; r.status = 200; r.body = "x"; return r; }
FetchResult go(Script& s, const char* url = "http://a.example/start") { CancelToken c; HttpRequest q; q.url = url; return fetch(s, q, {}, c); }
}  // namespace

TEST("redirects are followed and recorded") {
    Script s; s.replies = {to("/next"), to("https://b.example/end"), ok()};
    const auto r = go(s);
    CHECK(r.response.ok());
    EQ(r.hops.size(), 3u);
    EQ(r.final_url, "https://b.example/end");
    EQ(r.hops[0].location, "/next");
}
TEST("fragments never reach a transport") {  // every command and the three legacy modes go through fetch()
    Script s; s.replies = {to("/next#rj-tok=SECRET"), to("https://b.example/end?x=1#"), ok()};
    const auto r = go(s, "http://a.example/start#token");
    for (const auto& u : s.asked) CHECK(u.find('#') == std::string::npos);
    EQ(s.asked[0], "http://a.example/start"); EQ(s.asked[1], "http://a.example/next"); EQ(r.final_url, "https://b.example/end?x=1");
}
TEST("a redirect is followed even when its own text broke off") {
    HttpResponse half = to("/next"); half.error = {ErrorCode::Network, "x"}; half.broke = "short"; half.answered = true;
    Script s; s.replies = {half, ok()};
    EQ(go(s).response.status, 200); EQ(s.asked.size(), 2u);
}
TEST("a redirect to a private address is refused before it is requested") {
    for (const char* loc : {"http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://localhost:8787/", "http://a.example:25/"}) {
        Script s; s.replies = {to(loc), ok()};
        const auto r = go(s);
        CHECK(r.response.error.code == ErrorCode::BlockedDestination);
        EQ(s.asked.size(), 1u);
        CHECK(r.response.body.empty());
    }
}
TEST("a redirect to another scheme is refused") {
    Script s; s.replies = {to("file:///etc/passwd")};
    CHECK(go(s).response.error.code == ErrorCode::BadRedirect);
}
TEST("five redirects are allowed and six are not") {
    Script five; five.replies = {to("/1"), to("/2"), to("/3"), to("/4"), to("/5"), ok()};
    CHECK(go(five).response.ok());
    Script six; six.replies = {to("/1"), to("/2"), to("/3"), to("/4"), to("/5"), to("/6"), ok()};
    CHECK(go(six).response.error.code == ErrorCode::TooManyRedirects);
    EQ(six.asked.size(), 6u);
}
TEST("a cancelled request does not start") {
    Script s; s.replies = {ok()};
    CancelToken c; c.cancel();
    HttpRequest q; q.url = "http://a.example/";
    CHECK(fetch(s, q, {}, c).response.error.code == ErrorCode::Cancelled);
    EQ(s.asked.size(), 0u);
}
TEST("a redirect that only a browser saw is still checked") {
    struct Browser : Transport {
        std::string end;
        HttpResponse fetchOnce(const HttpRequest&, const NetPolicy&, const CancelToken&) override {
            HttpResponse r;
            r.status = 200; r.body = "secret"; r.url = end;
            return r;
        }
    } t;
    CancelToken c;
    HttpRequest q;
    q.url = "https://a.example/live";
    t.end = "https://b.example/x?y=1";
    const FetchResult ok = fetch(t, q, {}, c);
    CHECK(ok.response.ok()); EQ(ok.final_url, t.end);
    EQ(ok.hops.size(), 2u); EQ(ok.hops[0].status, 0); EQ(ok.hops[1].status, 200);
    for (const char* bad : {"https://127.0.0.1/", "https://192.168.0.1/", "file:///etc/passwd"}) {
        t.end = bad;
        const FetchResult r = fetch(t, q, {}, c);
        CHECK(static_cast<bool>(r.response.error)); CHECK(r.response.body.empty());
    }
}
