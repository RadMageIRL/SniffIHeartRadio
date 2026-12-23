// Implementation of the fake WinINet. Responses come from the fixture directory
// named by SNIFF_FIXTURE, using the same index.json format as `--replay`.
#include "wininet.h"
#undef Sleep
#undef GetTickCount

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <string>

#include "json.hpp"
using json = nlohmann::json;

namespace {
struct Handle {
    int status = 0;
    std::string body, url, location, content_type;
    size_t pos = 0;
};

const json& fixture() {
    static json j = [] {
        const char* dir = std::getenv("SNIFF_FIXTURE");
        std::ifstream in(std::string(dir ? dir : ".") + "/index.json");
        json v; in >> v; return v;
    }();
    return j;
}

std::string hexBytes(const std::string& h) {
    std::string out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out += static_cast<char>(std::stoi(h.substr(i, 2), nullptr, 16));
    return out;
}

std::string bodyOf(const json& r) {
    if (r.contains("json")) return r["json"].dump();
    if (r.contains("lines")) {
        std::string s;
        for (const auto& l : r["lines"]) s += l.get<std::string>() + "\n";
        return s;
    }
    if (r.contains("hex")) return hexBytes(r["hex"].get<std::string>());
    return r.value("body", std::string());
}

const json* find(const std::string& url) {
    static std::map<std::string, size_t> hits;
    for (const auto& r : fixture()["routes"]) {
        const std::string u = r["url"];
        const bool prefix = r.value("prefix", false);
        if (prefix ? url.rfind(u, 0) == 0 : url == u) {
            if (!r.contains("sequence")) return &r;
            const auto& seq = r["sequence"];
            size_t n = hits[u]++;
            return &seq[n < seq.size() ? n : seq.size() - 1];
        }
    }
    return nullptr;
}
}  // namespace

// The originals call std::time directly; pin it to the fixture clock.
extern "C" __time64_t __cdecl _time64(__time64_t* out) {
    const __time64_t t = fixture().value("now", 0LL);
    if (out) *out = t;
    return t;
}

void shimSleep(DWORD) {}

HINTERNET InternetOpenA(const char*, DWORD, const char*, const char*, DWORD) { return new Handle; }

HINTERNET InternetOpenUrlA(HINTERNET, const char* url, const char*, DWORD, DWORD flags, DWORD_PTR) {
    std::string cur = url;
    for (int hop = 0; hop < 10; ++hop) {
        const json* r = find(cur);
        if (!r || r->contains("error")) { SetLastError(12029); return nullptr; }
        auto* h = new Handle;
        h->status = r->value("status", 200);
        h->url = cur;
        h->body = bodyOf(*r);
        if (r->contains("headers")) {
            h->location = (*r)["headers"].value("Location", std::string());
            h->content_type = (*r)["headers"].value("Content-Type", std::string());
        }
        if (h->status >= 300 && h->status < 400 && !h->location.empty() &&
            !(flags & INTERNET_FLAG_NO_AUTO_REDIRECT)) {
            cur = h->location;
            delete h;
            continue;
        }
        return h;
    }
    SetLastError(12156);
    return nullptr;
}

BOOL InternetReadFile(HINTERNET h, void* buf, DWORD n, DWORD* got) {
    auto* x = static_cast<Handle*>(h);
    const size_t left = x->body.size() - x->pos;
    const DWORD take = static_cast<DWORD>(left < n ? left : n);
    std::memcpy(buf, x->body.data() + x->pos, take);
    x->pos += take;
    *got = take;
    return TRUE;
}

BOOL InternetCloseHandle(HINTERNET h) { delete static_cast<Handle*>(h); return TRUE; }
BOOL InternetSetOptionA(HINTERNET, DWORD, void*, DWORD) { return TRUE; }

static BOOL copyOut(const std::string& s, void* buf, DWORD* len) {
    if (s.empty() || s.size() >= *len) return FALSE;
    std::memcpy(buf, s.c_str(), s.size() + 1);
    *len = static_cast<DWORD>(s.size());
    return TRUE;
}

BOOL InternetQueryOptionA(HINTERNET h, DWORD, void* buf, DWORD* len) {
    return copyOut(static_cast<Handle*>(h)->url, buf, len);
}

BOOL HttpQueryInfoA(HINTERNET h, DWORD what, void* buf, DWORD* len, DWORD*) {
    auto* x = static_cast<Handle*>(h);
    if (what == (HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER)) {
        *static_cast<DWORD*>(buf) = static_cast<DWORD>(x->status);
        return TRUE;
    }
    if (what == HTTP_QUERY_LOCATION) return copyOut(x->location, buf, len);
    return FALSE;
}
