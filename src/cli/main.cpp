#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <map>

#include "cli.h"
#include "version.h"

#ifdef _WIN32
#include <windows.h>

#include <fcntl.h>
#include <io.h>
#endif

namespace sniff {

CancelToken g_interrupt;

std::unique_ptr<Transport> Transports::open(Clock& clock, Error& err) const {
    if (replay_dir.empty()) { clock = systemNow; return makeCurlTransport(); }
    auto t = ReplayTransport::open(replay_dir, err);
    if (!t) return nullptr;
    const long long now = t->now() > 0 ? t->now() : systemNow();
    clock = [now] { return now; };
    return t;
}

namespace {

struct Command { const char* name; const char* args; const char* summary; const char* detail; };
const Command kCommands[] = {
    {"station", "<station>", "Identify an iHeart station",
     "Looks up the station name, market, call letters and stream addresses.\n\n"
     "  --save              Store the confirmed station in the cache shared with RE-MOCT\n"},
    {"metadata", "<station|url>", "Find what is playing, and where that answer comes from",
     "Reads the segment ID3 tags, the playlist, ICY metadata and the iHeart API, then ranks the answers.\n"
     "The titles of a complete playlist are listed as history, not as playing now.\n\n"
     "  --all-endpoints     Also try the alternate API addresses the original sniffer used\n"
     "  --no-id3            Do not read the newest segment, so no ID3 tags and no format check of it\n"
     "  --save              Store the confirmed station in the cache shared with RE-MOCT\n"},
    {"stream", "<station|url>", "Inspect a stream: redirects, playlists, segments, audio format, ICY and ID3",
     "Works with HLS, Shoutcast and Icecast streams, and with PLS and M3U files that point at one.\n"
         "Compares the declared audio format with the data, and shows encryption, DRM signals and logins.\n"
         "Tells live playlists, recordings and stopped streams apart. A playlist with an end tag is read twice.\n"
         "Shows where a failed transfer ended and why a certificate was refused.\n"
         "An ordinary key is read the way a player reads it, only to check the audio. Licenses are never requested.\n\n"
     "  --no-id3            Do not read the newest segment, so no ID3 tags and no format check of it\n"},
    {"latency", "<station|url>", "Measure response times and live edge movement",
     "Also watches whether a playlist moves, grows, stalls or contradicts its own tags.\n\n"
     "  --samples N         Number of samples, 1 to 120 (default 5)\n"
     "  --interval SEC      Seconds between samples, 2 to 300 (default 5)\n"
     "  --compare URL       Second playlist; reports how far its live edge is ahead\n"},
    {"handshake", "<station|url>", "Show each redirect hop a stream request goes through",
     "  --player-params     Also send the iHeart web player query string with random identifiers\n"},
    {"monitor", "<station|url>", "Watch now-playing changes until stopped",
     "Prints a line when the answer changes. With --format json, prints one JSON object per line.\n\n"
     "  --interval SEC      Seconds between checks, 5 to 300 (default 15)\n"
     "  --count N           Stop after N checks\n"
     "  --duration SEC      Stop after this many seconds (default: run until Ctrl+C)\n"},
    {"report", "<station|url>", "Run metadata, stream and latency checks and write one report",
     "Uses Markdown unless --format says otherwise.\n\n"
     "  --samples N         Latency samples, 1 to 120 (default 3)\n"
     "  --interval SEC      Seconds between samples, 2 to 300 (default 2)\n"},
    {"cache", "[list|path]", "Show the station cache shared with RE-MOCT",
     "Lists stored stations and flags entries that RE-MOCT cannot use.\n\n"
     "  --cache-file PATH   Read another cache file\n"},
    {"serve", "", "Start the local web interface",
     "Listens on this computer only.\n\n"
     "  --port N            Port (default 8787, 0 picks a free one)\n"
     "  --bind ADDRESS      Loopback address to listen on (default 127.0.0.1)\n"
     "  --allow-origin URL  Let the pages of one other site use this service\n"
     "  --data-dir PATH     Where saved stations and history are kept\n"
     "  --no-history        Keep nothing on disk\n"},
    {"version", "", "Show version and library information", ""},
    {"help", "[command]", "Show help for a command", ""},
};

const char* const kCommon =
    "Common options:\n"
    "  -f, --format FMT    text, json, csv or md (default text)\n"
    "  -o, --output FILE   Write the result to a file. Existing files are kept unless --force is given\n"
    "      --force         Allow --output to replace a file\n"
    "  -t, --timeout SEC   Limit for each request, 1 to 120 (default 8)\n"
    "      --connect-timeout SEC   Limit for connecting (default: same as --timeout)\n"
    "  -v, --verbose       List requests. Use twice to include response bodies\n"
    "  -q, --quiet         Print nothing except errors. The exit code still reports the result\n"
    "      --allow-private Allow private and local network addresses\n"
    "      --user-agent S  Send another User-Agent\n"
    "      --replay DIR    Use recorded responses instead of the network\n";

const char* const kExits =
    "Exit codes:\n"
    "  0 success   1 no data   2 usage   3 network failure   4 upstream refused or sent bad data\n"
    "  5 blocked address   6 timeout   7 file error   130 interrupted\n";

void usage(FILE* f) {
    std::fprintf(f, "%s %s\nDiagnostics for radio streams and iHeart station metadata.\n\nUsage: SniffIHeartRadio <command> [arguments] [options]\n\nCommands:\n",
                 kProductName, kVersion);
    for (const auto& c : kCommands) std::fprintf(f, "  %-10s %-15s %s\n", c.name, c.args, c.summary);
    std::fprintf(f, "\nOriginal modes:\n"
                    "  -S <url>   exhaustive API sniff (explore/diagnose)\n"
                    "  -M <url>   module test (exercise IHeartRadio resolve+poll)\n"
                    "  -P <url>   playlist dump (EXTINF lines -- check for inline song metadata)\n\n%s\n%s\n"
                    "Example: SniffIHeartRadio metadata https://stream.revma.ihrhls.com/zc4366/hls.m3u8\n", kCommon, kExits);
}

int commandHelp(const std::string& name) {
    for (const auto& c : kCommands)
        if (name == c.name) {
            std::printf("%s\n\nUsage: SniffIHeartRadio %s %s [options]\n\n%s", c.summary, c.name, c.args, c.detail);
            if (*c.detail) std::printf("\n%s", kCommon);
            return kOk;
        }
    std::fprintf(stderr, "Unknown command: %s\n", printable(name).c_str());
    return kUsage;
}

int exitFor(const json& d) {
    const std::string s = getString(d, "status");
    if (s == "ok" || s == "partial") return kOk;
    if (s == "no_data") return kNoData;
    if (s == "cancelled") return kInterrupted;
    const std::string c = getString(d["error"], "code");
    if (c == "invalid_input") return kUsage;
    if (c == "blocked_destination") return kBlocked;
    if (c == "timeout") return kTimeout;
    if (c == "io") return kIo;
    if (c == "dns" || c == "connect" || c == "tls" || c == "network") return kNetwork;
    return kUpstream;
}

int fail(const std::string& m) {
    std::fprintf(stderr, "%s\nRun 'SniffIHeartRadio help' for usage.\n", printable(m).c_str());
    return kUsage;
}

int run(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    // The original accepted a mode and a URL as the first two arguments and ignored the rest.
    if (!args.empty() && (args[0] == "-S" || args[0] == "-M" || args[0] == "-P")) {
        if (args.size() < 2) { usage(stderr); return kUsage; }
        Transports t;
        if (args.size() >= 4 && args[2] == "--replay") t.replay_dir = args[3];
        return runLegacy(args[0], args[1], t);
    }
    if (args.empty()) { usage(stderr); return kUsage; }
    if (args[0] == "-h" || args[0] == "--help") { usage(stdout); return kOk; }
    if (args[0] == "--version") args[0] = "version";
    const std::string cmd = args[0];
    const Command* known = nullptr;
    for (const auto& c : kCommands) if (cmd == c.name) known = &c;
    if (!known) return fail("Unknown command: " + cmd);

    std::vector<std::string> pos;
    std::map<std::string, std::string> opt;
    int verbose = 0;
    static const std::map<std::string, std::string> valued = {
        {"-f", "format"}, {"--format", "format"}, {"-o", "output"}, {"--output", "output"}, {"-t", "timeout"}, {"--timeout", "timeout"},
        {"--connect-timeout", "connect-timeout"}, {"--user-agent", "user-agent"}, {"--replay", "replay"}, {"--samples", "samples"},
        {"--interval", "interval"}, {"--compare", "compare"}, {"--count", "count"}, {"--duration", "duration"},
        {"--cache-file", "cache-file"}, {"--port", "port"}, {"--bind", "bind"}, {"--data-dir", "data-dir"},
        {"--allow-origin", "allow-origin"}};
    static const std::map<std::string, std::string> flags = {
        {"--force", "force"}, {"-q", "quiet"}, {"--quiet", "quiet"}, {"--allow-private", "allow-private"}, {"--save", "save"},
        {"--all-endpoints", "all-endpoints"}, {"--no-id3", "no-id3"}, {"--player-params", "player-params"}, {"--no-history", "no-history"}};
    // Options that only some commands understand.
    static const std::map<std::string, std::string> only = {
        {"samples", "latency report"}, {"interval", "latency monitor report"}, {"compare", "latency"}, {"count", "monitor"},
        {"duration", "monitor"}, {"port", "serve"}, {"bind", "serve"}, {"data-dir", "serve"}, {"allow-origin", "serve"}, {"no-history", "serve"},
        {"save", "station metadata"}, {"all-endpoints", "metadata"}, {"no-id3", "metadata stream report"},
        {"player-params", "handshake"}, {"cache-file", "cache station metadata serve"}};
    for (size_t i = 1; i < args.size(); ++i) {
        std::string a = args[i], inline_value;
        bool has_inline = false;
        if (a.rfind("--", 0) == 0)
            if (const size_t eq = a.find('='); eq != std::string::npos) { inline_value = a.substr(eq + 1); a = a.substr(0, eq); has_inline = true; }
        std::string name;
        if (a == "-h" || a == "--help") return commandHelp(cmd);
        if (a == "-v" || a == "--verbose") { ++verbose; continue; }
        if (a == "-vv") { verbose += 2; continue; }
        if (const auto v = valued.find(a); v != valued.end()) {
            if (!has_inline && ++i >= args.size()) return fail("Missing value for " + a);
            opt[name = v->second] = has_inline ? inline_value : args[i];
        } else if (const auto f = flags.find(a); f != flags.end() && !has_inline) {
            opt[name = f->second] = "1";
        } else if (a.size() > 1 && a[0] == '-') {
            return fail("Unknown option: " + a);
        } else {
            pos.push_back(args[i]);
            continue;
        }
        if (const auto o = only.find(name); o != only.end() && (" " + o->second + " ").find(" " + cmd + " ") == std::string::npos)
            return fail("The " + cmd + " command does not use " + a);
    }

    std::string bad;
    const auto number = [&](const char* key, int def, int lo, int hi) {
        const auto it = opt.find(key);
        if (it == opt.end()) return def;
        const std::string& s = it->second;
        if (s.empty() || s.size() > 7 || s.find_first_not_of("0123456789") != std::string::npos || std::stoi(s) < lo || std::stoi(s) > hi) {
            if (bad.empty()) bad = "--" + std::string(key) + " must be a whole number from " + std::to_string(lo) + " to " + std::to_string(hi);
            return def;
        }
        return std::stoi(s);
    };
    Options o;
    o.timeout_ms = number("timeout", 8, 1, 120) * 1000;
    o.connect_timeout_ms = number("connect-timeout", o.timeout_ms / 1000, 1, 120) * 1000;
    o.user_agent = opt["user-agent"];
    if (o.user_agent != printable(o.user_agent)) return fail("--user-agent contains control characters");
    o.policy.allow_private = opt.count("allow-private") > 0;
    o.all_endpoints = opt.count("all-endpoints") > 0;
    o.inspect_id3 = opt.count("no-id3") == 0;
    o.player_params = opt.count("player-params") > 0;
    o.compare_url = opt["compare"];
    o.samples = number("samples", cmd == "report" ? 3 : 5, 1, 120);
    o.interval_ms = number("interval", cmd == "monitor" ? 15 : cmd == "report" ? 2 : 5, cmd == "monitor" ? 5 : 2, 300) * 1000;
    o.max_ticks = number("count", 0, 1, 1000000);
    o.max_seconds = number("duration", 0, 1, 604800);
    const int port = number("port", 8787, 0, 65535);
    if (!bad.empty()) return fail(bad);
    std::string format = opt.count("format") ? lower(opt["format"]) : cmd == "report" ? "md" : "text";
    if (format == "markdown") format = "md";
    if (format != "text" && format != "json" && format != "csv" && format != "md") return fail("Unknown format: " + format);
    const bool quiet = opt.count("quiet") > 0;
    const std::string cache_path = opt["cache-file"].empty() ? StationCache::defaultPath() : opt["cache-file"];
    Transports transports{opt["replay"]};

    if (cmd == "help") {
        if (pos.empty()) { usage(stdout); return kOk; }
        return commandHelp(pos[0]);
    }
    if (cmd == "version") {
        std::printf("%s %s\n%s\n", kProductName, kVersion, transportVersion().c_str());
        return kOk;
    }
    if (cmd == "serve") {
        if (!pos.empty()) return fail("Unexpected argument: " + pos[0]);
        ServeOptions s;
        s.port = port;
        if (!opt["bind"].empty()) s.bind = opt["bind"];
        s.data_dir = opt["data-dir"].empty() ? defaultDataDir() : opt["data-dir"];
        s.cache_path = cache_path;
        s.allow_origin = opt["allow-origin"];
        s.allow_private = o.policy.allow_private;
        s.history = opt.count("no-history") == 0;
        s.verbose = verbose > 0;
        s.transports = transports;
        return runServer(s);
    }

    const std::string out_path = opt["output"];
    std::error_code ec;
    if (!out_path.empty() && std::filesystem::exists(out_path, ec) && !opt.count("force")) {
        std::fprintf(stderr, "%s already exists. Use --force to replace it.\n", out_path.c_str());
        return kIo;
    }
    const auto emit = [&](const json& d) {
        if (quiet && out_path.empty()) return true;
        const std::string text = format == "json" ? dumpJson(d, 2) + "\n" : format == "csv" ? renderCsv(d)
                               : format == "md" ? renderMarkdown(d) : renderText(d, verbose);
        if (out_path.empty()) {
#ifdef _WIN32
            if (format == "csv") _setmode(_fileno(stdout), _O_BINARY);  // CSV already carries its line ends
#endif
            std::fwrite(text.data(), 1, text.size(), stdout);
            return true;
        }
        if (const Error e = writeFileAtomic(out_path, text, opt.count("force") > 0)) { std::fprintf(stderr, "%s\n", e.message.c_str()); return false; }
        return true;
    };

    if (cmd == "cache") {
        const std::string sub = pos.empty() ? "list" : pos[0];
        if (pos.size() > 1 || (sub != "list" && sub != "path")) return fail("Use 'cache list' or 'cache path'");
        if (sub == "path") { std::printf("%s\n", cache_path.c_str()); return kOk; }
        StationCache cache(cache_path);
        const json d = cacheDocument(cache, systemNow());
        if (!emit(d)) return kIo;
        return getString(d, "status") == "failed" ? static_cast<int>(kIo) : exitFor(d);
    }

    if (pos.size() != 1) return fail(pos.empty() ? "The " + cmd + " command needs a station or URL" : "Unexpected argument: " + pos[1]);
    Clock clock;
    Error e;
    const auto http = transports.open(clock, e);
    if (!http) return fail(e.message);
    Env env{*http, clock, g_interrupt, [&](int ms) { if (transports.replay_dir.empty() || (cmd == "monitor" && !o.max_ticks && !o.max_seconds)) sleepFor(ms, g_interrupt); }, {}, {}, {}};
    if (verbose > 0 && !quiet) env.log = [](const std::string& l) { std::fprintf(stderr, "%s\n", printable(l).c_str()); };
    const bool live = cmd == "monitor" && !quiet && out_path.empty() && (format == "text" || format == "json");
    if (live)
        env.event = [&](const json& ev) {
            std::printf("%s\n", format == "json" ? dumpJson(ev).c_str() : describeEvent(ev).c_str());
            std::fflush(stdout);
        };
    json d = runnerFor(cmd)(env, pos[0], o);
    int rc = exitFor(d);
    if (cmd == "monitor" && rc == kInterrupted && !d["events"].empty()) rc = kOk;  // Ctrl+C is how a monitor normally ends
    if (opt.count("save") && d["station"].is_object()) {
        if (d["station"]["id_confirmed"] == true) {
            StationCache cache(cache_path);
            const Error w = cache.put(d["station"]["id"].get<long long>(), getString(d["station"], "name"), isoLocal(clock()));
            if (!cache.preserved().empty()) std::fprintf(stderr, "The damaged cache was kept as %s\n", cache.preserved().c_str());
            if (w) { std::fprintf(stderr, "%s\n", w.message.c_str()); rc = kIo; }
            else if (!quiet) std::fprintf(stderr, "Saved to %s\n", cache_path.c_str());
        } else {
            std::fprintf(stderr, "Not saved: the station was not confirmed.\n");
        }
    }
    if (live) {
        if (d["error"].is_object()) std::fprintf(stderr, "%s\n", printable(getString(d["error"], "message")).c_str());
        return rc;
    }
    return emit(d) ? rc : kIo;
}

#ifdef _WIN32
BOOL WINAPI onConsole(DWORD type) {
    if (type != CTRL_C_EVENT && type != CTRL_BREAK_EVENT) return FALSE;
    if (g_interrupt.cancelled()) return FALSE;  // a second press ends the process
    g_interrupt.cancel();
    return TRUE;
}
#else
void onSignal(int s) {
    g_interrupt.cancel();
    std::signal(s, SIG_DFL);
}
#endif

}  // namespace

std::string defaultDataDir() {
#ifdef _WIN32
    const char* a = std::getenv("LOCALAPPDATA");
    return a && *a ? std::string(a) + "\\SniffIHeartRadio" : tempDir() + "SniffIHeartRadio";
#else
    const char* x = std::getenv("XDG_STATE_HOME");
    if (x && *x) return std::string(x) + "/sniffiheartradio";
    const char* h = std::getenv("HOME");
    return h && *h ? std::string(h) + "/.local/state/sniffiheartradio" : tempDir() + "sniffiheartradio";
#endif
}

}  // namespace sniff

int main(int argc, char** argv) {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCtrlHandler(sniff::onConsole, TRUE);
#else
    std::signal(SIGINT, sniff::onSignal);
    std::signal(SIGTERM, sniff::onSignal);
    std::signal(SIGPIPE, SIG_IGN);
#endif
    try {
        return sniff::run(argc, argv);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "Internal error: %s\n", e.what());
        return 70;
    }
}
