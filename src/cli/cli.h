#pragma once
#include <string>

#include "sniff/diagnostics.h"

namespace sniff {

enum Exit { kOk = 0, kNoData = 1, kUsage = 2, kNetwork = 3, kUpstream = 4, kBlocked = 5, kTimeout = 6, kIo = 7, kInterrupted = 130 };

extern CancelToken g_interrupt;  // set by Ctrl+C

struct Transports {  // opens the live or the replay transport and its matching clock
    std::string replay_dir;
    std::unique_ptr<Transport> open(Clock& clock, Error& err) const;
};

// The original command line: -S <url>, -M <url>, -P <url>.
int runLegacy(const std::string& mode, const std::string& url, const Transports& transports);

struct ServeOptions {
    std::string bind = "127.0.0.1", data_dir, cache_path;
    std::string allow_origin;  // one other site whose pages may use the service, empty for none
    int port = 8787;
    bool allow_private = false, history = true, verbose = false;
    Transports transports;
};
int runServer(const ServeOptions& o);
std::string defaultDataDir();

}  // namespace sniff
