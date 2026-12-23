#pragma once
#include <memory>
#include <string>

#include "cli.h"

namespace httplib { class Server; }

namespace sniff {

// The web service. Split from runServer so tests can drive it on a free port.
class WebService {
public:
    explicit WebService(const ServeOptions& o);
    ~WebService();
    Error bind(int& port);  // resolves port 0 to the port that was chosen
    void run();             // blocks until stop()
    void stop();
private:
    struct Impl;
    std::unique_ptr<Impl> p_;
};

}  // namespace sniff
