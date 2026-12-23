#include "test.h"
#include "cli.h"

int failures = 0, assertions = 0;
std::vector<Case>& cases() { static std::vector<Case> v; return v; }

std::filesystem::path unitDir() {
    static const std::filesystem::path p = std::filesystem::path(sniff::tempDir()) / ("sniff-unit-" + sniff::randomHex(8));
    std::filesystem::create_directories(p);
    return p;
}

// Defined by the CLI in the real program.
namespace sniff {
CancelToken g_interrupt;
std::unique_ptr<Transport> Transports::open(Clock& clock, Error& err) const {
    auto t = ReplayTransport::open(replay_dir, err);
    if (!t) return nullptr;
    const long long now = t->now();
    clock = [now] { return now; };
    return t;
}
}  // namespace sniff

int main() {
    int bad = 0;
    for (const auto& c : cases()) {
        const int before = failures;
        try { c.fn(); } catch (const std::exception& e) { ++failures; std::cout << "  threw: " << e.what() << "\n"; }
        if (failures != before) { ++bad; std::cout << "FAIL " << c.name << "\n"; }
    }
    std::error_code ec;
    std::filesystem::remove_all(unitDir(), ec);
    std::cout << cases().size() << " tests, " << assertions << " assertions, " << bad << " failed\n";
    return bad ? 1 : 0;
}
