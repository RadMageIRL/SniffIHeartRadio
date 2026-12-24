// File helpers: one step replacement, copies of damaged files, and a lock that
// keeps two copies of the program from overwriting each other's changes.
#include "sniff/files.h"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

#include "sniff/diagnostics.h"

namespace sniff {
namespace fs = std::filesystem;

std::string tempDir() {
#ifdef _WIN32
    char b[1024];
    const DWORD n = GetTempPathA(sizeof b, b);
    return n > 0 && n < sizeof b ? std::string(b, n) : std::string(".\\");
#else
    const char* t = std::getenv("TMPDIR");
    std::string d = t && *t ? t : "/tmp";
    if (d.back() != '/') d += '/';
    return d;
#endif
}

Error writeFileAtomic(const std::string& path, const std::string& data, bool replace) {
    const std::string tmp = path + ".tmp" + randomHex(8);
    std::error_code ec;
    bool ok = false;
    if (FILE* f = std::fopen(tmp.c_str(), "wbx")) {  // x: never opens an existing file or link
        ok = std::fwrite(data.data(), 1, data.size(), f) == data.size();
        ok = std::fclose(f) == 0 && ok;
    }
    if (!ok) {
        fs::remove(tmp, ec);
        return {ErrorCode::Io, "Cannot write " + tmp};
    }
    if (!replace && fs::exists(path, ec)) {
        fs::remove(tmp, ec);
        return {ErrorCode::Io, path + " already exists."};
    }
    fs::rename(tmp, path, ec);
#ifdef _WIN32
    // Windows refuses to replace a file that any program has open, even only for reading.
    for (int i = 0; i < 25 && ec && fs::exists(path) && !fs::is_directory(path); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        fs::rename(tmp, path, ec);
    }
#endif
    if (ec) {
        const std::string why = ec.message();
        fs::remove(tmp, ec);
        return {ErrorCode::Io, "Cannot replace " + path + ": " + why + ". Another program may have it open. The old file is unchanged."};
    }
    return {};
}

Error readJsonFile(const std::string& path, std::uintmax_t limit, json& out) {
    std::error_code ec;
    if (!fs::exists(path, ec)) return {ErrorCode::NotFound, "There is no file at " + path};
    if (!fs::is_regular_file(path, ec)) return {ErrorCode::Io, path + " is not a file."};
    const auto size = fs::file_size(path, ec);
    if (ec) return {ErrorCode::Io, "Cannot read " + path + ": " + ec.message()};
    if (size > limit) return {ErrorCode::TooLarge, path + " is larger than " + std::to_string(limit / 1024 / 1024) + " MB."};
    std::ifstream in(path, std::ios::binary);
    if (!in) return {ErrorCode::Io, "Cannot read " + path};
    const std::string text((std::istreambuf_iterator<char>(in)), {});
    std::string why;
    if (!parseJson(text, out, why)) return {ErrorCode::ParseError, path + " is damaged: " + why};
    return {};
}

Error keepDamaged(const std::string& path, std::string& copy) {
    std::error_code ec;
    for (int n = 1; n < 100; ++n) {
        copy = path + ".damaged-" + std::to_string(n);
        if (fs::exists(copy, ec)) continue;
        if (fs::copy_file(path, copy, ec)) return {};
        break;
    }
    copy.clear();
    return {ErrorCode::Io, path + " is damaged and could not be copied aside, so it was not changed."};
}

FileLock::FileLock(const std::string& path) {
    const std::string name = path + ".lock";
    for (int i = 0; i < 100 && !held(); ++i) {
        if (i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
#ifdef _WIN32
        HANDLE h = CreateFileA(name.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
        if (h != INVALID_HANDLE_VALUE) handle_ = reinterpret_cast<std::intptr_t>(h);
#else
        const int fd = open(name.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0) handle_ = fd;
        else if (fd >= 0) close(fd);
#endif
    }
}
FileLock::~FileLock() {
    if (!held()) return;
#ifdef _WIN32
    CloseHandle(reinterpret_cast<HANDLE>(handle_));
#else
    close(static_cast<int>(handle_));  // the empty lock file stays, since removing it would race
#endif
}

FILE* openLog(const std::string& path, bool fresh) {
#ifdef _WIN32
    return std::fopen(path.c_str(), fresh ? "wb" : "ab");
#else
    // /tmp is shared, so another account's link at this name must not be followed.
    const int fd = open(path.c_str(), O_CREAT | O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW | (fresh ? O_TRUNC : 0), 0600);
    return fd < 0 ? nullptr : fdopen(fd, "ab");
#endif
}

}  // namespace sniff
