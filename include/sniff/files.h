// File helpers shared by the cache, the web service and the command line.
#pragma once
#include <cstdint>
#include <cstdio>
#include <string>

#include "sniff/result.h"

namespace sniff {

std::string tempDir();  // with a trailing separator, same rule as RE-MOCT
// Writes a temporary file and renames it, so readers never see half a file.
Error writeFileAtomic(const std::string& path, const std::string& data, bool replace = true);
Error readJsonFile(const std::string& path, std::uintmax_t limit, json& out);
Error keepDamaged(const std::string& path, std::string& copy);  // copies the file to a free ".damaged-N" name
FILE* openLog(const std::string& path, bool fresh);

// Held while a shared file is read, changed and replaced. Waits up to five seconds.
class FileLock {
public:
    explicit FileLock(const std::string& path);
    ~FileLock();
    FileLock(const FileLock&) = delete;
    FileLock& operator=(const FileLock&) = delete;
    bool held() const { return handle_ != -1; }
private:
    std::intptr_t handle_ = -1;
};

}  // namespace sniff
