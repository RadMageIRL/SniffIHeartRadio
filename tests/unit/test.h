// Minimal test harness: TEST registers a case, CHECK and EQ record failures.
#pragma once
#include <filesystem>
#include <functional>
#include <iostream>
#include <string>
#include <vector>

struct Case { const char* name; void (*fn)(); };
std::vector<Case>& cases();
std::filesystem::path unitDir();  // removed when the tests end
extern int failures, assertions;
struct Register { Register(const char* n, void (*f)()) { cases().push_back({n, f}); } };

#define JOIN2(a, b) a##b
#define JOIN(a, b) JOIN2(a, b)
#define TEST(name) \
    static void JOIN(t_, __LINE__)(); \
    static Register JOIN(r_, __LINE__)(name, JOIN(t_, __LINE__)); \
    static void JOIN(t_, __LINE__)()
#define CHECK(x) do { ++assertions; if (!(x)) { ++failures; std::cout << "  " << __FILE__ << ":" << __LINE__ << " failed: " #x "\n"; } } while (0)
#define EQ(a, b) do { ++assertions; const auto va = (a); const decltype(va) vb = (b); if (!(va == vb)) { ++failures; \
    std::cout << "  " << __FILE__ << ":" << __LINE__ << " failed: " #a "\n    found    " << va << "\n    expected " << vb << "\n"; } } while (0)
