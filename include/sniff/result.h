// Shared result vocabulary: error states, confidence levels and text helpers.
#pragma once
#include <functional>
#include <string>
#include <string_view>

#include "json.hpp"

namespace sniff {

using json = nlohmann::json;

enum class ErrorCode {
    None, InvalidInput, BlockedDestination, Dns, Connect, Tls, Timeout, Cancelled, Network,
    TooLarge, TooManyRedirects, BadRedirect, HttpStatus, NoContent, ParseError, UnexpectedShape,
    Unsupported, NotFound, Io, Internal, BrowserBlocked
};
const char* errorName(ErrorCode c);

struct Error {
    ErrorCode code = ErrorCode::None;
    std::string message;
    explicit operator bool() const { return code != ErrorCode::None; }
};
json toJson(const Error& e);  // null when there is no error

// How far a value can be trusted.
//   Confirmed    read from a documented position in a well formed response
//   Heuristic    found by key search or by splitting free text
//   Stale        well formed, but describes something that already ended
//   Unavailable  the source answered without a value, or could not be read
enum class Confidence { Confirmed, Heuristic, Stale, Unavailable };
const char* confidenceName(Confidence c);

// Epoch seconds. Injected so results are repeatable in tests and replay.
using Clock = std::function<long long()>;
long long systemNow();
std::string isoUtc(long long epoch);
std::string isoLocal(long long epoch);  // format used by the station cache and legacy output

// Text helpers.
std::string lower(std::string s);
std::string trim(std::string_view s);
bool isUtf8(std::string_view s);
std::string toUtf8(std::string_view s);         // invalid UTF-8 is read as Latin-1
std::string printable(std::string_view s);      // control characters become spaces, for terminals
std::string clip(std::string s, size_t max);    // never splits a UTF-8 sequence
std::string redact(std::string text);           // hides token and identifier values
bool tokenName(const std::string& name);        // an address parameter that signs or limits access
bool secretName(const std::string& name);       // a header or field whose whole value must be hidden

// JSON helpers that never throw.
bool parseJson(std::string_view text, json& out, std::string& why);
std::string dumpJson(const json& j, int indent = -1);
std::string getString(const json& obj, const char* key);
bool getInt(const json& obj, const char* key, long long& out);

}  // namespace sniff
