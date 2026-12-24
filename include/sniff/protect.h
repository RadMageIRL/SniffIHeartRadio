// Encryption, DRM signals and access conditions of a stream. What is told apart here is easily
// confused: ordinary encryption, DRM, a login, a token in an address, and a page's own limits.
// No I/O. Keys and tokens never leave these functions in a form that can be shown.
#pragma once
#include <string>
#include <string_view>
#include <vector>

#include "sniff/audio.h"
#include "sniff/parse.h"

namespace sniff {

struct KeySystem { std::string id, name; bool drm = false; };
// From a KEYFORMAT, a system id of a pssh box, or a schemeIdUri. The id is empty when the value is not known.
KeySystem keySystem(const std::string& format);

std::string safeKeyUri(const std::string& uri);      // without query, asset names or embedded keys
std::string hideKeyUris(const std::string& body);    // the same for every key address in a playlist

// AES-128 in CBC mode, decryption only. Data is cut to whole blocks; empty when key or iv have a wrong size.
std::string aesCbcDecrypt(std::string_view data, std::string_view key, std::string_view iv);
// The IV of a segment: 16 bytes from the IV attribute, else from the segment number. Empty when the attribute is not usable.
std::string segmentIv(const KeyTag& key, long long number);

struct AddressTokens {
    std::vector<std::string> names;  // parameter names only
    long long expires = 0, lifetime = 0;  // epoch seconds and seconds, 0 when not stated
};
AddressTokens addressTokens(const std::string& url);

// Protection named in a DASH manifest. The rest of such a manifest is not read.
struct Manifest { bool dash = false; std::string scheme; std::vector<std::string> systems; int protections = 0; };
Manifest readManifest(std::string_view body);

struct KeyCheck {
    std::string state = "not_applicable";  // not_checked, accessible, authorization_required, refused, unreachable, browser_blocked, unusable
    std::string note;
    long status = 0;
    int exchange = -1;
};
struct AccessNote { std::string where, scheme; long status = 0; };
struct TokenNote { std::string where; AddressTokens tokens; };

struct ProtectionInput {
    const Playlist *master = nullptr, *media = nullptr;
    Manifest manifest;
    AudioFormat raw;            // what the data shows as it arrived
    bool read = false;          // audio data arrived
    bool decrypted = false;     // the key made audio, or at least a readable container, out of it
    bool heard = false;         // audio was seen, not only a container
    bool iv_fits = true;
    bool attempted = false;
    KeyCheck key;
    std::string blocked;        // why nothing could be read; empty when something was
    bool by_browser = false;    // ... and that reason is the browser's
    bool headers_hidden = false;
    std::vector<AccessNote> access;
    std::vector<TokenNote> tokens;
};
json protectionJson(const ProtectionInput& in);

}  // namespace sniff
