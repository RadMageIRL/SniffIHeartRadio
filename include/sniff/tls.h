// Turns what the TLS library reports about a refused certificate into causes. No I/O. A cause is named only
// when the library states it; anything it leaves open is listed as a possible explanation or as not checked.
#pragma once
#include <string>
#include <string_view>

#include "sniff/result.h"

namespace sniff {

// `verify` is the X509_V_ERR number that OpenSSL reports, `certificate` whether the certificate was the reason to stop.
// `message` is the text of libcurl. It is used for one thing only: libcurl compares the host name itself, and leaves no number for that.
json tlsFromOpenssl(long verify, bool certificate, std::string_view message = {});
// `line` is what third_party/curl/no-certificate-fetch.patch adds to the log of libcurl on Windows. Empty when none arrived.
json tlsFromSchannel(std::string_view line, bool certificate);
// For a TLS library whose results this program cannot read.
json tlsUnknown(const std::string& backend, bool certificate);
std::string describeTls(const json& tls);  // one or two sentences about a refusal, empty without one

}  // namespace sniff
