#include "sniff/tls.h"

#include <cstdio>
#include <cstdlib>

namespace sniff {
namespace {

json report(const std::string& backend, bool refused) {
    return {{"backend", backend}, {"refused", refused}, {"certificate", refused}, {"causes", json::array()}, {"possible", json::array()}, {"not_checked", json::array()},
            {"first_problem_only", false}, {"code", nullptr}, {"certificates", nullptr}, {"local_certificates", nullptr}, {"issuer_sent", nullptr}, {"basis", nullptr}};
}
// `place` counts from the server's own certificate, which is 1.
void cause(json& j, const char* name, const std::string& text, long place = 0) {
    j["causes"].push_back({{"cause", name}, {"text", text}, {"place", place > 0 ? json(place) : json(nullptr)}});
}
void possible(json& j, const char* name, const char* text) { j["possible"].push_back({{"cause", name}, {"text", text}}); }
// The libraries cannot tell these apart, and neither can the number of certificates that arrived.
void issuerNotFound(json& j) {
    cause(j, "issuer_not_found", "The issuer of a certificate in the chain was not found, so the chain does not reach a trusted authority.");
    possible(j, "missing_intermediate", "The server may leave out an intermediate certificate.");
    possible(j, "unknown_authority", "The issuing authority may not be known to this computer.");
}
void wrongName(json& j) { cause(j, "hostname_mismatch", "The certificate is not valid for this host name.", 1); }
std::string whose(long place) { return place == 1 ? "The server's certificate" : "Certificate " + std::to_string(place) + " of the chain"; }
const char* const kUntrusted = "The chain ends at an authority that this computer does not trust.";
const char* const kSelfSigned = "The server uses a certificate that it signed itself.";

}  // namespace

json tlsFromOpenssl(long verify, bool certificate, std::string_view message) {
    json j = report("OpenSSL", certificate);
    if (!certificate) return j;
    j["basis"] = "result";
    if (verify == 0) { wrongName(j); return j; }  // the chain is fine, so the name check that follows it said no
    if (verify == 1) {  // curl's value for "no result"
        const bool name = message.find("certificate subject name") != std::string_view::npos && (message.find("matches target") != std::string_view::npos || message.find("not match target") != std::string_view::npos);
        j["basis"] = name ? json("message") : json(nullptr);
        if (name) wrongName(j);
        else j["not_checked"].push_back("hostname");
        return j;
    }
    j["code"] = std::to_string(verify);
    j["not_checked"].push_back("hostname");
    j["first_problem_only"] = true;
    switch (verify) {
        case 9: cause(j, "not_yet_valid", "A certificate in the chain is not valid yet."); break;
        case 10: cause(j, "expired", "A certificate in the chain has expired."); break;
        case 18: cause(j, "self_signed", kSelfSigned, 1); break;
        case 19: cause(j, "untrusted_authority", kUntrusted); break;
        case 2: case 20: case 21: issuerNotFound(j); break;
        case 7: cause(j, "bad_signature", "The signature of a certificate in the chain is not valid."); break;
        case 23: cause(j, "revoked", "A certificate in the chain was revoked."); break;
        case 26: cause(j, "wrong_purpose", "A certificate in the chain is not meant for a web server."); break;
        default: break;  // the number is in the report, and no cause is claimed
    }
    return j;
}

json tlsFromSchannel(std::string_view line, bool certificate) {
    json j = report("Schannel", certificate);
    const std::string s(line);
    const auto value = [&](const char* key) -> long long {
        const size_t i = s.find(std::string(" ") + key + "=");
        return i == std::string::npos ? -1 : std::strtoll(s.c_str() + i + 2 + std::string(key).size(), nullptr, 0);
    };
    const long long status = value("status"), expired = value("expired"), early = value("early");
    if (status < 0) return j;
    if (const long long n = value("certificates"); n >= 0) j["certificates"] = n;
    if (const long long n = value("local"); n >= 0) j["local_certificates"] = n;
    // Only a missing issuer of the server's own certificate shows an incomplete chain. Further up, Windows can simply prefer another path.
    if (const long long n = value("first"); n >= 0) j["issuer_sent"] = n != 2;
    if (!certificate) return j;
    j["basis"] = "result";
    char hex[24];
    std::snprintf(hex, sizeof hex, "0x%08llx", static_cast<unsigned long long>(status));
    j["code"] = hex;
    if (status == 0) { wrongName(j); return j; }
    j["not_checked"].push_back("hostname");
    const auto has = [&](long long bit) { return (status & bit) != 0; };
    if (has(0x1)) {
        if (expired > 0) cause(j, "expired", whose(static_cast<long>(expired)) + " has expired.", static_cast<long>(expired));
        if (early > 0) cause(j, "not_yet_valid", whose(static_cast<long>(early)) + " is not valid yet.", static_cast<long>(early));
        if (expired <= 0 && early <= 0) cause(j, "not_time_valid", "A certificate in the chain is outside its period of validity.");
    }
    if (has(0x4)) cause(j, "revoked", "A certificate in the chain was revoked.");
    if (has(0x8)) cause(j, "bad_signature", "The signature of a certificate in the chain is not valid.");
    if (has(0x10)) cause(j, "wrong_purpose", "A certificate in the chain is not meant for a web server.");
    if (has(0x04000000)) cause(j, "distrusted", "This computer is set to distrust a certificate in the chain.");
    if (has(0x10000)) issuerNotFound(j);
    else if (has(0x20)) j["certificates"] == 1 ? cause(j, "self_signed", kSelfSigned, 1) : cause(j, "untrusted_authority", kUntrusted);
    return j;
}

json tlsUnknown(const std::string& backend, bool certificate) { return report(backend, certificate); }

std::string describeTls(const json& tls) {
    if (!tls.is_object() || tls.value("refused", false) != true) return {};
    const json none = json::array();
    const auto list = [&](const char* k) -> const json& { const auto i = tls.find(k); return i != tls.end() && i->is_array() ? *i : none; };
    std::string s;
    for (const auto& c : list("causes")) s += (s.empty() ? "" : " ") + getString(c, "text");
    if (s.empty()) s = "The certificate was refused, and the reason could not be determined.";
    for (const auto& c : list("possible")) s += " " + getString(c, "text");
    return s;
}

}  // namespace sniff
