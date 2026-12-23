// Request checks and result formats shared by the web service and the browser edition.
#pragma once
#include <string>

#include "sniff/diagnostics.h"

namespace sniff {

// Each check fills `why` when it refuses.
bool readJobRequest(const json& body, bool allow_private, std::string& kind, std::string& target, Options& o, std::string& why);
bool readStation(const json& body, std::string& name, std::string& target, std::string& why);
json summarizeResult(const std::string& id, const json& doc);                 // one history entry
std::string renderExport(const json& doc, const std::string& format);         // json, csv, md or txt

}  // namespace sniff
