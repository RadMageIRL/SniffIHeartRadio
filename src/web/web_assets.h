#pragma once
#include <map>
#include <string>
#include <string_view>
namespace sniff {
const std::map<std::string, std::string_view>& webAssets();
}
