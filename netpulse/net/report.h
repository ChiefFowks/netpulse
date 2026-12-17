// Saved reports: a self-contained HTML page (opens on any phone or PC) and a JSON file for tooling.
#pragma once
#include <string>
#include "model.h"

namespace np {

bool writeHtmlReport(const Results& r, const std::string& path);
bool writeJsonReport(const Results& r, const std::string& path);
std::string htmlEscape(const std::string& s);
std::string jsonEscape(const std::string& s);
std::string plainText(const std::string& s);   // replaces the UI's special glyph codes with ASCII/UTF-8

}  // namespace np
