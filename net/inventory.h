// Device inventory helpers: MAC vendor lookup, device-type guessing, per-device risk flags, baselines.
#pragma once
#include <map>
#include <string>
#include <vector>
#include "model.h"

namespace np {

class OuiDb {
 public:
  bool load(const std::vector<std::string>& paths);   // first readable file wins; formats: "HEX\tName" or "xx-xx-xx (hex) Name"
  std::string lookup(const std::string& mac) const;   // "" if unknown
  size_t size() const { return n6_.size() + n7_.size() + n9_.size(); }
  void add(const std::string& hexPrefix, const std::string& vendor);
 private:
  std::map<std::string, std::string> n6_, n7_, n9_;
};

const std::vector<int>& commonPorts();
std::string portName(int port);
void classifyHost(Host& h);                // fills kind (and friendly name fallbacks)
void flagRisks(Host& h);                   // fills risks
std::string kindLabel(const std::string& kind);

// Baseline = devices seen last time on this network (keyed by gateway MAC). Returns new / gone counts.
void compareBaseline(const std::string& path, DiscoveryInfo& d);
bool saveBaseline(const std::string& path, const DiscoveryInfo& d);

}  // namespace np
