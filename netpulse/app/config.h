// Settings file: ~/.config/netpulse/netpulse.conf (key = value, '#' comments). Everything is optional.
#pragma once
#include <string>

namespace np {

struct AppConfig {
  bool proMode = false;
  bool acceptedNotice = false;      // first-run "only test networks you are allowed to" screen
  bool sound = true;
  int volume = 2;                   // 0..3
  bool speedInQuick = true;
  bool portScan = true;
  bool allowWifi = true;
  int pingTarget = 0;               // index into pingTargets()
  bool webServer = false;
  int webPort = 8088;
  int lldpSeconds = 35;
  int speedDown = 10, speedUp = 8;
  std::string iface;                // "" = automatic
  std::string wifiIface;            // Wi-Fi survey adapter, "" = automatic (most bands)
  std::string audioDevice = "plughw:CARD=ES8389Audio,DEV=0";
};

const char* pingTargetAddr(int idx);   // "1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222"
const char* pingTargetName(int idx);
int pingTargetCount();

bool parseConfig(const std::string& text, AppConfig& c);
bool loadConfig(const std::string& path, AppConfig& c);
bool saveConfig(const std::string& path, const AppConfig& c);

}  // namespace np
