#include "config.h"
#include <fstream>
#include <sstream>
#include "../net/sys.h"

namespace np {

static const char* kAddr[] = {"1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222"};
static const char* kName[] = {"Cloudflare", "Google", "Quad9", "OpenDNS"};
const char* pingTargetAddr(int i) { return kAddr[(i % 4 + 4) % 4]; }
const char* pingTargetName(int i) { return kName[(i % 4 + 4) % 4]; }
int pingTargetCount() { return 4; }

bool parseConfig(const std::string& text, AppConfig& c) {
  std::istringstream f(text);
  std::string line;
  auto b = [](const std::string& v) { return v == "1" || v == "true" || v == "yes" || v == "on"; };
  auto clampi = [](int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; };
  while (std::getline(f, line)) {
    size_t h = line.find('#');
    if (h != std::string::npos) line = line.substr(0, h);
    size_t eq = line.find('=');
    if (eq == std::string::npos) continue;
    std::string k = trim(line.substr(0, eq)), v = trim(line.substr(eq + 1));
    if (k == "mode") c.proMode = v == "pro";
    else if (k == "accepted_notice") c.acceptedNotice = b(v);
    else if (k == "sound") c.sound = b(v);
    else if (k == "volume") c.volume = clampi(std::atoi(v.c_str()), 0, 3);
    else if (k == "speed_in_quick") c.speedInQuick = b(v);
    else if (k == "port_scan") c.portScan = b(v);
    else if (k == "allow_wifi") c.allowWifi = b(v);
    else if (k == "ping_target") c.pingTarget = clampi(std::atoi(v.c_str()), 0, pingTargetCount() - 1);
    else if (k == "web_server") c.webServer = b(v);
    else if (k == "web_port") c.webPort = clampi(std::atoi(v.c_str()), 1024, 65535);
    else if (k == "lldp_seconds") c.lldpSeconds = clampi(std::atoi(v.c_str()), 5, 120);
    else if (k == "speed_down_seconds") c.speedDown = clampi(std::atoi(v.c_str()), 4, 30);
    else if (k == "speed_up_seconds") c.speedUp = clampi(std::atoi(v.c_str()), 0, 30);
    else if (k == "interface") c.iface = v;
    else if (k == "wifi_interface") c.wifiIface = v;
    else if (k == "audio_device") c.audioDevice = v;
  }
  return true;
}

bool loadConfig(const std::string& path, AppConfig& c) {
  std::ifstream f(path);
  if (!f) return false;
  std::stringstream ss;
  ss << f.rdbuf();
  return parseConfig(ss.str(), c);
}

bool saveConfig(const std::string& path, const AppConfig& c) {
  std::string tmp = path + ".tmp";
  {
    std::ofstream f(tmp, std::ios::trunc);
    if (!f) return false;
    f << "# NetPulse settings (edited by the app; safe to change by hand)\n"
      << "mode = " << (c.proMode ? "pro" : "home") << "\n"
      << "accepted_notice = " << c.acceptedNotice << "\n"
      << "sound = " << c.sound << "\nvolume = " << c.volume << "\n"
      << "speed_in_quick = " << c.speedInQuick << "\nport_scan = " << c.portScan << "\nallow_wifi = " << c.allowWifi << "\n"
      << "ping_target = " << c.pingTarget << "\nweb_server = " << c.webServer << "\nweb_port = " << c.webPort << "\n"
      << "lldp_seconds = " << c.lldpSeconds << "\nspeed_down_seconds = " << c.speedDown << "\nspeed_up_seconds = " << c.speedUp << "\n"
      << "interface = " << c.iface << "\nwifi_interface = " << c.wifiIface << "\naudio_device = " << c.audioDevice << "\n";
  }
  return std::rename(tmp.c_str(), path.c_str()) == 0;
}

}  // namespace np
