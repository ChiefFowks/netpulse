#include "inventory.h"
#include <algorithm>
#include <fstream>
#include <set>
#include <sstream>
#include "sys.h"

namespace np {

static std::string hexOnly(const std::string& s) {
  std::string o;
  for (char c : s) if (std::isxdigit(static_cast<unsigned char>(c))) o += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return o;
}

void OuiDb::add(const std::string& p, const std::string& v) {
  if (p.size() == 6) n6_[p] = v;
  else if (p.size() == 7) n7_[p] = v;
  else if (p.size() == 9) n9_[p] = v;
}

bool OuiDb::load(const std::vector<std::string>& paths) {
  for (auto& path : paths) {
    std::ifstream f(path);
    if (!f) continue;
    std::string line;
    size_t before = size();
    while (std::getline(f, line)) {
      if (line.empty() || line[0] == '#') continue;
      size_t tab = line.find('\t');
      if (tab != std::string::npos && tab <= 9) { add(hexOnly(line.substr(0, tab)), trim(line.substr(tab + 1))); continue; }
      size_t hx = line.find("(hex)");                            // IEEE oui.txt format
      if (hx != std::string::npos) add(hexOnly(line.substr(0, hx)), trim(line.substr(hx + 5)));
    }
    if (size() > before) return true;
  }
  return false;
}

std::string OuiDb::lookup(const std::string& mac) const {
  std::string h = hexOnly(mac);
  if (h.size() < 6) return "";
  if (h.size() >= 9) { auto it = n9_.find(h.substr(0, 9)); if (it != n9_.end()) return it->second; }
  if (h.size() >= 7) { auto it = n7_.find(h.substr(0, 7)); if (it != n7_.end()) return it->second; }
  auto it = n6_.find(h.substr(0, 6));
  return it == n6_.end() ? "" : it->second;
}

const std::vector<int>& commonPorts() {
  static const std::vector<int> p = {21, 22, 23, 25, 53, 80, 81, 88, 110, 135, 139, 143, 443, 445, 515, 548, 554, 631, 993, 1400, 1883, 2323, 3000,
                                     3306, 3389, 5000, 5001, 5431, 5900, 7547, 8000, 8008, 8009, 8080, 8081, 8443, 8883, 9000, 9100, 32400, 49152, 62078};
  return p;
}

std::string portName(int p) {
  switch (p) {
    case 21: return "FTP"; case 22: return "SSH"; case 23: return "Telnet"; case 25: return "SMTP"; case 53: return "DNS";
    case 80: return "HTTP"; case 81: return "HTTP-alt"; case 88: return "Kerberos"; case 110: return "POP3"; case 135: return "MS-RPC";
    case 139: return "NetBIOS"; case 143: return "IMAP"; case 443: return "HTTPS"; case 445: return "SMB"; case 515: return "LPD";
    case 548: return "AFP"; case 554: return "RTSP"; case 631: return "IPP"; case 993: return "IMAPS"; case 1400: return "Sonos";
    case 1883: return "MQTT"; case 2323: return "Telnet-alt"; case 3000: return "Web app"; case 3306: return "MySQL"; case 3389: return "RDP";
    case 5000: return "UPnP/NAS"; case 5001: return "NAS-HTTPS"; case 5431: return "UPnP"; case 5900: return "VNC"; case 7547: return "TR-069";
    case 8000: return "HTTP-alt"; case 8008: return "Cast"; case 8009: return "Cast"; case 8080: return "HTTP-proxy"; case 8081: return "HTTP-alt";
    case 8443: return "HTTPS-alt"; case 8883: return "MQTT-TLS"; case 9000: return "Web app"; case 9100: return "Printing"; case 32400: return "Plex";
    case 49152: return "UPnP"; case 62078: return "iPhone sync";
    default: return fmt("%d", p);
  }
}

std::string kindLabel(const std::string& k) {
  if (k == "Router") return "Router / gateway";
  if (k == "Network") return "Network equipment";
  if (k == "Phone") return "Phone or tablet";
  if (k == "Computer") return "Computer";
  if (k == "TV") return "TV / streamer";
  if (k == "Speaker") return "Smart speaker";
  if (k == "Printer") return "Printer";
  if (k == "Camera") return "Camera";
  if (k == "SmartHome") return "Smart home";
  if (k == "NAS") return "Storage (NAS)";
  if (k == "Console") return "Game console";
  if (k == "Self") return "This device";
  return "Unknown device";
}

static bool has(const std::string& hay, std::initializer_list<const char*> needles) {
  std::string l = toLower(hay);
  for (auto n : needles) if (l.find(n) != std::string::npos) return true;
  return false;
}
static bool hasSvc(const Host& h, const char* s) { for (auto& x : h.services) if (x.find(s) != std::string::npos) return true; return false; }
static bool hasPort(const Host& h, int p) { return std::find(h.openPorts.begin(), h.openPorts.end(), p) != h.openPorts.end(); }

void classifyHost(Host& h) {
  if (h.isSelf) { h.kind = "Self"; return; }
  if (h.isGateway) { h.kind = "Router"; return; }
  const std::string v = h.vendor, all = h.vendor + " " + h.model + " " + h.name;
  std::string k;
  // 1) what the device says about itself (mDNS / SSDP)
  if (hasSvc(h, "_ipp") || hasSvc(h, "_printer") || hasSvc(h, "_pdl-datastream") || hasPort(h, 9100) || hasPort(h, 631) || hasPort(h, 515)) k = "Printer";
  else if (hasSvc(h, "_googlecast") || hasSvc(h, "_androidtvremote") || hasSvc(h, "_amzn-wplay") || hasPort(h, 8008) || hasPort(h, 8009)) k = has(all, {"speaker", "home mini", "nest mini", "nest audio"}) ? "Speaker" : "TV";
  else if (hasSvc(h, "_sonos") || hasPort(h, 1400) || has(v, {"sonos", "bose"})) k = "Speaker";
  else if (hasSvc(h, "_airplay") && has(all, {"appletv", "apple tv"})) k = "TV";
  else if (hasSvc(h, "_raop") && !hasSvc(h, "_companion-link")) k = "Speaker";
  else if (hasSvc(h, "_hap") || hasSvc(h, "_homekit") || hasSvc(h, "_matter") || hasSvc(h, "_esphomelib") || hasSvc(h, "_hue")) k = "SmartHome";
  else if (hasPort(h, 62078) || (hasSvc(h, "_companion-link") && has(all, {"iphone", "ipad"}))) k = "Phone";
  else if (hasPort(h, 554) || has(v, {"hikvision", "dahua", "reolink", "amcrest", "axis comm", "wyze", "ring llc", "arlo", "eufy", "foscam", "lorex", "uniview"})) k = "Camera";
  else if (has(v, {"synology", "qnap", "western digital", "buffalo", "asustor", "terramaster"}) || hasPort(h, 5001)) k = "NAS";
  else if (has(v, {"nintendo", "sony interactive", "valve", "meta platforms", "oculus"}) || has(all, {"xbox", "playstation"})) k = "Console";
  else if (has(v, {"roku", "vizio", "tcl", "hisense", "lg electronics", "sharp", "skyworth", "philips tv", "amazon", "tivo"})) k = has(v, {"amazon"}) ? "Speaker" : "TV";
  else if (has(v, {"espressif", "tuya", "shelly", "sonoff", "itead", "belkin", "wemo", "lifx", "signify", "philips lighting", "ecobee", "nest labs", "chamberlain", "irobot", "tp-link smart"})) k = "SmartHome";
  else if (has(v, {"hp inc", "hewlett", "canon", "epson", "seiko epson", "brother", "xerox", "lexmark", "kyocera", "ricoh"})) k = "Printer";
  else if (hasPort(h, 3389) || hasPort(h, 445) || hasPort(h, 139) || hasPort(h, 548) || hasSvc(h, "_smb") || hasSvc(h, "_workstation") || hasSvc(h, "_rfb") || hasSvc(h, "_nvstream")) k = "Computer";
  else if (has(v, {"raspberry", "intel", "dell", "lenovo", "micro-star", "gigabyte", "asustek", "hon hai", "liteon", "azurewave", "framework", "acer"})) k = "Computer";
  else if (has(v, {"cisco", "ubiquiti", "netgear", "aruba", "mikrotik", "juniper", "ruckus", "zyxel", "d-link", "eero", "tp-link", "linksys", "arris", "technicolor", "sagemcom", "calix", "ruijie", "meraki"})) k = "Network";
  else if (has(v, {"apple"})) k = hasSvc(h, "_companion-link") ? "Phone" : "Computer";
  else if (has(v, {"samsung", "google", "oneplus", "xiaomi", "huawei", "motorola", "oppo", "vivo", "realme"})) k = "Phone";
  else if (h.randomMac) k = "Phone";   // private Wi-Fi addresses are almost always phones, tablets and laptops
  h.kind = k.empty() ? "Unknown" : k;
}

void flagRisks(Host& h) {
  h.risks.clear();
  if (hasPort(h, 23) || hasPort(h, 2323)) h.risks.push_back("Telnet open (unencrypted remote login)");
  if (hasPort(h, 21)) h.risks.push_back("FTP open (unencrypted file transfer)");
  if (hasPort(h, 3389)) h.risks.push_back("Remote Desktop open");
  if (hasPort(h, 5900)) h.risks.push_back("VNC screen sharing open");
  if (hasPort(h, 445) && (h.kind == "Camera" || h.kind == "SmartHome" || h.kind == "Router" || h.kind == "TV")) h.risks.push_back("File sharing (SMB) on an appliance");
  if (hasPort(h, 1883)) h.risks.push_back("MQTT without TLS");
  if (hasPort(h, 3306)) h.risks.push_back("Database port open");
}

void compareBaseline(const std::string& path, DiscoveryInfo& d) {
  std::ifstream f(path);
  if (!f) { d.newSinceLast = -1; return; }
  std::set<std::string> prev;
  std::string line;
  while (std::getline(f, line)) { line = trim(line); if (!line.empty() && line[0] != '#') prev.insert(toLower(split(line, '\t')[0])); }
  std::set<std::string> now;
  int fresh = 0;
  for (auto& h : d.hosts) {
    std::string m = toLower(h.mac);
    now.insert(m);
    if (!h.isSelf && !prev.count(m)) { h.isNew = true; fresh++; }
  }
  int gone = 0;
  for (auto& m : prev) if (!now.count(m)) gone++;
  d.newSinceLast = fresh;
  d.goneSinceLast = gone;
}

bool saveBaseline(const std::string& path, const DiscoveryInfo& d) {
  std::ofstream f(path, std::ios::trunc);
  if (!f) return false;
  f << "# NetPulse device baseline: mac<TAB>ip<TAB>name\n";
  for (auto& h : d.hosts) f << h.mac << '\t' << h.ip << '\t' << h.name << '\n';
  return true;
}

}  // namespace np
