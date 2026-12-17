#include "sys.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/capability.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cstdarg>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>

namespace np {

const char* categoryName(Category c) {
  switch (c) {
    case Category::Connection: return "Connection";
    case Category::Internet: return "Internet";
    case Category::Speed: return "Speed";
    case Category::Devices: return "Devices";
    case Category::Security: return "Security";
    case Category::WiFi: return "Wi-Fi";
  }
  return "";
}
const char* severityName(Severity s) {
  switch (s) {
    case Severity::Good: return "Good";
    case Severity::Info: return "Info";
    case Severity::Warn: return "Warning";
    case Severity::Critical: return "Critical";
  }
  return "";
}
const char* statusName(Status s) {
  switch (s) {
    case Status::NotRun: return "Not run";
    case Status::Running: return "Running";
    case Status::Pass: return "Pass";
    case Status::Warn: return "Warning";
    case Status::Fail: return "Fail";
    case Status::Skipped: return "Skipped";
  }
  return "";
}

std::string readFile(const std::string& path, size_t maxBytes) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return "";
  std::string s;
  s.resize(maxBytes);
  f.read(&s[0], static_cast<std::streamsize>(maxBytes));
  s.resize(static_cast<size_t>(f.gcount()));
  return s;
}
std::string trim(const std::string& s) {
  size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
  return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}
std::vector<std::string> split(const std::string& s, char sep) {
  std::vector<std::string> out;
  std::string cur;
  for (char c : s) { if (c == sep) { out.push_back(cur); cur.clear(); } else cur += c; }
  out.push_back(cur);
  return out;
}
std::string toLower(std::string s) { for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c))); return s; }
bool startsWith(const std::string& s, const std::string& p) { return s.compare(0, p.size(), p) == 0; }
std::string asciiFold(const std::string& in) {
  std::string o;
  for (size_t i = 0; i < in.size();) {
    unsigned char c = static_cast<unsigned char>(in[i]);
    if (c < 0x80) { o += (c >= 32 && c != 127) ? static_cast<char>(c) : ' '; i++; continue; }
    size_t len = (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 1;
    if (i + len > in.size()) break;
    uint32_t cp = len == 2 ? (c & 0x1F) : len == 3 ? (c & 0x0F) : (c & 0x07);
    for (size_t k = 1; k < len; k++) cp = (cp << 6) | (static_cast<unsigned char>(in[i + k]) & 0x3F);
    i += len;
    if (cp == 0x2018 || cp == 0x2019 || cp == 0x2032) o += '\'';
    else if (cp == 0x201C || cp == 0x201D) o += '"';
    else if (cp == 0x2013 || cp == 0x2014 || cp == 0x2010) o += '-';
    else if (cp == 0x2026) o += "...";
    else if (cp == 0xA0 || cp == 0x2009 || cp == 0x202F) o += ' ';
    else if (cp >= 0xC0 && cp <= 0x17F) {   // Latin letters with accents -> base letter
      static const char* map = "AAAAAAACEEEEIIIIDNOOOOOxOUUUUYPsaaaaaaaceeeeiiiidnooooo/ouuuuypy";
      o += cp <= 0xFF ? map[cp - 0xC0] : '?';
    } else o += '?';
  }
  return o;
}

std::string fmt(const char* f, ...) {
  char buf[512];
  va_list ap; va_start(ap, f);
  vsnprintf(buf, sizeof buf, f, ap);
  va_end(ap);
  return buf;
}

std::string ipStr(uint32_t a) { return fmt("%u.%u.%u.%u", (a >> 24) & 255, (a >> 16) & 255, (a >> 8) & 255, a & 255); }
bool parseIp(const std::string& s, uint32_t& out) {
  in_addr ia;
  if (inet_pton(AF_INET, s.c_str(), &ia) != 1) return false;
  out = ntohl(ia.s_addr);
  return true;
}
bool isPrivateIp(uint32_t a) {
  return (a >> 24) == 10 || (a >> 20) == (172u << 4 | 1) || (a >> 16) == (192u << 8 | 168) || (a >> 16) == (169u << 8 | 254) || (a >> 24) == 127;
}
bool isCgnatIp(uint32_t a) { return (a & 0xFFC00000u) == 0x64400000u; }
std::string macStr(const uint8_t* m) { return fmt("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]); }
bool parseMac(const std::string& s, uint8_t out[6]) {
  unsigned v[6];
  if (std::sscanf(s.c_str(), "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) return false;
  for (int i = 0; i < 6; i++) out[i] = static_cast<uint8_t>(v[i]);
  return true;
}
bool isLocallyAdministered(const std::string& mac) {
  uint8_t m[6];
  return parseMac(mac, m) && (m[0] & 0x02) && !(m[0] & 0x01);
}

uint64_t nowMs() { timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec * 1000ull + ts.tv_nsec / 1000000ull; }
std::string nowIso() { time_t t = time(nullptr); tm lt; localtime_r(&t, &lt); char b[32]; strftime(b, sizeof b, "%Y-%m-%d %H:%M", &lt); return b; }
std::string nowStamp() { time_t t = time(nullptr); tm lt; localtime_r(&t, &lt); char b[32]; strftime(b, sizeof b, "%Y%m%d-%H%M%S", &lt); return b; }

static std::string sysNet(const std::string& n, const std::string& f) { return trim(readFile("/sys/class/net/" + n + "/" + f, 4096)); }

std::vector<Iface> listInterfaces() {
  std::vector<Iface> out;
  DIR* d = opendir("/sys/class/net");
  if (!d) return out;
  while (dirent* e = readdir(d)) {
    std::string n = e->d_name;
    if (n == "." || n == ".." || n == "lo") continue;
    if (sysNet(n, "type") != "1") continue;                       // ethernet-like only
    struct stat st;
    bool wireless = ::stat(("/sys/class/net/" + n + "/wireless").c_str(), &st) == 0 || ::stat(("/sys/class/net/" + n + "/phy80211").c_str(), &st) == 0;
    bool virt = ::stat(("/sys/class/net/" + n + "/device").c_str(), &st) != 0;  // bridges, veth, docker: no device
    if (virt && !wireless && (startsWith(n, "ifb") || startsWith(n, "dummy") || startsWith(n, "veth") || startsWith(n, "docker") || startsWith(n, "br-") ||
                              startsWith(n, "virbr") || startsWith(n, "vnet") || startsWith(n, "tap") || startsWith(n, "usb"))) continue;
    Iface i;
    i.name = n;
    i.wireless = wireless;
    i.wired = !wireless;
    i.up = sysNet(n, "operstate") == "up" || sysNet(n, "operstate") == "unknown";
    i.carrier = sysNet(n, "carrier") == "1";
    i.mac = sysNet(n, "address");
    char link[512] = {0};
    ssize_t r = readlink(("/sys/class/net/" + n + "/device/driver").c_str(), link, sizeof link - 1);
    if (r > 0) { std::string p(link, static_cast<size_t>(r)); i.driver = p.substr(p.rfind('/') + 1); }
    out.push_back(i);
  }
  closedir(d);
  ifaddrs* ifa = nullptr;
  if (getifaddrs(&ifa) == 0) {
    for (ifaddrs* p = ifa; p; p = p->ifa_next) {
      if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
      for (auto& i : out)
        if (i.name == p->ifa_name && i.ipv4.empty()) {
          i.addr = ntohl(reinterpret_cast<sockaddr_in*>(p->ifa_addr)->sin_addr.s_addr);
          i.mask = p->ifa_netmask ? ntohl(reinterpret_cast<sockaddr_in*>(p->ifa_netmask)->sin_addr.s_addr) : 0xFFFFFF00u;
          i.ipv4 = ipStr(i.addr);
          i.netmask = ipStr(i.mask);
          i.prefix = __builtin_popcount(i.mask);
        }
    }
    freeifaddrs(ifa);
  }
  return out;
}

bool pickInterface(Iface& out, const std::string& prefer, bool allowWifi) {
  auto all = listInterfaces();
  if (!prefer.empty()) { for (auto& i : all) if (i.name == prefer) { out = i; return true; } }
  auto score = [&](const Iface& i) {
    int s = 0;
    if (i.wired) s += 100;
    if (i.carrier) s += 50;
    if (!i.ipv4.empty()) s += 25;
    if (i.wireless && !allowWifi) s -= 1000;
    if (i.wireless && i.ipv4.empty()) s -= 500;
    if (startsWith(i.name, "usb") || i.driver.find("gadget") != std::string::npos) s -= 150;   // USB link to a PC (ADB/RNDIS), not the LAN
    if (startsWith(i.name, "docker") || startsWith(i.name, "veth") || startsWith(i.name, "br-") || startsWith(i.name, "virbr")) s -= 300;
    return s;
  };
  const Iface* best = nullptr;
  for (auto& i : all) if (!best || score(i) > score(*best)) best = &i;
  if (!best || score(*best) < -100) return false;
  out = *best;
  return true;
}

int ifIndex(const std::string& name) { return static_cast<int>(if_nametoindex(name.c_str())); }

std::string defaultGateway(const std::string& iface) {
  std::istringstream f(readFile("/proc/net/route"));
  std::string line;
  std::getline(f, line);
  std::string any;
  while (std::getline(f, line)) {
    std::istringstream ls(line);
    std::string ifn, dst, gw;
    ls >> ifn >> dst >> gw;
    if (dst != "00000000") continue;
    unsigned long g = std::strtoul(gw.c_str(), nullptr, 16);
    std::string s = ipStr(ntohl(static_cast<uint32_t>(g)));
    if (ifn == iface) return s;
    if (any.empty()) any = s;
  }
  return iface.empty() ? any : "";
}

std::vector<std::string> systemDnsServers(const std::string& iface) {
  std::vector<std::string> out;
  auto add = [&](const std::string& s) {
    uint32_t a;
    if (!parseIp(s, a) || (a >> 24) == 127) return;
    for (auto& x : out) if (x == s) return;
    out.push_back(s);
  };
  auto parseResolv = [&](const std::string& path) {
    std::istringstream f(readFile(path));
    std::string line;
    while (std::getline(f, line)) {
      std::istringstream ls(line);
      std::string k, v;
      ls >> k >> v;
      if (k == "nameserver") add(v);
    }
  };
  parseResolv("/etc/resolv.conf");
  if (out.empty()) parseResolv("/run/systemd/resolve/resolv.conf");
  if (out.empty() && haveCmd("nmcli")) {
    std::string o;
    if (runCmd({"nmcli", "-t", "-g", "IP4.DNS", "device", "show", iface}, o, 3000) == 0)
      for (auto& l : split(o, '\n')) for (auto& p : split(l, '|')) add(trim(p));
  }
  if (out.empty() && haveCmd("resolvectl")) {
    std::string o;
    if (runCmd({"resolvectl", "dns", iface}, o, 3000) == 0) {
      auto pos = o.find(':');
      if (pos != std::string::npos) { std::istringstream ls(o.substr(pos + 1)); std::string v; while (ls >> v) add(v); }
    }
  }
  return out;
}

void readLink(const std::string& n, LinkInfo& l) {
  l.iface = n;
  l.carrier = sysNet(n, "carrier") == "1";
  std::string sp = sysNet(n, "speed");
  l.speedMbps = sp.empty() ? -1 : std::atoi(sp.c_str());
  if (l.speedMbps <= 0 || l.speedMbps > 400000) l.speedMbps = -1;
  l.duplex = sysNet(n, "duplex");
  if (l.duplex.empty()) l.duplex = "unknown";
  l.mtu = std::atoi(sysNet(n, "mtu").c_str());
  auto st = [&](const char* f) { return static_cast<uint64_t>(std::strtoull(sysNet(n, std::string("statistics/") + f).c_str(), nullptr, 10)); };
  l.rxPackets = st("rx_packets"); l.txPackets = st("tx_packets");
  l.rxErrors = st("rx_errors"); l.txErrors = st("tx_errors");
  l.rxCrc = st("rx_crc_errors"); l.rxDropped = st("rx_dropped"); l.collisions = st("collisions");
  l.carrierChanges = static_cast<uint32_t>(std::atoi(sysNet(n, "carrier_changes").c_str()));
  char link[512] = {0};
  ssize_t r = readlink(("/sys/class/net/" + n + "/device/driver").c_str(), link, sizeof link - 1);
  if (r > 0) { std::string p(link, static_cast<size_t>(r)); l.driver = p.substr(p.rfind('/') + 1); }

  // ethtool (legacy GSET is supported through the kernel's compat layer): our modes + the switch's advertised modes.
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd >= 0) {
    ethtool_cmd ec;
    std::memset(&ec, 0, sizeof ec);
    ec.cmd = ETHTOOL_GSET;
    ifreq ifr;
    std::memset(&ifr, 0, sizeof ifr);
    std::strncpy(ifr.ifr_name, n.c_str(), IFNAMSIZ - 1);
    ifr.ifr_data = reinterpret_cast<char*>(&ec);
    if (ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
      if (ec.supported & SUPPORTED_Autoneg) l.autoneg = ec.autoneg == AUTONEG_ENABLE;
      uint32_t s = ec.supported;
      l.maxMbps = (s & (SUPPORTED_1000baseT_Full | SUPPORTED_1000baseT_Half)) ? 1000 : (s & (SUPPORTED_100baseT_Full | SUPPORTED_100baseT_Half)) ? 100 : (s ? 10 : 100);
      uint32_t lp = ec.lp_advertising;
      if (lp) l.partnerMaxMbps = (lp & (ADVERTISED_1000baseT_Full | ADVERTISED_1000baseT_Half)) ? 1000 : (lp & (ADVERTISED_100baseT_Full | ADVERTISED_100baseT_Half)) ? 100 : 10;
    }
    close(fd);
  }
}

void readIpv6(const std::string& iface, Ipv6Info& v) {
  std::istringstream f(readFile("/proc/net/if_inet6"));
  std::string line;
  while (std::getline(f, line)) {
    std::istringstream ls(line);
    std::string hex, idx, plen, scope, flags, name;
    ls >> hex >> idx >> plen >> scope >> flags >> name;
    if (name != iface || hex.size() != 32) continue;
    int sc = static_cast<int>(std::strtol(scope.c_str(), nullptr, 16));
    if (sc == 0x20) v.hasLinkLocal = true;
    if (sc == 0x00) {
      v.hasGlobal = true;
      std::string s;
      for (int i = 0; i < 32; i += 4) { if (i) s += ':'; s += hex.substr(i, 4); }
      in6_addr a; char buf[64];
      if (inet_pton(AF_INET6, s.c_str(), &a) == 1 && inet_ntop(AF_INET6, &a, buf, sizeof buf)) s = buf;
      if (v.globalAddr.empty()) v.globalAddr = s;
    }
  }
  std::istringstream r(readFile("/proc/net/ipv6_route"));
  while (std::getline(r, line)) {
    std::istringstream ls(line);
    std::string dst, dlen, src, slen, nh, metric, ref, use, fl, name;
    ls >> dst >> dlen >> src >> slen >> nh >> metric >> ref >> use >> fl >> name;
    if (dst == std::string(32, '0') && dlen == "00" && name == iface) v.hasDefaultRoute = true;
  }
}

// Hands our CAP_NET_ADMIN / CAP_NET_RAW (from setcap) on to a helper like `iw scan`. Silently does nothing if we lack them.
static void passCaps() {
  __user_cap_header_struct h;
  __user_cap_data_struct d[2];
  std::memset(&h, 0, sizeof h);
  std::memset(d, 0, sizeof d);
  h.version = _LINUX_CAPABILITY_VERSION_3;
  if (syscall(SYS_capget, &h, d) != 0) return;
  const int caps[] = {CAP_NET_ADMIN, CAP_NET_RAW};
  for (int c : caps) d[c / 32].inheritable |= d[c / 32].permitted & (1u << (c % 32));
  if (syscall(SYS_capset, &h, d) != 0) return;
  for (int c : caps) prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, c, 0, 0);
}

int runCmd(const std::vector<std::string>& argv, std::string& out, int timeoutMs, bool mergeErr, bool passNetCaps) {
  out.clear();
  if (argv.empty()) return -1;
  int p[2];
  if (pipe2(p, O_CLOEXEC) != 0) return -1;
  pid_t pid = fork();
  if (pid < 0) { close(p[0]); close(p[1]); return -1; }
  if (pid == 0) {
    setpgid(0, 0);
    dup2(p[1], 1);
    int dn = open("/dev/null", O_RDWR);
    if (dn >= 0) { dup2(dn, 0); if (!mergeErr) dup2(dn, 2); }
    if (mergeErr) dup2(p[1], 2);
    std::vector<char*> a;
    for (auto& s : argv) a.push_back(const_cast<char*>(s.c_str()));
    a.push_back(nullptr);
    setenv("LC_ALL", "C", 1);
    if (passNetCaps) passCaps();
    execvp(a[0], a.data());
    _exit(127);
  }
  close(p[1]);
  uint64_t end = nowMs() + static_cast<uint64_t>(timeoutMs);
  char buf[4096];
  bool timedOut = false;
  for (;;) {
    int left = static_cast<int>(end > nowMs() ? end - nowMs() : 0);
    if (left <= 0) { timedOut = true; break; }
    pollfd pf{p[0], POLLIN, 0};
    int r = poll(&pf, 1, left);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) { timedOut = r == 0; break; }
    ssize_t n = read(p[0], buf, sizeof buf);
    if (n <= 0) break;
    if (out.size() < (4u << 20)) out.append(buf, static_cast<size_t>(n));
  }
  close(p[0]);
  if (timedOut) { kill(-pid, SIGKILL); kill(pid, SIGKILL); }
  int st = 0;
  waitpid(pid, &st, 0);
  if (timedOut) return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

bool haveCmd(const std::string& name) {
  const char* path = std::getenv("PATH");
  std::string p = path ? path : "/usr/bin:/bin:/usr/sbin:/sbin";
  p += ":/usr/sbin:/sbin";
  for (auto& d : split(p, ':')) {
    if (d.empty()) continue;
    if (access((d + "/" + name).c_str(), X_OK) == 0) return true;
  }
  return false;
}

}  // namespace np
