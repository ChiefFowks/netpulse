// Result data for every NetPulse test. Plain structs: the probes fill them, the analyzer scores them,
// the UI and the report read them. Nothing here touches the network.
#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace np {

enum class Status : uint8_t { NotRun, Running, Pass, Warn, Fail, Skipped };

struct Iface {
  std::string name;            // eth0, enx..., wlan0
  bool wired = false, wireless = false;
  bool up = false, carrier = false;
  std::string mac, ipv4, netmask, driver;
  int prefix = 0;
  uint32_t addr = 0, mask = 0; // host byte order
};

struct LinkInfo {
  Status status = Status::NotRun;
  std::string iface, driver;
  bool carrier = false;
  int speedMbps = -1;          // negotiated
  std::string duplex;          // full / half / unknown
  bool autoneg = true;
  int maxMbps = 100;           // this adapter's best (SR9900A = 100)
  int partnerMaxMbps = -1;     // best speed the switch port advertised (-1 unknown)
  uint64_t rxPackets = 0, txPackets = 0, rxErrors = 0, txErrors = 0, rxCrc = 0, rxDropped = 0, collisions = 0;
  uint32_t carrierChanges = 0;
  int mtu = 1500;
};

struct LldpInfo {
  Status status = Status::NotRun;
  std::string protocol;        // "LLDP" or "CDP"
  std::string chassisId, systemName, systemDesc, portId, portDesc, mgmtAddr, platform;
  int vlan = -1;               // port VLAN id (802.1 PVID or CDP native VLAN)
  std::string voiceVlan;
  std::string poe;             // e.g. "PoE class 4, 25.5 W"
  std::string capabilities;    // "Bridge, Router"
  int listenSeconds = 0;
};

struct DhcpServer {
  std::string serverId, mac, offeredIp, subnet, router, leaseText, domain;
  std::vector<std::string> dns;
  uint32_t leaseSeconds = 0;
  int replyMs = -1;
};
struct DhcpInfo {
  Status status = Status::NotRun;
  std::vector<DhcpServer> servers;   // one per distinct server; >1 = rogue / duplicate DHCP
  bool rogue = false;
  std::string note;
};

struct PingStats {
  std::string target, label;
  int sent = 0, received = 0;
  double minMs = 0, avgMs = 0, maxMs = 0, jitterMs = 0, p95Ms = 0;
  double lossPct() const { return sent ? 100.0 * (sent - received) / sent : 100.0; }
  bool ok() const { return received > 0; }
};

struct ArpInfo {
  Status status = Status::NotRun;
  bool conflict = false;
  std::string conflictMac;
  std::string gatewayIp, gatewayMac, gatewayVendor;
};

struct DnsResolver {
  std::string addr, label;
  bool configured = false;      // from the system settings
  int medianMs = -1, failures = 0, queries = 0;
};
struct DnsInfo {
  Status status = Status::NotRun;
  std::vector<DnsResolver> resolvers;
  bool hijack = false;          // NXDOMAIN rewritten to an address
  std::string hijackAddr;
  std::string fastest;          // addr of the fastest public resolver
};

struct Hop {
  int ttl = 0;
  std::string addr, name;
  int sent = 0, received = 0;
  double avgMs = -1, bestMs = -1, worstMs = -1;
  bool isPrivate = false, isCgnat = false;
  double lossPct() const { return sent ? 100.0 * (sent - received) / sent : 100.0; }
};
struct PathInfo {
  Status status = Status::NotRun;
  std::string target;
  std::vector<Hop> hops;
  bool reached = false;
  bool doubleNat = false, cgnat = false;
  int pathMtu = -1;             // largest IPv4 packet that passes unfragmented
  std::string publicIp;
};

struct Ipv6Info {
  Status status = Status::NotRun;
  bool hasGlobal = false, hasLinkLocal = false, hasDefaultRoute = false, reachable = false;
  std::string globalAddr;
  double rttMs = -1;
};

struct Host {
  std::string ip, mac, vendor, name, model, kind;  // kind: Router, Phone, Computer, TV, Printer, Camera, Speaker, IoT, NAS, Console, Unknown
  std::vector<int> openPorts;
  std::vector<std::string> services;               // mDNS service types, SSDP server strings
  bool randomMac = false, isGateway = false, isSelf = false, isNew = false;
  int rttMs = -1;
  std::vector<std::string> risks;                  // short labels, e.g. "Telnet open"
};
struct DiscoveryInfo {
  Status status = Status::NotRun;
  std::vector<Host> hosts;
  int scannedAddrs = 0;
  bool upnpIgd = false;          // router advertises UPnP port forwarding
  std::string upnpServer;
  int newSinceLast = -1;         // -1 = no baseline yet
  int goneSinceLast = 0;
};

struct WifiAp {
  std::string ssid, bssid, security;
  int channel = 0, freqMhz = 0, signal = 0;  // signal 0..100
  int dbm = 0;
  int band = 2;                  // 2 = 2.4 GHz, 5, 6
  int widthMhz = 0;              // 20 / 40 / 80 / 160, 0 = unknown
  int centerChannel = 0;         // centre of a wide channel, 0 = unknown
};
struct WifiAdapter {
  std::string iface, phy, driver;
  std::vector<int> bands;        // 2, 5, 6
  bool connected = false;
};
struct WifiInfo {
  Status status = Status::NotRun;
  std::vector<WifiAp> aps;
  int channelLoad[15] = {0};     // weighted congestion per 2.4 GHz channel 1..14
  int bestChannel = 0;           // least crowded of 1 / 6 / 11
  std::map<int, int> load5;      // 5 GHz: 20 MHz channel -> weighted congestion
  int best5Block = 0;            // first channel of the quietest 80 MHz block (any)
  int best5BlockNoDfs = 0;       // quietest of 36-48 / 149-161 (no radar rules)
  std::vector<WifiAdapter> adapters;
  std::string scanIface;         // adapter used for the survey
  std::vector<int> scannedBands;
  std::string connectedSsid, connectedBssid;
  int connectedChannel = 0, connectedSignal = 0, connectedBand = 0;
  std::string source;            // "nmcli" / "iw"
  std::string note;
};

struct SpeedInfo {
  Status status = Status::NotRun;
  double downMbps = -1, upMbps = -1;
  double idleMs = -1, loadedDownMs = -1, loadedUpMs = -1;
  std::string bloatGrade;        // A..F
  bool capped = false;           // hit this device's 100 Mbps port limit
  std::string server, note;
};

struct Security {
  bool routerHttpOnly = false, routerTelnet = false, routerSsh = false;
  bool routerAdminOpen = false;
  int riskyHosts = 0;
};

enum class Severity : uint8_t { Good, Info, Warn, Critical };
enum class Category : uint8_t { Connection, Internet, Speed, Devices, Security, WiFi };

struct Finding {
  Severity sev = Severity::Info;
  Category cat = Category::Connection;
  std::string title;            // short, plain English
  std::string detail;           // what it means
  std::string fix;              // what to do
  std::string proDetail;        // technical evidence for Pro mode
};

struct CategoryScore {
  Category cat;
  int score = -1;               // 0..100, -1 not tested
  Status status = Status::NotRun;
  std::string summary;
};

struct Results {
  std::string startedAt, networkId, networkLabel;  // networkId = gateway MAC (baseline key)
  Iface iface;
  bool viaWifi = false;
  LinkInfo link;
  LldpInfo lldp;
  DhcpInfo dhcp;
  ArpInfo arp;
  PingStats gatewayPing, internetPing, internetPing2;
  PingStats udpProbe;            // DNS-over-UDP loss cross-check (not ping)
  DnsInfo dns;
  PathInfo path;
  Ipv6Info ipv6;
  DiscoveryInfo discovery;
  WifiInfo wifi;
  SpeedInfo speed;
  Security security;
  std::vector<Finding> findings;
  std::vector<CategoryScore> scores;
  int overall = -1;
  std::string grade;
  double durationS = 0;
};

const char* categoryName(Category c);
const char* severityName(Severity s);
const char* statusName(Status s);

}  // namespace np
