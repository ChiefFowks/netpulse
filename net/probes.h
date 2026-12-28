// Network probes: everything that sends or listens on the wire. Each probe is self-contained, honours a cancel
// flag and has a hard time limit, so the UI can always stay responsive and abort.
// Privileges: ARP, DHCP and LLDP need CAP_NET_RAW (granted to the binary by packaging/postinst). Ping and
// traceroute fall back to unprivileged ICMP sockets when raw sockets are not allowed.
#pragma once
#include <atomic>
#include <functional>
#include <map>
#include <string>
#include <vector>
#include "model.h"
#include "packet.h"

namespace np {

struct Cancel {
  const std::atomic<bool>* flag = nullptr;
  bool operator()() const { return flag && flag->load(); }
};

// ---------------------------------------------------------------- ICMP
struct IcmpReply {
  enum Kind { None, Echo, TimeExceeded, Unreachable, FragNeeded } kind = None;
  uint32_t from = 0;
  uint16_t seq = 0;
  uint64_t atUs = 0;
};
class Pinger {
 public:
  ~Pinger();
  bool open();
  bool isOpen() const { return fd_ >= 0; }
  bool raw() const { return raw_; }
  bool send(uint32_t dst, uint16_t seq, int ttl = 64, int payload = 56, bool df = false);
  bool recv(IcmpReply& r, int timeoutMs);
  // One echo round trip; returns milliseconds or -1 on timeout.
  double echo(uint32_t dst, int timeoutMs, int payload = 56, bool df = false, IcmpReply::Kind* kind = nullptr);
  uint16_t nextSeq() { return ++seq_; }
  static uint64_t nowUs();
 private:
  int fd_ = -1;
  bool raw_ = false;
  uint16_t id_ = 0, seq_ = 0;
  int lastTtl_ = -1, lastDf_ = -1;
};

PingStats pingHost(const std::string& target, const std::string& label, int count, int intervalMs, int timeoutMs, const Cancel& cancel);
PingStats udpLossProbe(const std::vector<std::string>& servers, int count, int intervalMs, int timeoutMs, const Cancel& cancel);
int pathMtu(uint32_t dst, const Cancel& cancel);                 // largest unfragmented IPv4 packet, -1 unknown
PathInfo traceroute(uint32_t dst, int maxHops, int rounds, const Cancel& cancel, const std::function<void(const PathInfo&)>& update);
double ping6(const std::string& target, int timeoutMs);           // -1 if unreachable

// ---------------------------------------------------------------- ARP / DHCP / LLDP (raw, need CAP_NET_RAW)
struct ArpHit { uint32_t ip = 0; std::string mac; int rttMs = -1; };
std::vector<ArpHit> arpSweep(const Iface& ifc, int maxHosts, const Cancel& cancel, const std::function<void(float, int)>& progress);
bool arpConflict(const Iface& ifc, std::string& otherMac, bool& ran);
std::string arpResolve(const Iface& ifc, uint32_t ip, int timeoutMs);
DhcpInfo dhcpProbe(const Iface& ifc, int waitMs, const Cancel& cancel);
LldpInfo lldpListen(const Iface& ifc, int seconds, const Cancel& cancel);
bool rawSocketsAllowed();

// ---------------------------------------------------------------- DNS
bool dnsLookup(uint32_t server, const std::string& name, uint16_t type, int timeoutMs, DnsMessage& out, double* ms = nullptr);
std::string publicIpViaDns();

// ---------------------------------------------------------------- TCP / HTTP
std::vector<int> tcpScan(uint32_t ip, const std::vector<int>& ports, int timeoutMs, const Cancel& cancel);
bool httpGet(uint32_t ip, int port, const std::string& host, const std::string& path, int timeoutMs, std::string& headers, std::string& body);

// ---------------------------------------------------------------- device discovery protocols
struct MdnsHost { std::string hostname, friendly, model; std::vector<std::string> services; };
std::map<uint32_t, MdnsHost> mdnsBrowse(const Iface& ifc, int ms, const std::vector<uint32_t>& reverseIps, const Cancel& cancel);
struct SsdpDev { uint32_t ip = 0; std::string server, location, st, friendly, manufacturer, model, deviceType; };
std::vector<SsdpDev> ssdpSearch(const Iface& ifc, int ms, const Cancel& cancel);
std::map<uint32_t, std::string> nbnsNames(const std::vector<uint32_t>& ips, int ms);

// ---------------------------------------------------------------- Wi-Fi + speed
WifiInfo wifiSurvey(const Cancel& cancel, const std::string& preferIface = "");
std::vector<WifiAdapter> wifiAdapters();
int bandOf(int mhz);
bool isDfsChannel(int ch);
const std::vector<int>& channels5();
int block80Start(int ch);
std::vector<int> coveredChannels5(const WifiAp& a);
void analyzeChannels(WifiInfo& w);
std::vector<WifiAp> parseNmcli(const std::string& text, std::string& connectedSsid);
std::vector<WifiAp> parseIwScan(const std::string& text);
int freqToChannel(int mhz);

struct SpeedLive { const char* phase = ""; double mbps = 0, pingMs = -1; float progress = 0; };
SpeedInfo speedTest(const std::string& iface, int downSeconds, int upSeconds, const Cancel& cancel, const std::function<void(const SpeedLive&)>& live);
std::string bloatGrade(double increaseMs);

}  // namespace np
