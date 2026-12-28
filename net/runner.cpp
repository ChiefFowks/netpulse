#include "runner.h"
#include <sys/stat.h>
#include <unistd.h>
#include <cstdlib>
#include <sstream>
#include <algorithm>
#include <cmath>
#include <fstream>
#include <map>
#include <set>
#include "analyze.h"
#include "report.h"
#include "sys.h"

namespace np {

const char* planName(Plan p) {
  switch (p) {
    case Plan::Quick: return "Quick Check";
    case Plan::Full: return "Full Audit";
    case Plan::Link: return "Link & Switch Port";
    case Plan::Dhcp: return "DHCP Test";
    case Plan::Ping: return "Ping & Latency";
    case Plan::Dns: return "DNS Benchmark";
    case Plan::Trace: return "Traceroute & MTU";
    case Plan::Scan: return "Device Scan";
    case Plan::Wifi: return "Wi-Fi Survey";
    case Plan::Speed: return "Speed & Bufferbloat";
  }
  return "";
}

static void mkdirs(const std::string& p) {
  std::string cur;
  for (size_t i = 0; i <= p.size(); i++) {
    if (i == p.size() || p[i] == '/') { if (!cur.empty()) ::mkdir(cur.c_str(), 0755); }
    if (i < p.size()) cur += p[i];
  }
}

bool Runner::start(Plan p, const RunOptions& o) {
  if (running_) return false;
  join();
  if (lldpTh_.joinable()) lldpTh_.join();
  cancel_ = false;
  finished_ = false;
  plan_ = p;
  opt_ = o;
  w_ = Results();
  w_.startedAt = nowIso();
  trace_.clear();
  live_ = SpeedLive();
  reportPath_.clear();
  steps_.clear();
  auto add = [&](const char* n, float wgt) { Step s; s.name = n; s.weight = wgt; steps_.push_back(s); };
  add("Network adapter", 0.5f);
  switch (p) {
    case Plan::Quick:
      add("Router", 2); add("Internet", 2.5f); add("DNS", 2); add("Path & NAT", 2); add("IPv6", 0.5f); add("Devices", 3);
      if (o.speedInQuick) add("Speed", static_cast<float>(o.speedDown + o.speedUp) * 0.6f);
      break;
    case Plan::Full:
      add("Router", 2); add("DHCP", 2); add("Internet", 2.5f); add("DNS", 2.5f); add("Path & NAT", 4); add("Packet size", 3);
      add("IPv6", 0.5f); add("Devices", 14); add("Switch port", 0.5f); add("Wi-Fi", 3); add("Speed", static_cast<float>(o.speedDown + o.speedUp) * 0.6f);
      break;
    case Plan::Link: add("Router", 2); add("Switch port", 10); break;
    case Plan::Dhcp: add("DHCP", 3); break;
    case Plan::Ping: add("Router", 2); add("Internet", 6); break;
    case Plan::Dns: add("DNS", 4); break;
    case Plan::Trace: add("Path & NAT", 5); add("Packet size", 3); break;
    case Plan::Scan: add("Router", 1); add("Devices", 14); break;
    case Plan::Wifi: add("Wi-Fi", 4); break;
    case Plan::Speed: add("Speed", 10); break;
  }
  add("Analysis", 0.3f);
  cur_ = -1;
  t0_ = nowMs();
  running_ = true;
  publish();
  th_ = std::thread([this]() { run(); });
  return true;
}

RunSnapshot Runner::snapshot() {
  std::lock_guard<std::mutex> l(mu_);
  return pub_;
}

void Runner::publish() {
  std::lock_guard<std::mutex> l(mu_);
  pub_.r = w_;
  pub_.steps = steps_;
  pub_.current = cur_;
  float tot = 0, done = 0;
  for (size_t i = 0; i < steps_.size(); i++) {
    tot += steps_[i].weight;
    if (steps_[i].status == Status::Pass || steps_[i].status == Status::Warn || steps_[i].status == Status::Fail || steps_[i].status == Status::Skipped) done += steps_[i].weight;
    else if (static_cast<int>(i) == cur_) done += steps_[i].weight * std::max(0.f, std::min(1.f, stepFrac_));
  }
  pub_.progress = tot > 0 ? done / tot : 0;
  pub_.phase = phase_;
  pub_.speedLive = live_;
  pub_.speedTrace = trace_;
  pub_.running = running_;
  pub_.plan = plan_;
  pub_.startedMs = t0_;
  pub_.cancelled = cancel_;
  pub_.reportPath = reportPath_;
}

void Runner::setStep(int i, Status s, const std::string& d) {
  if (i < 0 || i >= static_cast<int>(steps_.size())) return;
  steps_[static_cast<size_t>(i)].status = s;
  if (!d.empty()) steps_[static_cast<size_t>(i)].detail = d;
  if (s == Status::Running) { cur_ = i; stepFrac_ = 0; }
  publish();
}
void Runner::phase(const std::string& t, float f) { phase_ = t; stepFrac_ = f; publish(); }

void Runner::run() {
  int i = 0;
  auto next = [&](const char* name) {
    for (int k = 0; k < static_cast<int>(steps_.size()); k++) if (steps_[static_cast<size_t>(k)].name == name) { i = k; setStep(k, Status::Running); return true; }
    return false;
  };
  next("Network adapter");
  bool ok = doSetup();
  setStep(i, ok ? Status::Pass : Status::Fail, w_.iface.name.empty() ? "none" : w_.iface.name);
  bool haveIp = ok && !w_.iface.ipv4.empty() && !startsWith(w_.iface.ipv4, "169.254.");
  bool wantLldp = (plan_ == Plan::Full || plan_ == Plan::Link) && ok && !w_.viaWifi && w_.link.carrier;
  if (wantLldp) {
    lldpDone_ = false;
    Iface ifc = w_.iface;
    int secs = opt_.lldpSeconds;
    lldpTh_ = std::thread([this, ifc, secs]() { Cancel c{&cancel_}; lldpResult_ = lldpListen(ifc, secs, c); lldpDone_ = true; });
  }
  auto skipRest = [&](const char* why) {
    for (auto& s : steps_) if (s.status == Status::NotRun && s.name != "Analysis") { s.status = Status::Skipped; s.detail = why; }
  };
  if (!ok) skipRest("no network adapter");
  else if (!haveIp && plan_ != Plan::Dhcp && plan_ != Plan::Link && plan_ != Plan::Wifi) {
    if (next("DHCP")) { doDhcp(); setStep(i, w_.dhcp.status); }
    skipRest("no IP address");
  }
  for (auto& s : steps_) {
    if (cancel_) break;
    if (s.status != Status::NotRun || s.name == "Analysis" || s.name == "Network adapter") continue;
    std::string n = s.name;
    next(n.c_str());
    Status st = Status::Pass;
    if (n == "Router") { doGateway(); st = w_.gatewayPing.ok() ? Status::Pass : Status::Warn; }
    else if (n == "DHCP") { doDhcp(); st = w_.dhcp.status; }
    else if (n == "Switch port") {
      int total = opt_.lldpSeconds;
      while (wantLldp && !lldpDone_ && !cancel_) {
        int el = static_cast<int>((nowMs() - t0_) / 1000);
        phase(fmt("Listening for LLDP / CDP from the switch (%ds)", std::max(0, total - el)), std::min(1.f, el / static_cast<float>(total)));
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
      }
      if (lldpTh_.joinable()) lldpTh_.join();
      w_.lldp = wantLldp ? lldpResult_ : LldpInfo();
      if (!wantLldp) w_.lldp.status = Status::Skipped;
      st = w_.lldp.status == Status::Pass ? Status::Pass : Status::Skipped;
      s.detail = w_.lldp.status == Status::Pass ? w_.lldp.protocol : "none heard";
    }
    else if (n == "Internet") { doInternet(); st = w_.internetPing.ok() ? Status::Pass : Status::Fail; }
    else if (n == "DNS") { doDns(); st = w_.dns.status; }
    else if (n == "Path & NAT") { doPath(plan_ != Plan::Quick); st = w_.path.status; }
    else if (n == "Packet size") { phase("Finding the largest packet that passes"); w_.path.pathMtu = pathMtu(0x01010101u, Cancel{&cancel_}); st = w_.path.pathMtu > 0 ? Status::Pass : Status::Warn; }
    else if (n == "IPv6") { doIpv6(); st = w_.ipv6.status; }
    else if (n == "Devices") { doDiscovery(plan_ != Plan::Quick); st = w_.discovery.status; }
    else if (n == "Wi-Fi") { doWifi(); st = w_.wifi.status; }
    else if (n == "Speed") {
      bool noNet = w_.internetPing.sent > 0 && !w_.internetPing.ok() && !w_.internetPing2.ok();
      if (noNet && plan_ != Plan::Speed) { st = Status::Skipped; s.detail = "no internet"; }
      else { doSpeed(); st = w_.speed.status; }
    }
    if (st == Status::Running || st == Status::NotRun) st = Status::Pass;
    setStep(i, st);
  }
  if (lldpTh_.joinable()) { cancel_ = true; lldpTh_.join(); }
  next("Analysis");
  finish();
  setStep(i, Status::Pass);
  running_ = false;
  phase_ = cancel_ ? "Stopped" : "Done";
  publish();
  { std::lock_guard<std::mutex> l(mu_); pub_.done = true; }
  finished_ = true;
}

bool Runner::doSetup() {
  phase("Finding the network adapter");
  Iface ifc;
  if (!pickInterface(ifc, opt_.iface, opt_.allowWifi)) return false;
  w_.iface = ifc;
  w_.viaWifi = ifc.wireless;
  w_.link.status = Status::Pass;
  readLink(ifc.name, w_.link);
  if (ifc.wired && !ifc.carrier) w_.link.status = Status::Fail;
  w_.arp.gatewayIp = defaultGateway(ifc.name);
  w_.networkLabel = ifc.ipv4.empty() ? ifc.name : fmt("%s/%d", ipStr(ifc.addr & ifc.mask).c_str(), ifc.prefix);
  return true;
}

void Runner::doGateway() {
  Cancel c{&cancel_};
  uint32_t gw;
  if (w_.arp.gatewayIp.empty() || !parseIp(w_.arp.gatewayIp, gw)) { w_.arp.status = Status::Fail; return; }
  phase("Locating the router", 0.05f);
  w_.arp.gatewayMac = arpResolve(w_.iface, gw, 900);
  w_.arp.gatewayVendor = oui_.lookup(w_.arp.gatewayMac);
  w_.networkId = w_.arp.gatewayMac;
  // Latency first: the address-conflict probe asks "who has my address?", which makes some routers briefly forget
  // where this device is, and replies sent in that moment would look like packet loss.
  phase("Pinging the router", 0.2f);
  w_.gatewayPing = pingHost(w_.arp.gatewayIp, "Router", 12, 300, 1000, c);
  phase("Checking for address conflicts", 0.85f);
  bool ran = false;
  w_.arp.conflict = arpConflict(w_.iface, w_.arp.conflictMac, ran);
  w_.arp.status = Status::Pass;
}

void Runner::doDhcp() {
  phase("Asking the network for an address (DHCP)", 0.2f);
  w_.dhcp = dhcpProbe(w_.iface, 2500, Cancel{&cancel_});
}

void Runner::doInternet() {
  Cancel c{&cancel_};
  std::string t = opt_.pingTarget.empty() ? "1.1.1.1" : opt_.pingTarget;
  int n = plan_ == Plan::Ping ? 40 : 20;
  // Paced at 4 per second per server: faster bursts get throttled by many routers and look like loss.
  phase("Pinging " + t, 0.05f);
  w_.internetPing = pingHost(t, t == "1.1.1.1" ? "Cloudflare" : t, n, 250, 1200, c);
  phase("Pinging 8.8.8.8", 0.55f);
  w_.internetPing2 = pingHost("8.8.8.8", "Google", plan_ == Plan::Ping ? 20 : 10, 250, 1200, c);
  phase("Cross-checking loss with DNS traffic", 0.85f);
  w_.udpProbe = udpLossProbe({t, "8.8.8.8"}, plan_ == Plan::Ping ? 30 : 16, 150, 1500, c);
}

void Runner::doDns() {
  w_.dns = DnsInfo();
  w_.dns.status = Status::Running;
  std::vector<DnsResolver> rs;
  for (auto& s : systemDnsServers(w_.iface.name)) { DnsResolver r; r.addr = s; r.label = s == w_.arp.gatewayIp ? "Router" : "Your DNS"; r.configured = true; rs.push_back(r); }
  struct P { const char* a; const char* l; } pubs[] = {{"1.1.1.1", "Cloudflare"}, {"8.8.8.8", "Google"}, {"9.9.9.9", "Quad9"}};
  for (auto& p : pubs) {
    bool dup = false;
    for (auto& r : rs) if (r.addr == p.a) { r.label = p.l; dup = true; }
    if (!dup) { DnsResolver r; r.addr = p.a; r.label = p.l; rs.push_back(r); }
  }
  const char* names[] = {"google.com", "wikipedia.org", "amazon.com", "netflix.com", "apple.com", "microsoft.com"};
  int total = static_cast<int>(rs.size() * 6), k = 0;
  for (auto& r : rs) {
    uint32_t ip;
    if (!parseIp(r.addr, ip)) continue;
    std::vector<double> times;
    for (auto n : names) {
      if (cancel_) break;
      phase("Timing " + r.label + " (" + r.addr + ")", static_cast<float>(k++) / static_cast<float>(total + 2));
      DnsMessage m;
      double ms = 0;
      r.queries++;
      if (dnsLookup(ip, n, DNS_A, 1500, m, &ms) && m.rcode == 0) times.push_back(ms); else r.failures++;
    }
    if (!times.empty()) { std::sort(times.begin(), times.end()); r.medianMs = static_cast<int>(std::lround(times[times.size() / 2])); }
  }
  // NXDOMAIN rewriting: a random name must not resolve.
  phase("Checking for DNS redirection", 0.95f);
  for (auto& r : rs) {
    if (!r.configured) continue;
    uint32_t ip;
    if (!parseIp(r.addr, ip)) continue;
    DnsMessage m;
    std::string bogus = fmt("np%08x%04x.com", static_cast<unsigned>(nowMs() * 2654435761u), static_cast<unsigned>(rand() & 0xFFFF));
    if (dnsLookup(ip, bogus, DNS_A, 1500, m) && m.rcode == 0)
      for (auto& rec : m.records) if (rec.type == DNS_A) { w_.dns.hijack = true; w_.dns.hijackAddr = rec.data; }
    break;
  }
  int best = -1;
  for (auto& r : rs) if (!r.configured && r.medianMs >= 0 && (best < 0 || r.medianMs < best)) { best = r.medianMs; w_.dns.fastest = r.addr; }
  w_.dns.resolvers = rs;
  bool sysOk = false, anySys = false;
  for (auto& r : rs) if (r.configured) { anySys = true; if (r.medianMs >= 0) sysOk = true; }
  w_.dns.status = (!anySys || sysOk) ? Status::Pass : Status::Fail;
}

void Runner::doPath(bool full) {
  Cancel c{&cancel_};
  uint32_t dst;
  if (!parseIp(opt_.traceTarget, dst)) parseIp("1.1.1.1", dst);
  phase("Tracing the route to " + ipStr(dst), 0.05f);
  int rounds = full ? 4 : 2;
  int round = 0;
  w_.path = traceroute(dst, full ? 24 : 8, rounds, c, [&](const PathInfo& pi) {
    round++;
    PathInfo keep = pi;
    keep.publicIp = w_.path.publicIp;
    w_.path = keep;
    phase(fmt("Tracing the route: %zu hops", pi.hops.size()), 0.1f + 0.7f * static_cast<float>(round) / static_cast<float>(rounds));
  });
  phase("Looking up your public address", 0.9f);
  w_.path.publicIp = publicIpViaDns();
  if (!w_.path.publicIp.empty()) {
    uint32_t pub;
    if (parseIp(w_.path.publicIp, pub) && !w_.path.hops.empty()) {
      // CGNAT also shows as our public address being outside any hop we saw, but the 100.64/10 hop test is enough.
    }
  }
}

void Runner::doIpv6() {
  phase("Checking IPv6");
  w_.ipv6 = Ipv6Info();
  readIpv6(w_.iface.name, w_.ipv6);
  if (w_.ipv6.hasGlobal) { w_.ipv6.rttMs = ping6("2606:4700:4700::1111", 1500); w_.ipv6.reachable = w_.ipv6.rttMs >= 0; }
  w_.ipv6.status = !w_.ipv6.hasGlobal ? Status::Warn : w_.ipv6.reachable ? Status::Pass : Status::Fail;
}

void Runner::doDiscovery(bool full) {
  Cancel c{&cancel_};
  DiscoveryInfo d;
  d.status = Status::Running;
  const Iface& ifc = w_.iface;
  uint32_t gw = 0;
  parseIp(w_.arp.gatewayIp, gw);
  std::vector<ArpHit> hits;
  int span = static_cast<int>(std::min<uint32_t>(1024, (~ifc.mask) - 1));
  d.scannedAddrs = std::max(1, span);
  if (rawSocketsAllowed()) {
    hits = arpSweep(ifc, 1024, c, [&](float f, int n) { phase(fmt("Finding devices: %d so far", n), f * (full ? 0.25f : 0.5f)); });
  } else {
    // Fallback without raw access: ping sweep, then read the kernel's neighbour table.
    Pinger p;
    if (p.open()) {
      uint32_t net = ifc.addr & ifc.mask;
      for (uint32_t k = 1; k <= static_cast<uint32_t>(span) && !cancel_; k++) { p.send(net + k, static_cast<uint16_t>(k)); if ((k & 15) == 0) std::this_thread::sleep_for(std::chrono::milliseconds(5)); }
      IcmpReply r;
      uint64_t end = nowMs() + 1500;
      while (nowMs() < end && p.recv(r, 200)) {}
    }
    for (auto& line : split(readFile("/proc/net/arp"), '\n')) {
      std::istringstream ls(line);
      std::string ip, hw, flags, mac, mask, dev;
      ls >> ip >> hw >> flags >> mac >> mask >> dev;
      uint32_t a;
      if (dev == ifc.name && flags == "0x2" && parseIp(ip, a)) hits.push_back(ArpHit{a, mac, -1});
    }
  }
  // Build host list (self first, then router, then by address)
  Host self;
  self.ip = ifc.ipv4; self.mac = ifc.mac; self.isSelf = true; self.name = "This CardputerZero"; self.vendor = "M5Stack"; self.kind = "Self";
  d.hosts.push_back(self);
  // This device can also answer on its other adapters (e.g. its own Wi-Fi): those are not other devices.
  std::set<std::string> ownMacs;
  std::set<uint32_t> ownIps;
  for (auto& i : listInterfaces()) { ownMacs.insert(toLower(i.mac)); if (i.addr) ownIps.insert(i.addr); }
  for (auto& h : hits) {
    if (ownMacs.count(toLower(h.mac)) || ownIps.count(h.ip)) continue;
    Host x;
    x.ip = ipStr(h.ip);
    x.mac = h.mac;
    x.vendor = oui_.lookup(h.mac);
    x.randomMac = isLocallyAdministered(h.mac);
    x.isGateway = h.ip == gw;
    x.rttMs = h.rttMs;
    d.hosts.push_back(x);
  }
  std::vector<uint32_t> ips;
  for (auto& h : d.hosts) { uint32_t a; if (!h.isSelf && parseIp(h.ip, a)) ips.push_back(a); }
  w_.discovery = d;
  publish();
  phase(fmt("Asking %zu devices for their names (mDNS, NetBIOS)", ips.size()), full ? 0.3f : 0.55f);
  auto md = mdnsBrowse(ifc, full ? 3500 : 2500, ips, c);
  auto nb = nbnsNames(ips, 1200);
  std::vector<SsdpDev> ss;
  if (full && !cancel_) { phase("Discovering UPnP devices (SSDP)", 0.42f); ss = ssdpSearch(ifc, 3000, c); }
  for (auto& h : d.hosts) {
    uint32_t a;
    if (h.isSelf || !parseIp(h.ip, a)) continue;
    auto m = md.find(a);
    if (m != md.end()) {
      h.services = m->second.services;
      h.model = m->second.model;
      if (!m->second.friendly.empty()) h.name = m->second.friendly;
      else if (!m->second.hostname.empty()) h.name = m->second.hostname;
    }
    auto n = nb.find(a);
    if (h.name.empty() && n != nb.end()) h.name = n->second;
    for (auto& s : ss) {
      if (s.ip != a) continue;
      if (h.name.empty() && !s.friendly.empty()) h.name = s.friendly;
      if (h.model.empty() && !s.model.empty()) h.model = s.model;
      if (h.vendor.empty() && !s.manufacturer.empty()) h.vendor = s.manufacturer;
      if (!s.server.empty()) h.services.push_back("upnp:" + s.server);
      if (s.st.find("InternetGatewayDevice") != std::string::npos || s.deviceType.find("InternetGatewayDevice") != std::string::npos) { d.upnpIgd = true; d.upnpServer = s.server; }
    }
  }
  // Port scan (Full): four workers in parallel, top ports only.
  if (full && opt_.portScan && !cancel_) {
    std::atomic<size_t> nextIdx{1};
    std::atomic<int> doneCount{0};
    std::vector<std::thread> workers;
    size_t total = d.hosts.size() > 0 ? d.hosts.size() - 1 : 0;
    for (int wk = 0; wk < 4; wk++)
      workers.emplace_back([&]() {
        for (;;) {
          size_t k = nextIdx++;
          if (k >= d.hosts.size() || cancel_) break;
          uint32_t a;
          if (parseIp(d.hosts[k].ip, a)) d.hosts[k].openPorts = tcpScan(a, commonPorts(), 700, c);
          doneCount++;
        }
      });
    while (doneCount < static_cast<int>(total) && !cancel_) {
      phase(fmt("Checking open services: %d of %zu devices", doneCount.load(), total), 0.5f + 0.45f * (total ? static_cast<float>(doneCount) / static_cast<float>(total) : 1.f));
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    for (auto& t : workers) t.join();
  } else if (gw && !cancel_) {
    for (auto& h : d.hosts) if (h.isGateway) h.openPorts = tcpScan(gw, {22, 23, 80, 443, 7547, 8443}, 700, c);
  }
  for (auto& h : d.hosts) {
    if (h.name.empty() && h.isGateway) h.name = "Router";
    classifyHost(h);
    flagRisks(h);
    if (h.isGateway) {
      auto hp = [&](int p) { return std::find(h.openPorts.begin(), h.openPorts.end(), p) != h.openPorts.end(); };
      w_.security.routerTelnet = hp(23);
      w_.security.routerHttpOnly = hp(80) && !hp(443) && !hp(8443);
    }
  }
  std::stable_sort(d.hosts.begin() + 1, d.hosts.end(), [](const Host& a, const Host& b) {
    if (a.isGateway != b.isGateway) return a.isGateway;
    uint32_t x = 0, y = 0; parseIp(a.ip, x); parseIp(b.ip, y);
    return x < y;
  });
  // Baseline per network (gateway MAC)
  if (!opt_.dataDir.empty() && !w_.networkId.empty()) {
    std::string id;
    for (char ch : w_.networkId) if (std::isxdigit(static_cast<unsigned char>(ch))) id += ch;
    std::string dir = opt_.dataDir + "/baselines";
    mkdirs(dir);
    std::string path = dir + "/" + id + ".tsv";
    compareBaseline(path, d);
    if (!cancel_) saveBaseline(path, d);
  }
  for (auto& h : d.hosts) if (!h.risks.empty()) w_.security.riskyHosts++;
  d.status = Status::Pass;
  w_.discovery = d;
}

void Runner::doWifi() {
  phase("Scanning Wi-Fi networks", 0.2f);
  w_.wifi = wifiSurvey(Cancel{&cancel_}, opt_.wifiIface);
}

void Runner::doSpeed() {
  phase("Measuring idle latency", 0);
  w_.speed = speedTest(w_.iface.name, opt_.speedDown, opt_.speedUp, Cancel{&cancel_}, [&](const SpeedLive& l) {
    live_ = l;
    if (l.mbps > 0) { trace_.push_back(l.mbps); while (trace_.size() > 80) trace_.pop_front(); }
    float f = std::string(l.phase) == "latency" ? l.progress : std::string(l.phase) == "download" ? 0.1f + 0.5f * l.progress : 0.6f + 0.4f * l.progress;
    phase(std::string(l.phase) == "latency" ? "Measuring idle latency" : std::string(l.phase) == "download" ? fmt("Download %.1f Mbps", l.mbps) : fmt("Upload %.1f Mbps", l.mbps), f);
    if (std::string(l.phase) == "upload" && trace_.size() && w_.speed.downMbps < 0) {}
  });
}

void Runner::finish() {
  phase("Analysing results");
  analyze(w_);
  w_.durationS = (nowMs() - t0_) / 1000.0;
  if (!opt_.dataDir.empty() && !cancel_ && (plan_ == Plan::Quick || plan_ == Plan::Full)) {
    std::string dir = opt_.dataDir + "/reports";
    mkdirs(dir);
    std::string base = dir + "/netpulse-" + nowStamp();
    writeJsonReport(w_, base + ".json");
    if (writeHtmlReport(w_, base + ".html")) {
      reportPath_ = base + ".html";
      std::string latest = dir + "/latest.html";
      ::unlink(latest.c_str());
      std::ifstream src(reportPath_, std::ios::binary);
      std::ofstream dst(latest, std::ios::binary | std::ios::trunc);
      dst << src.rdbuf();
    }
  }
}

// ================================================================ Monitor
void Monitor::start(const std::string& gateway, const std::string& target, const std::string& csvPath) {
  stop();
  gw_ = gateway; target_ = target; csv_ = csvPath;
  { std::lock_guard<std::mutex> l(mu_); hist_.clear(); st_ = Stats(); st_.sinceMs = nowMs(); st_.csv = csvPath; }
  sumGw_ = sumNet_ = 0; nGw_ = nNet_ = 0; inOutage_ = false;
  stop_ = false;
  running_ = true;
  th_ = std::thread([this]() { loop(); });
}
void Monitor::stop() {
  stop_ = true;
  if (th_.joinable()) th_.join();
  running_ = false;
}
std::vector<MonitorSample> Monitor::history() { std::lock_guard<std::mutex> l(mu_); return {hist_.begin(), hist_.end()}; }
Monitor::Stats Monitor::stats() { std::lock_guard<std::mutex> l(mu_); return st_; }

void Monitor::loop() {
  Pinger p;
  p.open();
  uint32_t gw = 0, net = 0;
  parseIp(gw_, gw);
  parseIp(target_, net);
  FILE* f = csv_.empty() ? nullptr : std::fopen(csv_.c_str(), "w");
  if (f) std::fprintf(f, "time,gateway_ms,internet_ms\n");
  while (!stop_) {
    uint64_t t0 = nowMs();
    MonitorSample s;
    s.atMs = t0;
    if (gw) s.gwMs = p.echo(gw, 700);
    if (net) s.netMs = p.echo(net, 900);
    {
      std::lock_guard<std::mutex> l(mu_);
      hist_.push_back(s);
      while (hist_.size() > 300) hist_.pop_front();
      st_.samples++;
      if (gw) { if (s.gwMs < 0) st_.gwLost++; else { sumGw_ += s.gwMs; nGw_++; st_.gwAvg = sumGw_ / nGw_; } }
      if (s.netMs < 0) { st_.netLost++; if (!inOutage_) { inOutage_ = true; st_.outages++; } }
      else {
        inOutage_ = false;
        if (nNet_ > 5 && s.netMs > 3 * (sumNet_ / nNet_) + 20) st_.spikes++;
        sumNet_ += s.netMs; nNet_++;
        st_.netAvg = sumNet_ / nNet_;
        st_.netMax = std::max(st_.netMax, s.netMs);
      }
    }
    if (f) { std::fprintf(f, "%s,%.1f,%.1f\n", nowIso().c_str(), s.gwMs, s.netMs); std::fflush(f); }
    int left = 1000 - static_cast<int>(nowMs() - t0);
    while (left > 0 && !stop_) { std::this_thread::sleep_for(std::chrono::milliseconds(std::min(left, 100))); left -= 100; }
  }
  if (f) std::fclose(f);
  running_ = false;
}

}  // namespace np
