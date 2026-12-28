#include "analyze.h"
#include <algorithm>
#include <map>
#include "probes.h"
#include "sys.h"

namespace np {

std::string gradeFor(int s) {
  if (s < 0) return "-";
  if (s >= 95) return "A+";
  if (s >= 88) return "A";
  if (s >= 78) return "B";
  if (s >= 65) return "C";
  if (s >= 50) return "D";
  return "F";
}

int scoreOf(const Results& r, Category c) {
  for (auto& s : r.scores) if (s.cat == c) return s.score;
  return -1;
}

namespace {

struct Ctx {
  Results& r;
  std::map<Category, bool> tested;
  void add(Severity s, Category c, std::string title, std::string detail, std::string fix, std::string pro = "") {
    Finding f;
    f.sev = s; f.cat = c; f.title = std::move(title); f.detail = std::move(detail); f.fix = std::move(fix); f.proDetail = std::move(pro);
    r.findings.push_back(std::move(f));
    tested[c] = true;
  }
  void good(Category c, std::string title, std::string detail, std::string pro = "") { add(Severity::Good, c, std::move(title), std::move(detail), "", std::move(pro)); }
};

std::string ms(double v) { return v < 10 ? fmt("%.1f ms", v) : fmt("%.0f ms", v); }

void connection(Ctx& c) {
  Results& r = c.r;
  const LinkInfo& l = r.link;
  if (!r.viaWifi && l.status != Status::NotRun) {
    c.tested[Category::Connection] = true;
    if (!l.carrier) {
      c.add(Severity::Critical, Category::Connection, "No cable connection", "The Ethernet port sees no link light from the other end.",
            "Click the cable in firmly at both ends, try a different port on the router or switch, or swap the cable.", "carrier=0 on " + l.iface);
      return;
    }
    std::string pro = fmt("%s: %d Mbps %s duplex, autoneg %s, driver %s", l.iface.c_str(), l.speedMbps, l.duplex.c_str(), l.autoneg ? "on" : "off", l.driver.c_str());
    if (l.partnerMaxMbps > 0) pro += fmt(", switch port advertises up to %d Mbps", l.partnerMaxMbps);
    bool linkOk = true;
    if (l.speedMbps > 0 && l.speedMbps <= 10) {
      linkOk = false;
      c.add(Severity::Critical, Category::Connection, "Cable link stuck at 10 Mbps", "The connection negotiated the slowest possible speed, usually a damaged cable, a loose plug or a very old cable type.",
            "Replace the cable with a Cat5e or Cat6 one and re-test. If it stays at 10 Mbps, try another switch port.", pro);
    }
    if (l.duplex == "half") {
      linkOk = false;
      c.add(Severity::Critical, Category::Connection, "Half-duplex link (duplex mismatch)", "The link can only send or receive at one time, which causes collisions, slowdowns and dropped calls.",
            "Set the switch or router port back to Auto/Auto. Never force speed or duplex on only one side.", pro);
    }
    if (!l.autoneg) c.add(Severity::Warn, Category::Connection, "Auto-negotiation is off", "Speed and duplex are forced, which often causes mismatches.", "Turn auto-negotiation back on.", pro);
    uint64_t errs = l.rxCrc + l.rxErrors;
    if (l.rxPackets > 500 && errs * 1000 > l.rxPackets) {
      linkOk = false;
      c.add(Severity::Warn, Category::Connection, "Cable errors detected", fmt("%llu damaged frames were received. A bad cable, plug or port corrupts data and forces resends.", static_cast<unsigned long long>(errs)),
            "Re-seat or replace the cable and keep it away from power cables and motors.", fmt("rx_errors=%llu rx_crc=%llu rx_packets=%llu", static_cast<unsigned long long>(l.rxErrors), static_cast<unsigned long long>(l.rxCrc), static_cast<unsigned long long>(l.rxPackets)));
    }
    if (l.carrierChanges > 6)
      c.add(Severity::Warn, Category::Connection, "The link keeps dropping", fmt("The cable connection went down and up %u times since the tester started.", l.carrierChanges / 2), "Check for a loose plug, a failing cable or a power-saving switch port.", fmt("carrier_changes=%u", l.carrierChanges));
    if (linkOk && l.speedMbps >= 100)
      c.good(Category::Connection, fmt("Cable link healthy (%d Mbps, %s duplex)", l.speedMbps, l.duplex.c_str()), "Clean negotiation and no cable errors.", pro);
    if (l.partnerMaxMbps >= 1000 && l.speedMbps == 100)
      c.add(Severity::Info, Category::Connection, "Port supports gigabit", "The switch port can do 1000 Mbps; this tester's Ethernet tops out at 100 Mbps, so its speed results are capped there.", "", pro);
  }
  if (r.iface.ipv4.empty()) {
    c.add(Severity::Critical, Category::Connection, "No IP address", "The network did not give this device an address, so nothing else can work.",
          "Make sure the router's DHCP server is on, then unplug and replug the cable.", "no IPv4 on " + r.iface.name);
  } else if (startsWith(r.iface.ipv4, "169.254.")) {
    c.add(Severity::Critical, Category::Connection, "Self-assigned address (DHCP failed)", "The device gave itself a 169.254 address because no DHCP server answered.",
          "Restart the router. If you use a separate DHCP server, check that it is running.", r.iface.ipv4);
  }
  const DhcpInfo& d = r.dhcp;
  if (d.status != Status::NotRun && d.status != Status::Skipped) {
    if (d.servers.empty()) {
      bool haveAddr = !r.iface.ipv4.empty() && !startsWith(r.iface.ipv4, "169.254.");
      c.add(haveAddr ? Severity::Warn : Severity::Critical, Category::Connection, "No DHCP server answered",
            haveAddr ? "This tester has a fixed address so it still works, but new devices will not get an address on this network." : "New devices will not get an address on this network.",
            "Restart the router and check its DHCP (LAN) settings. On networks with fixed addresses only, ignore this.", d.note);
    }
    else {
      const DhcpServer& s = d.servers[0];
      std::string pro = fmt("server %s (%s), offer %s/%s, router %s, lease %s, %d ms", s.serverId.c_str(), s.mac.c_str(), s.offeredIp.c_str(), s.subnet.c_str(), s.router.c_str(), s.leaseText.c_str(), s.replyMs);
      if (d.rogue) {
        std::string list;
        for (auto& x : d.servers) list += (list.empty() ? "" : ", ") + x.serverId;
        c.add(Severity::Critical, Category::Security, "Two DHCP servers on one network", "More than one device is handing out addresses. Devices randomly get the wrong settings and lose internet.",
              "Usually a second router plugged in by its LAN port. Switch it to access-point mode or turn off its DHCP server.", "servers: " + list);
      }
      if (s.replyMs > 1500) c.add(Severity::Warn, Category::Connection, "DHCP is slow to answer", fmt("Getting an address took %d ms; devices join the network slowly.", s.replyMs), "Restart the router; if it persists the router may be overloaded.", pro);
      else if (!d.rogue) c.good(Category::Connection, "DHCP working", fmt("Address handed out in %d ms.", s.replyMs), pro);
      if (s.leaseSeconds > 0 && s.leaseSeconds < 3600) c.add(Severity::Info, Category::Connection, "Very short DHCP lease", fmt("Addresses are only leased for %s, adding needless traffic.", s.leaseText.c_str()), "Set the lease time to 12-24 hours in the router.", pro);
      if (!s.router.empty() && !r.arp.gatewayIp.empty() && s.router != r.arp.gatewayIp)
        c.add(Severity::Warn, Category::Connection, "DHCP points to a different router", "The DHCP server advertises a gateway that is not the one in use.", "Check the DHCP server's gateway setting.", "dhcp router " + s.router + " vs default route " + r.arp.gatewayIp);
    }
  }
  if (r.arp.conflict)
    c.add(Severity::Critical, Category::Connection, "IP address conflict", "Another device is using this device's address. Both will drop connections at random.",
          "Find the device with a fixed (static) address in the DHCP range and change it, or reserve addresses in the router.", "conflict with " + r.arp.conflictMac);
  const PingStats& g = r.gatewayPing;
  if (g.sent > 0) {
    std::string pro = fmt("%s: %d/%d replies, avg %.1f ms, p95 %.1f ms, jitter %.1f ms", g.target.c_str(), g.received, g.sent, g.avgMs, g.p95Ms, g.jitterMs);
    if (!g.ok()) c.add(Severity::Critical, Category::Connection, "Router not responding", "The router did not answer. It may be down, or it blocks ping.", "Restart the router. If the internet still works, ping is simply blocked.", pro);
    else {
      double limit = r.viaWifi ? 20 : 5;
      // Traffic *through* the router getting through while pings *to* it drop = the router rate-limits ping, not real loss.
      const PingStats& n1 = r.internetPing;
      const PingStats& n2 = r.internetPing2;
      int nSent = n1.sent + n2.sent, nLost = (n1.sent - n1.received) + (n2.sent - n2.received);
      bool throughOk = nSent >= 6 && nLost <= 1 && (nSent ? 100.0 * nLost / nSent : 0) < g.lossPct();
      if (g.lossPct() > 0 && throughOk)
        c.add(Severity::Info, Category::Connection, "Router limits ping replies", fmt("The router skipped %.0f%% of pings sent to it, but traffic passing through it had no loss, so this is ping rate-limiting, not a fault.", g.lossPct()), "", pro);
      else if (g.lossPct() > 10) c.add(Severity::Critical, Category::Connection, "Heavy packet loss to the router", fmt("%.0f%% of messages to the router were lost.", g.lossPct()), "Replace the cable and restart the router.", pro);
      else if (g.lossPct() > 0) c.add(Severity::Warn, Category::Connection, "Packet loss to the router", fmt("%.0f%% of messages to the router were lost; on a cable this should be zero.", g.lossPct()), "Check the cable and switch, then restart the router.", pro);
      if (g.avgMs > limit * 3) c.add(Severity::Warn, Category::Connection, "Router is slow to respond", fmt("The router takes %s to answer (normal is under %.0f ms).", ms(g.avgMs).c_str(), limit), "The router may be overloaded: restart it, and update its firmware.", pro);
      if (g.lossPct() == 0 && g.avgMs <= limit * 3) c.good(Category::Connection, "Router responding quickly", fmt("%s average, no loss.", ms(g.avgMs).c_str()), pro);
    }
  }
  const LldpInfo& ll = r.lldp;
  if (ll.status == Status::Pass) {
    std::string where = ll.systemName.empty() ? ll.chassisId : ll.systemName;
    std::string port = ll.portDesc.empty() ? ll.portId : ll.portDesc;
    std::string t = "Switch port identified";
    std::string d2 = "Plugged into " + where + (port.empty() ? "" : ", port " + port) + (ll.vlan > 0 ? fmt(", VLAN %d", ll.vlan) : "") + ".";
    c.add(Severity::Info, Category::Connection, t, d2, "", ll.protocol + ": " + d2 + (ll.poe.empty() ? "" : " " + ll.poe));
  }
  const PathInfo& p = r.path;
  if (p.pathMtu > 0 && p.pathMtu < 1500) {
    bool bad = p.pathMtu < 1400;
    c.add(bad ? Severity::Warn : Severity::Info, Category::Internet, fmt("Smaller packet size on the path (MTU %d)", p.pathMtu),
          bad ? "Packets above this size are dropped or split, which breaks some websites and VPNs." : "Typical for DSL/PPPoE or a VPN; usually harmless.",
          bad ? fmt("Set the router's WAN MTU to %d (or enable MSS clamping).", p.pathMtu) : "", fmt("path MTU %d bytes", p.pathMtu));
  }
  const Ipv6Info& v = r.ipv6;
  if (v.status != Status::NotRun) {
    if (!v.hasGlobal) c.add(Severity::Info, Category::Internet, "IPv6 not available", "Only the older IPv4 is in use. Everything works, but some services are faster over IPv6.", "If your provider offers IPv6, turn it on in the router.", v.hasLinkLocal ? "link-local only" : "no IPv6");
    else if (!v.reachable) c.add(Severity::Warn, Category::Internet, "IPv6 is broken", "This network hands out IPv6 addresses but IPv6 traffic does not reach the internet; apps can stall while they fall back.", "Fix or disable IPv6 on the router.", "global " + v.globalAddr + ", no reply from 2606:4700:4700::1111");
    else c.good(Category::Internet, "IPv6 working", ms(v.rttMs) + " to Cloudflare over IPv6.", v.globalAddr);
  }
}

void internet(Ctx& c) {
  Results& r = c.r;
  const PingStats& a = r.internetPing;
  if (a.sent == 0) return;
  c.tested[Category::Internet] = true;
  const PingStats& b = r.internetPing2;
  bool aOk = a.ok(), bOk = b.sent > 0 && b.ok();
  std::string pro = fmt("%s: %d/%d, avg %.1f, p95 %.1f, jitter %.1f ms", a.target.c_str(), a.received, a.sent, a.avgMs, a.p95Ms, a.jitterMs);
  if (b.sent) pro += fmt("; %s: %d/%d, avg %.1f ms", b.target.c_str(), b.received, b.sent, b.avgMs);
  if (!aOk && !bOk) {
    c.add(Severity::Critical, Category::Internet, "No internet connection", "The router is reachable but nothing beyond it answers.", "Restart the modem and router (modem first). If it persists, call your internet provider.", pro);
    return;
  }
  const PingStats& m = aOk ? a : b;
  // Loss judged over both targets together, and only on more than one lost packet: a single drop in 30 is noise.
  int sent = a.sent + b.sent, lost = (a.sent - a.received) + (b.sent - b.received);
  double loss = sent ? 100.0 * lost / sent : 0;
  // Cross-check with DNS over UDP: when ping loses packets but ordinary traffic does not, something on the path
  // is throttling ping (common on cable gateways and some ISPs). That is not loss your apps will feel.
  const PingStats& u = r.udpProbe;
  int uLost = u.sent - u.received;
  bool udpChecked = u.sent >= 10;
  bool udpClean = udpChecked && uLost <= 1;
  if (udpChecked) pro += fmt("; DNS/UDP check: %d/%d answered (%.0f%% loss)", u.received, u.sent, u.lossPct());
  if (lost >= 2 && loss > 1 && udpClean) {
    c.add(Severity::Info, Category::Internet, "Ping replies are being limited", fmt("%.0f%% of pings were dropped, but ordinary traffic to the same servers had no loss. Your router or provider limits ping, so this does not affect your apps.", loss),
          "", pro);
  } else {
    // Real loss: use the worse of ping and DNS so a throttled ping can't hide it, and so DNS loss counts too.
    if (udpChecked && u.lossPct() > loss) { lost = uLost; loss = u.lossPct(); }
    if (lost >= 3 && loss > 5) c.add(Severity::Critical, Category::Internet, "Heavy packet loss to the internet", fmt("%.0f%% of messages were lost. Expect stalls, buffering and dropped calls.", loss), "Restart the modem; if it continues, report packet loss to your provider.", pro);
    else if (lost >= 2 && loss > 1) c.add(Severity::Warn, Category::Internet, "Some packet loss to the internet", fmt("%.0f%% of messages were lost.", loss), "Restart the modem and re-test at a different time of day.", pro);
  }
  if (m.avgMs > 150) c.add(Severity::Critical, Category::Internet, "Very high internet latency", fmt("Round trips take %s. Video calls and games will lag.", ms(m.avgMs).c_str()), "Check for big downloads or backups running, then restart the modem.", pro);
  else if (m.avgMs > 70) c.add(Severity::Warn, Category::Internet, "High internet latency", fmt("Round trips take %s (good is under 40 ms).", ms(m.avgMs).c_str()), "Pause large uploads/downloads and re-test.", pro);
  if (m.jitterMs > 20) c.add(Severity::Warn, Category::Internet, "Unsteady latency (jitter)", fmt("Delay varies by %s between messages, which makes calls choppy.", ms(m.jitterMs).c_str()), "Enable QoS/SQM on the router.", pro);
  if ((lost < 2 || udpClean) && m.avgMs <= 70 && m.jitterMs <= 20) c.good(Category::Internet, "Internet responding well", udpClean && lost >= 2 ? fmt("%s average to %s, no loss on real traffic.", ms(m.avgMs).c_str(), m.label.c_str()) : fmt("%s average to %s, %.1f%% loss.", ms(m.avgMs).c_str(), m.label.c_str(), loss), pro);

  const DnsInfo& d = r.dns;
  if (d.status != Status::NotRun && !d.resolvers.empty()) {
    const DnsResolver* sys = nullptr;
    const DnsResolver* best = nullptr;
    for (auto& x : d.resolvers) {
      if (x.configured && (!sys || (x.medianMs >= 0 && (sys->medianMs < 0 || x.medianMs < sys->medianMs)))) sys = &x;
      if (!x.configured && x.medianMs >= 0 && (!best || x.medianMs < best->medianMs)) best = &x;
    }
    std::string pro2;
    for (auto& x : d.resolvers) pro2 += fmt("%s%s %s", pro2.empty() ? "" : "; ", x.addr.c_str(), x.medianMs >= 0 ? fmt("%d ms", x.medianMs).c_str() : "fail");
    if (sys && sys->medianMs < 0)
      c.add(Severity::Critical, Category::Internet, "DNS is not working", "Your network's name server does not answer, so websites will not open even though the connection is up.",
            best ? "Change the DNS server in your router to " + best->addr + " (" + best->label + ")." : "Restart the router.", pro2);
    else if (sys && best && sys->medianMs > 60 && sys->medianMs > best->medianMs * 2)
      c.add(Severity::Warn, Category::Internet, "Your DNS is slow", fmt("Looking up websites takes %d ms; %s answers in %d ms.", sys->medianMs, best->label.c_str(), best->medianMs),
            "Set the router's DNS to " + best->addr + " (" + best->label + ") for snappier browsing.", pro2);
    else if (sys && sys->medianMs >= 0)
      c.good(Category::Internet, "DNS fast and working", fmt("Name lookups take %d ms.", sys->medianMs), pro2);
    if (d.hijack)
      c.add(Severity::Warn, Category::Security, "DNS answers are being rewritten", "Mistyped addresses get redirected (usually to provider ads), which also breaks some apps and security tools.",
            "Use a public DNS server such as 1.1.1.1 or 9.9.9.9, or opt out of 'DNS assist' with your provider.", "NXDOMAIN test returned " + d.hijackAddr);
  }
  const PathInfo& p = r.path;
  if (p.status != Status::NotRun) {
    if (p.doubleNat)
      c.add(Severity::Warn, Category::Internet, "Double NAT detected", "Your traffic passes through two routers that both translate addresses. Gaming, VPNs, video calls and port forwarding suffer.",
            "Put the provider's modem in bridge mode, or switch your own router to access-point mode.", "private hop after the gateway");
    if (p.cgnat)
      c.add(Severity::Info, Category::Internet, "Carrier-grade NAT", "Your provider shares one public address between many customers; port forwarding and hosting will not work.",
            "Ask your provider for a public IPv4 address, or use IPv6.", "100.64.0.0/10 hop on the path");
    if (!p.publicIp.empty()) c.add(Severity::Info, Category::Internet, "Public address " + p.publicIp, "This is how the internet sees your network.", "", "public IPv4 " + p.publicIp);
  }
}

void speed(Ctx& c) {
  const SpeedInfo& s = c.r.speed;
  if (s.status == Status::NotRun || s.status == Status::Skipped) {
    if (s.status == Status::Skipped && !s.note.empty()) c.add(Severity::Info, Category::Speed, "Speed test skipped", s.note, "");
    return;
  }
  c.tested[Category::Speed] = true;
  std::string pro = fmt("down %.1f Mbps, up %.1f Mbps, idle %.0f ms, loaded down %.0f ms / up %.0f ms (%s)", s.downMbps, s.upMbps, s.idleMs, s.loadedDownMs, s.loadedUpMs, s.server.c_str());
  if (s.status == Status::Fail) { c.add(Severity::Warn, Category::Speed, "Speed test could not run", s.note.empty() ? "The test server did not respond." : s.note, "Re-run when the internet connection is working.", pro); return; }
  if (s.downMbps < 10) c.add(Severity::Critical, Category::Speed, fmt("Download is slow (%.1f Mbps)", s.downMbps), "HD video and video calls will struggle.", "Restart the modem, re-test off-peak, and compare with the speed you pay for.", pro);
  else if (s.downMbps < 25) c.add(Severity::Warn, Category::Speed, fmt("Download is modest (%.0f Mbps)", s.downMbps), "Fine for one or two people; several streams at once will buffer.", "Compare with your plan; upgrade if this is what you pay for.", pro);
  else c.good(Category::Speed, s.capped ? fmt("Download %.0f Mbps (tester's limit)", s.downMbps) : fmt("Download %.0f Mbps", s.downMbps), s.capped ? "Your connection is at least as fast as this tester's 100 Mbps port." : "Plenty for streaming and calls.", pro);
  if (s.upMbps >= 0) {
    if (s.upMbps < 3) c.add(Severity::Warn, Category::Speed, fmt("Upload is slow (%.1f Mbps)", s.upMbps), "Video calls, cloud backups and photo uploads will be sluggish.", "Ask your provider about plans with faster upload.", pro);
    else c.good(Category::Speed, fmt("Upload %.0f Mbps", s.upMbps), "Good for calls and backups.", pro);
  }
  if (!s.bloatGrade.empty()) {
    double inc = std::max(s.loadedDownMs, s.loadedUpMs) - s.idleMs;
    std::string g = s.bloatGrade;
    if (g == "C") c.add(Severity::Warn, Category::Speed, "Lag under load (bufferbloat " + g + ")", fmt("Latency rises by %.0f ms when the line is busy, so calls and games stutter while someone downloads.", inc), "Turn on SQM / Smart Queue / QoS in the router, set to about 90% of your plan speed.", pro);
    else if (g == "D" || g == "F") c.add(Severity::Critical, Category::Speed, "Severe lag under load (bufferbloat " + g + ")", fmt("Latency rises by %.0f ms when the line is busy. This is the most common cause of 'the internet is bad when anyone uploads'.", inc), "Turn on SQM / Smart Queue / QoS in the router (about 90% of plan speed); consider a router that supports it.", pro);
    else c.good(Category::Speed, "Stays responsive under load (grade " + g + ")", fmt("Only %.0f ms extra latency while the line is busy.", std::max(0.0, inc)), pro);
  }
}

void devices(Ctx& c) {
  const DiscoveryInfo& d = c.r.discovery;
  if (d.status == Status::NotRun || d.status == Status::Skipped) return;
  c.tested[Category::Devices] = true;
  int unknown = 0, priv = 0, risky = 0;
  std::map<std::string, int> kinds;
  for (auto& h : d.hosts) {
    if (h.kind == "Unknown") unknown++;
    if (h.randomMac) priv++;
    if (!h.risks.empty()) risky++;
    kinds[h.kind]++;
  }
  std::string pro;
  for (auto& kv : kinds) pro += fmt("%s%s %d", pro.empty() ? "" : ", ", kv.first.c_str(), kv.second);
  c.add(Severity::Info, Category::Devices, fmt("%zu devices on the network", d.hosts.size()), fmt("Scanned %d addresses.", d.scannedAddrs), "", pro);
  if (d.newSinceLast > 0)
    c.add(Severity::Warn, Category::Devices, fmt("%d new device%s since last scan", d.newSinceLast, d.newSinceLast == 1 ? "" : "s"), "Check the device list for anything you do not recognise.",
          "If a device is unknown, change your Wi-Fi password and enable WPA3 or WPA2-AES.", fmt("baseline: +%d / -%d", d.newSinceLast, d.goneSinceLast));
  else if (d.newSinceLast == 0) c.good(Category::Devices, "No new devices since last scan", "Same devices as before.");
  if (unknown >= 3) c.add(Severity::Info, Category::Devices, fmt("%d devices could not be identified", unknown), "They gave no name or maker. Phones with private Wi-Fi addresses often look like this.", "Name your devices in the router so they are easy to recognise.", "");
  if (d.hosts.size() > 60) c.add(Severity::Info, Category::Devices, "Very busy network", fmt("%zu devices share this network. Consider a separate network (VLAN or guest Wi-Fi) for smart-home gadgets.", d.hosts.size()), "Put IoT devices on a guest or IoT network.", "");
  (void)priv; (void)risky;
}

void security(Ctx& c) {
  Results& r = c.r;
  const DiscoveryInfo& d = r.discovery;
  bool any = d.status != Status::NotRun && d.status != Status::Skipped;
  if (any) c.tested[Category::Security] = true;
  int telnet = 0, other = 0;
  std::string telList, otherList;
  for (auto& h : d.hosts) {
    for (auto& rk : h.risks) {
      std::string who = h.name.empty() ? h.ip : h.name;
      if (rk.find("Telnet") != std::string::npos) { telnet++; telList += (telList.empty() ? "" : ", ") + who; }
      else { other++; otherList += (otherList.empty() ? "" : "; ") + who + ": " + rk; }
    }
  }
  if (telnet) c.add(Severity::Critical, Category::Security, fmt("Telnet open on %d device%s", telnet, telnet == 1 ? "" : "s"), "Telnet sends passwords in plain text and is a favourite target of IoT malware.", "Disable Telnet in the device settings or update its firmware; replace devices that cannot turn it off.", telList);
  if (other) c.add(Severity::Warn, Category::Security, fmt("%d risky service%s exposed", other, other == 1 ? "" : "s"), "Remote-access or file services are open on the network.", "Turn off services you do not use and make sure the rest have strong passwords.", otherList);
  if (d.upnpIgd) c.add(Severity::Warn, Category::Security, "UPnP is enabled on the router", "Any device (or malware) inside can open ports to the internet without asking.", "Turn UPnP off in the router unless a game console needs it.", "IGD: " + d.upnpServer);
  const Security& s = r.security;
  if (s.routerTelnet) c.add(Severity::Critical, Category::Security, "Router accepts Telnet", "The router's management is reachable over unencrypted Telnet.", "Disable Telnet management in the router.", "TCP 23 open on gateway");
  if (s.routerHttpOnly) c.add(Severity::Warn, Category::Security, "Router login page is not encrypted", "The admin password is sent in plain text on your network.", "Enable HTTPS management in the router, and use a long unique admin password.", "TCP 80 open, 443 closed on gateway");
  const WifiInfo& w = r.wifi;
  if (w.status == Status::Pass && !w.connectedSsid.empty()) {
    for (auto& a : w.aps) {
      if (a.ssid != w.connectedSsid) continue;
      std::string sec = a.security;
      if (sec == "Open" || sec.find("WEP") != std::string::npos)
        c.add(Severity::Critical, Category::Security, "Wi-Fi has no real encryption", "Anyone nearby can join and see traffic (" + sec + ").", "Switch the router to WPA2-AES or WPA3 with a strong password.", "SSID " + a.ssid + ": " + sec);
      else if (sec.find("WPA1") != std::string::npos || (sec.find("WPA2") == std::string::npos && sec.find("WPA3") == std::string::npos))
        c.add(Severity::Warn, Category::Security, "Old Wi-Fi security (WPA1/TKIP)", "Outdated encryption that can be cracked.", "Use WPA2-AES or WPA3 in the router's wireless settings.", "SSID " + a.ssid + ": " + sec);
      break;
    }
  }
  if (any && !telnet && !other && !d.upnpIgd && !s.routerTelnet && !s.routerHttpOnly) c.good(Category::Security, "No risky services found", "No open Telnet, FTP, remote desktop or exposed file sharing.");
}

bool dfs(int ch) { return ch >= 52 && ch <= 144; }
std::string blockText(int b) { return b == 165 ? "165" : fmt("%d-%d", b, b + 12); }

void wifi(Ctx& c) {
  const WifiInfo& w = c.r.wifi;
  if (w.status != Status::Pass) return;
  c.tested[Category::WiFi] = true;
  bool saw5 = std::find(w.scannedBands.begin(), w.scannedBands.end(), 5) != w.scannedBands.end();
  int n2 = 0, n5 = 0, n6 = 0, on[15] = {0};
  for (auto& a : w.aps) {
    if (a.band == 2) { n2++; if (a.channel >= 1 && a.channel <= 14) on[a.channel]++; }
    else if (a.band == 5) n5++;
    else n6++;
  }
  auto block5 = [&](int b) { int s = 0; for (int k = 0; k < 4; k++) { auto it = w.load5.find(b + 4 * k); if (it != w.load5.end()) s += it->second; } return s; };
  std::string pro = fmt("%d networks on 2.4 GHz, %d on 5 GHz, %d on 6 GHz; scanned with %s; 2.4 load ch1 %d / ch6 %d / ch11 %d", n2, n5, n6,
                        w.scanIface.c_str(), w.channelLoad[1], w.channelLoad[6], w.channelLoad[11]);
  if (saw5) pro += fmt("; 5 GHz blocks 36:%d 52:%d 100:%d 116:%d 132:%d 149:%d", block5(36), block5(52), block5(100), block5(116), block5(132), block5(149));

  // Your network = the SSID this device is connected to. All its access points / bands are checked.
  std::vector<const WifiAp*> mine;
  if (!w.connectedSsid.empty()) for (auto& a : w.aps) if (a.ssid == w.connectedSsid) mine.push_back(&a);
  const WifiAp* my2 = nullptr;
  const WifiAp* my5 = nullptr;
  for (auto* a : mine) {
    if (a->band == 2 && (!my2 || a->signal > my2->signal)) my2 = a;
    if (a->band == 5 && (!my5 || a->signal > my5->signal)) my5 = a;
  }
  int ch2 = my2 ? my2->channel : (w.connectedBand == 2 ? w.connectedChannel : 0);
  if (ch2 >= 1 && ch2 <= 14) {
    if (ch2 != 1 && ch2 != 6 && ch2 != 11)
      c.add(Severity::Warn, Category::WiFi, fmt("2.4 GHz on overlapping channel %d", ch2), "On 2.4 GHz only channels 1, 6 and 11 do not overlap. In-between channels collide with two neighbours at once.",
            fmt("Set the router's 2.4 GHz channel to %d.", w.bestChannel), pro);
    else if (w.bestChannel != ch2 && w.channelLoad[ch2] > w.channelLoad[w.bestChannel] * 3 / 2 + 20)
      c.add(Severity::Warn, Category::WiFi, fmt("Crowded 2.4 GHz channel (%d)", ch2), fmt("%d networks share or overlap your channel. Channel %d is much quieter here.", on[ch2], w.bestChannel),
            fmt("Set the router's 2.4 GHz channel to %d.", w.bestChannel), pro);
    else c.good(Category::WiFi, fmt("2.4 GHz channel %d is a good choice", ch2), "One of the least crowded channels here.", pro);
    if (my2 && my2->widthMhz >= 40)
      c.add(Severity::Warn, Category::WiFi, "2.4 GHz set to 40 MHz wide", "A 40 MHz channel on 2.4 GHz overlaps almost every neighbour and usually makes things slower, not faster.",
            "Set the 2.4 GHz channel width to 20 MHz in the router.", pro);
  }
  if (saw5 && !w.connectedSsid.empty()) {
    if (!my5) {
      if (my2) c.add(Severity::Info, Category::WiFi, "Your Wi-Fi is 2.4 GHz only", fmt("'%s' was not seen on 5 GHz. 5 GHz is much faster and far less crowded for nearby devices.", w.connectedSsid.c_str()),
                     "Turn on the 5 GHz radio in the router; give it the same name and password so devices pick the best band.", pro);
    } else {
      int ch = my5->channel, start = block80Start(ch);
      int myBlock = block5(start) - my5->signal * static_cast<int>(coveredChannels5(*my5).size());   // others only
      int bestOther = block5(w.best5BlockNoDfs);
      std::string wtxt = my5->widthMhz ? fmt("%d MHz", my5->widthMhz) : "unknown width";
      std::string p5 = pro + fmt("; yours: ch %d (%s)", ch, wtxt.c_str());
      if (w.best5BlockNoDfs != start && myBlock > bestOther + 60)
        c.add(Severity::Warn, Category::WiFi, fmt("Crowded 5 GHz channel (%d)", ch), fmt("Other networks overlap your 5 GHz channel. Channels %s are quieter here.", blockText(w.best5BlockNoDfs).c_str()),
              fmt("Set the router's 5 GHz channel to %d (80 MHz wide).", w.best5BlockNoDfs), p5);
      else c.good(Category::WiFi, fmt("5 GHz channel %d is a good choice", ch), "Little overlap with neighbouring networks.", p5);
      if (dfs(ch))
        c.add(Severity::Info, Category::WiFi, fmt("5 GHz uses a radar (DFS) channel (%d)", ch), "On these channels the router must listen for radar first and switch channel if it hears any, which drops Wi-Fi for a minute.",
              fmt("If you notice short drop-outs, use channels %s instead.", blockText(w.best5BlockNoDfs).c_str()), p5);
      if (my5->widthMhz >= 160 && myBlock > 40)
        c.add(Severity::Info, Category::WiFi, "160 MHz channel with neighbours", "A 160 MHz channel overlaps nearby networks and is easily disturbed; 80 MHz is often faster in busy areas.",
              "Try 80 MHz channel width for 5 GHz.", p5);
    }
  }
  if (w.connectedSignal > 0 && w.connectedSignal < 40)
    c.add(Severity::Warn, Category::WiFi, "Weak Wi-Fi signal here", fmt("Signal strength is %d%% at this spot.", w.connectedSignal), "Move the router to a central, raised spot, or add a mesh node / access point.", pro);
  if (w.connectedSsid.empty()) {
    std::string t = fmt("Best 2.4 GHz channel here: %d", w.bestChannel);
    std::string d = fmt("%d networks nearby on 2.4 GHz.", n2);
    std::string f = fmt("If your router is near this spot, set 2.4 GHz to channel %d", w.bestChannel);
    if (saw5) { t += fmt(", 5 GHz: %s", blockText(w.best5BlockNoDfs).c_str()); d += fmt(" %d on 5 GHz.", n5); f += fmt(" and 5 GHz to %d", w.best5BlockNoDfs); }
    c.add(Severity::Info, Category::WiFi, t, d, f + ".", pro);
  }
  int crowded = 0;
  for (int ch : {1, 6, 11}) if (on[ch] >= 6) crowded++;
  if (crowded == 3) c.add(Severity::Info, Category::WiFi, "2.4 GHz is congested everywhere here", "Every 2.4 GHz channel is busy, so 2.4 GHz will be slow whatever you choose.", "Use 5 GHz (or 6 GHz) for devices that support it.", pro);
  if (!saw5) c.add(Severity::Info, Category::WiFi, "Only 2.4 GHz was scanned", "The built-in Wi-Fi only hears 2.4 GHz. Plug in a dual-band USB adapter to survey 5 GHz too.", "", "adapters: " + std::to_string(w.adapters.size()));
}

}  // namespace

void analyze(Results& r) {
  r.findings.clear();
  r.scores.clear();
  Ctx c{r, {}};
  connection(c);
  internet(c);
  speed(c);
  devices(c);
  security(c);
  wifi(c);
  // Category scores: 100 minus penalties; critical findings cap the category low.
  const Category cats[] = {Category::Connection, Category::Internet, Category::Speed, Category::Devices, Category::Security, Category::WiFi};
  const int weight[] = {25, 25, 20, 8, 17, 5};
  int wsum = 0, acc = 0;
  for (int i = 0; i < 6; i++) {
    Category cat = cats[i];
    CategoryScore cs;
    cs.cat = cat;
    if (!c.tested[cat]) { r.scores.push_back(cs); continue; }
    int s = 100, crit = 0, warn = 0;
    const Finding* worst = nullptr;
    for (auto& f : r.findings) {
      if (f.cat != cat) continue;
      if (f.sev == Severity::Critical) { s -= 45; crit++; }
      else if (f.sev == Severity::Warn) { s -= 18; warn++; }
      else if (f.sev == Severity::Info && cat != Category::Devices) s -= 2;
      if (f.sev != Severity::Good && (!worst || f.sev > worst->sev)) worst = &f;
    }
    if (crit) s = std::min(s, 45);
    s = std::max(0, std::min(100, s));
    cs.score = s;
    cs.status = crit ? Status::Fail : warn ? Status::Warn : Status::Pass;
    cs.summary = worst && worst->sev >= Severity::Warn ? worst->title : "All good";
    r.scores.push_back(cs);
    wsum += weight[i];
    acc += weight[i] * s;
  }
  r.overall = wsum ? (acc + wsum / 2) / wsum : -1;
  // A single critical problem anywhere keeps the overall grade from looking healthy.
  for (auto& f : r.findings) if (f.sev == Severity::Critical) r.overall = std::min(r.overall, 64);
  r.grade = gradeFor(r.overall);
  std::stable_sort(r.findings.begin(), r.findings.end(), [](const Finding& a, const Finding& b) { return a.sev > b.sev; });
}

}  // namespace np
