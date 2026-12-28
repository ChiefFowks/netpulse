#include "report.h"
#include <algorithm>
#include <cmath>
#include <fstream>
#include <sstream>
#include "analyze.h"
#include "sys.h"

namespace np {

std::string plainText(const std::string& s) {
  std::string o;
  for (unsigned char c : s) {
    switch (c) {
      case 1: o += "\xE2\x80\xA2"; break;
      case 2: o += "\xE2\x86\x91"; break;
      case 3: o += "\xE2\x86\x93"; break;
      case 4: o += "\xC2\xB0"; break;
      case 5: o += "\xE2\x80\x94"; break;
      case 6: o += "\xC2\xB5"; break;
      case 7: o += "\xE2\x86\x92"; break;
      case 8: o += "\xE2\x80\xA6"; break;
      default: o += static_cast<char>(c);
    }
  }
  return o;
}

std::string htmlEscape(const std::string& in) {
  std::string s = plainText(in), o;
  for (char c : s) {
    switch (c) {
      case '&': o += "&amp;"; break;
      case '<': o += "&lt;"; break;
      case '>': o += "&gt;"; break;
      case '"': o += "&quot;"; break;
      default: o += c;
    }
  }
  return o;
}

std::string jsonEscape(const std::string& in) {
  std::string s = plainText(in), o;
  for (unsigned char c : s) {
    if (c == '"') o += "\\\"";
    else if (c == '\\') o += "\\\\";
    else if (c == '\n') o += "\\n";
    else if (c < 0x20) o += fmt("\\u%04x", c);
    else o += static_cast<char>(c);
  }
  return o;
}

static const char* sevClass(Severity s) { return s == Severity::Critical ? "crit" : s == Severity::Warn ? "warn" : s == Severity::Good ? "good" : "info"; }
static std::string num(double v, int dec = 1) { return v < 0 ? "&mdash;" : fmt(dec == 0 ? "%.0f" : "%.1f", v); }
static std::string gradeColor(int s) { return s < 0 ? "#626e84" : s >= 88 ? "#34d399" : s >= 65 ? "#fbbf24" : "#f87171"; }

bool writeHtmlReport(const Results& r, const std::string& path) {
  std::ofstream f(path, std::ios::trunc);
  if (!f) return false;
  auto E = htmlEscape;
  int score = std::max(0, r.overall);
  double circ = 2 * 3.14159265 * 52;
  f << "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
       "<title>NetPulse report " << E(r.startedAt) << "</title><style>"
       ":root{--bg:#090c13;--card:#141a26;--card2:#1c2332;--line:#2c364a;--t:#ecf0f7;--t2:#9ea8ba;--t3:#626e84;--acc:#38bdf8;--good:#34d399;--warn:#fbbf24;--bad:#f87171;--info:#60a5fa}"
       "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--t);font:15px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Roboto,sans-serif}"
       ".wrap{max-width:960px;margin:0 auto;padding:24px 18px 60px}header{display:flex;align-items:center;gap:12px;margin-bottom:18px}"
       ".logo{width:34px;height:34px;border-radius:9px;background:linear-gradient(135deg,#38bdf8,#2dd4bf);display:grid;place-items:center}"
       "h1{font-size:20px;margin:0}h2{font-size:15px;text-transform:uppercase;letter-spacing:.08em;color:var(--t2);margin:30px 0 10px}"
       ".sub{color:var(--t2);font-size:13px}.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px}"
       ".hero{display:grid;grid-template-columns:150px 1fr;gap:20px;align-items:center}.cats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}"
       ".cat{background:var(--card2);border-radius:10px;padding:10px 12px}.cat b{font-size:22px;display:block}.cat span{color:var(--t2);font-size:12px}"
       ".f{display:flex;gap:12px;padding:12px 0;border-top:1px solid var(--line)}.f:first-child{border-top:0}.dot{flex:0 0 10px;height:10px;border-radius:5px;margin-top:7px}"
       ".crit .dot{background:var(--bad)}.warn .dot{background:var(--warn)}.good .dot{background:var(--good)}.info .dot{background:var(--info)}"
       ".f h3{margin:0;font-size:15px}.f p{margin:2px 0;color:var(--t2)}.fix{color:var(--t)!important}.fix:before{content:'Fix: ';color:var(--acc);font-weight:600}"
       ".tech{font:12px/1.4 ui-monospace,Menlo,Consolas,monospace;color:var(--t3)}table{width:100%;border-collapse:collapse;font-size:13px}"
       "th{text-align:left;color:var(--t2);font-weight:600;padding:6px 8px;border-bottom:1px solid var(--line)}td{padding:6px 8px;border-bottom:1px solid #1f2738;vertical-align:top}"
       "td.m{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}.tag{display:inline-block;padding:1px 7px;border-radius:9px;font-size:11px;background:var(--card2);color:var(--t2);margin:1px}"
       ".tag.r{background:#3a1d22;color:var(--bad)}.tag.n{background:#13304a;color:var(--acc)}.kv{display:grid;grid-template-columns:180px 1fr;gap:4px 12px;font-size:14px}.kv div:nth-child(odd){color:var(--t2)}"
       "@media(max-width:600px){.hero{grid-template-columns:1fr;justify-items:center;text-align:center}.cats{grid-template-columns:repeat(2,1fr);width:100%}.kv{grid-template-columns:1fr 1.3fr}}"
       "footer{margin-top:40px;color:var(--t3);font-size:12px}</style></head><body><div class=\"wrap\">";
  f << "<header><div class=\"logo\"><svg width=\"20\" height=\"20\" viewBox=\"0 0 16 16\" fill=\"none\" stroke=\"#06101c\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\">"
       "<path d=\"M1 9h3.5l2-6 3 11 2-6H15\"/></svg></div><div><h1>NetPulse Network Report</h1><div class=\"sub\">"
    << E(r.startedAt) << " &middot; " << E(r.networkLabel) << " via " << E(r.iface.name) << (r.viaWifi ? " (Wi-Fi)" : " (Ethernet)") << " &middot; " << fmt("%.0f s", r.durationS) << "</div></div></header>";
  // hero
  f << "<div class=\"card hero\"><svg width=\"140\" height=\"140\" viewBox=\"0 0 140 140\"><circle cx=\"70\" cy=\"70\" r=\"52\" fill=\"none\" stroke=\"#1c2332\" stroke-width=\"12\"/>"
    << "<circle cx=\"70\" cy=\"70\" r=\"52\" fill=\"none\" stroke=\"" << gradeColor(r.overall) << "\" stroke-width=\"12\" stroke-linecap=\"round\" transform=\"rotate(-90 70 70)\" stroke-dasharray=\""
    << fmt("%.1f %.1f", circ * score / 100.0, circ) << "\"/><text x=\"70\" y=\"78\" text-anchor=\"middle\" font-size=\"34\" font-weight=\"800\" fill=\"#ecf0f7\">" << E(r.grade) << "</text>"
    << "<text x=\"70\" y=\"98\" text-anchor=\"middle\" font-size=\"12\" fill=\"#9ea8ba\">" << (r.overall >= 0 ? fmt("%d / 100", r.overall) : "") << "</text></svg><div><div class=\"cats\">";
  for (auto& c : r.scores) {
    if (c.score < 0) continue;
    f << "<div class=\"cat\"><span>" << categoryName(c.cat) << "</span><b style=\"color:" << gradeColor(c.score) << "\">" << c.score << "</b><span>" << E(c.summary) << "</span></div>";
  }
  f << "</div></div></div>";
  // findings
  f << "<h2>Findings &amp; recommendations</h2><div class=\"card\">";
  for (auto& x : r.findings) {
    f << "<div class=\"f " << sevClass(x.sev) << "\"><div class=\"dot\"></div><div><h3>" << E(x.title) << "</h3>";
    if (!x.detail.empty()) f << "<p>" << E(x.detail) << "</p>";
    if (!x.fix.empty()) f << "<p class=\"fix\">" << E(x.fix) << "</p>";
    if (!x.proDetail.empty()) f << "<p class=\"tech\">" << E(x.proDetail) << "</p>";
    f << "</div></div>";
  }
  if (r.findings.empty()) f << "<p class=\"sub\">No findings.</p>";
  f << "</div>";
  // connection
  f << "<h2>Connection</h2><div class=\"card kv\">";
  auto kv = [&](const std::string& k, const std::string& v) { if (!v.empty()) f << "<div>" << E(k) << "</div><div>" << E(v) << "</div>"; };
  kv("Adapter", r.iface.name + (r.link.driver.empty() ? "" : " (" + r.link.driver + ")"));
  kv("MAC address", r.iface.mac);
  kv("IP address", r.iface.ipv4.empty() ? "none" : r.iface.ipv4 + fmt("/%d", r.iface.prefix));
  if (!r.viaWifi) kv("Link", r.link.carrier ? fmt("%d Mbps, %s duplex", r.link.speedMbps, r.link.duplex.c_str()) : "no carrier");
  if (r.link.partnerMaxMbps > 0) kv("Switch port max", fmt("%d Mbps", r.link.partnerMaxMbps));
  if (!r.viaWifi) kv("Errors", fmt("rx %llu, crc %llu, tx %llu, drops %llu", static_cast<unsigned long long>(r.link.rxErrors), static_cast<unsigned long long>(r.link.rxCrc), static_cast<unsigned long long>(r.link.txErrors), static_cast<unsigned long long>(r.link.rxDropped)));
  kv("Gateway", r.arp.gatewayIp + (r.arp.gatewayMac.empty() ? "" : "  " + r.arp.gatewayMac) + (r.arp.gatewayVendor.empty() ? "" : " (" + r.arp.gatewayVendor + ")"));
  if (r.gatewayPing.sent) kv("Gateway latency", fmt("%.1f ms avg, %.1f ms jitter, %.0f%% loss", r.gatewayPing.avgMs, r.gatewayPing.jitterMs, r.gatewayPing.lossPct()));
  if (r.lldp.status == Status::Pass) {
    kv("Switch (" + r.lldp.protocol + ")", r.lldp.systemName.empty() ? r.lldp.chassisId : r.lldp.systemName);
    kv("Switch port", r.lldp.portId + (r.lldp.portDesc.empty() ? "" : " (" + r.lldp.portDesc + ")"));
    if (r.lldp.vlan > 0) kv("VLAN", fmt("%d", r.lldp.vlan) + (r.lldp.voiceVlan.empty() ? "" : ", voice " + r.lldp.voiceVlan));
    kv("PoE", r.lldp.poe);
    kv("Switch address", r.lldp.mgmtAddr);
    kv("Switch model", r.lldp.platform.empty() ? r.lldp.systemDesc : r.lldp.platform);
  }
  for (auto& s : r.dhcp.servers) {
    std::string dns;
    for (auto& d : s.dns) dns += (dns.empty() ? "" : ", ") + d;
    kv("DHCP server", s.serverId + (s.mac.empty() ? "" : " (" + s.mac + ")") + fmt(", %d ms", s.replyMs));
    kv("DHCP offer", s.offeredIp + " / " + s.subnet + ", router " + s.router + ", lease " + s.leaseText + (dns.empty() ? "" : ", DNS " + dns));
  }
  kv("Public IP", r.path.publicIp);
  if (r.path.pathMtu > 0) kv("Path MTU", fmt("%d bytes", r.path.pathMtu));
  if (r.ipv6.status != Status::NotRun) kv("IPv6", r.ipv6.hasGlobal ? r.ipv6.globalAddr + (r.ipv6.reachable ? fmt(" (%.0f ms)", r.ipv6.rttMs) : " (no internet)") : "not available");
  f << "</div>";
  // speed + latency
  if (r.speed.status == Status::Pass || r.internetPing.sent) {
    f << "<h2>Performance</h2><div class=\"card kv\">";
    if (r.speed.status == Status::Pass) {
      kv("Download", num(r.speed.downMbps) + " Mbps" + (r.speed.capped ? " (tester port limit 100 Mbps)" : ""));
      kv("Upload", num(r.speed.upMbps) + " Mbps");
      kv("Latency idle / loaded", num(r.speed.idleMs, 0) + " / " + num(std::max(r.speed.loadedDownMs, r.speed.loadedUpMs), 0) + " ms");
      kv("Bufferbloat grade", r.speed.bloatGrade);
    }
    for (const PingStats* p : {&r.internetPing, &r.internetPing2, &r.udpProbe})
      if (p->sent) kv((p == &r.udpProbe ? std::string("Loss check ") : std::string("Ping ")) + p->label + " (" + p->target + ")", fmt("%.1f ms avg, %.1f p95, %.1f jitter, %.0f%% loss", p->avgMs, p->p95Ms, p->jitterMs, p->lossPct()));
    f << "</div>";
  }
  if (!r.dns.resolvers.empty()) {
    f << "<h2>DNS servers</h2><div class=\"card\"><table><tr><th>Server</th><th>Address</th><th>Median</th><th>Failures</th></tr>";
    for (auto& d : r.dns.resolvers)
      f << "<tr><td>" << E(d.label) << (d.configured ? " <span class=\"tag n\">in use</span>" : "") << "</td><td class=\"m\">" << E(d.addr) << "</td><td>" << (d.medianMs >= 0 ? fmt("%d ms", d.medianMs) : "fail") << "</td><td>" << d.failures << "/" << d.queries << "</td></tr>";
    f << "</table></div>";
  }
  if (!r.path.hops.empty()) {
    f << "<h2>Route to " << E(r.path.target) << "</h2><div class=\"card\"><table><tr><th>#</th><th>Hop</th><th>Avg</th><th>Best</th><th>Worst</th><th>Loss</th></tr>";
    for (auto& h : r.path.hops)
      f << "<tr><td>" << h.ttl << "</td><td class=\"m\">" << (h.addr.empty() ? "*" : E(h.addr)) << (h.isCgnat ? " <span class=\"tag r\">CGNAT</span>" : h.isPrivate ? " <span class=\"tag\">private</span>" : "")
        << "</td><td>" << num(h.avgMs) << "</td><td>" << num(h.bestMs) << "</td><td>" << num(h.worstMs) << "</td><td>" << fmt("%.0f%%", h.lossPct()) << "</td></tr>";
    f << "</table></div>";
  }
  if (!r.discovery.hosts.empty()) {
    f << "<h2>Devices (" << r.discovery.hosts.size() << ")</h2><div class=\"card\" style=\"overflow-x:auto\"><table><tr><th>Device</th><th>IP</th><th>MAC / maker</th><th>Open services</th></tr>";
    for (auto& h : r.discovery.hosts) {
      f << "<tr><td><b>" << E(h.name.empty() ? "Unnamed" : h.name) << "</b>" << (h.isNew ? " <span class=\"tag n\">new</span>" : "") << "<br><span class=\"sub\">" << E(h.kind == "Unknown" ? "Unknown type" : h.kind) << (h.model.empty() ? "" : " &middot; " + E(h.model)) << "</span></td>"
        << "<td class=\"m\">" << E(h.ip) << "</td><td class=\"m\">" << E(h.mac) << "<br><span class=\"sub\">" << E(h.vendor.empty() ? (h.randomMac ? "Private address" : "Unknown maker") : h.vendor) << "</span></td><td>";
      for (int p : h.openPorts) f << "<span class=\"tag\">" << p << "</span>";
      for (auto& rk : h.risks) f << "<span class=\"tag r\">" << E(rk) << "</span>";
      f << "</td></tr>";
    }
    f << "</table></div>";
  }
  if (!r.wifi.aps.empty()) {
    const WifiInfo& w = r.wifi;
    bool has5 = std::find(w.scannedBands.begin(), w.scannedBands.end(), 5) != w.scannedBands.end();
    f << "<h2>Nearby Wi-Fi</h2><div class=\"card\"><p class=\"sub\">Least crowded: <b style=\"color:var(--t)\">2.4 GHz channel " << w.bestChannel << "</b>";
    if (has5) f << " &middot; <b style=\"color:var(--t)\">5 GHz channels " << w.best5BlockNoDfs << "-" << w.best5BlockNoDfs + 12 << "</b>";
    f << (w.connectedSsid.empty() ? "" : " &middot; connected to " + E(w.connectedSsid) + fmt(" on channel %d", w.connectedChannel))
      << " &middot; scanned with " << E(w.scanIface) << "</p><table><tr><th>Network</th><th>Band</th><th>Ch</th><th>Width</th><th>Signal</th><th>Security</th></tr>";
    for (auto& a : w.aps)
      f << "<tr><td>" << E(a.ssid.empty() ? "(hidden)" : a.ssid) << "</td><td>" << (a.band == 2 ? "2.4" : std::to_string(a.band)) << " GHz</td><td>" << a.channel
        << (a.band == 5 && a.channel >= 52 && a.channel <= 144 ? " <span class=\"tag\">DFS</span>" : "") << "</td><td>" << (a.widthMhz ? fmt("%d MHz", a.widthMhz) : "&mdash;")
        << "</td><td>" << a.signal << "%</td><td>" << E(a.security) << "</td></tr>";
    f << "</table></div>";
  }
  f << "<footer>Generated by NetPulse on a CardputerZero. Only scan networks you own or are authorised to test.</footer></div></body></html>\n";
  return static_cast<bool>(f);
}

bool writeJsonReport(const Results& r, const std::string& path) {
  std::ofstream f(path, std::ios::trunc);
  if (!f) return false;
  auto S = [](const std::string& s) { return "\"" + jsonEscape(s) + "\""; };
  auto D = [](double v) { return std::isfinite(v) ? fmt("%.2f", v) : std::string("null"); };
  f << "{\n  \"app\": \"NetPulse\", \"version\": \"1.0.2\",\n";
  f << "  \"started\": " << S(r.startedAt) << ", \"duration_s\": " << D(r.durationS) << ",\n";
  f << "  \"score\": " << r.overall << ", \"grade\": " << S(r.grade) << ",\n";
  f << "  \"interface\": {\"name\": " << S(r.iface.name) << ", \"wifi\": " << (r.viaWifi ? "true" : "false") << ", \"mac\": " << S(r.iface.mac) << ", \"ipv4\": " << S(r.iface.ipv4) << ", \"prefix\": " << r.iface.prefix << "},\n";
  f << "  \"link\": {\"carrier\": " << (r.link.carrier ? "true" : "false") << ", \"speed_mbps\": " << r.link.speedMbps << ", \"duplex\": " << S(r.link.duplex) << ", \"partner_max_mbps\": " << r.link.partnerMaxMbps
    << ", \"rx_errors\": " << r.link.rxErrors << ", \"rx_crc\": " << r.link.rxCrc << "},\n";
  f << "  \"gateway\": {\"ip\": " << S(r.arp.gatewayIp) << ", \"mac\": " << S(r.arp.gatewayMac) << ", \"vendor\": " << S(r.arp.gatewayVendor) << ", \"ip_conflict\": " << (r.arp.conflict ? "true" : "false") << "},\n";
  f << "  \"lldp\": {\"protocol\": " << S(r.lldp.protocol) << ", \"system\": " << S(r.lldp.systemName) << ", \"port\": " << S(r.lldp.portId) << ", \"port_desc\": " << S(r.lldp.portDesc) << ", \"vlan\": " << r.lldp.vlan << ", \"poe\": " << S(r.lldp.poe) << "},\n";
  f << "  \"dhcp\": [";
  for (size_t i = 0; i < r.dhcp.servers.size(); i++) { auto& s = r.dhcp.servers[i]; f << (i ? ", " : "") << "{\"server\": " << S(s.serverId) << ", \"offer\": " << S(s.offeredIp) << ", \"router\": " << S(s.router) << ", \"lease_s\": " << s.leaseSeconds << ", \"reply_ms\": " << s.replyMs << "}"; }
  f << "],\n  \"ping\": [";
  bool first = true;
  for (const PingStats* p : {&r.gatewayPing, &r.internetPing, &r.internetPing2, &r.udpProbe}) {
    if (!p->sent) continue;
    f << (first ? "" : ", ") << "{\"target\": " << S(p->target) << ", \"label\": " << S(p->label) << ", \"sent\": " << p->sent << ", \"received\": " << p->received << ", \"avg_ms\": " << D(p->avgMs) << ", \"p95_ms\": " << D(p->p95Ms) << ", \"jitter_ms\": " << D(p->jitterMs) << "}";
    first = false;
  }
  f << "],\n  \"dns\": [";
  for (size_t i = 0; i < r.dns.resolvers.size(); i++) { auto& d = r.dns.resolvers[i]; f << (i ? ", " : "") << "{\"addr\": " << S(d.addr) << ", \"label\": " << S(d.label) << ", \"in_use\": " << (d.configured ? "true" : "false") << ", \"median_ms\": " << d.medianMs << "}"; }
  f << "], \"dns_hijack\": " << (r.dns.hijack ? "true" : "false") << ",\n";
  f << "  \"path\": {\"target\": " << S(r.path.target) << ", \"public_ip\": " << S(r.path.publicIp) << ", \"double_nat\": " << (r.path.doubleNat ? "true" : "false") << ", \"cgnat\": " << (r.path.cgnat ? "true" : "false") << ", \"mtu\": " << r.path.pathMtu << ", \"hops\": [";
  for (size_t i = 0; i < r.path.hops.size(); i++) { auto& h = r.path.hops[i]; f << (i ? ", " : "") << "{\"ttl\": " << h.ttl << ", \"addr\": " << S(h.addr) << ", \"avg_ms\": " << D(h.avgMs) << ", \"loss\": " << D(h.lossPct()) << "}"; }
  f << "]},\n";
  f << "  \"ipv6\": {\"global\": " << (r.ipv6.hasGlobal ? "true" : "false") << ", \"reachable\": " << (r.ipv6.reachable ? "true" : "false") << ", \"addr\": " << S(r.ipv6.globalAddr) << "},\n";
  f << "  \"speed\": {\"down_mbps\": " << D(r.speed.downMbps) << ", \"up_mbps\": " << D(r.speed.upMbps) << ", \"idle_ms\": " << D(r.speed.idleMs) << ", \"loaded_ms\": " << D(std::max(r.speed.loadedDownMs, r.speed.loadedUpMs)) << ", \"bufferbloat\": " << S(r.speed.bloatGrade) << ", \"capped\": " << (r.speed.capped ? "true" : "false") << "},\n";
  f << "  \"devices\": [";
  for (size_t i = 0; i < r.discovery.hosts.size(); i++) {
    auto& h = r.discovery.hosts[i];
    f << (i ? ",\n    " : "\n    ") << "{\"ip\": " << S(h.ip) << ", \"mac\": " << S(h.mac) << ", \"vendor\": " << S(h.vendor) << ", \"name\": " << S(h.name) << ", \"kind\": " << S(h.kind) << ", \"model\": " << S(h.model) << ", \"new\": " << (h.isNew ? "true" : "false") << ", \"ports\": [";
    for (size_t k = 0; k < h.openPorts.size(); k++) f << (k ? ", " : "") << h.openPorts[k];
    f << "], \"risks\": [";
    for (size_t k = 0; k < h.risks.size(); k++) f << (k ? ", " : "") << S(h.risks[k]);
    f << "]}";
  }
  f << "],\n  \"wifi\": {\"best_channel\": " << r.wifi.bestChannel << ", \"best_5ghz_block\": " << r.wifi.best5BlockNoDfs << ", \"scan_iface\": " << S(r.wifi.scanIface) << ", \"connected\": " << S(r.wifi.connectedSsid) << ", \"networks\": " << r.wifi.aps.size() << "},\n";
  f << "  \"scores\": {";
  bool fc = true;
  for (auto& c : r.scores) { if (c.score < 0) continue; f << (fc ? "" : ", ") << S(categoryName(c.cat)) << ": " << c.score; fc = false; }
  f << "},\n  \"findings\": [";
  for (size_t i = 0; i < r.findings.size(); i++) {
    auto& x = r.findings[i];
    f << (i ? ",\n    " : "\n    ") << "{\"severity\": " << S(severityName(x.sev)) << ", \"category\": " << S(categoryName(x.cat)) << ", \"title\": " << S(x.title) << ", \"detail\": " << S(x.detail) << ", \"fix\": " << S(x.fix) << ", \"evidence\": " << S(x.proDetail) << "}";
  }
  f << "]\n}\n";
  return static_cast<bool>(f);
}

}  // namespace np
