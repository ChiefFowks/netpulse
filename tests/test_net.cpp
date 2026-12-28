// Unit tests: protocol parsers, analysis rules, config, inventory, reports, and a UI smoke test of every screen.
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
#include "../app/config.h"
#include "../app/ui.h"
#include "../net/analyze.h"
#include "../net/demo.h"
#include "../net/inventory.h"
#include "../net/packet.h"
#include "../net/probes.h"
#include "../net/report.h"
#include "../net/sys.h"

using namespace np;
static int g_checks = 0, g_fail = 0;
#define CHECK(c) do { g_checks++; if (!(c)) { g_fail++; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)

static bool hasFinding(const Results& r, const std::string& needle, Severity s) {
  for (auto& f : r.findings) if (f.title.find(needle) != std::string::npos && f.sev == s) return true;
  return false;
}

static void testDns() {
  auto q = dnsQuery(0x1234, "example.com", DNS_A);
  CHECK(q.size() == 12 + 13 + 4);
  CHECK(q[0] == 0x12 && q[1] == 0x34 && q[2] == 0x01);
  // response with a compressed answer: example.com A 93.184.216.34, plus TXT with two strings
  std::vector<uint8_t> r = q;
  r[2] = 0x81; r[3] = 0x80; r[7] = 2;
  uint8_t ans[] = {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x0E, 0x10, 0, 4, 93, 184, 216, 34};
  r.insert(r.end(), ans, ans + sizeof ans);
  uint8_t txt[] = {0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 60, 0, 10, 4, 'm', 'd', '=', 'X', 4, 'f', 'n', '=', 'Y'};
  r.insert(r.end(), txt, txt + sizeof txt);
  DnsMessage m;
  CHECK(dnsParse(r.data(), r.size(), m));
  CHECK(m.response && m.rcode == 0 && m.id == 0x1234);
  CHECK(m.records.size() == 2);
  CHECK(m.records[0].name == "example.com" && m.records[0].data == "93.184.216.34");
  CHECK(m.records[1].data == "md=X\nfn=Y");
  // pointer loop must not hang or crash
  std::vector<uint8_t> bad = r;
  bad[12] = 0xC0; bad[13] = 0x0C;
  DnsMessage m2;
  dnsParse(bad.data(), bad.size(), m2);
  CHECK(!dnsParse(r.data(), 5, m2));
  CHECK(reverseName(0xC0A80101u) == "1.1.168.192.in-addr.arpa");
}

static void testDhcp() {
  uint8_t mac[6] = {0x10, 0x06, 0x1c, 0x8a, 0x20, 0x4f};
  auto d = dhcpDiscover(mac, 0xA1B2C3D4);
  CHECK(d.size() >= 300);
  CHECK(d[0] == 1 && d[10] == 0x80);
  CHECK(std::memcmp(&d[28], mac, 6) == 0);
  DhcpReply rq;
  CHECK(dhcpParse(d.data(), d.size(), rq) && rq.msgType == 1 && rq.xid == 0xA1B2C3D4);
  // build an OFFER
  std::vector<uint8_t> o(240, 0);
  o[0] = 2; o[4] = 0xA1; o[5] = 0xB2; o[6] = 0xC3; o[7] = 0xD4;
  o[16] = 192; o[17] = 168; o[18] = 1; o[19] = 57;
  o[236] = 0x63; o[237] = 0x82; o[238] = 0x53; o[239] = 0x63;
  uint8_t opts[] = {53, 1, 2, 54, 4, 192, 168, 1, 1, 1, 4, 255, 255, 255, 0, 3, 4, 192, 168, 1, 1, 6, 8, 1, 1, 1, 1, 8, 8, 8, 8, 51, 4, 0, 1, 0x51, 0x80, 15, 4, 'h', 'o', 'm', 'e', 255};
  o.insert(o.end(), opts, opts + sizeof opts);
  DhcpReply r;
  CHECK(dhcpParse(o.data(), o.size(), r));
  CHECK(r.op == 2 && r.msgType == 2 && r.xid == 0xA1B2C3D4);
  CHECK(ipStr(r.yiaddr) == "192.168.1.57" && ipStr(r.serverId) == "192.168.1.1" && ipStr(r.router) == "192.168.1.1");
  CHECK(r.dns.size() == 2 && ipStr(r.dns[1]) == "8.8.8.8");
  CHECK(r.lease == 86400 && r.domain == "home");
  CHECK(!dhcpParse(o.data(), 100, r));
}

static void put16(std::vector<uint8_t>& v, int x) { v.push_back(static_cast<uint8_t>(x >> 8)); v.push_back(static_cast<uint8_t>(x)); }
static void tlv(std::vector<uint8_t>& v, int type, const std::vector<uint8_t>& d) { put16(v, (type << 9) | static_cast<int>(d.size())); v.insert(v.end(), d.begin(), d.end()); }
static std::vector<uint8_t> str(uint8_t pre, const std::string& s) { std::vector<uint8_t> v; if (pre) v.push_back(pre); v.insert(v.end(), s.begin(), s.end()); return v; }

static void testLldp() {
  std::vector<uint8_t> f;
  tlv(f, 1, {4, 0x74, 0x83, 0xc2, 0x10, 0xaa, 0x01});
  tlv(f, 2, str(5, "Gi1/0/12"));
  tlv(f, 3, {0, 120});
  tlv(f, 4, str(0, "Desk 12"));
  tlv(f, 5, str(0, "office-sw-01"));
  tlv(f, 6, str(0, "UniFi Switch"));
  tlv(f, 7, {0x00, 0x14, 0x00, 0x14});
  tlv(f, 8, {5, 1, 192, 168, 1, 2, 2, 0, 0, 0, 1, 0});
  tlv(f, 127, {0x00, 0x80, 0xC2, 1, 0, 20});
  tlv(f, 127, {0x00, 0x12, 0x0F, 2, 0x0F, 1, 5, 0x51, 0x01, 0x2C, 0x01, 0x2C});
  tlv(f, 127, {0x00, 0x12, 0xBB, 2, 1, 0x40 | 0x00, 30 << 1, 0x2E});
  tlv(f, 0, {});
  LldpInfo i;
  CHECK(lldpParse(f.data(), f.size(), i));
  CHECK(i.protocol == "LLDP");
  CHECK(i.chassisId == "74:83:c2:10:aa:01");
  CHECK(i.portId == "Gi1/0/12" && i.portDesc == "Desk 12" && i.systemName == "office-sw-01");
  CHECK(i.mgmtAddr == "192.168.1.2");
  CHECK(i.vlan == 20);
  CHECK(i.poe.find("class 4") != std::string::npos && i.poe.find("30.0 W") != std::string::npos);
  CHECK(i.voiceVlan == "30");
  CHECK(i.capabilities.find("Bridge") != std::string::npos && i.capabilities.find("Router") != std::string::npos);
  LldpInfo j;
  CHECK(!lldpParse(f.data(), 1, j));
  // truncated TLV must stop cleanly
  LldpInfo k;
  lldpParse(f.data(), 20, k);
  CHECK(k.chassisId == "74:83:c2:10:aa:01");
}

static void testCdp() {
  std::vector<uint8_t> f = {2, 180, 0, 0};
  auto add = [&](int type, const std::vector<uint8_t>& d) { put16(f, type); put16(f, static_cast<int>(d.size()) + 4); f.insert(f.end(), d.begin(), d.end()); };
  add(0x0001, str(0, "core-switch"));
  add(0x0003, str(0, "GigabitEthernet0/7"));
  add(0x0004, {0, 0, 0, 0x29});
  add(0x0006, str(0, "cisco WS-C2960X"));
  add(0x000A, {0, 42});
  add(0x0002, {0, 0, 0, 1, 1, 1, 0xCC, 0, 4, 10, 0, 0, 2});
  LldpInfo i;
  CHECK(cdpParse(f.data(), f.size(), i));
  CHECK(i.protocol == "CDP" && i.systemName == "core-switch" && i.portId == "GigabitEthernet0/7");
  CHECK(i.vlan == 42 && i.platform == "cisco WS-C2960X" && i.mgmtAddr == "10.0.0.2");
  CHECK(i.capabilities.find("Switch") != std::string::npos && i.capabilities.find("Router") != std::string::npos);
}

static void testNbnsSsdp() {
  auto q = nbnsStatusQuery(7);
  CHECK(q.size() == 50);
  std::vector<uint8_t> r(q.begin(), q.begin() + 12);
  r[2] = 0x84;
  r.push_back(0x20);
  for (int i = 0; i < 32; i++) r.push_back('A');
  r.push_back(0);
  uint8_t tail[] = {0, 0x21, 0, 1, 0, 0, 0, 0, 0, 0x41, 2};
  r.insert(r.end(), tail, tail + sizeof tail);
  auto entry = [&](const char* n, uint8_t suf, uint16_t flags) { std::string s(n); s.resize(15, ' '); r.insert(r.end(), s.begin(), s.end()); r.push_back(suf); put16(r, flags); };
  entry("WORKGROUP", 0, 0x8400);
  entry("DESKTOP-7Q2", 0, 0x0400);
  std::string name;
  CHECK(nbnsParseName(r.data(), r.size(), name) && name == "DESKTOP-7Q2");
  auto h = parseHttpHeaders("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\nSERVER: Linux UPnP/1.0\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n");
  CHECK(h["location"] == "http://192.168.1.1:5000/rootDesc.xml" && h["st"].find("InternetGateway") != std::string::npos && h["_status"].find("200") != std::string::npos);
  CHECK(xmlTag("<root><device><friendlyName>Tom &amp; Jerry TV</friendlyName></device></root>", "friendlyName") == "Tom & Jerry TV");
  CHECK(xmlTag("<a>x</a>", "b").empty());
}

static void testWifi() {
  std::string ssid;
  auto aps = parseNmcli("*:HomeNet:AA\\:BB\\:CC\\:DD\\:EE\\:FF:6:2437 MHz:82:WPA2\n :Cafe\\: Free:11\\:22\\:33\\:44\\:55\\:66:11:2462 MHz:40:\n", ssid);
  CHECK(aps.size() == 2);
  CHECK(ssid == "HomeNet");
  CHECK(aps[0].bssid == "aa:bb:cc:dd:ee:ff" && aps[0].channel == 6 && aps[0].signal == 82);
  CHECK(aps[1].ssid == "Cafe: Free" && aps[1].security == "Open");
  auto iw = parseIwScan("BSS 11:22:33:44:55:66(on wlan0)\n\tfreq: 2412\n\tsignal: -50.00 dBm\n\tSSID: One\n\tRSN:\t * Version: 1\nBSS 22:33:44:55:66:77(on wlan0)\n\tfreq: 2462\n\tsignal: -80.00 dBm\n\tSSID: Two\n\tcapability: ESS Privacy ShortSlotTime (0x0411)\n");
  CHECK(iw.size() == 2);
  CHECK(iw[0].ssid == "One" && iw[0].channel == 1 && iw[0].security == "WPA2" && iw[0].signal == 100);
  CHECK(iw[1].channel == 11 && iw[1].security == "WEP" && iw[1].signal == 40);
  CHECK(freqToChannel(2437) == 6 && freqToChannel(2484) == 14 && freqToChannel(5180) == 36);
  WifiInfo w;
  w.aps = {{"a", "", "", 1, 0, 90, 0}, {"b", "", "", 1, 0, 80, 0}, {"c", "", "", 6, 0, 70, 0}, {"d", "", "", 3, 0, 60, 0}};
  analyzeChannels(w);
  CHECK(w.bestChannel == 11);
  CHECK(w.channelLoad[1] > w.channelLoad[6]);
  // 5 GHz widths from iw (VHT 80 MHz with centre 42, HT40 above), DFS, coverage, best block
  auto iw5 = parseIwScan("BSS aa:aa:aa:aa:aa:01(on wlan1)\n\tfreq: 5180\n\tsignal: -40.00 dBm\n\tSSID: Wide\n\tHT operation:\n\t\t * primary channel: 36\n\t\t * secondary channel offset: above\n"
                         "\tVHT operation:\n\t\t * channel width: 1 (80 MHz)\n\t\t * center freq segment 1: 42\n\t\t * center freq segment 2: 0\n"
                         "BSS aa:aa:aa:aa:aa:02(on wlan1)\n\tfreq: 5745\n\tsignal: -70.00 dBm\n\tSSID: Forty\n\tHT operation:\n\t\t * primary channel: 149\n\t\t * secondary channel offset: above\n"
                         "\tVHT operation:\n\t\t * channel width: 0 (20 or 40 MHz)\n");
  CHECK(iw5.size() == 2);
  CHECK(iw5[0].band == 5 && iw5[0].channel == 36 && iw5[0].widthMhz == 80 && iw5[0].centerChannel == 42);
  CHECK(iw5[1].band == 5 && iw5[1].channel == 149 && iw5[1].widthMhz == 40);
  CHECK(coveredChannels5(iw5[0]) == std::vector<int>({36, 40, 44, 48}));
  CHECK(coveredChannels5(iw5[1]) == std::vector<int>({149, 153}));
  WifiAp wide160; wide160.band = 5; wide160.channel = 100; wide160.widthMhz = 160;
  CHECK(coveredChannels5(wide160).size() == 8);
  WifiAp n40; n40.band = 5; n40.channel = 48; n40.widthMhz = 40;
  CHECK(coveredChannels5(n40) == std::vector<int>({44, 48}));
  CHECK(isDfsChannel(100) && !isDfsChannel(36) && !isDfsChannel(149));
  CHECK(block80Start(157) == 149 && block80Start(64) == 52);
  WifiInfo w5;
  w5.aps = iw5;
  analyzeChannels(w5);
  CHECK(w5.load5[40] > 0 && w5.load5[153] > 0 && w5.load5[157] == 0);
  CHECK(w5.best5BlockNoDfs == 149);
  CHECK(w5.best5Block == 52);
  std::string none;
  auto nm = parseNmcli(" :Fast:AA\\:BB\\:CC\\:DD\\:EE\\:01:100:5500 MHz:60:WPA2:80 MHz\n", none);
  CHECK(nm.size() == 1 && nm[0].band == 5 && nm[0].widthMhz == 80 && nm[0].channel == 100);
}

static void testAnalysis() {
  Results bad = demoResults(true);
  CHECK(bad.overall >= 0 && bad.overall <= 64);
  CHECK(bad.grade == "D" || bad.grade == "F");
  CHECK(hasFinding(bad, "Telnet open", Severity::Critical));
  CHECK(hasFinding(bad, "DNS is slow", Severity::Warn));
  CHECK(hasFinding(bad, "Double NAT", Severity::Warn));
  CHECK(hasFinding(bad, "bufferbloat C", Severity::Warn));
  CHECK(hasFinding(bad, "UPnP", Severity::Warn));
  CHECK(hasFinding(bad, "overlapping channel 9", Severity::Warn));
  CHECK(hasFinding(bad, "Crowded 5 GHz channel (40)", Severity::Warn));
  CHECK(hasFinding(bad, "40 MHz", Severity::Warn) == false);
  CHECK(hasFinding(bad, "2 new devices", Severity::Warn));
  CHECK(hasFinding(bad, "Switch port identified", Severity::Info));
  CHECK(bad.findings.front().sev == Severity::Critical);
  Results good = demoResults(false);
  CHECK(good.overall >= 95 && good.grade == "A+");
  for (auto& f : good.findings) CHECK(f.sev != Severity::Critical && f.sev != Severity::Warn);
  // link problems
  Results r = demoResults(false);
  r.link.duplex = "half"; r.link.speedMbps = 10;
  analyze(r);
  CHECK(hasFinding(r, "Half-duplex", Severity::Critical));
  CHECK(hasFinding(r, "10 Mbps", Severity::Critical));
  CHECK(r.overall <= 64);
  r = demoResults(false);
  r.link.carrier = false;
  analyze(r);
  CHECK(hasFinding(r, "No cable", Severity::Critical));
  r = demoResults(false);
  r.dhcp.servers.push_back(r.dhcp.servers[0]);
  r.dhcp.servers[1].serverId = "192.168.1.250";
  r.dhcp.rogue = true;
  analyze(r);
  CHECK(hasFinding(r, "Two DHCP servers", Severity::Critical));
  r = demoResults(false);
  r.internetPing.received = 0; r.internetPing2.received = 0;
  analyze(r);
  CHECK(hasFinding(r, "No internet", Severity::Critical));
  r = demoResults(false);
  r.dns.resolvers[0].medianMs = -1;
  analyze(r);
  CHECK(hasFinding(r, "DNS is not working", Severity::Critical));
  r = demoResults(false);
  r.speed.bloatGrade = "F"; r.speed.loadedUpMs = 600;
  analyze(r);
  CHECK(hasFinding(r, "Severe lag", Severity::Critical));
  r = demoResults(false);
  r.arp.conflict = true;
  analyze(r);
  CHECK(hasFinding(r, "IP address conflict", Severity::Critical));
  CHECK(bloatGrade(3) == "A+" && bloatGrade(25) == "A" && bloatGrade(45) == "B" && bloatGrade(150) == "C" && bloatGrade(350) == "D" && bloatGrade(900) == "F");
  CHECK(gradeFor(100) == "A+" && gradeFor(90) == "A" && gradeFor(80) == "B" && gradeFor(70) == "C" && gradeFor(55) == "D" && gradeFor(10) == "F");
}

static void testInventory() {
  OuiDb db;
  db.add("F0D1A9", "Apple");
  db.add("70B3D5123", "Tiny Maker");
  CHECK(db.lookup("f0:d1:a9:12:34:56") == "Apple");
  CHECK(db.lookup("70:b3:d5:12:34:56") == "Tiny Maker");
  CHECK(db.lookup("00:00:00:00:00:01").empty());
  OuiDb file;
  CHECK(file.load({"/nonexistent", "data/oui.txt"}));
  CHECK(file.size() > 30000);
  CHECK(file.lookup("b8:27:eb:00:00:01").find("Raspberry") != std::string::npos);
  CHECK(isLocallyAdministered("5a:1c:9e:22:47:b1") && !isLocallyAdministered("f0:d1:a9:12:34:56"));
  Host h; h.openPorts = {9100}; classifyHost(h); CHECK(h.kind == "Printer");
  Host t; t.services = {"_googlecast._tcp"}; classifyHost(t); CHECK(t.kind == "TV");
  Host p; p.openPorts = {62078}; classifyHost(p); CHECK(p.kind == "Phone");
  Host e; e.vendor = "Acme Engineering"; classifyHost(e); CHECK(e.kind != "Camera");
  Host cam; cam.openPorts = {23, 554}; classifyHost(cam); flagRisks(cam); CHECK(cam.kind == "Camera" && !cam.risks.empty());
  Host g; g.isGateway = true; classifyHost(g); CHECK(g.kind == "Router");
  DiscoveryInfo d;
  Host a; a.mac = "aa:aa:aa:aa:aa:01"; Host b; b.mac = "aa:aa:aa:aa:aa:02";
  d.hosts = {a};
  std::string path = "/tmp/np-test-baseline.tsv";
  std::remove(path.c_str());
  compareBaseline(path, d);
  CHECK(d.newSinceLast == -1);
  CHECK(saveBaseline(path, d));
  d.hosts = {a, b};
  compareBaseline(path, d);
  CHECK(d.newSinceLast == 1 && d.hosts[1].isNew && !d.hosts[0].isNew);
}

static void testFold() {
  CHECK(asciiFold("Gary\xE2\x80\x99s iPad") == "Gary's iPad");
  CHECK(asciiFold("Caf\xC3\xA9 \xE2\x80\x94 TV") == "Cafe - TV");
  Results r = demoResults(false);
  r.gatewayPing.received = 10;
  analyze(r);
  CHECK(hasFinding(r, "Router limits ping", Severity::Info));
  CHECK(!hasFinding(r, "packet loss to the router", Severity::Critical));
  r.internetPing.received = 11;                      // 1 of 18 lost: noise, still rate limiting
  analyze(r);
  CHECK(hasFinding(r, "Router limits ping", Severity::Info));
  CHECK(!hasFinding(r, "packet loss to the internet", Severity::Critical) && !hasFinding(r, "packet loss to the internet", Severity::Warn));
  r.internetPing.received = 8;
  analyze(r);
  CHECK(hasFinding(r, "Heavy packet loss to the router", Severity::Critical));
  CHECK(hasFinding(r, "Heavy packet loss to the internet", Severity::Critical));
}

static void testLivePing() {
  PingStats p = pingHost("127.0.0.1", "loopback", 10, 50, 500, Cancel{});
  CHECK(p.sent == 10 && p.received == 10);
}

static void testPingLimiting() {
  Results r = demoResults(false);
  r.internetPing.sent = 20; r.internetPing.received = 18;  // 2 of 20 pings lost (10%)
  r.internetPing2.sent = 10; r.internetPing2.received = 9;  // 1 of 10
  r.udpProbe = PingStats{"1.1.1.1 + 8.8.8.8", "DNS (UDP)", 16, 16, 9, 12, 20, 2, 18};
  analyze(r);
  CHECK(hasFinding(r, "Ping replies are being limited", Severity::Info));
  CHECK(!hasFinding(r, "packet loss to the internet", Severity::Warn) && !hasFinding(r, "packet loss to the internet", Severity::Critical));
  CHECK(hasFinding(r, "Internet responding well", Severity::Good));
  r.udpProbe.received = 12;      // DNS loses 4 of 16 too: real loss
  analyze(r);
  CHECK(hasFinding(r, "Heavy packet loss to the internet", Severity::Critical));
  r = demoResults(false);
  r.udpProbe = PingStats{"1.1.1.1 + 8.8.8.8", "DNS (UDP)", 16, 13, 9, 12, 20, 2, 18};  // ping clean, DNS lossy
  analyze(r);
  CHECK(hasFinding(r, "packet loss to the internet", Severity::Warn) || hasFinding(r, "packet loss to the internet", Severity::Critical));
}

static void testWifiFindings() {
  Results r = demoResults(false);
  CHECK(hasFinding(r, "5 GHz channel 149 is a good choice", Severity::Good));
  for (auto& a : r.wifi.aps) if (a.ssid == "HomeNet" && a.band == 5) { a.channel = 100; }
  analyzeChannels(r.wifi);
  analyze(r);
  CHECK(hasFinding(r, "radar (DFS)", Severity::Info));
  r = demoResults(false);
  r.wifi.aps.erase(std::remove_if(r.wifi.aps.begin(), r.wifi.aps.end(), [](const WifiAp& a) { return a.ssid == "HomeNet" && a.band == 5; }), r.wifi.aps.end());
  analyze(r);
  CHECK(hasFinding(r, "2.4 GHz only", Severity::Info));
  r = demoResults(false);
  for (auto& a : r.wifi.aps) if (a.ssid == "HomeNet" && a.band == 2) a.widthMhz = 40;
  analyze(r);
  CHECK(hasFinding(r, "40 MHz wide", Severity::Warn));
  r = demoResults(false);
  r.wifi.scannedBands = {2};
  analyze(r);
  CHECK(hasFinding(r, "Only 2.4 GHz was scanned", Severity::Info));
}

static void testConfigReport() {
  AppConfig c;
  c.proMode = true; c.volume = 3; c.pingTarget = 2; c.webServer = true; c.iface = "eth0"; c.acceptedNotice = true;
  std::string p = "/tmp/np-test.conf";
  CHECK(saveConfig(p, c));
  AppConfig d;
  CHECK(loadConfig(p, d));
  CHECK(d.proMode && d.volume == 3 && d.pingTarget == 2 && d.webServer && d.iface == "eth0" && d.acceptedNotice);
  AppConfig e;
  parseConfig("volume = 99\nping_target = -4\nmode = pro # comment\nbogus\n", e);
  CHECK(e.volume == 3 && e.pingTarget == 0 && e.proMode);
  Results r = demoResults(true);
  CHECK(writeHtmlReport(r, "/tmp/np-test.html"));
  CHECK(writeJsonReport(r, "/tmp/np-test.json"));
  std::string html = readFile("/tmp/np-test.html"), json = readFile("/tmp/np-test.json");
  CHECK(html.find("Telnet open") != std::string::npos && html.find("</html>") != std::string::npos);
  CHECK(html.find("<script") == std::string::npos);
  CHECK(json.find("\"grade\": \"") != std::string::npos && json.find("Front Door Cam") != std::string::npos);
  CHECK(htmlEscape("<b>&\"") == "&lt;b&gt;&amp;&quot;");
  CHECK(jsonEscape("a\"b\\\n") == "a\\\"b\\\\\\n");
}

static void testUi() {
  OuiDb oui;
  AppConfig cfg;
  cfg.acceptedNotice = true;
  Canvas c;
  for (int pro = 0; pro < 2; pro++) {
    cfg.proMode = pro;
    App a(cfg, "/tmp/np-test-ui", oui);
    a.status.carrier = true; a.status.speedMbps = 100; a.status.battery = 50; a.status.clock = "12:00";
    a.tick(0); a.tick(2000);
    CHECK(a.screen() == Screen::Home);
    a.render(c, 2000);
    a.loadResults(demoResults(true), Plan::Full);
    CHECK(a.screen() == Screen::Results);
    // walk every tab, scroll, open details, go back
    for (int t = 0; t < 10; t++) {
      for (int k = 0; k < 30; k++) { a.handleKey({Key::Down, 0}, 3000); a.render(c, 3000); }
      a.handleKey({Key::Enter, 0}, 3000); a.render(c, 3000);
      a.handleKey({Key::Right, 0}, 3000); a.handleKey({Key::Down, 0}, 3000); a.render(c, 3000);
      a.handleKey({Key::Back, 0}, 3000);
      if (a.screen() == Screen::Home) a.handleKey({Key::Char, 'r'}, 3000);
      a.handleKey({Key::Right, 0}, 3000); a.render(c, 3000);
    }
    a.goTo(Screen::Settings);
    for (int k = 0; k < 12; k++) { a.handleKey({Key::Down, 0}, 3000); a.render(c, 3000); }
    a.handleKey({Key::Back, 0}, 3000);
    CHECK(a.screen() == Screen::Home);
    a.handleKey({Key::Char, 'h'}, 3000); CHECK(a.screen() == Screen::Help); a.render(c, 3000);
    a.handleKey({Key::Back, 0}, 3000); CHECK(a.screen() == Screen::Home);
    a.handleKey({Key::Back, 0}, 3000); a.render(c, 3000);
    a.handleKey({Key::Back, 0}, 3000);   // cancel quit
    CHECK(!a.quitRequested());
    a.handleKey({Key::Back, 0}, 3000); a.handleKey({Key::Enter, 0}, 3000);
    CHECK(a.quitRequested());
  }
  // canvas safety: drawing outside the screen must not crash
  c.fillRound(-50, -50, 500, 500, 20, th::accent);
  c.text(300, 160, "clip test that runs off the edge", fLarge(), th::text);
  c.arc(-10, -10, 30, 5, 0, 360, th::good);
  CHECK(Canvas::fit("a very long piece of text indeed", 40, fSmall()).size() < 20);
  CHECK(Canvas::wrap("one two three four five six seven", 50, fSmall()).size() >= 2);
  std::vector<uint8_t> fb(kW * kH * 2);
  c.toRGB565(fb.data(), kW * 2);
  CHECK(true);
}

// Regression for the store report: "after pressing Esc to leave the DHCP Test screen, OK does nothing and holding
// Esc does not close the app". Uses a real DHCP Test run.
static void testDhcpEscRegression() {
  OuiDb oui;
  AppConfig cfg;
  cfg.acceptedNotice = true;
  cfg.proMode = true;
  cfg.sound = false;
  Canvas c;
  App a(cfg, "/tmp/np-test-esc", oui);
  uint32_t t = 2000;
  a.tick(0); a.tick(t);
  CHECK(a.screen() == Screen::Home);
  for (int i = 0; i < 3; i++) a.handleKey({Key::Down, 0}, t);            // Quick, Full, Link -> DHCP Test
  a.handleKey({Key::Enter, 0}, t);
  CHECK(a.screen() == Screen::Running);
  // Esc during the test, then let the test finish on its own before answering the dialog
  a.handleKey({Key::Back, 0}, t);
  a.handleKey({Key::Back, 0, false, true}, t);
  for (int i = 0; i < 200 && a.screen() == Screen::Running; i++) { std::this_thread::sleep_for(std::chrono::milliseconds(50)); t += 50; a.tick(t); a.render(c, t); }
  CHECK(a.screen() == Screen::Results);
  a.handleKey({Key::Back, 0}, t);                                         // a tap: press + a few repeats + release
  for (int i = 0; i < 4; i++) a.handleKey({Key::Back, 0, true}, t += 30);
  a.handleKey({Key::Back, 0, false, true}, t += 30);
  a.tick(t);
  CHECK(a.screen() == Screen::Home);
  CHECK(!a.quitRequested());
  a.render(c, t);
  a.handleKey({Key::Enter, 0}, t);                                        // OK must respond
  CHECK(a.screen() == Screen::Running);
  // Holding Esc from anywhere exits within the hold time, even mid-test
  a.handleKey({Key::Back, 0}, t);
  for (int i = 0; i < 40 && !a.quitRequested(); i++) { t += 50; a.handleKey({Key::Back, 0, true}, t); a.tick(t); a.render(c, t); }
  CHECK(a.quitRequested());
  // A short tap must never exit
  App b(cfg, "/tmp/np-test-esc", oui);
  b.tick(0); b.tick(2000);
  b.handleKey({Key::Back, 0}, 3000);
  b.handleKey({Key::Back, 0, false, true}, 3100);
  b.tick(6000);
  CHECK(!b.quitRequested());
}

int main() {
  testDns();
  testDhcp();
  testLldp();
  testCdp();
  testNbnsSsdp();
  testWifi();
  testAnalysis();
  testInventory();
  testFold();
  testWifiFindings();
  testPingLimiting();
  testLivePing();
  testConfigReport();
  testUi();
  testDhcpEscRegression();
  std::printf("%d checks, %d failed\n", g_checks, g_fail);
  return g_fail ? 1 : 0;
}
