#include "demo.h"
#include "analyze.h"
#include "inventory.h"
#include "probes.h"
#include <algorithm>
#include "sys.h"

namespace np {

Results demoResults(bool problems) {
  Results r;
  r.startedAt = "2026-12-17 14:52";
  r.networkLabel = "192.168.1.0/24";
  r.networkId = "a0:40:a0:12:34:56";
  r.iface.name = "eth0"; r.iface.wired = true; r.iface.up = r.iface.carrier = true;
  r.iface.mac = "10:06:1c:8a:20:4f"; r.iface.ipv4 = "192.168.1.57"; r.iface.prefix = 24; r.iface.netmask = "255.255.255.0";
  parseIp("192.168.1.57", r.iface.addr); r.iface.mask = 0xFFFFFF00u;
  r.link.status = Status::Pass; r.link.iface = "eth0"; r.link.driver = "sr9800"; r.link.carrier = true; r.link.speedMbps = 100; r.link.duplex = "full";
  r.link.partnerMaxMbps = 1000; r.link.rxPackets = 48211; r.link.txPackets = 30112; r.link.carrierChanges = 1;
  r.lldp.status = Status::Pass; r.lldp.protocol = "LLDP"; r.lldp.systemName = "office-sw-01"; r.lldp.chassisId = "74:83:c2:10:aa:01";
  r.lldp.portId = "Gi1/0/12"; r.lldp.portDesc = "Desk 12"; r.lldp.vlan = 20; r.lldp.voiceVlan = "30"; r.lldp.poe = "PoE class 4, 30.0 W";
  r.lldp.mgmtAddr = "192.168.1.2"; r.lldp.systemDesc = "UniFi Switch 24 PoE, 7.1.26"; r.lldp.capabilities = "Bridge, Router";
  DhcpServer ds; ds.serverId = "192.168.1.1"; ds.mac = "a0:40:a0:12:34:56"; ds.offeredIp = "192.168.1.57"; ds.subnet = "255.255.255.0"; ds.router = "192.168.1.1";
  ds.dns = {"192.168.1.1"}; ds.leaseSeconds = 86400; ds.leaseText = "1 d"; ds.replyMs = 412;
  r.dhcp.status = Status::Pass; r.dhcp.servers.push_back(ds);
  r.arp.status = Status::Pass; r.arp.gatewayIp = "192.168.1.1"; r.arp.gatewayMac = "a0:40:a0:12:34:56"; r.arp.gatewayVendor = "Netgear";
  r.gatewayPing = PingStats{"192.168.1.1", "Router", 12, 12, 0.6, 0.9, 2.1, 0.3, 1.8};
  r.internetPing = PingStats{"1.1.1.1", "Cloudflare", 12, 12, 11.2, 14.1, 22.4, 2.6, 19.8};
  r.internetPing2 = PingStats{"8.8.8.8", "Google", 6, 6, 12.8, 15.0, 18.9, 1.9, 18.9};
  r.dns.status = Status::Pass;
  r.dns.resolvers = {{"192.168.1.1", "Router", true, problems ? 96 : 14, 0, 6}, {"1.1.1.1", "Cloudflare", false, 12, 0, 6}, {"8.8.8.8", "Google", false, 19, 0, 6}, {"9.9.9.9", "Quad9", false, 23, 0, 6}};
  r.dns.fastest = "1.1.1.1";
  r.path.status = Status::Pass; r.path.target = "1.1.1.1"; r.path.reached = true; r.path.publicIp = "73.162.41.208"; r.path.pathMtu = 1500;
  const char* hops[][2] = {{"192.168.1.1", "0.9"}, {"192.168.0.1", "1.6"}, {"96.120.88.157", "9.8"}, {"68.86.103.205", "10.4"}, {"96.110.40.21", "11.9"}, {"173.245.63.14", "11.4"}, {"1.1.1.1", "11.2"}};
  int nh = problems ? 7 : 6;
  for (int i = 0; i < nh; i++) {
    int k = problems ? i : (i == 0 ? 0 : i + 1);
    Hop h; h.ttl = i + 1; h.addr = hops[k][0]; h.avgMs = std::atof(hops[k][1]); h.bestMs = h.avgMs * 0.9; h.worstMs = h.avgMs * 1.4; h.sent = 4; h.received = 4;
    uint32_t a; parseIp(h.addr, a); h.isPrivate = isPrivateIp(a);
    r.path.hops.push_back(h);
  }
  r.path.doubleNat = problems;
  r.ipv6.status = Status::Pass; r.ipv6.hasGlobal = r.ipv6.hasLinkLocal = r.ipv6.hasDefaultRoute = r.ipv6.reachable = true;
  r.ipv6.globalAddr = "2601:646:8f00:1a2::57"; r.ipv6.rttMs = 12.4;
  r.speed.status = Status::Pass; r.speed.downMbps = 93.6; r.speed.upMbps = 23.4; r.speed.idleMs = 11; r.speed.loadedDownMs = problems ? 96 : 19; r.speed.loadedUpMs = problems ? 141 : 24;
  r.speed.bloatGrade = problems ? "C" : "A"; r.speed.capped = true; r.speed.server = "speed.cloudflare.com";
  struct D { const char* ip; const char* mac; const char* vendor; const char* name; const char* model; std::vector<int> ports; std::vector<std::string> svc; bool isNew; };
  std::vector<D> devs = {
      {"192.168.1.1", "a0:40:a0:12:34:56", "Netgear", "Router", "Nighthawk RAX50", {53, 80, 443, 5000}, {"upnp:Linux UPnP/1.0 Netgear"}, false},
      {"192.168.1.2", "74:83:c2:10:aa:01", "Ubiquiti", "office-sw-01", "USW-24-PoE", {22, 443}, {}, false},
      {"192.168.1.10", "f4:f5:d8:3e:11:02", "Google", "Living Room TV", "Chromecast", {8008, 8009, 8443}, {"_googlecast._tcp"}, false},
      {"192.168.1.14", "3c:22:fb:91:0a:7e", "Apple", "MacBook Pro", "MacBookPro18,3", {22, 445, 548}, {"_smb._tcp", "_companion-link._tcp"}, false},
      {"192.168.1.15", "5a:1c:9e:22:47:b1", "", "iPhone", "", {62078}, {"_companion-link._tcp"}, false},
      {"192.168.1.21", "a4:5d:36:7f:c0:19", "HP", "HP OfficeJet 8020", "OfficeJet 8020", {80, 443, 631, 9100}, {"_ipp._tcp"}, false},
      {"192.168.1.23", "48:a6:b8:20:5c:31", "Sonos", "Kitchen", "Sonos One", {1400}, {"_sonos._tcp", "_spotify-connect._tcp"}, false},
      {"192.168.1.30", "c0:56:e3:44:12:9a", "Hikvision", "Front Door Cam", "DS-2CD2143", problems ? std::vector<int>{23, 80, 554} : std::vector<int>{80, 554}, {}, problems},
      {"192.168.1.33", "18:b4:30:6e:2a:10", "Nest Labs", "Hallway Thermostat", "", {}, {"_hap._tcp"}, false},
      {"192.168.1.40", "dc:a6:32:5a:7b:08", "Raspberry Pi Trading", "pihole", "", {22, 53, 80}, {"_ssh._tcp"}, false},
      {"192.168.1.42", "00:11:32:9c:4e:aa", "Synology", "DiskStation", "DS920+", {80, 139, 443, 445, 5000, 5001}, {"_smb._tcp"}, false},
      {"192.168.1.47", "70:9e:29:13:88:c2", "Sony Interactive", "PS5", "", {}, {}, false},
      {"192.168.1.52", "24:a1:60:0f:31:d7", "Espressif", "", "", {80}, {}, problems},
      {"192.168.1.60", "b6:31:72:0d:e9:55", "", "Galaxy S24", "", {}, {}, false},
  };
  r.discovery.status = Status::Pass;
  r.discovery.scannedAddrs = 254;
  Host self; self.ip = r.iface.ipv4; self.mac = r.iface.mac; self.isSelf = true; self.name = "This CardputerZero"; self.vendor = "M5Stack"; self.kind = "Self";
  r.discovery.hosts.push_back(self);
  for (auto& d : devs) {
    Host h; h.ip = d.ip; h.mac = d.mac; h.vendor = d.vendor; h.name = d.name; h.model = d.model; h.openPorts = d.ports; h.services = d.svc; h.isNew = d.isNew;
    h.randomMac = isLocallyAdministered(h.mac); h.isGateway = h.ip == std::string("192.168.1.1"); h.rttMs = 2;
    classifyHost(h); flagRisks(h);
    r.discovery.hosts.push_back(h);
  }
  r.discovery.newSinceLast = problems ? 2 : 0;
  r.discovery.upnpIgd = problems;
  r.discovery.upnpServer = "Linux UPnP/1.0 Netgear";
  r.security.riskyHosts = problems ? 1 : 0;
  r.wifi.status = Status::Pass; r.wifi.source = "nmcli"; r.wifi.scanIface = "wlan1"; r.wifi.scannedBands = {2, 5};
  r.wifi.adapters = {{"wlan0", "phy0", "brcmfmac", {2}, true}, {"wlan1", "phy2", "rtw88_8812au", {2, 5}, false}};
  struct W { const char* s; int ch, sig, width; const char* sec; };
  std::vector<W> aps = {{"HomeNet", problems ? 9 : 6, 82, 20, "WPA2 WPA3"}, {"NETGEAR42", 1, 64, 20, "WPA2"}, {"xfinitywifi", 11, 58, 20, "Open"}, {"Ring-Setup", 6, 22, 20, "WPA2"},
                        {"DIRECT-HP-8020", 6, 47, 20, "WPA2"}, {"Neighbors 2.4", 11, 39, 40, "WPA2"}, {"ATT9x2", 1, 33, 20, "WPA2"}, {"", 8, 28, 20, "WPA2"}, {"Linksys00412", 11, 25, 20, "WPA2"},
                        {"MySpectrumWiFi", 3, 18, 20, "WPA2"},
                        {"HomeNet", problems ? 40 : 149, 71, 80, "WPA2 WPA3"}, {"NETGEAR42-5G", 44, 52, 80, "WPA2"}, {"ATT9x2-5G", 36, 41, 80, "WPA2"},
                        {"Neighbors 5G", 157, 27, 80, "WPA2"}, {"xfinitywifi", 100, 35, 80, "Open"}, {"Linksys00412_5GHz", 48, 22, 40, "WPA2"}, {"MySpectrumWiFi-5", 112, 19, 160, "WPA2"}};
  for (auto& a : aps) {
    WifiAp w; w.ssid = a.s; w.channel = a.ch; w.signal = a.sig; w.security = a.sec; w.widthMhz = a.width;
    w.band = a.ch > 14 ? 5 : 2; w.freqMhz = w.band == 5 ? 5000 + 5 * a.ch : 2407 + 5 * a.ch; w.dbm = a.sig / 2 - 100;
    r.wifi.aps.push_back(w);
  }
  std::sort(r.wifi.aps.begin(), r.wifi.aps.end(), [](const WifiAp& x, const WifiAp& y) { return x.signal > y.signal; });
  r.wifi.connectedSsid = "HomeNet"; r.wifi.connectedChannel = problems ? 9 : 6; r.wifi.connectedSignal = 82; r.wifi.connectedBand = 2;
  analyzeChannels(r.wifi);
  r.durationS = 148;
  analyze(r);
  return r;
}

}  // namespace np
