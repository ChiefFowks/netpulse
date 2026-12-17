// Protocol builders and parsers (pure functions, no sockets): DNS / mDNS, DHCP, LLDP, CDP, SSDP, NetBIOS.
// Every parser is bounds-checked: input comes from the network.
#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>
#include "model.h"

namespace np {

uint16_t inetChecksum(const uint8_t* p, size_t n, uint32_t seed = 0);

// ---------------------------------------------------------------- DNS
enum : uint16_t { DNS_A = 1, DNS_PTR = 12, DNS_TXT = 16, DNS_AAAA = 28, DNS_SRV = 33, DNS_ANY = 255 };
struct DnsRecord {
  std::string name;
  uint16_t type = 0;
  uint32_t ttl = 0;
  std::string data;   // A: dotted ip; PTR/CNAME/SRV: target name; TXT: first string; AAAA: text form
};
struct DnsMessage {
  uint16_t id = 0;
  bool response = false;
  int rcode = 0;      // 0 ok, 3 NXDOMAIN
  std::vector<DnsRecord> records;   // answers + additional
};
std::vector<uint8_t> dnsQuery(uint16_t id, const std::string& name, uint16_t qtype, bool unicastResponse = false);
bool dnsParse(const uint8_t* p, size_t n, DnsMessage& out);
std::string reverseName(uint32_t ip);   // 1.2.3.4 -> 4.3.2.1.in-addr.arpa

// ---------------------------------------------------------------- DHCP (BOOTP payload only)
std::vector<uint8_t> dhcpDiscover(const uint8_t mac[6], uint32_t xid);
struct DhcpReply {
  uint8_t op = 0, msgType = 0;
  uint32_t xid = 0, yiaddr = 0, serverId = 0, router = 0, subnet = 0, lease = 0;
  std::vector<uint32_t> dns;
  std::string domain;
  uint8_t chaddr[6] = {0};
};
bool dhcpParse(const uint8_t* p, size_t n, DhcpReply& out);

// ---------------------------------------------------------------- LLDP / CDP
// payload = bytes after the Ethernet header (LLDP: after ethertype 0x88cc; CDP: after the 802.2 SNAP header).
bool lldpParse(const uint8_t* p, size_t n, LldpInfo& out);
bool cdpParse(const uint8_t* p, size_t n, LldpInfo& out);

// ---------------------------------------------------------------- SSDP / HTTP
std::map<std::string, std::string> parseHttpHeaders(const std::string& text);   // keys lower-case; "_status" = first line
std::string xmlTag(const std::string& xml, const std::string& tag);             // first <tag>value</tag>, entities decoded

// ---------------------------------------------------------------- NetBIOS node status
std::vector<uint8_t> nbnsStatusQuery(uint16_t id);
bool nbnsParseName(const uint8_t* p, size_t n, std::string& name);

}  // namespace np
