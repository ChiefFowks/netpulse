// System helpers: interfaces, routes, resolvers, link counters, running helper programs. Linux only.
#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "model.h"

namespace np {

std::string readFile(const std::string& path, size_t maxBytes = 1 << 20);
std::string trim(const std::string& s);
std::vector<std::string> split(const std::string& s, char sep);
std::string toLower(std::string s);
bool startsWith(const std::string& s, const std::string& p);
std::string asciiFold(const std::string& s);   // UTF-8 -> ASCII (curly quotes, dashes, accents) for the built-in fonts
std::string fmt(const char* f, ...) __attribute__((format(printf, 1, 2)));

std::string ipStr(uint32_t hostOrder);
bool parseIp(const std::string& s, uint32_t& hostOrder);
bool isPrivateIp(uint32_t a);   // RFC1918 + link-local + loopback
bool isCgnatIp(uint32_t a);     // 100.64.0.0/10
std::string macStr(const uint8_t* m);
bool parseMac(const std::string& s, uint8_t out[6]);
bool isLocallyAdministered(const std::string& mac);   // randomized / private Wi-Fi address

uint64_t nowMs();               // monotonic
std::string nowIso();           // local time, 2026-12-17 14:51
std::string nowStamp();         // 20261217-145100 (file names)

std::vector<Iface> listInterfaces();
// Best interface to test: wired with link > wired > wireless with an address. `prefer` forces a name.
bool pickInterface(Iface& out, const std::string& prefer = "", bool allowWifi = true);
int ifIndex(const std::string& name);
std::string defaultGateway(const std::string& iface);       // "" if none
std::vector<std::string> systemDnsServers(const std::string& iface);
void readLink(const std::string& iface, LinkInfo& l);       // /sys counters + ethtool
void readIpv6(const std::string& iface, Ipv6Info& v);

// Run a program (no shell) with a time limit; captures stdout (and stderr if mergeErr). Returns exit code, -1 on failure/timeout.
int runCmd(const std::vector<std::string>& argv, std::string& out, int timeoutMs, bool mergeErr = false, bool passNetCaps = false);
bool haveCmd(const std::string& name);

}  // namespace np
