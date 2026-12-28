#include "probes.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/errqueue.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <algorithm>
#include <cmath>
#include <cstring>
#include <set>
#include <sstream>
#include <thread>
#include "sys.h"

namespace np {

static sockaddr_in sin4(uint32_t ip, uint16_t port = 0) {
  sockaddr_in a;
  std::memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(ip);
  a.sin_port = htons(port);
  return a;
}
static int msLeft(uint64_t endMs) { uint64_t n = nowMs(); return n >= endMs ? 0 : static_cast<int>(endMs - n); }
static void sleepMs(int ms) { if (ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }
static uint32_t rnd32() {
  uint32_t v = 0;
  FILE* f = std::fopen("/dev/urandom", "rb");
  if (f) { if (std::fread(&v, 1, 4, f) != 4) v = 0; std::fclose(f); }
  return v ? v : static_cast<uint32_t>(nowMs() * 2654435761u);
}

// ================================================================ ICMP
uint64_t Pinger::nowUs() { timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec * 1000000ull + ts.tv_nsec / 1000ull; }
Pinger::~Pinger() { if (fd_ >= 0) ::close(fd_); }

bool Pinger::open() {
  if (fd_ >= 0) return true;
  id_ = static_cast<uint16_t>(rnd32());
  fd_ = ::socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMP);
  raw_ = fd_ >= 0;
  if (!raw_) {
    fd_ = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_ICMP);   // unprivileged ping socket
    if (fd_ < 0) return false;
    int on = 1;
    setsockopt(fd_, SOL_IP, IP_RECVERR, &on, sizeof on);                // ICMP errors (time exceeded) via the error queue
  }
  return true;
}

bool Pinger::send(uint32_t dst, uint16_t seq, int ttl, int payload, bool df) {
  if (fd_ < 0) return false;
  if (ttl != lastTtl_) { setsockopt(fd_, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl); lastTtl_ = ttl; }
  if (static_cast<int>(df) != lastDf_) {
    int v = df ? IP_PMTUDISC_PROBE : IP_PMTUDISC_DONT;
    setsockopt(fd_, IPPROTO_IP, IP_MTU_DISCOVER, &v, sizeof v);
    lastDf_ = df;
  }
  std::vector<uint8_t> pkt(8 + static_cast<size_t>(std::max(8, payload)), 0);
  pkt[0] = ICMP_ECHO;
  pkt[4] = static_cast<uint8_t>(id_ >> 8); pkt[5] = static_cast<uint8_t>(id_);
  pkt[6] = static_cast<uint8_t>(seq >> 8); pkt[7] = static_cast<uint8_t>(seq);
  for (size_t i = 8; i < pkt.size(); i++) pkt[i] = static_cast<uint8_t>(i);
  uint16_t ck = inetChecksum(pkt.data(), pkt.size());
  pkt[2] = static_cast<uint8_t>(ck >> 8); pkt[3] = static_cast<uint8_t>(ck);
  sockaddr_in a = sin4(dst);
  return ::sendto(fd_, pkt.data(), pkt.size(), 0, reinterpret_cast<sockaddr*>(&a), sizeof a) == static_cast<ssize_t>(pkt.size());
}

bool Pinger::recv(IcmpReply& r, int timeoutMs) {
  uint64_t end = nowMs() + static_cast<uint64_t>(std::max(0, timeoutMs));
  uint8_t buf[2048];
  for (;;) {
    int left = msLeft(end);
    pollfd pf{fd_, POLLIN | POLLERR, 0};
    int pr = ::poll(&pf, 1, left);
    if (pr < 0 && errno == EINTR) continue;
    if (pr <= 0) return false;
    r = IcmpReply();
    r.atUs = nowUs();
    if (!raw_ && (pf.revents & POLLERR)) {
      // Unprivileged socket: router errors arrive on the error queue with our original packet.
      char ctl[512];
      sockaddr_in from;
      iovec iov{buf, sizeof buf};
      msghdr mh;
      std::memset(&mh, 0, sizeof mh);
      mh.msg_name = &from; mh.msg_namelen = sizeof from;
      mh.msg_iov = &iov; mh.msg_iovlen = 1;
      mh.msg_control = ctl; mh.msg_controllen = sizeof ctl;
      ssize_t n = ::recvmsg(fd_, &mh, MSG_ERRQUEUE | MSG_DONTWAIT);
      if (n < 8) continue;
      for (cmsghdr* c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c)) {
        if (c->cmsg_level != SOL_IP || c->cmsg_type != IP_RECVERR) continue;
        auto* ee = reinterpret_cast<sock_extended_err*>(CMSG_DATA(c));
        if (ee->ee_origin == SO_EE_ORIGIN_ICMP) {
          auto* off = reinterpret_cast<sockaddr_in*>(SO_EE_OFFENDER(ee));
          r.from = ntohl(off->sin_addr.s_addr);
          r.seq = static_cast<uint16_t>(buf[6] << 8 | buf[7]);
          if (ee->ee_type == ICMP_TIME_EXCEEDED) r.kind = IcmpReply::TimeExceeded;
          else if (ee->ee_type == ICMP_DEST_UNREACH && ee->ee_code == ICMP_FRAG_NEEDED) r.kind = IcmpReply::FragNeeded;
          else if (ee->ee_type == ICMP_DEST_UNREACH) r.kind = IcmpReply::Unreachable;
          if (r.kind != IcmpReply::None) return true;
        } else if (ee->ee_origin == SO_EE_ORIGIN_LOCAL && ee->ee_errno == EMSGSIZE) {
          r.kind = IcmpReply::FragNeeded;
          r.seq = static_cast<uint16_t>(buf[6] << 8 | buf[7]);
          return true;
        }
      }
      continue;
    }
    sockaddr_in from;
    socklen_t fl = sizeof from;
    ssize_t n = ::recvfrom(fd_, buf, sizeof buf, MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&from), &fl);
    if (n <= 0) continue;
    r.from = ntohl(from.sin_addr.s_addr);
    const uint8_t* icmp = buf;
    size_t len = static_cast<size_t>(n);
    if (raw_) {
      size_t ihl = (buf[0] & 15u) * 4u;
      if (len < ihl + 8) continue;
      icmp += ihl; len -= ihl;
    }
    if (len < 8) continue;
    uint8_t type = icmp[0], code = icmp[1];
    if (type == ICMP_ECHOREPLY) {
      if (raw_ && static_cast<uint16_t>(icmp[4] << 8 | icmp[5]) != id_) continue;
      r.kind = IcmpReply::Echo;
      r.seq = static_cast<uint16_t>(icmp[6] << 8 | icmp[7]);
      return true;
    }
    if (raw_ && (type == ICMP_TIME_EXCEEDED || type == ICMP_DEST_UNREACH) && len >= 8 + 20 + 8) {
      const uint8_t* inner = icmp + 8;
      size_t ihl2 = (inner[0] & 15u) * 4u;
      if (len < 8 + ihl2 + 8 || inner[9] != IPPROTO_ICMP) continue;
      const uint8_t* oi = inner + ihl2;
      if (oi[0] != ICMP_ECHO || static_cast<uint16_t>(oi[4] << 8 | oi[5]) != id_) continue;
      r.seq = static_cast<uint16_t>(oi[6] << 8 | oi[7]);
      r.kind = type == ICMP_TIME_EXCEEDED ? IcmpReply::TimeExceeded : code == ICMP_FRAG_NEEDED ? IcmpReply::FragNeeded : IcmpReply::Unreachable;
      return true;
    }
  }
}

double Pinger::echo(uint32_t dst, int timeoutMs, int payload, bool df, IcmpReply::Kind* kind) {
  uint16_t s = nextSeq();
  uint64_t t0 = nowUs();
  if (kind) *kind = IcmpReply::None;
  if (!send(dst, s, 64, payload, df)) { if (kind && errno == EMSGSIZE) *kind = IcmpReply::FragNeeded; return -1; }
  uint64_t end = nowMs() + static_cast<uint64_t>(timeoutMs);
  IcmpReply r;
  while (msLeft(end) > 0) {
    if (!recv(r, msLeft(end))) break;
    if (r.seq != s) continue;
    if (kind) *kind = r.kind;
    if (r.kind == IcmpReply::Echo) return (r.atUs - t0) / 1000.0;
    return -1;
  }
  return -1;
}

static void finishStats(PingStats& st, const std::vector<double>& rtts) {
  st.received = static_cast<int>(rtts.size());
  if (rtts.empty()) return;
  double sum = 0, jit = 0;
  st.minMs = st.maxMs = rtts[0];
  for (size_t i = 0; i < rtts.size(); i++) {
    sum += rtts[i];
    st.minMs = std::min(st.minMs, rtts[i]);
    st.maxMs = std::max(st.maxMs, rtts[i]);
    if (i) jit += std::fabs(rtts[i] - rtts[i - 1]);
  }
  st.avgMs = sum / static_cast<double>(rtts.size());
  st.jitterMs = rtts.size() > 1 ? jit / static_cast<double>(rtts.size() - 1) : 0;
  auto s = rtts;
  std::sort(s.begin(), s.end());
  st.p95Ms = s[std::min(s.size() - 1, static_cast<size_t>(std::ceil(0.95 * static_cast<double>(s.size()))) - 1)];
}

// Sends `count` echoes `intervalMs` apart and listens the whole time, so a reply that arrives after the next ping
// went out (or up to timeoutMs after the last one) still counts as received, the way the standard ping tool does.
PingStats pingHost(const std::string& target, const std::string& label, int count, int intervalMs, int timeoutMs, const Cancel& cancel) {
  PingStats st;
  st.target = target;
  st.label = label;
  uint32_t ip;
  Pinger p;
  if (!parseIp(target, ip) || !p.open()) return st;
  std::map<uint16_t, uint64_t> pending;   // seq -> send time (us)
  std::map<uint16_t, double> got;         // seq -> rtt ms (ordered by seq for jitter)
  auto drain = [&](uint64_t untilMs) {
    IcmpReply r;
    while (!cancel()) {
      int left = static_cast<int>(untilMs > nowMs() ? untilMs - nowMs() : 0);
      if (left <= 0 || pending.empty()) { if (left > 0) sleepMs(left); return; }
      if (!p.recv(r, left)) return;
      auto it = pending.find(r.seq);
      if (r.kind != IcmpReply::Echo || it == pending.end() || r.from != ip) continue;
      got[r.seq] = (r.atUs - it->second) / 1000.0;
      pending.erase(it);
    }
  };
  for (int i = 0; i < count && !cancel(); i++) {
    uint64_t t0 = nowMs();
    uint16_t seq = p.nextSeq();
    st.sent++;
    if (p.send(ip, seq)) pending[seq] = Pinger::nowUs();
    drain(i + 1 < count ? t0 + static_cast<uint64_t>(intervalMs) : t0 + static_cast<uint64_t>(timeoutMs));
  }
  std::vector<double> rtts;
  for (auto& kv : got) rtts.push_back(kv.second);
  finishStats(st, rtts);
  return st;
}

// Loss check that does not use ping: DNS questions over UDP, alternating between servers. Routers and providers
// often throttle ping (ICMP) but not DNS, so this tells real packet loss apart from ping limiting.
PingStats udpLossProbe(const std::vector<std::string>& servers, int count, int intervalMs, int timeoutMs, const Cancel& cancel) {
  PingStats st;
  st.label = "DNS (UDP)";
  for (auto& s : servers) st.target += (st.target.empty() ? "" : " + ") + s;
  std::vector<uint32_t> ips;
  for (auto& s : servers) { uint32_t a; if (parseIp(s, a)) ips.push_back(a); }
  int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0 || ips.empty()) { if (fd >= 0) ::close(fd); return st; }
  static const char* names[] = {"cloudflare.com", "google.com", "wikipedia.org", "apple.com"};
  uint16_t base = static_cast<uint16_t>(rnd32());
  std::map<uint16_t, uint64_t> pending;
  std::map<uint16_t, double> got;
  uint8_t buf[1500];
  auto drain = [&](uint64_t untilMs) {
    while (!cancel()) {
      int left = static_cast<int>(untilMs > nowMs() ? untilMs - nowMs() : 0);
      if (left <= 0) return;
      pollfd pf{fd, POLLIN, 0};
      if (::poll(&pf, 1, left) <= 0) return;
      ssize_t n = ::recv(fd, buf, sizeof buf, MSG_DONTWAIT);
      DnsMessage m;
      if (n <= 0 || !dnsParse(buf, static_cast<size_t>(n), m) || !m.response) continue;
      auto it = pending.find(m.id);
      if (it == pending.end()) continue;
      got[m.id] = (Pinger::nowUs() - it->second) / 1000.0;
      pending.erase(it);
    }
  };
  for (int i = 0; i < count && !cancel(); i++) {
    uint64_t t0 = nowMs();
    uint16_t id = static_cast<uint16_t>(base + i);
    auto q = dnsQuery(id, names[i % 4], DNS_A);
    sockaddr_in a = sin4(ips[static_cast<size_t>(i) % ips.size()], 53);
    st.sent++;
    if (::sendto(fd, q.data(), q.size(), 0, reinterpret_cast<sockaddr*>(&a), sizeof a) > 0) pending[id] = Pinger::nowUs();
    drain(i + 1 < count ? t0 + static_cast<uint64_t>(intervalMs) : t0 + static_cast<uint64_t>(timeoutMs));
  }
  ::close(fd);
  std::vector<double> rtts;
  for (auto& kv : got) rtts.push_back(kv.second);
  finishStats(st, rtts);
  return st;
}

int pathMtu(uint32_t dst, const Cancel& cancel) {
  Pinger p;
  if (!p.open()) return -1;
  auto passes = [&](int payload) {
    for (int t = 0; t < 2 && !cancel(); t++) {
      IcmpReply::Kind k;
      if (p.echo(dst, 900, payload, true, &k) >= 0) return 1;
      if (k == IcmpReply::FragNeeded) return 0;
    }
    return -1;   // no answer at all
  };
  if (passes(56) != 1) return -1;                 // target does not answer pings
  int lo = 56, hi = 1472;                          // ICMP payload; packet = payload + 28
  if (passes(hi) == 1) return hi + 28;
  while (hi - lo > 1 && !cancel()) {
    int mid = (lo + hi) / 2;
    if (passes(mid) == 1) lo = mid; else hi = mid;
  }
  return lo + 28;
}

PathInfo traceroute(uint32_t dst, int maxHops, int rounds, const Cancel& cancel, const std::function<void(const PathInfo&)>& update) {
  PathInfo pi;
  pi.target = ipStr(dst);
  pi.status = Status::Running;
  Pinger p;
  if (!p.open()) { pi.status = Status::Fail; return pi; }
  pi.hops.resize(static_cast<size_t>(maxHops));
  for (int i = 0; i < maxHops; i++) pi.hops[static_cast<size_t>(i)].ttl = i + 1;
  std::vector<std::vector<double>> samples(static_cast<size_t>(maxHops));
  int reachTtl = maxHops + 1;
  for (int round = 0; round < rounds && !cancel(); round++) {
    std::map<uint16_t, std::pair<int, uint64_t>> sent;   // seq -> (ttl, time)
    int lastTtl = std::min(maxHops, reachTtl);
    for (int ttl = 1; ttl <= lastTtl; ttl++) {
      uint16_t s = p.nextSeq();
      if (p.send(dst, s, ttl)) sent[s] = {ttl, Pinger::nowUs()};
      pi.hops[static_cast<size_t>(ttl - 1)].sent++;
      sleepMs(4);
    }
    uint64_t end = nowMs() + 1500;
    IcmpReply r;
    size_t got = 0;
    while (msLeft(end) > 0 && got < sent.size() && !cancel()) {
      if (!p.recv(r, msLeft(end))) break;
      auto it = sent.find(r.seq);
      if (it == sent.end()) continue;
      int ttl = it->second.first;
      double ms = (r.atUs - it->second.second) / 1000.0;
      Hop& h = pi.hops[static_cast<size_t>(ttl - 1)];
      h.addr = ipStr(r.from);
      h.isPrivate = isPrivateIp(r.from);
      h.isCgnat = isCgnatIp(r.from);
      h.received++;
      samples[static_cast<size_t>(ttl - 1)].push_back(ms);
      if (r.kind == IcmpReply::Echo || r.from == dst) { reachTtl = std::min(reachTtl, ttl); pi.reached = true; }
      sent.erase(it);
      got++;
    }
    for (int i = 0; i < maxHops; i++) {
      auto& sm = samples[static_cast<size_t>(i)];
      if (sm.empty()) continue;
      Hop& h = pi.hops[static_cast<size_t>(i)];
      double s = 0;
      for (double v : sm) s += v;
      h.avgMs = s / static_cast<double>(sm.size());
      h.bestMs = *std::min_element(sm.begin(), sm.end());
      h.worstMs = *std::max_element(sm.begin(), sm.end());
    }
    PathInfo view = pi;
    view.hops.resize(static_cast<size_t>(std::min(maxHops, reachTtl)));
    if (update) update(view);
  }
  pi.hops.resize(static_cast<size_t>(std::min(maxHops, reachTtl)));
  // NAT analysis: private hops after the first one mean a second router doing NAT; 100.64/10 = carrier-grade NAT.
  int privCount = 0;
  for (size_t i = 0; i < pi.hops.size(); i++) {
    const Hop& h = pi.hops[i];
    if (h.addr.empty()) continue;
    if (h.isCgnat) pi.cgnat = true;
    if (h.isPrivate && i >= 1 && i <= 3) privCount++;
  }
  pi.doubleNat = privCount >= 1;
  pi.status = pi.reached ? Status::Pass : Status::Warn;
  return pi;
}

double ping6(const std::string& target, int timeoutMs) {
  int fd = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_ICMPV6);
  bool raw = false;
  if (fd < 0) { fd = ::socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6); raw = true; }
  if (fd < 0) return -1;
  sockaddr_in6 a;
  std::memset(&a, 0, sizeof a);
  a.sin6_family = AF_INET6;
  if (inet_pton(AF_INET6, target.c_str(), &a.sin6_addr) != 1) { ::close(fd); return -1; }
  uint8_t pkt[16] = {ICMP6_ECHO_REQUEST, 0, 0, 0, 0x4E, 0x50, 0, 1};
  uint64_t t0 = Pinger::nowUs();
  if (::sendto(fd, pkt, sizeof pkt, 0, reinterpret_cast<sockaddr*>(&a), sizeof a) < 0) { ::close(fd); return -1; }
  uint64_t end = nowMs() + static_cast<uint64_t>(timeoutMs);
  uint8_t buf[1500];
  double res = -1;
  while (msLeft(end) > 0) {
    pollfd pf{fd, POLLIN, 0};
    if (::poll(&pf, 1, msLeft(end)) <= 0) break;
    ssize_t n = ::recv(fd, buf, sizeof buf, MSG_DONTWAIT);
    if (n >= 8 && buf[0] == ICMP6_ECHO_REPLY && (raw ? (buf[4] == 0x4E && buf[5] == 0x50) : true)) { res = (Pinger::nowUs() - t0) / 1000.0; break; }
  }
  ::close(fd);
  return res;
}

// ================================================================ raw link-layer probes
bool rawSocketsAllowed() {
  int fd = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ARP));
  if (fd < 0) return false;
  ::close(fd);
  return true;
}

static int packetSocket(const Iface& ifc, int type, uint16_t proto) {
  int fd = ::socket(AF_PACKET, type | SOCK_CLOEXEC, htons(proto));
  if (fd < 0) return -1;
  sockaddr_ll sl;
  std::memset(&sl, 0, sizeof sl);
  sl.sll_family = AF_PACKET;
  sl.sll_protocol = htons(proto);
  sl.sll_ifindex = ifIndex(ifc.name);
  if (::bind(fd, reinterpret_cast<sockaddr*>(&sl), sizeof sl) != 0) { ::close(fd); return -1; }
  return fd;
}

static bool sendArp(int fd, const Iface& ifc, const uint8_t myMac[6], uint32_t senderIp, uint32_t targetIp) {
  uint8_t f[42];
  std::memset(f, 0xFF, 6);
  std::memcpy(f + 6, myMac, 6);
  f[12] = 0x08; f[13] = 0x06;
  uint8_t* a = f + 14;
  a[0] = 0; a[1] = 1; a[2] = 8; a[3] = 0; a[4] = 6; a[5] = 4; a[6] = 0; a[7] = 1;
  std::memcpy(a + 8, myMac, 6);
  uint32_t s = htonl(senderIp), t = htonl(targetIp);
  std::memcpy(a + 14, &s, 4);
  std::memset(a + 18, 0, 6);
  std::memcpy(a + 24, &t, 4);
  sockaddr_ll sl;
  std::memset(&sl, 0, sizeof sl);
  sl.sll_family = AF_PACKET;
  sl.sll_ifindex = ifIndex(ifc.name);
  sl.sll_halen = 6;
  std::memset(sl.sll_addr, 0xFF, 6);
  return ::sendto(fd, f, sizeof f, 0, reinterpret_cast<sockaddr*>(&sl), sizeof sl) == static_cast<ssize_t>(sizeof f);
}
// Reads one ARP reply; returns false when none arrived in time.
static bool readArpReply(int fd, int timeoutMs, uint32_t& ip, std::string& mac, const uint8_t myMac[6]) {
  uint64_t end = nowMs() + static_cast<uint64_t>(timeoutMs);
  uint8_t buf[256];
  while (msLeft(end) >= 0) {
    pollfd pf{fd, POLLIN, 0};
    if (::poll(&pf, 1, msLeft(end)) <= 0) return false;
    sockaddr_ll from;
    socklen_t fl = sizeof from;
    ssize_t n = ::recvfrom(fd, buf, sizeof buf, MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&from), &fl);
    if (n < 42 || from.sll_pkttype == PACKET_OUTGOING) continue;
    const uint8_t* a = buf + 14;
    if (buf[12] != 0x08 || buf[13] != 0x06 || a[7] != 2) continue;    // ARP reply only
    if (std::memcmp(a + 8, myMac, 6) == 0) continue;
    uint32_t s;
    std::memcpy(&s, a + 14, 4);
    ip = ntohl(s);
    mac = macStr(a + 8);
    return true;
  }
  return false;
}

std::vector<ArpHit> arpSweep(const Iface& ifc, int maxHosts, const Cancel& cancel, const std::function<void(float, int)>& progress) {
  std::vector<ArpHit> hits;
  uint8_t myMac[6];
  if (!parseMac(ifc.mac, myMac) || ifc.addr == 0) return hits;
  int fd = packetSocket(ifc, SOCK_RAW, ETH_P_ARP);
  if (fd < 0) return hits;
  uint32_t net = ifc.addr & ifc.mask, bcast = net | ~ifc.mask;
  uint32_t first = net + 1, last = bcast - 1;
  if (last < first) { first = last = ifc.addr; }
  uint32_t count = last - first + 1;
  if (count > static_cast<uint32_t>(maxHosts)) {               // large subnet: scan the block around our own address
    first = std::max(first, ifc.addr > static_cast<uint32_t>(maxHosts / 2) ? ifc.addr - static_cast<uint32_t>(maxHosts / 2) : first);
    last = std::min(last, first + static_cast<uint32_t>(maxHosts) - 1);
    count = last - first + 1;
  }
  std::map<uint32_t, ArpHit> seen;
  std::map<uint32_t, uint64_t> sentAt;
  for (int round = 0; round < 2 && !cancel(); round++) {
    uint32_t i = 0;
    for (uint32_t ip = first; ip <= last && !cancel(); ip++, i++) {
      if (ip == ifc.addr || seen.count(ip)) continue;
      sendArp(fd, ifc, myMac, ifc.addr, ip);
      if (!sentAt.count(ip)) sentAt[ip] = nowMs();
      uint32_t rip; std::string rmac;
      while (readArpReply(fd, 0, rip, rmac, myMac))
        if (!seen.count(rip)) seen[rip] = ArpHit{rip, rmac, sentAt.count(rip) ? static_cast<int>(nowMs() - sentAt[rip]) : -1};
      if ((i & 7) == 0) sleepMs(3);                          // ~2,500 requests/s: gentle on small switches
      if (progress && (i & 15) == 0) progress((round + static_cast<float>(i) / static_cast<float>(count)) / 2.f, static_cast<int>(seen.size()));
    }
    uint64_t end = nowMs() + 700;
    uint32_t rip; std::string rmac;
    while (msLeft(end) > 0 && !cancel())
      if (readArpReply(fd, msLeft(end), rip, rmac, myMac) && !seen.count(rip))
        seen[rip] = ArpHit{rip, rmac, sentAt.count(rip) ? static_cast<int>(nowMs() - sentAt[rip]) : -1};
  }
  ::close(fd);
  for (auto& kv : seen) if (kv.first >= first && kv.first <= last) hits.push_back(kv.second);
  if (progress) progress(1.f, static_cast<int>(hits.size()));
  return hits;
}

bool arpConflict(const Iface& ifc, std::string& otherMac, bool& ran) {
  ran = false;
  uint8_t myMac[6];
  if (!parseMac(ifc.mac, myMac) || ifc.addr == 0) return false;
  int fd = packetSocket(ifc, SOCK_RAW, ETH_P_ARP);
  if (fd < 0) return false;
  ran = true;
  bool conflict = false;
  for (int t = 0; t < 3 && !conflict; t++) {
    sendArp(fd, ifc, myMac, 0, ifc.addr);                    // RFC 5227 probe: "who has my address?"
    uint32_t ip; std::string mac;
    uint64_t end = nowMs() + 400;
    while (msLeft(end) > 0 && readArpReply(fd, msLeft(end), ip, mac, myMac))
      if (ip == ifc.addr) { conflict = true; otherMac = mac; break; }
  }
  ::close(fd);
  return conflict;
}

std::string arpResolve(const Iface& ifc, uint32_t target, int timeoutMs) {
  // Kernel neighbour table first (no privileges needed).
  std::string tbl = readFile("/proc/net/arp");
  for (auto& line : split(tbl, '\n')) {
    std::istringstream ls(line);
    std::string ip, hw, flags, mac, mask, dev;
    ls >> ip >> hw >> flags >> mac >> mask >> dev;
    if (ip == ipStr(target) && mac != "00:00:00:00:00:00" && !mac.empty() && flags != "0x0") return mac;
  }
  uint8_t myMac[6];
  if (!parseMac(ifc.mac, myMac)) return "";
  int fd = packetSocket(ifc, SOCK_RAW, ETH_P_ARP);
  if (fd < 0) return "";
  std::string res;
  for (int t = 0; t < 3 && res.empty(); t++) {
    sendArp(fd, ifc, myMac, ifc.addr, target);
    uint32_t ip; std::string mac;
    uint64_t end = nowMs() + static_cast<uint64_t>(timeoutMs / 3);
    while (msLeft(end) > 0 && readArpReply(fd, msLeft(end), ip, mac, myMac)) if (ip == target) { res = mac; break; }
  }
  ::close(fd);
  return res;
}

DhcpInfo dhcpProbe(const Iface& ifc, int waitMs, const Cancel& cancel) {
  DhcpInfo info;
  uint8_t mac[6];
  if (!parseMac(ifc.mac, mac)) { info.status = Status::Skipped; info.note = "No hardware address"; return info; }
  int fd = packetSocket(ifc, SOCK_DGRAM, ETH_P_IP);
  if (fd < 0) { info.status = Status::Skipped; info.note = "Needs raw network access (reinstall the app)"; return info; }
  uint32_t xid = rnd32();
  auto bootp = dhcpDiscover(mac, xid);
  // IPv4 + UDP headers by hand: 0.0.0.0:68 -> 255.255.255.255:67
  std::vector<uint8_t> pkt(28 + bootp.size(), 0);
  uint8_t* ip = pkt.data();
  size_t tot = pkt.size();
  ip[0] = 0x45; ip[2] = static_cast<uint8_t>(tot >> 8); ip[3] = static_cast<uint8_t>(tot);
  ip[8] = 64; ip[9] = IPPROTO_UDP;
  std::memset(ip + 16, 0xFF, 4);
  uint16_t ck = inetChecksum(ip, 20);
  ip[10] = static_cast<uint8_t>(ck >> 8); ip[11] = static_cast<uint8_t>(ck);
  uint8_t* udp = ip + 20;
  size_t ul = 8 + bootp.size();
  udp[0] = 0; udp[1] = 68; udp[2] = 0; udp[3] = 67;
  udp[4] = static_cast<uint8_t>(ul >> 8); udp[5] = static_cast<uint8_t>(ul);
  std::memcpy(udp + 8, bootp.data(), bootp.size());           // UDP checksum 0 = none (allowed for IPv4)
  sockaddr_ll sl;
  std::memset(&sl, 0, sizeof sl);
  sl.sll_family = AF_PACKET;
  sl.sll_protocol = htons(ETH_P_IP);
  sl.sll_ifindex = ifIndex(ifc.name);
  sl.sll_halen = 6;
  std::memset(sl.sll_addr, 0xFF, 6);
  uint64_t t0 = nowMs();
  std::map<uint32_t, DhcpServer> servers;
  for (int attempt = 0; attempt < 2 && servers.empty() && !cancel(); attempt++) {
    ::sendto(fd, pkt.data(), pkt.size(), 0, reinterpret_cast<sockaddr*>(&sl), sizeof sl);
    uint64_t end = nowMs() + static_cast<uint64_t>(waitMs);
    uint8_t buf[1600];
    while (msLeft(end) > 0 && !cancel()) {
      pollfd pf{fd, POLLIN, 0};
      if (::poll(&pf, 1, std::min(msLeft(end), 200)) <= 0) continue;
      sockaddr_ll from;
      socklen_t fl = sizeof from;
      ssize_t n = ::recvfrom(fd, buf, sizeof buf, MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&from), &fl);
      if (n < 28 + 240 || from.sll_pkttype == PACKET_OUTGOING) continue;
      size_t ihl = (buf[0] & 15u) * 4u;
      if (buf[9] != IPPROTO_UDP || static_cast<size_t>(n) < ihl + 8 + 240) continue;
      const uint8_t* u = buf + ihl;
      if (!(u[2] == 0 && u[3] == 68)) continue;
      DhcpReply r;
      if (!dhcpParse(u + 8, static_cast<size_t>(n) - ihl - 8, r) || r.op != 2 || r.xid != xid || r.msgType != 2) continue;
      uint32_t sid = r.serverId ? r.serverId : (static_cast<uint32_t>(buf[12]) << 24 | buf[13] << 16 | buf[14] << 8 | buf[15]);
      if (servers.count(sid)) continue;
      DhcpServer s;
      s.serverId = ipStr(sid);
      s.mac = from.sll_halen == 6 ? macStr(from.sll_addr) : "";
      s.offeredIp = ipStr(r.yiaddr);
      if (r.subnet) s.subnet = ipStr(r.subnet);
      if (r.router) s.router = ipStr(r.router);
      for (uint32_t d : r.dns) s.dns.push_back(ipStr(d));
      s.domain = r.domain;
      s.leaseSeconds = r.lease;
      s.leaseText = r.lease >= 86400 ? fmt("%u d", r.lease / 86400) : r.lease >= 3600 ? fmt("%u h", r.lease / 3600) : fmt("%u min", r.lease / 60);
      s.replyMs = static_cast<int>(nowMs() - t0);
      servers[sid] = s;
    }
  }
  ::close(fd);
  for (auto& kv : servers) info.servers.push_back(kv.second);
  info.rogue = info.servers.size() > 1;
  info.status = info.servers.empty() ? Status::Fail : info.rogue ? Status::Warn : Status::Pass;
  if (info.servers.empty()) info.note = "No DHCP server answered";
  return info;
}

LldpInfo lldpListen(const Iface& ifc, int seconds, const Cancel& cancel) {
  LldpInfo info;
  info.listenSeconds = seconds;
  int fd = packetSocket(ifc, SOCK_RAW, ETH_P_ALL);
  if (fd < 0) { info.status = Status::Skipped; return info; }
  const uint8_t groups[][6] = {{0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E}, {0x01, 0x80, 0xC2, 0x00, 0x00, 0x03}, {0x01, 0x80, 0xC2, 0x00, 0x00, 0x00}, {0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC}};
  for (auto& g : groups) {
    packet_mreq mr;
    std::memset(&mr, 0, sizeof mr);
    mr.mr_ifindex = ifIndex(ifc.name);
    mr.mr_type = PACKET_MR_MULTICAST;
    mr.mr_alen = 6;
    std::memcpy(mr.mr_address, g, 6);
    setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof mr);
  }
  uint64_t end = nowMs() + static_cast<uint64_t>(seconds) * 1000;
  uint8_t buf[2048];
  bool found = false;
  while (msLeft(end) > 0 && !cancel() && !found) {
    pollfd pf{fd, POLLIN, 0};
    if (::poll(&pf, 1, std::min(250, msLeft(end))) <= 0) continue;
    for (int k = 0; k < 64; k++) {
      ssize_t n = ::recv(fd, buf, sizeof buf, MSG_DONTWAIT);
      if (n <= 0) break;
      if (n < 22) continue;
      size_t off = 12;
      uint16_t et = static_cast<uint16_t>(buf[off] << 8 | buf[off + 1]);
      if (et == 0x8100 && n >= 26) { off += 4; et = static_cast<uint16_t>(buf[off] << 8 | buf[off + 1]); }
      if (et == 0x88CC) { found = lldpParse(buf + off + 2, static_cast<size_t>(n) - off - 2, info); }
      else if (et < 0x600 && buf[0] == 0x01 && buf[1] == 0x00 && buf[2] == 0x0C && static_cast<size_t>(n) >= off + 10 &&
               buf[off + 2] == 0xAA && buf[off + 3] == 0xAA && buf[off + 4] == 0x03 && buf[off + 8] == 0x20 && buf[off + 9] == 0x00) {
        found = cdpParse(buf + off + 10, static_cast<size_t>(n) - off - 10, info);
      }
      if (found) break;
    }
  }
  ::close(fd);
  info.status = found ? Status::Pass : Status::Warn;
  return info;
}

// ================================================================ DNS
bool dnsLookup(uint32_t server, const std::string& name, uint16_t type, int timeoutMs, DnsMessage& out, double* ms) {
  int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return false;
  uint16_t id = static_cast<uint16_t>(rnd32());
  auto q = dnsQuery(id, name, type);
  sockaddr_in a = sin4(server, 53);
  uint64_t t0 = Pinger::nowUs();
  bool ok = false;
  if (::sendto(fd, q.data(), q.size(), 0, reinterpret_cast<sockaddr*>(&a), sizeof a) == static_cast<ssize_t>(q.size())) {
    uint64_t end = nowMs() + static_cast<uint64_t>(timeoutMs);
    uint8_t buf[1500];
    while (msLeft(end) > 0) {
      pollfd pf{fd, POLLIN, 0};
      if (::poll(&pf, 1, msLeft(end)) <= 0) break;
      ssize_t n = ::recv(fd, buf, sizeof buf, MSG_DONTWAIT);
      if (n > 0 && dnsParse(buf, static_cast<size_t>(n), out) && out.id == id && out.response) {
        if (ms) *ms = (Pinger::nowUs() - t0) / 1000.0;
        ok = true;
        break;
      }
    }
  }
  ::close(fd);
  return ok;
}

std::string publicIpViaDns() {
  DnsMessage m;
  uint32_t opendns;
  parseIp("208.67.222.222", opendns);
  if (dnsLookup(opendns, "myip.opendns.com", DNS_A, 1500, m))
    for (auto& r : m.records) if (r.type == DNS_A) return r.data;
  uint32_t gns;
  parseIp("216.239.32.10", gns);
  if (dnsLookup(gns, "o-o.myaddr.l.google.com", DNS_TXT, 1500, m))
    for (auto& r : m.records) if (r.type == DNS_TXT) return trim(r.data);
  return "";
}

// ================================================================ TCP / HTTP
std::vector<int> tcpScan(uint32_t ip, const std::vector<int>& ports, int timeoutMs, const Cancel& cancel) {
  std::vector<int> open;
  const size_t batch = 48;
  for (size_t i = 0; i < ports.size() && !cancel(); i += batch) {
    std::vector<pollfd> pfs;
    std::vector<int> pp;
    for (size_t j = i; j < std::min(ports.size(), i + batch); j++) {
      int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
      if (fd < 0) continue;
      sockaddr_in a = sin4(ip, static_cast<uint16_t>(ports[j]));
      int r = ::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a);
      if (r == 0) { open.push_back(ports[j]); ::close(fd); continue; }
      if (errno != EINPROGRESS) { ::close(fd); continue; }
      pfs.push_back({fd, POLLOUT, 0});
      pp.push_back(ports[j]);
    }
    uint64_t end = nowMs() + static_cast<uint64_t>(timeoutMs);
    size_t pending = pfs.size();
    while (pending && msLeft(end) > 0) {
      if (::poll(pfs.data(), pfs.size(), msLeft(end)) <= 0) break;
      for (size_t k = 0; k < pfs.size(); k++) {
        if (pfs[k].fd < 0 || !pfs[k].revents) continue;
        int err = 0;
        socklen_t el = sizeof err;
        getsockopt(pfs[k].fd, SOL_SOCKET, SO_ERROR, &err, &el);
        if (err == 0) open.push_back(pp[k]);
        ::close(pfs[k].fd);
        pfs[k].fd = -1;
        pending--;
      }
    }
    for (auto& p : pfs) if (p.fd >= 0) ::close(p.fd);
  }
  std::sort(open.begin(), open.end());
  return open;
}

bool httpGet(uint32_t ip, int port, const std::string& host, const std::string& path, int timeoutMs, std::string& headers, std::string& body) {
  headers.clear(); body.clear();
  int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) return false;
  uint64_t end = nowMs() + static_cast<uint64_t>(timeoutMs);
  sockaddr_in a = sin4(ip, static_cast<uint16_t>(port));
  int r = ::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a);
  if (r != 0 && errno != EINPROGRESS) { ::close(fd); return false; }
  pollfd pf{fd, POLLOUT, 0};
  if (::poll(&pf, 1, msLeft(end)) <= 0) { ::close(fd); return false; }
  int err = 0; socklen_t el = sizeof err;
  getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
  if (err) { ::close(fd); return false; }
  std::string req = "GET " + path + " HTTP/1.0\r\nHost: " + host + "\r\nUser-Agent: NetPulse/1.0\r\nConnection: close\r\n\r\n";
  if (::send(fd, req.data(), req.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(req.size())) { ::close(fd); return false; }
  std::string resp;
  char buf[4096];
  while (msLeft(end) > 0 && resp.size() < 256 * 1024) {
    pollfd rp{fd, POLLIN, 0};
    if (::poll(&rp, 1, msLeft(end)) <= 0) break;
    ssize_t n = ::recv(fd, buf, sizeof buf, 0);
    if (n <= 0) break;
    resp.append(buf, static_cast<size_t>(n));
  }
  ::close(fd);
  size_t sep = resp.find("\r\n\r\n");
  if (sep == std::string::npos) { headers = resp; return !resp.empty(); }
  headers = resp.substr(0, sep);
  body = resp.substr(sep + 4);
  return true;
}

// ================================================================ discovery protocols
static int udpSocket(uint16_t port = 0) {
  int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  if (port) { int on = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on); }
  sockaddr_in a = sin4(INADDR_ANY, port);
  if (::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) { ::close(fd); return -1; }
  return fd;
}
static void setMcastIf(int fd, const Iface& ifc) {
  in_addr ia;
  ia.s_addr = htonl(ifc.addr);
  setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &ia, sizeof ia);
  int ttl = 2;
  setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
}

static std::string txtValue(const std::string& txt, const std::string& key) {
  for (auto& kv : split(txt, '\n')) if (startsWith(toLower(kv), key + "=")) return kv.substr(key.size() + 1);
  return "";
}

std::map<uint32_t, MdnsHost> mdnsBrowse(const Iface& ifc, int ms, const std::vector<uint32_t>& reverseIps, const Cancel& cancel) {
  std::map<uint32_t, MdnsHost> hosts;
  int fd = udpSocket();   // ephemeral port: responders answer by unicast ("legacy" query), no clash with avahi
  if (fd < 0) return hosts;
  setMcastIf(fd, ifc);
  sockaddr_in grp = sin4(0xE00000FBu, 5353);
  static const char* types[] = {"_services._dns-sd._udp.local", "_googlecast._tcp.local", "_airplay._tcp.local", "_raop._tcp.local", "_ipp._tcp.local",
                                "_printer._tcp.local", "_pdl-datastream._tcp.local", "_scanner._tcp.local", "_smb._tcp.local", "_afpovertcp._tcp.local",
                                "_device-info._tcp.local", "_hap._tcp.local", "_homekit._tcp.local", "_companion-link._tcp.local", "_spotify-connect._tcp.local",
                                "_sonos._tcp.local", "_ssh._tcp.local", "_http._tcp.local", "_workstation._tcp.local", "_matter._tcp.local",
                                "_amzn-wplay._tcp.local", "_androidtvremote2._tcp.local", "_hue._tcp.local", "_rfb._tcp.local", "_nvstream._tcp.local",
                                "_esphomelib._tcp.local", "_mqtt._tcp.local", "_octoprint._tcp.local", "_daap._tcp.local", "_sleep-proxy._udp.local"};
  uint16_t id = static_cast<uint16_t>(rnd32());
  auto sendQ = [&](const std::string& name, uint16_t type) {
    auto q = dnsQuery(id, name, type, true);
    ::sendto(fd, q.data(), q.size(), 0, reinterpret_cast<sockaddr*>(&grp), sizeof grp);
  };
  for (auto t : types) sendQ(t, DNS_PTR);
  for (uint32_t ip : reverseIps) sendQ(reverseName(ip), DNS_PTR);
  uint64_t end = nowMs() + static_cast<uint64_t>(ms);
  uint64_t resendAt = nowMs() + static_cast<uint64_t>(ms / 2);
  bool resent = false;
  uint8_t buf[9000];
  while (msLeft(end) > 0 && !cancel()) {
    if (!resent && nowMs() >= resendAt) { for (auto t : types) sendQ(t, DNS_PTR); resent = true; }
    pollfd pf{fd, POLLIN, 0};
    if (::poll(&pf, 1, std::min(200, msLeft(end))) <= 0) continue;
    sockaddr_in from;
    socklen_t fl = sizeof from;
    ssize_t n = ::recvfrom(fd, buf, sizeof buf, MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&from), &fl);
    DnsMessage m;
    if (n <= 0 || !dnsParse(buf, static_cast<size_t>(n), m)) continue;
    uint32_t src = ntohl(from.sin_addr.s_addr);
    MdnsHost& h = hosts[src];
    for (auto& r : m.records) {
      if (r.type == DNS_PTR) {
        if (r.name.find(".in-addr.arpa") != std::string::npos) { if (h.hostname.empty()) h.hostname = r.data; continue; }
        if (r.name == "_services._dns-sd._udp.local") {   // a service type this host offers
          std::string t = r.data;
          size_t p = t.find(".local"); if (p != std::string::npos) t = t.substr(0, p);
          if (std::find(h.services.begin(), h.services.end(), t) == h.services.end()) h.services.push_back(t);
          continue;
        }
        std::string inst = r.data, svc = r.name;
        size_t p = svc.find(".local"); if (p != std::string::npos) svc = svc.substr(0, p);
        if (std::find(h.services.begin(), h.services.end(), svc) == h.services.end()) h.services.push_back(svc);
        size_t q = inst.find("._"); if (q != std::string::npos) inst = inst.substr(0, q);
        if (h.friendly.empty() || svc == "_googlecast._tcp" || svc == "_airplay._tcp") {
          if (svc == "_raop._tcp" && inst.find('@') != std::string::npos) inst = inst.substr(inst.find('@') + 1);
          if (!inst.empty() && inst.size() < 60) h.friendly = inst;
        }
      } else if (r.type == DNS_A) {
        std::string hn = r.name;
        if (h.hostname.empty() && hn.size() > 6) h.hostname = hn;
      } else if (r.type == DNS_SRV) {
        if (h.hostname.empty()) h.hostname = r.data;
      } else if (r.type == DNS_TXT) {
        std::string model = txtValue(r.data, "md");
        if (model.empty()) model = txtValue(r.data, "model");
        if (model.empty()) model = txtValue(r.data, "ty");      // printers: "ty=HP OfficeJet 8020"
        if (!model.empty() && h.model.empty()) h.model = model;
        std::string fn = txtValue(r.data, "fn");                 // Chromecast friendly name
        if (!fn.empty()) h.friendly = fn;
      }
    }
  }
  ::close(fd);
  for (auto it = hosts.begin(); it != hosts.end();) {
    auto& h = it->second;
    if (!h.hostname.empty()) { size_t p = h.hostname.find(".local"); if (p != std::string::npos) h.hostname = h.hostname.substr(0, p); }
    if (h.hostname.empty() && h.friendly.empty() && h.services.empty() && h.model.empty()) it = hosts.erase(it); else ++it;
  }
  return hosts;
}

std::vector<SsdpDev> ssdpSearch(const Iface& ifc, int ms, const Cancel& cancel) {
  std::vector<SsdpDev> out;
  int fd = udpSocket();
  if (fd < 0) return out;
  setMcastIf(fd, ifc);
  sockaddr_in grp = sin4(0xEFFFFFFAu, 1900);
  const char* sts[] = {"ssdp:all", "urn:schemas-upnp-org:device:InternetGatewayDevice:1", "upnp:rootdevice"};
  auto sendAll = [&]() {
    for (auto st : sts) {
      std::string q = std::string("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ") + st + "\r\nUSER-AGENT: Linux UPnP/1.1 NetPulse/1.0\r\n\r\n";
      ::sendto(fd, q.data(), q.size(), 0, reinterpret_cast<sockaddr*>(&grp), sizeof grp);
    }
  };
  sendAll();
  std::map<uint32_t, SsdpDev> devs;
  uint64_t end = nowMs() + static_cast<uint64_t>(ms);
  bool resent = false;
  char buf[4096];
  while (msLeft(end) > 0 && !cancel()) {
    if (!resent && msLeft(end) < ms / 2) { sendAll(); resent = true; }
    pollfd pf{fd, POLLIN, 0};
    if (::poll(&pf, 1, std::min(200, msLeft(end))) <= 0) continue;
    sockaddr_in from;
    socklen_t fl = sizeof from;
    ssize_t n = ::recvfrom(fd, buf, sizeof buf - 1, MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&from), &fl);
    if (n <= 0) continue;
    auto h = parseHttpHeaders(std::string(buf, static_cast<size_t>(n)));
    uint32_t ip = ntohl(from.sin_addr.s_addr);
    SsdpDev& d = devs[ip];
    d.ip = ip;
    if (d.server.empty()) d.server = h["server"];
    std::string st = h["st"];
    if (st.find("InternetGatewayDevice") != std::string::npos || d.st.empty()) d.st = st;
    if (d.location.empty() || st.find("InternetGatewayDevice") != std::string::npos) d.location = h["location"];
  }
  ::close(fd);
  // Device description XML: friendly name, maker, model (plain HTTP on the LAN, short time limit each).
  int fetched = 0;
  for (auto& kv : devs) {
    SsdpDev& d = kv.second;
    if (cancel() || fetched >= 20 || d.location.empty()) { out.push_back(d); continue; }
    std::string loc = d.location;
    if (!startsWith(loc, "http://")) { out.push_back(d); continue; }
    std::string rest = loc.substr(7);
    size_t slash = rest.find('/');
    std::string hostport = rest.substr(0, slash), path = slash == std::string::npos ? "/" : rest.substr(slash);
    int port = 80;
    size_t colon = hostport.find(':');
    std::string hostOnly = hostport.substr(0, colon);
    if (colon != std::string::npos) port = std::atoi(hostport.c_str() + colon + 1);
    uint32_t hip;
    if (!parseIp(hostOnly, hip)) hip = d.ip;
    std::string hdr, body;
    fetched++;
    if (httpGet(hip, port, hostport, path, 1200, hdr, body)) {
      d.friendly = xmlTag(body, "friendlyName");
      d.manufacturer = xmlTag(body, "manufacturer");
      d.model = xmlTag(body, "modelName");
      std::string num = xmlTag(body, "modelNumber");
      if (!num.empty() && d.model.find(num) == std::string::npos && num.size() < 20) d.model += " " + num;
      d.deviceType = xmlTag(body, "deviceType");
    }
    out.push_back(d);
  }
  return out;
}

std::map<uint32_t, std::string> nbnsNames(const std::vector<uint32_t>& ips, int ms) {
  std::map<uint32_t, std::string> out;
  int fd = udpSocket();
  if (fd < 0) return out;
  uint16_t id = static_cast<uint16_t>(rnd32());
  auto q = nbnsStatusQuery(id);
  for (uint32_t ip : ips) {
    sockaddr_in a = sin4(ip, 137);
    ::sendto(fd, q.data(), q.size(), 0, reinterpret_cast<sockaddr*>(&a), sizeof a);
  }
  uint64_t end = nowMs() + static_cast<uint64_t>(ms);
  uint8_t buf[1500];
  while (msLeft(end) > 0) {
    pollfd pf{fd, POLLIN, 0};
    if (::poll(&pf, 1, msLeft(end)) <= 0) break;
    sockaddr_in from;
    socklen_t fl = sizeof from;
    ssize_t n = ::recvfrom(fd, buf, sizeof buf, MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&from), &fl);
    std::string name;
    if (n > 0 && nbnsParseName(buf, static_cast<size_t>(n), name)) out[ntohl(from.sin_addr.s_addr)] = name;
  }
  ::close(fd);
  return out;
}

// ================================================================ Wi-Fi
int freqToChannel(int mhz) {
  if (mhz == 2484) return 14;
  if (mhz >= 2412 && mhz <= 2472) return (mhz - 2407) / 5;
  if (mhz >= 5000 && mhz <= 5900) return (mhz - 5000) / 5;
  if (mhz >= 5955 && mhz <= 7115) return (mhz - 5950) / 5;
  return 0;
}

int bandOf(int mhz) { return mhz >= 5925 ? 6 : mhz >= 4900 ? 5 : 2; }
bool isDfsChannel(int ch) { return ch >= 52 && ch <= 144; }
const std::vector<int>& channels5() {
  static const std::vector<int> c = {36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165};
  return c;
}
int block80Start(int ch) {
  for (int b : {36, 52, 100, 116, 132, 149}) if (ch >= b && ch <= b + 12) return b;
  return ch;
}

// 20 MHz channels a (possibly wide) 5 GHz network occupies.
std::vector<int> coveredChannels5(const WifiAp& a) {
  int w = a.widthMhz > 0 ? a.widthMhz : 20;
  int ch = a.channel;
  std::vector<int> out;
  if (w <= 20) { out.push_back(ch); return out; }
  int center = a.centerChannel;
  if (center == 0) {   // standard groupings when the scan did not report the centre
    if (w == 40) { int b = block80Start(ch); int pair = b + ((ch - b) / 8) * 8; center = pair + 2; }
    else if (w == 80) center = block80Start(ch) + 6;
    else center = ch <= 64 ? 50 : 114;
  }
  int half = w / 10;   // channel numbers are 5 MHz apart: +/- (w/2)/5
  for (int c : channels5()) if (c >= center - half + 2 && c <= center + half - 2) out.push_back(c);
  if (out.empty()) out.push_back(ch);
  return out;
}

// nmcli terse output escapes ':' and '\' with a backslash.
static std::vector<std::string> splitTerse(const std::string& line) {
  std::vector<std::string> f;
  std::string cur;
  for (size_t i = 0; i < line.size(); i++) {
    if (line[i] == '\\' && i + 1 < line.size()) { cur += line[++i]; continue; }
    if (line[i] == ':') { f.push_back(cur); cur.clear(); continue; }
    cur += line[i];
  }
  f.push_back(cur);
  return f;
}

// Fields: IN-USE:SSID:BSSID:CHAN:FREQ:SIGNAL:SECURITY[:BANDWIDTH]
std::vector<WifiAp> parseNmcli(const std::string& text, std::string& connectedSsid) {
  std::vector<WifiAp> aps;
  for (auto& line : split(text, '\n')) {
    if (trim(line).empty()) continue;
    auto f = splitTerse(line);
    if (f.size() < 7) continue;
    WifiAp a;
    a.ssid = asciiFold(f[1]);
    a.bssid = toLower(f[2]);
    a.channel = std::atoi(f[3].c_str());
    a.freqMhz = std::atoi(f[4].c_str());
    a.signal = std::atoi(f[5].c_str());
    a.security = f[6].empty() || f[6] == "--" ? "Open" : f[6];
    if (f.size() >= 8) a.widthMhz = std::atoi(f[7].c_str());
    a.dbm = a.signal / 2 - 100;
    a.band = a.freqMhz ? bandOf(a.freqMhz) : (a.channel > 14 ? 5 : 2);
    if (trim(f[0]) == "*") connectedSsid = a.ssid.empty() ? "(hidden)" : a.ssid;
    aps.push_back(a);
  }
  return aps;
}

std::vector<WifiAp> parseIwScan(const std::string& text) {
  std::vector<WifiAp> aps;
  WifiAp cur;
  bool have = false, rsn = false, wpa = false, privacy = false;
  int htOffset = 0, vhtWidth = -1, seg1 = 0, seg2 = 0;
  std::string section;
  auto flush = [&]() {
    if (!have) return;
    cur.security = rsn ? "WPA2" : wpa ? "WPA1" : privacy ? "WEP" : "Open";
    if (cur.channel == 0) cur.channel = freqToChannel(cur.freqMhz);
    cur.band = bandOf(cur.freqMhz);
    if (vhtWidth == 1 && seg2) { cur.widthMhz = 160; cur.centerChannel = seg2; }
    else if (vhtWidth == 1) { cur.widthMhz = 80; cur.centerChannel = seg1; }
    else if (vhtWidth == 2) { cur.widthMhz = 160; cur.centerChannel = seg1; }
    else cur.widthMhz = htOffset ? 40 : 20;
    if (cur.widthMhz == 40 && cur.centerChannel == 0) cur.centerChannel = cur.channel + 2 * htOffset;
    aps.push_back(cur);
  };
  for (auto& raw : split(text, '\n')) {
    std::string l = trim(raw);
    if (startsWith(l, "BSS ") && raw.size() && raw[0] == 'B') {
      flush();
      cur = WifiAp(); have = true; rsn = wpa = privacy = false;
      htOffset = 0; vhtWidth = -1; seg1 = seg2 = 0; section.clear();
      cur.bssid = toLower(l.substr(4, 17));
      continue;
    }
    if (startsWith(l, "HT operation:")) { section = "ht"; continue; }
    if (startsWith(l, "VHT operation:")) { section = "vht"; continue; }
    if (!l.empty() && l[0] != '*') section.clear();
    if (startsWith(l, "freq:")) cur.freqMhz = static_cast<int>(std::atof(l.c_str() + 5));
    else if (startsWith(l, "signal:")) { cur.dbm = static_cast<int>(std::atof(l.c_str() + 7)); cur.signal = std::max(0, std::min(100, 2 * (cur.dbm + 100))); }
    else if (startsWith(l, "SSID:")) cur.ssid = asciiFold(trim(l.substr(5)));
    else if (startsWith(l, "DS Parameter set: channel")) cur.channel = std::atoi(l.c_str() + 25);
    else if (startsWith(l, "* primary channel:") && section == "ht") cur.channel = std::atoi(l.c_str() + 18);
    else if (startsWith(l, "* secondary channel offset:") && section == "ht") htOffset = l.find("above") != std::string::npos ? 1 : l.find("below") != std::string::npos ? -1 : 0;
    else if (startsWith(l, "* channel width:") && section == "vht") vhtWidth = std::atoi(l.c_str() + 16);
    else if (startsWith(l, "* center freq segment 1:") && section == "vht") seg1 = std::atoi(l.c_str() + 24);
    else if (startsWith(l, "* center freq segment 2:") && section == "vht") seg2 = std::atoi(l.c_str() + 24);
    else if (startsWith(l, "RSN:")) rsn = true;
    else if (startsWith(l, "WPA:")) wpa = true;
    else if (l.find("capability:") != std::string::npos && l.find("Privacy") != std::string::npos) privacy = true;
  }
  flush();
  return aps;
}

void analyzeChannels(WifiInfo& w) {
  for (int& v : w.channelLoad) v = 0;
  w.load5.clear();
  for (int c : channels5()) w.load5[c] = 0;
  for (auto& a : w.aps) {
    if (a.band == 2 && a.channel >= 1 && a.channel <= 14) {
      int spread = a.widthMhz == 40 ? 4 : 2;   // a 40 MHz network on 2.4 GHz smears across most of the band
      for (int d = -spread; d <= spread; d++) {
        int c = a.channel + d + (a.widthMhz == 40 && a.centerChannel ? (a.centerChannel - a.channel) : 0);
        if (c < 1 || c > 14) continue;
        int ad = std::abs(d);
        int weight = ad == 0 ? 100 : ad == 1 ? 60 : ad == 2 ? 25 : 15;
        w.channelLoad[c] += a.signal * weight / 100;
      }
    } else if (a.band == 5) {
      for (int c : coveredChannels5(a)) w.load5[c] += a.signal;
    }
  }
  int best = 1;
  for (int c : {1, 6, 11}) if (w.channelLoad[c] < w.channelLoad[best]) best = c;
  w.bestChannel = best;
  auto blockLoad = [&](int b) { int s = 0; for (int k = 0; k < 4; k++) s += w.load5[b + 4 * k]; return s; };
  w.best5Block = w.best5BlockNoDfs = 36;
  for (int b : {36, 52, 100, 116, 132, 149}) if (blockLoad(b) < blockLoad(w.best5Block)) w.best5Block = b;
  if (blockLoad(149) < blockLoad(36)) w.best5BlockNoDfs = 149;
}

static std::vector<int> phyBands(const std::string& phy) {
  std::vector<int> bands;
  std::string out;
  if (phy.empty() || runCmd({"iw", "phy", phy, "info"}, out, 4000) != 0) return bands;
  std::set<int> seen;
  for (auto& raw : split(out, '\n')) {
    std::string l = trim(raw);
    if (!startsWith(l, "* ") || l.find(" MHz") == std::string::npos || l.find("disabled") != std::string::npos) continue;
    double mhz = std::atof(l.c_str() + 2);
    if (mhz > 2000 && mhz < 8000) seen.insert(bandOf(static_cast<int>(mhz)));
  }
  bands.assign(seen.begin(), seen.end());
  return bands;
}

std::vector<WifiAdapter> wifiAdapters() {
  std::vector<WifiAdapter> v;
  for (auto& i : listInterfaces()) {
    if (!i.wireless) continue;
    WifiAdapter a;
    a.iface = i.name;
    a.driver = i.driver;
    a.phy = trim(readFile("/sys/class/net/" + i.name + "/phy80211/name", 64));
    a.bands = haveCmd("iw") ? phyBands(a.phy) : std::vector<int>{2};
    if (a.bands.empty()) a.bands = {2};
    std::string link;
    a.connected = haveCmd("iw") && runCmd({"iw", "dev", i.name, "link"}, link, 3000) == 0 && link.find("Connected to") != std::string::npos;
    v.push_back(a);
  }
  return v;
}

static void readConnection(const std::string& iface, WifiInfo& w) {
  std::string out;
  if (runCmd({"iw", "dev", iface, "link"}, out, 3000) != 0 || out.find("Connected to") == std::string::npos) return;
  for (auto& raw : split(out, '\n')) {
    std::string l = trim(raw);
    if (startsWith(l, "Connected to ")) w.connectedBssid = toLower(l.substr(13, 17));
    else if (startsWith(l, "SSID:")) w.connectedSsid = asciiFold(trim(l.substr(5)));
    else if (startsWith(l, "freq:")) { int f = static_cast<int>(std::atof(l.c_str() + 5)); w.connectedChannel = freqToChannel(f); w.connectedBand = bandOf(f); }
    else if (startsWith(l, "signal:")) w.connectedSignal = std::max(0, std::min(100, 2 * (std::atoi(l.c_str() + 7) + 100)));
  }
}

WifiInfo wifiSurvey(const Cancel& cancel, const std::string& prefer) {
  WifiInfo w;
  w.status = Status::Running;
  w.adapters = wifiAdapters();
  if (w.adapters.empty()) { w.status = Status::Skipped; w.note = "No Wi-Fi adapter"; return w; }
  // Scan with the adapter that sees the most bands; prefer one not in use so the connection is not disturbed.
  const WifiAdapter* pick = nullptr;
  for (auto& a : w.adapters) {
    if (!prefer.empty() && a.iface == prefer) { pick = &a; break; }
    if (!pick || a.bands.size() > pick->bands.size() || (a.bands.size() == pick->bands.size() && pick->connected && !a.connected)) pick = &a;
  }
  w.scanIface = pick->iface;
  w.scannedBands = pick->bands;
  for (auto& a : w.adapters) if (a.connected) { readConnection(a.iface, w); break; }
  const std::string wl = pick->iface;
  std::string out;
  if (haveCmd("nmcli")) {
    const char* withBw = "IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY,BANDWIDTH";
    const char* plain = "IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY";
    std::string dummy;
    for (const char* fields : {withBw, plain}) {
      if (cancel()) break;
      int rc = runCmd({"nmcli", "-t", "-e", "yes", "-f", fields, "device", "wifi", "list", "ifname", wl, "--rescan", "yes"}, out, 20000);
      if (rc != 0) rc = runCmd({"nmcli", "-t", "-e", "yes", "-f", fields, "device", "wifi", "list", "ifname", wl}, out, 8000);
      if (rc == 0) { w.aps = parseNmcli(out, dummy); w.source = "nmcli"; break; }
    }
  }
  bool noWidths = true;
  for (auto& a : w.aps) if (a.widthMhz) noWidths = false;
  if ((w.aps.empty() || noWidths) && !cancel() && haveCmd("iw")) {
    // iw reports channel widths too; a fresh scan needs CAP_NET_ADMIN (passed on to iw), else read the cached results.
    if (runCmd({"iw", "dev", wl, "scan"}, out, 20000, false, true) != 0) runCmd({"iw", "dev", wl, "scan", "dump"}, out, 5000);
    auto iwAps = parseIwScan(out);
    if (!iwAps.empty()) { w.aps = iwAps; w.source = "iw"; }
  }
  if (w.aps.empty()) { w.status = Status::Warn; w.note = "No networks found (Wi-Fi off or scan not permitted)"; return w; }
  std::sort(w.aps.begin(), w.aps.end(), [](const WifiAp& a, const WifiAp& b) { return a.signal > b.signal; });
  analyzeChannels(w);
  w.status = Status::Pass;
  return w;
}

// ================================================================ speed (curl + interface counters)
std::string bloatGrade(double inc) {
  if (inc < 0) return "";
  if (inc < 5) return "A+";
  if (inc < 30) return "A";
  if (inc < 60) return "B";
  if (inc < 200) return "C";
  if (inc < 400) return "D";
  return "F";
}

static uint64_t ifCounter(const std::string& iface, const char* which) {
  return std::strtoull(trim(readFile("/sys/class/net/" + iface + "/statistics/" + which, 64)).c_str(), nullptr, 10);
}

SpeedInfo speedTest(const std::string& iface, int downSeconds, int upSeconds, const Cancel& cancel, const std::function<void(const SpeedLive&)>& live) {
  SpeedInfo s;
  s.server = "speed.cloudflare.com";
  if (!haveCmd("curl")) { s.status = Status::Skipped; s.note = "Install curl to run speed tests (sudo apt install curl)"; return s; }
  uint32_t pingIp;
  parseIp("1.1.1.1", pingIp);
  Pinger p;
  p.open();
  // idle latency
  std::vector<double> idle;
  for (int i = 0; i < 6 && !cancel(); i++) {
    double ms = p.echo(pingIp, 800);
    if (ms >= 0) idle.push_back(ms);
    if (live) { SpeedLive l; l.phase = "latency"; l.pingMs = ms; l.progress = i / 6.f * 0.1f; live(l); }
    sleepMs(120);
  }
  auto median = [](std::vector<double> v) { if (v.empty()) return -1.0; std::sort(v.begin(), v.end()); return v[v.size() / 2]; };
  s.idleMs = median(idle);

  auto phase = [&](bool up, int seconds, double& mbps, double& loadedMs) {
    std::string upFile;
    if (up) {
      upFile = ::access("/dev/shm", W_OK) == 0 ? "/dev/shm/netpulse-up.bin" : "/tmp/netpulse-up.bin";
      FILE* f = std::fopen(upFile.c_str(), "wb");
      if (f) { std::vector<char> blk(1 << 20, 0x5A); for (int i = 0; i < 40; i++) std::fwrite(blk.data(), 1, blk.size(), f); std::fclose(f); }
    }
    std::atomic<bool> done{false};
    std::string out;
    std::atomic<bool> stopCurl{false};
    uint64_t deadline = nowMs() + static_cast<uint64_t>(seconds) * 1000;
    std::string used, why;
    std::thread th([&]() {
      // Several servers: if one refuses (bot protection, outage), move to the next. Each request is
      // capped (~100 MB), so keep fetching until the time is up.
      static const char* downUrls[] = {"https://speed.cloudflare.com/__down?bytes=100000000", "http://speedtest.tele2.net/100MB.zip",
                                       "https://proof.ovh.net/files/100Mb.dat"};
      static const char* upUrls[] = {"https://speed.cloudflare.com/__up", "http://speedtest.tele2.net/upload.php"};
      const char* const* urls = up ? upUrls : downUrls;
      size_t nUrls = up ? 2 : 3, idx = 0;
      while (!stopCurl && !cancel() && nowMs() + 500 < deadline && idx < nUrls) {
        int left = static_cast<int>((deadline - nowMs()) / 1000) + 1;
        std::vector<std::string> argv = {"curl", "-s", "-L", "-o", "/dev/null", "--max-time", std::to_string(left), "-w", "%{http_code} %{speed_download} %{speed_upload}",
                                         "-A", "Mozilla/5.0 (X11; Linux aarch64) NetPulse/1.0", "-H", "Referer: https://speed.cloudflare.com/"};
        if (up) argv.insert(argv.end(), {"-X", "POST", "-H", "Content-Type: application/octet-stream", "-T", upFile});
        argv.push_back(urls[idx]);
        std::string o;
        uint64_t t0c = nowMs();
        int rc = runCmd(argv, o, (left + 2) * 1000);
        int code = std::atoi(o.c_str());
        bool quickFail = nowMs() - t0c < 2000 && (code >= 400 || code == 0 || (rc != 0 && rc != 28));
        std::string url = urls[idx];
        std::string host = url.substr(url.find("//") + 2);
        host = host.substr(0, host.find('/'));
        if (quickFail) { why += fmt("%s%s: %s", why.empty() ? "" : "; ", host.c_str(), code ? fmt("HTTP %d", code).c_str() : fmt("curl error %d", rc).c_str()); idx++; continue; }
        used = host;
        if (!o.empty()) out = o;
      }
      done = true;
    });
    const char* ctr = up ? "tx_bytes" : "rx_bytes";
    uint64_t t0 = nowMs(), lastT = t0, lastB = ifCounter(iface, ctr), steadyB = 0, steadyT = 0;
    std::vector<double> loaded;
    double peak = 0;
    while (!done && !cancel() && nowMs() - t0 < static_cast<uint64_t>(seconds) * 1000) {
      double ms = p.echo(pingIp, 400);
      if (ms >= 0) loaded.push_back(ms);
      sleepMs(250 - static_cast<int>(std::min<uint64_t>(250, nowMs() - lastT)));
      uint64_t now = nowMs(), b = ifCounter(iface, ctr);
      double inst = (b - lastB) * 8.0 / 1000.0 / std::max<uint64_t>(1, now - lastT);   // Mbit/s
      lastB = b; lastT = now;
      if (now - t0 >= 1500 && steadyT == 0) { steadyT = now; steadyB = b; }        // skip TCP slow start
      peak = std::max(peak, inst);
      if (live) { SpeedLive l; l.phase = up ? "upload" : "download"; l.mbps = inst; l.pingMs = ms; l.progress = std::min(1.f, (now - t0) / (seconds * 1000.f)); live(l); }
    }
    uint64_t endT = nowMs(), endB = ifCounter(iface, ctr);
    if (steadyT && endT > steadyT + 500) mbps = (endB - steadyB) * 8.0 / 1000.0 / static_cast<double>(endT - steadyT);
    stopCurl = true;
    th.join();
    double curlBps = 0;
    { std::istringstream ls(out); int code = 0; double d = 0, u = 0; ls >> code >> d >> u; curlBps = up ? u : d; }
    if (!used.empty()) s.server = used;
    if (used.empty() && !why.empty()) s.note = std::string(up ? "Upload" : "Download") + " refused (" + why + ")";
    if (mbps <= 0 && curlBps > 0) mbps = curlBps * 8 / 1e6;
    loadedMs = median(loaded);
    if (!upFile.empty()) ::unlink(upFile.c_str());
  };
  if (!cancel()) phase(false, downSeconds, s.downMbps, s.loadedDownMs);
  if (!cancel() && upSeconds > 0) {
    phase(true, upSeconds, s.upMbps, s.loadedUpMs);
    if (s.upMbps >= 0 && s.upMbps < 0.3 && s.downMbps > 5) { s.upMbps = -1; s.note = "Upload test was refused by the server"; }   // don't blame the line
  }
  s.capped = s.downMbps > 88 && s.downMbps < 100.5;
  double worst = std::max(s.loadedDownMs, s.loadedUpMs);
  if (s.idleMs >= 0 && worst >= 0) s.bloatGrade = bloatGrade(worst - s.idleMs);
  if (s.downMbps <= 0.05) { s.status = Status::Fail; if (s.note.empty()) s.note = "Could not reach the speed test server"; }
  else s.status = Status::Pass;
  return s;
}

}  // namespace np
