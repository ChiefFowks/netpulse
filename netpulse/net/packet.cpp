#include "packet.h"
#include <cstring>
#include "sys.h"

namespace np {

uint16_t inetChecksum(const uint8_t* p, size_t n, uint32_t sum) {
  for (size_t i = 0; i + 1 < n; i += 2) sum += static_cast<uint32_t>(p[i] << 8 | p[i + 1]);
  if (n & 1) sum += static_cast<uint32_t>(p[n - 1] << 8);
  while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
  return static_cast<uint16_t>(~sum & 0xFFFF);
}

static void put16(std::vector<uint8_t>& v, uint16_t x) { v.push_back(static_cast<uint8_t>(x >> 8)); v.push_back(static_cast<uint8_t>(x)); }
static void put32(std::vector<uint8_t>& v, uint32_t x) { put16(v, static_cast<uint16_t>(x >> 16)); put16(v, static_cast<uint16_t>(x)); }
static uint16_t get16(const uint8_t* p) { return static_cast<uint16_t>(p[0] << 8 | p[1]); }
static uint32_t get32(const uint8_t* p) { return static_cast<uint32_t>(p[0]) << 24 | static_cast<uint32_t>(p[1]) << 16 | static_cast<uint32_t>(p[2]) << 8 | p[3]; }

// ---------------------------------------------------------------- DNS
std::vector<uint8_t> dnsQuery(uint16_t id, const std::string& name, uint16_t qtype, bool unicastResponse) {
  std::vector<uint8_t> v;
  put16(v, id);
  put16(v, unicastResponse ? 0x0000 : 0x0100);   // mDNS queries carry no RD flag
  put16(v, 1); put16(v, 0); put16(v, 0); put16(v, 0);
  for (auto& label : split(name, '.')) {
    if (label.empty()) continue;
    size_t l = std::min<size_t>(63, label.size());
    v.push_back(static_cast<uint8_t>(l));
    v.insert(v.end(), label.begin(), label.begin() + static_cast<long>(l));
  }
  v.push_back(0);
  put16(v, qtype);
  put16(v, unicastResponse ? 0x8001 : 0x0001);
  return v;
}

// Reads a (possibly compressed) name starting at off; advances off past the name in the original position.
static bool readName(const uint8_t* p, size_t n, size_t& off, std::string& out) {
  out.clear();
  size_t pos = off;
  bool jumped = false;
  int guard = 0;
  while (pos < n && guard++ < 128) {
    uint8_t len = p[pos];
    if (len == 0) { if (!jumped) off = pos + 1; return true; }
    if ((len & 0xC0) == 0xC0) {
      if (pos + 1 >= n) return false;
      size_t ptr = static_cast<size_t>((len & 0x3F) << 8 | p[pos + 1]);
      if (!jumped) off = pos + 2;
      jumped = true;
      if (ptr >= n) return false;
      pos = ptr;
      continue;
    }
    if ((len & 0xC0) != 0 || pos + 1 + len > n) return false;
    if (!out.empty()) out += '.';
    for (size_t i = 0; i < len; i++) {
      char c = static_cast<char>(p[pos + 1 + i]);
      out += (static_cast<unsigned char>(c) >= 32 && c != 127) ? c : '?';
    }
    pos += 1 + len;
  }
  return false;
}

bool dnsParse(const uint8_t* p, size_t n, DnsMessage& m) {
  if (n < 12) return false;
  m = DnsMessage();
  m.id = get16(p);
  uint16_t flags = get16(p + 2);
  m.response = flags & 0x8000;
  m.rcode = flags & 0x0F;
  int qd = get16(p + 4), an = get16(p + 6), ns = get16(p + 8), ar = get16(p + 10);
  size_t off = 12;
  std::string name;
  for (int i = 0; i < qd; i++) { if (!readName(p, n, off, name) || off + 4 > n) return false; off += 4; }
  int total = an + ns + ar;
  for (int i = 0; i < total && i < 200; i++) {
    DnsRecord r;
    if (!readName(p, n, off, r.name) || off + 10 > n) return false;
    r.type = get16(p + off);
    r.ttl = get32(p + off + 4);
    uint16_t rdlen = get16(p + off + 8);
    off += 10;
    if (off + rdlen > n) return false;
    const uint8_t* rd = p + off;
    if (r.type == DNS_A && rdlen == 4) r.data = fmt("%u.%u.%u.%u", rd[0], rd[1], rd[2], rd[3]);
    else if (r.type == DNS_PTR || r.type == 5 /*CNAME*/) { size_t o = off; readName(p, n, o, r.data); }
    else if (r.type == DNS_SRV && rdlen > 6) { size_t o = off + 6; readName(p, n, o, r.data); }
    else if (r.type == DNS_TXT && rdlen > 0) {   // all strings, newline separated
      size_t o = 0;
      while (o < rdlen) {
        size_t l = std::min<size_t>(rd[o], rdlen - o - 1u);
        if (!r.data.empty()) r.data += '\n';
        r.data.append(reinterpret_cast<const char*>(rd + o + 1), l);
        o += l + 1;
      }
    }
    else if (r.type == DNS_AAAA && rdlen == 16) {
      std::string s;
      for (int k = 0; k < 16; k += 2) { if (k) s += ':'; s += fmt("%x", get16(rd + k)); }
      r.data = s;
    }
    off += rdlen;
    if (i >= an && i < an + ns) continue;   // skip authority section
    r.name = asciiFold(r.name);
    if (r.type != DNS_TXT) r.data = asciiFold(r.data);
    else { std::string t; for (auto& part : split(r.data, '\n')) t += (t.empty() ? "" : "\n") + asciiFold(part); r.data = t; }
    m.records.push_back(r);
  }
  return true;
}

std::string reverseName(uint32_t ip) { return fmt("%u.%u.%u.%u.in-addr.arpa", ip & 255, (ip >> 8) & 255, (ip >> 16) & 255, ip >> 24); }

// ---------------------------------------------------------------- DHCP
std::vector<uint8_t> dhcpDiscover(const uint8_t mac[6], uint32_t xid) {
  std::vector<uint8_t> v(236, 0);
  v[0] = 1; v[1] = 1; v[2] = 6; v[3] = 0;
  v[4] = static_cast<uint8_t>(xid >> 24); v[5] = static_cast<uint8_t>(xid >> 16); v[6] = static_cast<uint8_t>(xid >> 8); v[7] = static_cast<uint8_t>(xid);
  v[10] = 0x80;                                   // broadcast flag: we have no address yet
  std::memcpy(&v[28], mac, 6);
  put32(v, 0x63825363);
  v.insert(v.end(), {53, 1, 1});                   // DHCPDISCOVER
  v.insert(v.end(), {61, 7, 1}); v.insert(v.end(), mac, mac + 6);
  v.insert(v.end(), {55, 7, 1, 3, 6, 15, 51, 54, 58});
  v.insert(v.end(), {57, 2, 0x05, 0xDC});
  v.push_back(255);
  while (v.size() < 300) v.push_back(0);
  return v;
}

bool dhcpParse(const uint8_t* p, size_t n, DhcpReply& r) {
  if (n < 240 || get32(p + 236) != 0x63825363) return false;
  r = DhcpReply();
  r.op = p[0];
  r.xid = get32(p + 4);
  r.yiaddr = get32(p + 16);
  std::memcpy(r.chaddr, p + 28, 6);
  size_t off = 240;
  while (off < n) {
    uint8_t code = p[off++];
    if (code == 0) continue;
    if (code == 255) break;
    if (off >= n) break;
    uint8_t len = p[off++];
    if (off + len > n) break;
    const uint8_t* d = p + off;
    switch (code) {
      case 53: if (len >= 1) r.msgType = d[0]; break;
      case 54: if (len >= 4) r.serverId = get32(d); break;
      case 3: if (len >= 4) r.router = get32(d); break;
      case 1: if (len >= 4) r.subnet = get32(d); break;
      case 51: if (len >= 4) r.lease = get32(d); break;
      case 6: for (int i = 0; i + 4 <= len; i += 4) r.dns.push_back(get32(d + i)); break;
      case 15: r.domain.assign(reinterpret_cast<const char*>(d), len); while (!r.domain.empty() && r.domain.back() == 0) r.domain.pop_back(); break;
      default: break;
    }
    off += len;
  }
  return r.msgType != 0;
}

// ---------------------------------------------------------------- LLDP
static std::string printable(const uint8_t* d, size_t n) {
  std::string s;
  for (size_t i = 0; i < n; i++) { char c = static_cast<char>(d[i]); if (c == '\r' || c == '\n') c = ' '; if (c >= 32 && c < 127) s += c; }
  return trim(s);
}
static std::string idValue(uint8_t subtype, const uint8_t* d, size_t n, bool chassis) {
  bool isMac = chassis ? subtype == 4 : subtype == 3;
  bool isNet = chassis ? subtype == 5 : subtype == 4;
  if (isMac && n == 6) return macStr(d);
  if (isNet && n >= 5 && d[0] == 1) return fmt("%u.%u.%u.%u", d[1], d[2], d[3], d[4]);
  return printable(d, n);
}
static std::string capsText(uint16_t caps) {
  static const char* names[] = {"Other", "Repeater", "Bridge", "AP", "Router", "Phone", "DOCSIS", "Station"};
  std::string s;
  for (int i = 0; i < 8; i++) if (caps & (1 << i)) { if (!s.empty()) s += ", "; s += names[i]; }
  return s;
}

bool lldpParse(const uint8_t* p, size_t n, LldpInfo& o) {
  size_t off = 0;
  bool any = false;
  while (off + 2 <= n) {
    uint16_t h = get16(p + off);
    int type = h >> 9, len = h & 0x1FF;
    off += 2;
    if (off + static_cast<size_t>(len) > n) break;
    const uint8_t* d = p + off;
    switch (type) {
      case 0: off = n; continue;
      case 1: if (len >= 2) { o.chassisId = idValue(d[0], d + 1, len - 1u, true); any = true; } break;
      case 2: if (len >= 2) o.portId = idValue(d[0], d + 1, len - 1u, false); break;
      case 4: o.portDesc = printable(d, static_cast<size_t>(len)); break;
      case 5: o.systemName = printable(d, static_cast<size_t>(len)); break;
      case 6: o.systemDesc = printable(d, static_cast<size_t>(len)); break;
      case 7: if (len >= 4) o.capabilities = capsText(get16(d + 2) ? get16(d + 2) : get16(d)); break;
      case 8: if (len >= 6 && d[0] >= 5 && d[1] == 1) o.mgmtAddr = fmt("%u.%u.%u.%u", d[2], d[3], d[4], d[5]); break;
      case 127:
        if (len >= 4) {
          uint32_t oui = static_cast<uint32_t>(d[0]) << 16 | d[1] << 8 | d[2];
          uint8_t sub = d[3];
          if (oui == 0x0080C2 && sub == 1 && len >= 6) o.vlan = get16(d + 4);
          else if (oui == 0x00120F && sub == 2 && len >= 7) {
            int cls = d[6];
            std::string s = cls >= 1 && cls <= 5 ? fmt("PoE class %d", cls - 1) : "PoE";
            if (len >= 12) s += fmt(", %.1f W", get16(d + 10) / 10.0);   // PSE allocated power, 0.1 W units
            o.poe = s;
          } else if (oui == 0x0012BB && sub == 2 && len >= 8 && d[4] == 1) {
            int vid = ((d[5] & 0x1F) << 7) | (d[6] >> 1);
            if (vid) o.voiceVlan = fmt("%d", vid);
          }
        }
        break;
      default: break;
    }
    off += static_cast<size_t>(len);
  }
  if (any) o.protocol = "LLDP";
  return any;
}

static std::string cdpAddress(const uint8_t* d, size_t n) {
  if (n < 4) return "";
  uint32_t count = get32(d);
  size_t off = 4;
  for (uint32_t i = 0; i < count && off + 2 <= n; i++) {
    uint8_t plen = d[off + 1];
    if (off + 2 + plen + 2 > n) break;
    bool ip = plen == 1 && d[off + 2] == 0xCC;
    size_t aoff = off + 2 + plen;
    uint16_t alen = get16(d + aoff);
    if (aoff + 2 + alen > n) break;
    if (ip && alen == 4) { const uint8_t* a = d + aoff + 2; return fmt("%u.%u.%u.%u", a[0], a[1], a[2], a[3]); }
    off = aoff + 2 + alen;
  }
  return "";
}

bool cdpParse(const uint8_t* p, size_t n, LldpInfo& o) {
  if (n < 4) return false;
  size_t off = 4;
  bool any = false;
  while (off + 4 <= n) {
    uint16_t type = get16(p + off), len = get16(p + off + 2);
    if (len < 4 || off + len > n) break;
    const uint8_t* d = p + off + 4;
    size_t dl = len - 4u;
    switch (type) {
      case 0x0001: o.systemName = printable(d, dl); any = true; break;
      case 0x0002: if (o.mgmtAddr.empty()) o.mgmtAddr = cdpAddress(d, dl); break;
      case 0x0003: o.portId = printable(d, dl); break;
      case 0x0004:
        if (dl >= 4) {
          uint32_t c = get32(d);
          std::string s;
          auto add = [&](const char* x) { if (!s.empty()) s += ", "; s += x; };
          if (c & 0x01) add("Router");
          if (c & 0x08) add("Switch");
          if (c & 0x02) add("Bridge");
          if (c & 0x10) add("Host");
          if (c & 0x80) add("Phone");
          o.capabilities = s;
        }
        break;
      case 0x0005: o.systemDesc = printable(d, std::min<size_t>(dl, 160)); break;
      case 0x0006: o.platform = printable(d, dl); break;
      case 0x000A: if (dl >= 2) o.vlan = get16(d); break;
      case 0x000E: if (dl >= 3) o.voiceVlan = fmt("%d", get16(d + 1)); break;
      case 0x0010: if (dl >= 2) o.poe = fmt("PoE %.1f W", get16(d) / 1000.0); break;
      case 0x0016: { std::string a = cdpAddress(d, dl); if (!a.empty()) o.mgmtAddr = a; } break;
      default: break;
    }
    off += len;
  }
  if (any) { o.protocol = "CDP"; o.chassisId = o.systemName; }
  return any;
}

// ---------------------------------------------------------------- SSDP / HTTP
std::map<std::string, std::string> parseHttpHeaders(const std::string& text) {
  std::map<std::string, std::string> h;
  size_t pos = 0;
  bool first = true;
  while (pos < text.size()) {
    size_t e = text.find('\n', pos);
    if (e == std::string::npos) e = text.size();
    std::string line = trim(text.substr(pos, e - pos));
    pos = e + 1;
    if (first) { h["_status"] = line; first = false; continue; }
    if (line.empty()) break;
    size_t c = line.find(':');
    if (c == std::string::npos) continue;
    h[toLower(trim(line.substr(0, c)))] = trim(line.substr(c + 1));
  }
  return h;
}

std::string xmlTag(const std::string& xml, const std::string& tag) {
  size_t a = xml.find("<" + tag);
  if (a == std::string::npos) return "";
  a = xml.find('>', a);
  if (a == std::string::npos) return "";
  size_t b = xml.find("</" + tag, a);
  if (b == std::string::npos) return "";
  std::string v = asciiFold(trim(xml.substr(a + 1, b - a - 1)));
  auto rep = [&](const std::string& from, const std::string& to) { size_t p; while ((p = v.find(from)) != std::string::npos) v.replace(p, from.size(), to); };
  rep("&amp;", "&"); rep("&lt;", "<"); rep("&gt;", ">"); rep("&quot;", "\""); rep("&apos;", "'");
  return v;
}

// ---------------------------------------------------------------- NetBIOS
std::vector<uint8_t> nbnsStatusQuery(uint16_t id) {
  std::vector<uint8_t> v;
  put16(v, id); put16(v, 0); put16(v, 1); put16(v, 0); put16(v, 0); put16(v, 0);
  v.push_back(0x20);
  uint8_t raw[16] = {'*'};
  for (int i = 0; i < 16; i++) { v.push_back(static_cast<uint8_t>('A' + (raw[i] >> 4))); v.push_back(static_cast<uint8_t>('A' + (raw[i] & 15))); }
  v.push_back(0);
  put16(v, 0x21); put16(v, 1);
  return v;
}

bool nbnsParseName(const uint8_t* p, size_t n, std::string& name) {
  if (n < 12 + 34 + 10 + 1) return false;
  size_t off = 12;
  if ((p[off] & 0xC0) == 0xC0) off += 2;
  else { while (off < n && p[off]) off += p[off] + 1u; off++; }
  if (off + 11 > n) return false;
  off += 10;  // type, class, ttl, rdlength
  int count = p[off++];
  for (int i = 0; i < count && off + 18 <= n; i++, off += 18) {
    uint8_t suffix = p[off + 15];
    uint16_t flags = get16(p + off + 16);
    if (suffix == 0x00 && !(flags & 0x8000)) {
      name = trim(std::string(reinterpret_cast<const char*>(p + off), 15));
      return !name.empty();
    }
  }
  return false;
}

}  // namespace np
