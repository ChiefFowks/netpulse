#include "httpd.h"
#include <dirent.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <cstring>
#include <fstream>
#include <sstream>
#include <vector>
#include "report.h"
#include "sys.h"

namespace np {

bool ReportServer::start(const std::string& dir, int port) {
  stop();
  dir_ = dir;
  port_ = port;
  lfd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (lfd_ < 0) { err_ = "socket failed"; return false; }
  int on = 1;
  setsockopt(lfd_, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
  sockaddr_in a;
  std::memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons(static_cast<uint16_t>(port));
  a.sin_addr.s_addr = htonl(INADDR_ANY);
  if (::bind(lfd_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(lfd_, 8) != 0) {
    err_ = fmt("port %d busy", port);
    ::close(lfd_); lfd_ = -1;
    return false;
  }
  stop_ = false;
  running_ = true;
  th_ = std::thread([this]() { loop(); });
  return true;
}

void ReportServer::stop() {
  stop_ = true;
  if (th_.joinable()) th_.join();
  if (lfd_ >= 0) { ::close(lfd_); lfd_ = -1; }
  running_ = false;
}

void ReportServer::loop() {
  while (!stop_) {
    pollfd pf{lfd_, POLLIN, 0};
    if (::poll(&pf, 1, 200) <= 0) continue;
    int c = ::accept4(lfd_, nullptr, nullptr, SOCK_CLOEXEC);
    if (c < 0) continue;
    timeval tv{3, 0};
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    serve(c);
    ::close(c);
    requests_++;
  }
}

static bool safeName(const std::string& n) {
  if (n.empty() || n.size() > 80 || n[0] == '.') return false;
  for (char c : n) if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' || c == '-')) return false;
  return true;
}

void ReportServer::serve(int fd) {
  char buf[2048];
  ssize_t n = ::recv(fd, buf, sizeof buf - 1, 0);
  if (n <= 0) return;
  buf[n] = 0;
  std::string req(buf), method, path;
  std::istringstream ls(req);
  ls >> method >> path;
  auto reply = [&](int code, const char* type, const std::string& body) {
    std::string h = fmt("HTTP/1.0 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                        code, code == 200 ? "OK" : code == 404 ? "Not Found" : "Bad Request", type, body.size());
    ::send(fd, h.data(), h.size(), MSG_NOSIGNAL);
    if (method != "HEAD") ::send(fd, body.data(), body.size(), MSG_NOSIGNAL);
  };
  if (method != "GET" && method != "HEAD") { reply(400, "text/plain", "read-only\n"); return; }
  std::string file;
  if (path == "/" || path == "/index.html") file = "latest.html";
  else if (path == "/reports") {
    std::vector<std::string> names;
    if (DIR* d = opendir(dir_.c_str())) { while (dirent* e = readdir(d)) { std::string s = e->d_name; if (startsWith(s, "netpulse-") && safeName(s)) names.push_back(s); } closedir(d); }
    std::sort(names.rbegin(), names.rend());
    std::string body = "<!DOCTYPE html><meta charset=utf-8><meta name=viewport content='width=device-width'><title>NetPulse reports</title>"
                       "<body style='background:#090c13;color:#ecf0f7;font:16px -apple-system,Segoe UI,sans-serif;padding:20px'><h2>NetPulse reports</h2>";
    for (auto& s : names) body += "<p><a style='color:#38bdf8' href='/r/" + htmlEscape(s) + "'>" + htmlEscape(s) + "</a></p>";
    reply(200, "text/html; charset=utf-8", body);
    return;
  } else if (startsWith(path, "/r/")) file = path.substr(3);
  if (!safeName(file)) { reply(404, "text/plain", "not found\n"); return; }
  std::ifstream f(dir_ + "/" + file, std::ios::binary);
  if (!f) { reply(404, "text/html; charset=utf-8", "<body style='background:#090c13;color:#ecf0f7;font-family:sans-serif;padding:20px'>No report yet. Run a Quick Check or Full Audit first. <a style='color:#38bdf8' href='/reports'>All reports</a>"); return; }
  std::stringstream ss;
  ss << f.rdbuf();
  bool json = file.size() > 5 && file.substr(file.size() - 5) == ".json";
  reply(200, json ? "application/json" : "text/html; charset=utf-8", ss.str());
}

}  // namespace np
