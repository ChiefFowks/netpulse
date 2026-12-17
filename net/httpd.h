// Tiny read-only web server for viewing saved reports on a phone or PC (off by default; the user turns it on).
// Serves only files inside the reports folder whose names are plain [A-Za-z0-9._-]; no uploads, no listing outside it.
#pragma once
#include <atomic>
#include <string>
#include <thread>

namespace np {

class ReportServer {
 public:
  ~ReportServer() { stop(); }
  bool start(const std::string& reportsDir, int port = 8088);
  void stop();
  bool running() const { return running_; }
  int port() const { return port_; }
  int requests() const { return requests_; }
  const std::string& error() const { return err_; }
 private:
  void loop();
  void serve(int fd);
  std::string dir_, err_;
  int port_ = 8088, lfd_ = -1;
  std::thread th_;
  std::atomic<bool> stop_{false}, running_{false};
  std::atomic<int> requests_{0};
};

}  // namespace np
