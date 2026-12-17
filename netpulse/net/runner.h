// Runs a test plan on a background thread and publishes progress snapshots for the UI.
#pragma once
#include <atomic>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include "inventory.h"
#include "model.h"
#include "probes.h"

namespace np {

enum class Plan : uint8_t { Quick, Full, Link, Dhcp, Ping, Dns, Trace, Scan, Wifi, Speed };
const char* planName(Plan p);

struct RunOptions {
  std::string iface;              // "" = automatic
  std::string wifiIface;          // Wi-Fi adapter for the survey, "" = the one that sees the most bands
  bool allowWifi = true;          // test over Wi-Fi when no cable is plugged in
  int lldpSeconds = 35;           // LLDP sends every 30 s by default; CDP every 60 s
  int speedDown = 10, speedUp = 8;
  bool speedInQuick = true;
  std::string pingTarget = "1.1.1.1";
  std::string traceTarget = "1.1.1.1";
  bool portScan = true;
  std::string dataDir;            // baselines, reports
  std::string ouiNote;
};

struct Step {
  std::string name;
  Status status = Status::NotRun;
  std::string detail;
  float weight = 1;
};

struct RunSnapshot {
  Results r;
  std::vector<Step> steps;
  int current = -1;
  float progress = 0;             // 0..1 overall
  std::string phase;              // live text, e.g. "Scanning 10.0.0.0/24 - 12 found"
  SpeedLive speedLive;
  std::deque<double> speedTrace;  // recent Mbps samples for the live chart
  bool running = false, done = false, cancelled = false;
  Plan plan = Plan::Quick;
  uint64_t startedMs = 0;
  std::string reportPath;
};

class Runner {
 public:
  explicit Runner(const OuiDb& oui) : oui_(oui) {}
  ~Runner() { cancel(); join(); }
  bool start(Plan p, const RunOptions& o);
  void cancel() { cancel_ = true; }
  bool running() const { return running_; }
  RunSnapshot snapshot();
  bool takeFinished() { return finished_.exchange(false); }
  void join() { if (th_.joinable()) th_.join(); }

 private:
  void run();
  void publish();
  void setStep(int i, Status s, const std::string& detail = "");
  void phase(const std::string& text, float stepFrac = 0);
  bool stepEnabled(const char* name) const;
  // steps
  bool doSetup();
  void doGateway();
  void doDhcp();
  void doInternet();
  void doDns();
  void doPath(bool full);
  void doIpv6();
  void doDiscovery(bool full);
  void doWifi();
  void doSpeed();
  void finish();

  const OuiDb& oui_;
  std::thread th_;
  std::thread lldpTh_;
  std::atomic<bool> cancel_{false}, running_{false}, finished_{false};
  std::mutex mu_;
  RunSnapshot pub_;               // guarded by mu_
  Results w_;                     // worker-owned
  std::vector<Step> steps_;
  int cur_ = -1;
  float stepFrac_ = 0;
  std::string phase_;
  SpeedLive live_;
  std::deque<double> trace_;
  Plan plan_ = Plan::Quick;
  RunOptions opt_;
  uint64_t t0_ = 0;
  std::string reportPath_;
  LldpInfo lldpResult_;
  std::atomic<bool> lldpDone_{false};
};

// Continuous monitor: pings the gateway and the internet once a second, keeps 5 minutes of history, logs to CSV.
struct MonitorSample { double gwMs = -1, netMs = -1; uint64_t atMs = 0; };
class Monitor {
 public:
  ~Monitor() { stop(); }
  void start(const std::string& gateway, const std::string& target, const std::string& csvPath);
  void stop();
  bool running() const { return running_; }
  std::vector<MonitorSample> history();
  struct Stats { int samples = 0, gwLost = 0, netLost = 0, outages = 0, spikes = 0; double gwAvg = -1, netAvg = -1, netMax = -1; uint64_t sinceMs = 0; std::string csv; };
  Stats stats();
 private:
  void loop();
  std::thread th_;
  std::atomic<bool> stop_{false}, running_{false};
  std::mutex mu_;
  std::deque<MonitorSample> hist_;
  Stats st_;
  std::string gw_, target_, csv_;
  double sumGw_ = 0, sumNet_ = 0;
  int nGw_ = 0, nNet_ = 0;
  bool inOutage_ = false;
};

}  // namespace np
