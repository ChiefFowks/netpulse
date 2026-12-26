// NetPulse: network diagnostics for the M5Stack CardputerZero.
// Device: draws to the LCD, reads the keyboard, plays tones. Over SSH: `netpulse --cli quick` prints a report.
#include <signal.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <thread>
#include "../net/demo.h"
#include "../net/report.h"
#include "../net/sys.h"
#include "config.h"
#include "platform.h"
#include "ui.h"

using namespace np;

static volatile sig_atomic_t g_stop = 0;
static void onSignal(int) { g_stop = 1; }
static const char* kVersion = "1.0.1";

static uint32_t monoMs() { return static_cast<uint32_t>(nowMs()); }

static std::string exeDir() {
  char buf[1024];
  ssize_t n = readlink("/proc/self/exe", buf, sizeof buf - 1);
  if (n <= 0) return ".";
  std::string p(buf, static_cast<size_t>(n));
  return p.substr(0, p.rfind('/'));
}

static void loadOui(OuiDb& oui) {
  std::string ed = exeDir();
  oui.load({ed + "/../share/netpulse/oui.txt", "/usr/share/APPLaunch/share/netpulse/oui.txt", ed + "/../data/oui.txt", ed + "/data/oui.txt", "data/oui.txt",
            "/usr/share/arp-scan/ieee-oui.txt", "/usr/share/ieee-data/oui.txt"});
}

static bool planFromName(const std::string& s, Plan& p) {
  struct M { const char* n; Plan p; } m[] = {{"quick", Plan::Quick}, {"full", Plan::Full}, {"link", Plan::Link}, {"dhcp", Plan::Dhcp}, {"ping", Plan::Ping},
                                              {"dns", Plan::Dns}, {"trace", Plan::Trace}, {"scan", Plan::Scan}, {"wifi", Plan::Wifi}, {"speed", Plan::Speed}};
  for (auto& x : m) if (s == x.n) { p = x.p; return true; }
  return false;
}

// Text-mode run for SSH sessions and scripts.
static int runCli(const std::string& planName_, const AppConfig& cfg, const std::string& dataDir, const OuiDb& oui, bool json) {
  Plan p;
  if (!planFromName(planName_, p)) { std::fprintf(stderr, "unknown test '%s' (quick full link dhcp ping dns trace scan wifi speed)\n", planName_.c_str()); return 2; }
  Runner r(oui);
  RunOptions o;
  o.iface = cfg.iface; o.wifiIface = cfg.wifiIface; o.allowWifi = cfg.allowWifi; o.lldpSeconds = cfg.lldpSeconds; o.speedDown = cfg.speedDown; o.speedUp = cfg.speedUp;
  o.speedInQuick = cfg.speedInQuick; o.pingTarget = pingTargetAddr(cfg.pingTarget); o.portScan = cfg.portScan; o.dataDir = dataDir;
  if (!rawSocketsAllowed() && !json) std::fprintf(stderr, "note: no raw-socket permission; ARP/DHCP/LLDP tests are limited (see README: setcap)\n");
  r.start(p, o);
  std::string last;
  while (!r.takeFinished()) {
    if (g_stop) r.cancel();
    RunSnapshot s = r.snapshot();
    if (!json && s.phase != last) { std::fprintf(stderr, "\r\033[K[%3.0f%%] %s", s.progress * 100, s.phase.c_str()); last = s.phase; }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  r.join();
  RunSnapshot s = r.snapshot();
  if (!json) std::fprintf(stderr, "\r\033[K");
  if (json) {
    std::string tmp = "/tmp/netpulse-cli.json";
    writeJsonReport(s.r, tmp);
    std::printf("%s", readFile(tmp, 8 << 20).c_str());
    return 0;
  }
  const Results& R = s.r;
  std::printf("NetPulse %s  %s  via %s %s\n", planName(p), R.startedAt.c_str(), R.iface.name.c_str(), R.iface.ipv4.c_str());
  std::printf("Health: %s (%d/100)\n\n", R.grade.c_str(), R.overall);
  for (auto& f : R.findings) {
    const char* tag = f.sev == Severity::Critical ? "\033[31mFAIL\033[0m" : f.sev == Severity::Warn ? "\033[33mWARN\033[0m" : f.sev == Severity::Good ? "\033[32m OK \033[0m" : "\033[36mINFO\033[0m";
    std::printf("[%s] %-10s %s\n", tag, categoryName(f.cat), plainText(f.title).c_str());
    if (!f.fix.empty()) std::printf("                  fix: %s\n", plainText(f.fix).c_str());
    if (!f.proDetail.empty()) std::printf("                  %s\n", plainText(f.proDetail).c_str());
  }
  if (!R.discovery.hosts.empty()) {
    std::printf("\nDevices (%zu):\n", R.discovery.hosts.size());
    for (auto& h : R.discovery.hosts)
      std::printf("  %-15s %-17s %-22.22s %-11s %s\n", h.ip.c_str(), h.mac.c_str(), h.vendor.c_str(), h.kind.c_str(), h.name.c_str());
  }
  if (!s.reportPath.empty()) std::printf("\nReport: %s\n", s.reportPath.c_str());
  return 0;
}

int main(int argc, char** argv) {
  std::string cli, ppm, configPath = homeDir() + "/.config/netpulse/netpulse.conf", dataDir = homeDir() + "/NetPulse";
  bool demo = false, noFb = false, json = false;
  int seconds = 0;
  for (int i = 1; i < argc; i++) {
    std::string a = argv[i];
    auto next = [&]() -> std::string { return i + 1 < argc ? argv[++i] : ""; };
    if (a == "--cli") cli = i + 1 < argc && argv[i + 1][0] != '-' ? next() : "quick";
    else if (a == "--json") json = true;
    else if (a == "--demo") demo = true;
    else if (a == "--no-fb") noFb = true;
    else if (a == "--ppm") ppm = next();
    else if (a == "--seconds") seconds = std::atoi(next().c_str());
    else if (a == "--config") configPath = next();
    else if (a == "--data") dataDir = next();
    else if (a == "--version") { std::printf("netpulse %s\n", kVersion); return 0; }
    else {
      std::fprintf(stderr, "usage: netpulse [--cli TEST [--json]] [--demo] [--config FILE] [--data DIR]\n"
                           "                [--no-fb --seconds N --ppm FILE] [--version]\n"
                           "  TEST: quick full link dhcp ping dns trace scan wifi speed\n");
      return 2;
    }
  }
  signal(SIGINT, onSignal);
  signal(SIGTERM, onSignal);
  signal(SIGPIPE, SIG_IGN);
  makeDirs(configPath.substr(0, configPath.rfind('/')));
  makeDirs(dataDir + "/reports");
  AppConfig cfg;
  loadConfig(configPath, cfg);
  OuiDb oui;
  loadOui(oui);
  if (!cli.empty()) return runCli(cli, cfg, dataDir, oui, json);

  Framebuffer fb;
  Keyboard kb;
  if (!noFb && !fb.open()) std::fprintf(stderr, "netpulse: display: %s\n", fb.error().c_str());
  if (!noFb && !kb.open()) std::fprintf(stderr, "netpulse: keyboard: %s\n", kb.error().c_str());
  Speaker spk(cfg.audioDevice);
  App app(cfg, dataDir, oui);
  if (demo) { cfg.acceptedNotice = true; app.loadResults(demoResults(true), Plan::Full); }
  Canvas canvas;
  uint32_t start = monoMs(), lastStatus = 0, lastFrame = 0;
  bool dirty = true;
  while (!g_stop && !app.quitRequested()) {
    uint32_t now = monoMs();
    for (auto& k : kb.poll()) { app.handleKey(k, now); dirty = true; }
    app.tick(now);
    if (now - lastStatus >= 1000 || lastStatus == 0) {
      lastStatus = now;
      Iface ifc;
      DeviceStatus st;
      if (pickInterface(ifc, cfg.iface, cfg.allowWifi)) {
        st.iface = ifc.name; st.ip = ifc.ipv4; st.wired = ifc.wired; st.carrier = ifc.wired && ifc.carrier;
        st.wifi = ifc.wireless && !ifc.ipv4.empty();
        if (st.carrier) { LinkInfo l; readLink(ifc.name, l); st.speedMbps = l.speedMbps; }
      }
      st.battery = batteryPercent();
      st.charging = charging();
      time_t t = time(nullptr); tm lt; localtime_r(&t, &lt);
      char b[8]; strftime(b, sizeof b, "%H:%M", &lt);
      st.clock = b;
      app.status = st;
      dirty = true;
    }
    for (auto e : app.takeEvents()) {
      switch (e) {
        case UiEvent::SaveConfig: saveConfig(configPath, cfg); break;
        case UiEvent::SoundStart: if (cfg.sound) spk.play(Tone::Start, cfg.volume); break;
        case UiEvent::SoundGood: if (cfg.sound) spk.play(Tone::Good, cfg.volume); break;
        case UiEvent::SoundIssues: if (cfg.sound) spk.play(Tone::Issues, cfg.volume); break;
        case UiEvent::SoundBad: if (cfg.sound) spk.play(Tone::Bad, cfg.volume); break;
        case UiEvent::SoundClick: if (cfg.sound) spk.play(Tone::Click, cfg.volume); break;
        default: break;
      }
    }
    spk.reap();
    uint32_t frameGap = app.animating() ? 33 : 125;
    if (dirty || now - lastFrame >= frameGap) {
      app.render(canvas, now);
      fb.present(canvas);
      lastFrame = now;
      dirty = false;
    }
    if (seconds > 0 && now - start > static_cast<uint32_t>(seconds) * 1000) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(app.animating() ? 10 : 30));
  }
  if (!ppm.empty()) { app.render(canvas, monoMs()); canvas.savePpm(ppm); }
  saveConfig(configPath, cfg);
  // Hand the screen and keyboard back now. Background tests (a Wi-Fi rescan, a speed test, a port scan)
  // stop at their next check; if any takes longer than 1.5 s, leave anyway rather than look frozen.
  canvas.clear(rgb(0, 0, 0));
  fb.present(canvas);
  kb.close();
  fb.close();
  std::thread([]() { std::this_thread::sleep_for(std::chrono::milliseconds(1500)); std::_Exit(0); }).detach();
  return 0;
}
