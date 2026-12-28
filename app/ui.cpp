#include "ui.h"
#include <algorithm>
#include <cmath>
#include <ctime>
#include "../net/sys.h"
#include "../third_party/qrcodegen.hpp"
#include "widgets.h"

namespace np {

constexpr int kTop = 18, kBottom = 155;   // content area between status bar and footer

struct HomeTile { const char* label; const char* sub; Icon icon; };
static const HomeTile kHomeTiles[] = {
    {"Quick Check", "30-second health check", Icon::Play}, {"Full Audit", "Every test, ~3 minutes", Icon::Search},
    {"Devices", "Who is on my network", Icon::Devices}, {"Wi-Fi", "Best channels, all bands", Icon::Wifi},
    {"Monitor", "Live drop-out watch", Icon::Pulse}, {"Share", "Open report on phone", Icon::Report}};
struct ProItem { const char* label; Icon icon; int plan; };   // plan -1 monitor, -2 share, -3 settings
static const ProItem kProItems[] = {
    {"Quick Check", Icon::Play, static_cast<int>(Plan::Quick)}, {"Full Audit", Icon::Search, static_cast<int>(Plan::Full)},
    {"Link & Switch Port", Icon::Switch, static_cast<int>(Plan::Link)}, {"DHCP Test", Icon::Chip, static_cast<int>(Plan::Dhcp)},
    {"Ping & Latency", Icon::Pulse, static_cast<int>(Plan::Ping)}, {"DNS Benchmark", Icon::Server, static_cast<int>(Plan::Dns)},
    {"Traceroute & MTU", Icon::Route, static_cast<int>(Plan::Trace)}, {"Device Scan", Icon::Devices, static_cast<int>(Plan::Scan)},
    {"Wi-Fi Survey", Icon::Wifi, static_cast<int>(Plan::Wifi)}, {"Speed & Bufferbloat", Icon::Gauge, static_cast<int>(Plan::Speed)},
    {"Live Monitor", Icon::Clock, -1}, {"Share Reports", Icon::Report, -2}, {"Settings", Icon::Gear, -3}};
constexpr int kProCount = sizeof(kProItems) / sizeof(kProItems[0]);

App::App(AppConfig& cfg, const std::string& dataDir, const OuiDb& oui) : cfg_(cfg), dataDir_(dataDir), oui_(oui), runner_(oui) {
  if (cfg_.webServer) server_.start(dataDir_ + "/reports", cfg_.webPort);
}
App::~App() { runner_.cancel(); monitor_.stop(); server_.stop(); }

bool App::animating() const {
  return escDownAt_ != 0 || screen_ == Screen::Splash || screen_ == Screen::Running || screen_ == Screen::Monitor || now_ < toastUntil_ + 300 ||
         (screen_ == Screen::Home && !status.carrier && !status.wifi);
}

// ================================================================ navigation
void App::startPlan(Plan p) {
  if (runner_.running()) return;
  RunOptions o;
  o.iface = cfg_.iface;
  o.wifiIface = cfg_.wifiIface;
  o.allowWifi = cfg_.allowWifi;
  o.lldpSeconds = cfg_.lldpSeconds;
  o.speedDown = cfg_.speedDown;
  o.speedUp = cfg_.speedUp;
  o.speedInQuick = cfg_.speedInQuick;
  o.pingTarget = pingTargetAddr(cfg_.pingTarget);
  o.portScan = cfg_.portScan;
  o.dataDir = dataDir_;
  fakeRun_.reset();
  if (runner_.start(p, o)) {
    lastPlan_ = p;
    screen_ = Screen::Running;
    confirm_ = 0;
    emit(UiEvent::SoundStart);
  }
}

void App::loadResults(const Results& r, Plan p) {
  res_ = r;
  haveResults_ = true;
  lastPlan_ = p;
  openResults();
}

std::vector<std::string> App::tabNames() const {
  if (cfg_.proMode) return {"Summary", "Findings", "Link", "DHCP", "DNS", "Path", "Hosts", "Wi-Fi", "Perf"};
  std::vector<std::string> t = {"Overview", "Fixes", "Devices", "Details"};
  if (res_.wifi.status == Status::Pass) t.push_back("Wi-Fi");
  return t;
}
std::string App::tabId() const {
  auto t = tabNames();
  return tab_ >= 0 && tab_ < static_cast<int>(t.size()) ? t[static_cast<size_t>(tab_)] : "";
}

void App::openResults() {
  screen_ = Screen::Results;
  sel_ = scroll_ = 0;
  tab_ = 0;
  std::string want;
  if (cfg_.proMode) {
    switch (lastPlan_) {
      case Plan::Link: want = "Link"; break;
      case Plan::Dhcp: want = "DHCP"; break;
      case Plan::Ping: case Plan::Speed: want = "Perf"; break;
      case Plan::Dns: want = "DNS"; break;
      case Plan::Trace: want = "Path"; break;
      case Plan::Scan: want = "Hosts"; break;
      case Plan::Wifi: want = "Wi-Fi"; break;
      default: break;
    }
  } else {
    if (lastPlan_ == Plan::Scan) want = "Devices";
    if (lastPlan_ == Plan::Wifi) want = "Wi-Fi";
  }
  auto t = tabNames();
  for (size_t i = 0; i < t.size(); i++) if (t[i] == want) tab_ = static_cast<int>(i);
}

void App::back() {
  switch (screen_) {
    case Screen::Results: screen_ = Screen::Home; break;
    case Screen::FindingDetail: case Screen::DeviceDetail: screen_ = Screen::Results; break;
    case Screen::Monitor: monitor_.stop(); fakeMon_.clear(); screen_ = Screen::Home; break;
    case Screen::Settings: emit(UiEvent::SaveConfig); screen_ = Screen::Home; break;
    case Screen::Help: screen_ = beforeHelp_; break;
    case Screen::About: screen_ = Screen::Settings; break;
    case Screen::Share: screen_ = Screen::Home; break;
    case Screen::Home: confirm_ = 1; break;
    case Screen::Running: confirm_ = 2; break;
    default: screen_ = Screen::Home;
  }
}

std::vector<Finding> App::visibleFindings() const { return res_.findings; }
std::vector<const Host*> App::visibleHosts() const {
  std::vector<const Host*> v;
  for (auto& h : res_.discovery.hosts) v.push_back(&h);
  return v;
}

int App::listLen() const {
  std::string t = tabId();
  if (t == "Fixes" || t == "Findings") return static_cast<int>(res_.findings.size());
  if (t == "Devices" || t == "Hosts") return static_cast<int>(res_.discovery.hosts.size());
  return 0;
}

static void openMonitorTargets(Monitor& m, const AppConfig& cfg, const std::string& dataDir) {
  Iface ifc;
  std::string gw;
  if (pickInterface(ifc, cfg.iface, cfg.allowWifi)) gw = defaultGateway(ifc.name);
  std::string dir = dataDir + "/monitor";
  makeDirs(dir);
  m.start(gw, pingTargetAddr(cfg.pingTarget), dir + "/monitor-" + nowStamp() + ".csv");
}

void App::handleKey(const KeyEvent& k, uint32_t nowMs) {
  now_ = nowMs;
  Key key = k.key;
  char ch = k.ch;
  // Hold Esc = exit (the CardputerZero convention). Track press/release; never act on key repeats except
  // for moving around lists, or a held Esc would flip dialogs open and shut many times a second.
  if (key == Key::Back) {
    if (k.release) { escDownAt_ = 0; return; }
    if (k.repeat) { if (!escDownAt_) escDownAt_ = nowMs; return; }
    escDownAt_ = nowMs ? nowMs : 1;
  } else if (k.release) return;
  else escDownAt_ = 0;   // any other key means Esc is no longer being held
  if (k.repeat && key != Key::Up && key != Key::Down && key != Key::Left && key != Key::Right) return;
  // modal confirm
  if (confirm_) {
    if (key == Key::Enter || ch == 'y') {
      if (confirm_ == 1) { quit_ = true; emit(UiEvent::Quit); }
      else if (confirm_ == 2) { runner_.cancel(); fakeRun_.reset(); }
      else if (confirm_ == 3) {
        std::string o;
        runCmd({"rm", "-rf", dataDir_ + "/baselines"}, o, 3000);
        toast_ = "Device history cleared";
        toastUntil_ = nowMs + 2200;
      }
      confirm_ = 0;
    } else if (key == Key::Back || ch == 'n') confirm_ = 0;
    return;
  }
  if (screen_ == Screen::Splash) { screen_ = cfg_.acceptedNotice ? Screen::Home : Screen::Welcome; return; }
  if (ch == 'h' && screen_ != Screen::Welcome && screen_ != Screen::Help) { beforeHelp_ = screen_; screen_ = Screen::Help; return; }
  if (key == Key::Back && screen_ != Screen::Welcome) { back(); return; }

  switch (screen_) {
    case Screen::Welcome:
      if (key == Key::Left || key == Key::Up) welcomeSel_ = 0;
      else if (key == Key::Right || key == Key::Down) welcomeSel_ = 1;
      else if (key == Key::Enter) {
        cfg_.proMode = welcomeSel_ == 1;
        cfg_.acceptedNotice = true;
        emit(UiEvent::SaveConfig);
        screen_ = Screen::Home;
      } else if (key == Key::Back) { quit_ = true; emit(UiEvent::Quit); }
      break;

    case Screen::Home: {
      if (ch == 'p') { cfg_.proMode = !cfg_.proMode; emit(UiEvent::SaveConfig); toast_ = cfg_.proMode ? "Pro mode" : "Home mode"; toastUntil_ = nowMs + 1500; break; }
      if (ch == 'q') { startPlan(Plan::Quick); break; }
      if (ch == 'a') { startPlan(Plan::Full); break; }
      if (ch == 's') { screen_ = Screen::Settings; break; }
      if (ch == 'm') { openMonitorTargets(monitor_, cfg_, dataDir_); screen_ = Screen::Monitor; break; }
      if (ch == 'r' && haveResults_) { openResults(); break; }
      if (ch == 'w') { startPlan(Plan::Wifi); break; }
      if (ch == 'd') { if (haveResults_ && res_.discovery.status == Status::Pass) { openResults(); for (int i = 0; i < tabCount(); i++) if (tabNames()[static_cast<size_t>(i)] == (cfg_.proMode ? "Hosts" : "Devices")) tab_ = i; } else startPlan(Plan::Scan); break; }
      if (cfg_.proMode) {
        if (key == Key::Up) proSel_ = (proSel_ + kProCount - 1) % kProCount;
        else if (key == Key::Down) proSel_ = (proSel_ + 1) % kProCount;
        else if (key == Key::Enter) {
          int p = kProItems[proSel_].plan;
          if (p >= 0) startPlan(static_cast<Plan>(p));
          else if (p == -1) { openMonitorTargets(monitor_, cfg_, dataDir_); screen_ = Screen::Monitor; }
          else if (p == -2) screen_ = Screen::Share;
          else screen_ = Screen::Settings;
        }
      } else {
        int col = homeSel_ % 2, row = homeSel_ / 2;
        if (key == Key::Left) col = 0;
        else if (key == Key::Right) col = 1;
        else if (key == Key::Up) row = (row + 2) % 3;
        else if (key == Key::Down) row = (row + 1) % 3;
        homeSel_ = row * 2 + col;
        if (key == Key::Enter) {
          switch (homeSel_) {
            case 0: startPlan(Plan::Quick); break;
            case 1: startPlan(Plan::Full); break;
            case 2: handleKey(KeyEvent{Key::Char, 'd'}, nowMs); break;
            case 3: startPlan(Plan::Wifi); break;
            case 4: openMonitorTargets(monitor_, cfg_, dataDir_); screen_ = Screen::Monitor; break;
            case 5: screen_ = Screen::Share; break;
          }
        }
      }
      break;
    }

    case Screen::Running:
      if (key == Key::Enter && fakeRun_) { fakeRun_.reset(); screen_ = Screen::Home; }
      break;

    case Screen::Results: {
      int n = tabCount();
      if (key == Key::Left) { tab_ = (tab_ + n - 1) % n; sel_ = scroll_ = 0; }
      else if (key == Key::Right || key == Key::Tab) { tab_ = (tab_ + 1) % n; sel_ = scroll_ = 0; }
      else if (key == Key::Up) { if (listLen()) sel_ = std::max(0, sel_ - 1); else scroll_ = std::max(0, scroll_ - 1); }
      else if (key == Key::Down) { if (listLen()) sel_ = std::min(listLen() - 1, sel_ + 1); else scroll_++; }
      else if (key == Key::Enter) {
        std::string t = tabId();
        if ((t == "Fixes" || t == "Findings") && !res_.findings.empty()) { detailIdx_ = sel_; scroll_ = 0; screen_ = Screen::FindingDetail; }
        else if ((t == "Devices" || t == "Hosts") && !res_.discovery.hosts.empty()) { detailIdx_ = sel_; screen_ = Screen::DeviceDetail; }
        else if (t == "Wi-Fi") {
          const auto& sb = res_.wifi.scannedBands;
          int order[] = {2, 5, 6};
          for (int k = 1; k <= 3; k++) {
            int b = order[(std::find(order, order + 3, wifiBand_) - order + k) % 3];
            if (std::find(sb.begin(), sb.end(), b) != sb.end()) { wifiBand_ = b; scroll_ = 0; break; }
          }
        }
        else if (t == "Overview" || t == "Summary") { for (int i = 0; i < n; i++) if (tabNames()[static_cast<size_t>(i)] == (cfg_.proMode ? "Findings" : "Fixes")) tab_ = i; sel_ = scroll_ = 0; }
      } else if (ch == 'r') startPlan(lastPlan_);
      else if (ch == 's') screen_ = Screen::Share;
      break;
    }

    case Screen::FindingDetail: {
      int n = static_cast<int>(res_.findings.size());
      if (key == Key::Up) scroll_ = std::max(0, scroll_ - 1);
      else if (key == Key::Down) scroll_++;
      else if (key == Key::Left && n) { detailIdx_ = (detailIdx_ + n - 1) % n; scroll_ = 0; sel_ = detailIdx_; }
      else if (key == Key::Right && n) { detailIdx_ = (detailIdx_ + 1) % n; scroll_ = 0; sel_ = detailIdx_; }
      break;
    }
    case Screen::DeviceDetail: {
      int n = static_cast<int>(res_.discovery.hosts.size());
      if (key == Key::Left && n) { detailIdx_ = (detailIdx_ + n - 1) % n; sel_ = detailIdx_; }
      else if (key == Key::Right && n) { detailIdx_ = (detailIdx_ + 1) % n; sel_ = detailIdx_; }
      break;
    }

    case Screen::Share:
      if (key == Key::Enter) {
        if (server_.running()) { server_.stop(); cfg_.webServer = false; }
        else { cfg_.webServer = server_.start(dataDir_ + "/reports", cfg_.webPort); if (!cfg_.webServer) { toast_ = server_.error(); toastUntil_ = nowMs + 2500; } }
        emit(UiEvent::SaveConfig);
      }
      break;

    case Screen::Settings: {
      auto rows = settingRows();
      int n = static_cast<int>(rows.size());
      if (key == Key::Up) settingsSel_ = (settingsSel_ + n - 1) % n;
      else if (key == Key::Down) settingsSel_ = (settingsSel_ + 1) % n;
      else if (key == Key::Left || key == Key::Right || key == Key::Enter) {
        auto& r = rows[static_cast<size_t>(settingsSel_)];
        if (r.change && (!r.action || key == Key::Enter)) { r.change(key == Key::Left ? -1 : 1); emit(UiEvent::SaveConfig); if (!r.action) emit(UiEvent::SoundClick); }
      }
      break;
    }
    default: break;
  }
}

void App::tick(uint32_t nowMs) {
  now_ = nowMs;
  if (escDownAt_ && nowMs - escDownAt_ >= kEscHoldMs && !quit_) {
    escDownAt_ = 0;
    confirm_ = 0;
    runner_.cancel();
    quit_ = true;
    emit(UiEvent::Quit);
    return;
  }
  if (screen_ == Screen::Splash && splashUntil_ == 0) splashUntil_ = nowMs + 1500;
  if (screen_ == Screen::Splash && nowMs >= splashUntil_) screen_ = cfg_.acceptedNotice ? Screen::Home : Screen::Welcome;
  if (runner_.takeFinished()) {
    runner_.join();
    RunSnapshot s = runner_.snapshot();
    if (s.cancelled) {
      if (confirm_ == 2) confirm_ = 0;
      if (screen_ == Screen::Running) screen_ = Screen::Home;
      toast_ = "Test stopped";
      toastUntil_ = nowMs + 2000;
      return;
    }
    if (confirm_ == 2) confirm_ = 0;   // "Stop the test?" is moot once the test has finished
    res_ = s.r;
    haveResults_ = true;
    lastReport_ = s.reportPath;
    bool crit = false, warn = false;
    for (auto& f : res_.findings) { crit |= f.sev == Severity::Critical; warn |= f.sev == Severity::Warn; }
    emit(crit ? UiEvent::SoundBad : warn ? UiEvent::SoundIssues : UiEvent::SoundGood);
    if (screen_ == Screen::Running) openResults();
  }
}

std::vector<App::SettingRow> App::settingRows() {
  std::vector<SettingRow> r;
  auto onoff = [](bool b) { return std::string(b ? "On" : "Off"); };
  r.push_back({"Mode", cfg_.proMode ? "Pro" : "Home", [this](int) { cfg_.proMode = !cfg_.proMode; }});
  r.push_back({"Sounds", onoff(cfg_.sound), [this](int) { cfg_.sound = !cfg_.sound; }});
  r.push_back({"Volume", std::to_string(cfg_.volume), [this](int d) { cfg_.volume = std::max(1, std::min(3, cfg_.volume + d)); }});
  r.push_back({"Speed test in Quick Check", onoff(cfg_.speedInQuick), [this](int) { cfg_.speedInQuick = !cfg_.speedInQuick; }});
  r.push_back({"Service scan in Full Audit", onoff(cfg_.portScan), [this](int) { cfg_.portScan = !cfg_.portScan; }});
  r.push_back({"Use Wi-Fi if no cable", onoff(cfg_.allowWifi), [this](int) { cfg_.allowWifi = !cfg_.allowWifi; }});
  r.push_back({"Ping target", std::string(pingTargetName(cfg_.pingTarget)), [this](int d) { cfg_.pingTarget = (cfg_.pingTarget + d + pingTargetCount()) % pingTargetCount(); }});
  r.push_back({"Speed test length", fmt("%d s", cfg_.speedDown + cfg_.speedUp), [this](int d) {
                 static const int opts[][2] = {{6, 4}, {10, 8}, {15, 12}};
                 int cur = cfg_.speedDown <= 6 ? 0 : cfg_.speedDown <= 10 ? 1 : 2;
                 cur = std::max(0, std::min(2, cur + d));
                 cfg_.speedDown = opts[cur][0]; cfg_.speedUp = opts[cur][1]; }});
  r.push_back({"Share reports on network", onoff(server_.running()), [this](int) {
                 if (server_.running()) { server_.stop(); cfg_.webServer = false; }
                 else cfg_.webServer = server_.start(dataDir_ + "/reports", cfg_.webPort); }});
  SettingRow reset{"Clear device history", "", [this](int) { confirm_ = 3; }, true};
  r.push_back(reset);
  SettingRow about{"About NetPulse", "", [this](int) { screen_ = Screen::About; }, true};
  r.push_back(about);
  return r;
}

// ================================================================ shared drawing
void App::drawStatusBar(Canvas& c, const std::string& title, uint32_t nowMs) {
  c.fillRect(0, 0, kW, kTop, th::bg2);
  c.hline(0, kTop - 1, kW, th::border, 0.6f);
  drawLogo(c, 5, 3, 12, 1);
  c.text(22, 1, Canvas::fit(title, 150, fBody()), fBody(), th::text);
  int x = kW - 5;
  // battery
  if (status.battery >= 0) {
    int bw = 18;
    x -= bw;
    c.strokeRound(x, 5, bw - 2, 9, 2, 1, th::text2);
    c.fillRect(x + bw - 2, 8, 2, 3, th::text2);
    float frac = status.battery / 100.f;
    Color bc = status.battery <= 15 ? th::bad : status.battery <= 30 ? th::warn : th::good;
    c.fillRound(x + 2, 7, std::max(1.f, (bw - 6) * frac), 5, 1, status.charging ? th::accent : bc);
    x -= 3;
    std::string p = fmt("%d%%", status.battery);
    x -= Canvas::textW(p, fTiny());
    c.text(x, 2, p, fTiny(), th::text2);
    x -= 8;
  }
  if (!status.clock.empty()) { x -= Canvas::textW(status.clock, fSmall()); c.text(x, 1, status.clock, fSmall(), th::text); x -= 8; }
  // link pill
  std::string lt = status.carrier ? (status.speedMbps > 0 ? fmt("%dM", status.speedMbps) : "LINK") : status.wifi ? "Wi-Fi" : "NO LINK";
  Color lc = status.carrier ? th::good : status.wifi ? th::info : th::bad;
  int lw = Canvas::textW(lt, fTiny()) + 22;
  x -= lw;
  c.fillRound(x, 3, lw, 12, 6, lc, 0.16f);
  drawIcon(c, status.wifi && !status.carrier ? Icon::Wifi : Icon::Ethernet, x + 4, 4, 10, lc);
  c.text(x + 17, 2, lt, fTiny(), lc);
  x -= 5;
  // mode badge
  std::string m = cfg_.proMode ? "PRO" : "HOME";
  Color mc = cfg_.proMode ? th::pro : th::accent2;
  int mw = Canvas::textW(m, fTiny()) + 10;
  x -= mw;
  if (x > 22 + Canvas::textW(Canvas::fit(title, 150, fBody()), fBody()) + 4) {
    c.fillRound(x, 3, mw, 12, 6, mc, 0.18f);
    c.textC(x + mw / 2, 2, m, fTiny(), mc);
  }
  (void)nowMs;
}

void App::drawFooter(Canvas& c, const std::vector<std::pair<std::string, std::string>>& hints) {
  c.fillRect(0, kBottom, kW, kH - kBottom, th::bg2);
  c.hline(0, kBottom, kW, th::border, 0.6f);
  int x = 5;
  for (auto& h : hints) {
    int need = Canvas::textW(h.second, fTiny()) + std::max(13, Canvas::textW(h.first, fTiny()) + 8) + 12;
    if (x + need > kW - 2) break;
    x += keycap(c, x, kBottom + 2, h.first) + 3;
    x = c.text(x, kBottom + 1, h.second, fTiny(), th::text2) + 9;
  }
}

void App::drawTabs(Canvas& c, int y) {
  auto t = tabNames();
  c.fillRect(0, y, kW, 15, th::bg);
  std::vector<int> xs, ws;
  int x = 6;
  for (auto& s : t) { int w = Canvas::textW(s, fSmall()); xs.push_back(x); ws.push_back(w); x += w + 14; }
  int shift = 0;
  if (tab_ < static_cast<int>(t.size())) {
    int right = xs[static_cast<size_t>(tab_)] + ws[static_cast<size_t>(tab_)] + 20;
    if (right > kW) shift = right - kW;
  }
  for (size_t i = 0; i < t.size(); i++) {
    bool on = static_cast<int>(i) == tab_;
    int tx = xs[i] - shift;
    if (tx + ws[i] < 0 || tx > kW) continue;
    c.text(tx, y, t[i], fSmall(), on ? th::text : th::text3);
    if (on) c.fillRound(tx, y + 13, ws[i], 2, 1, cfg_.proMode ? th::pro : th::accent);
  }
  c.hline(0, y + 15, kW, th::border, 0.5f);
  if (shift > 0) c.hgrad(0, y, 14, 14, th::bg, th::bg, 0.9f);
}

void App::drawConfirm(Canvas& c) {
  c.fillRect(0, 0, kW, kH, rgb(0, 0, 0), 0.62f);
  const char* title = confirm_ == 1 ? "Exit NetPulse?" : confirm_ == 2 ? "Stop the test?" : "Clear device history?";
  const char* msg = confirm_ == 1 ? "Any running test will stop." : confirm_ == 2 ? "Results so far will be discarded." : "\"New device\" alerts start fresh.";
  int w = 216, h = 78, x = (kW - w) / 2, y = (kH - h) / 2;
  c.fillRound(x, y, w, h, 10, th::surface);
  c.strokeRound(x, y, w, h, 10, 1, th::border);
  drawIcon(c, confirm_ == 3 ? Icon::Warn : Icon::Question, x + 14, y + 14, 18, confirm_ == 1 ? th::accent : th::warn);
  c.text(x + 42, y + 10, title, fBody(), th::text);
  c.text(x + 42, y + 28, msg, fTiny(), th::text2);
  auto button = [&](int right, const std::string& cap, const std::string& label, Color bg, Color fg) {
    int kw = std::max(13, Canvas::textW(cap, fTiny()) + 8);
    int bw = 6 + kw + 5 + Canvas::textW(label, fSmall()) + 9;
    int bx = right - bw;
    c.fillRound(bx, y + h - 26, bw, 18, 6, bg);
    keycap(c, bx + 6, y + h - 22, cap);
    c.text(bx + 6 + kw + 5, y + h - 26, label, fSmall(), fg);
    return bx;
  };
  std::string yes = confirm_ == 1 ? "Exit" : confirm_ == 2 ? "Stop" : "Clear";
  int bx = button(x + w - 12, "OK", yes, confirm_ == 1 ? th::accent : th::bad, th::bg);
  button(bx - 6, "Esc", "Cancel", th::surface2, th::text);
}

// ================================================================ render dispatch
void App::render(Canvas& c, uint32_t nowMs) {
  now_ = nowMs;
  c.resetClip();
  c.clear(th::bg);
  switch (screen_) {
    case Screen::Splash: drawSplash(c, nowMs); break;
    case Screen::Welcome: drawWelcome(c); break;
    case Screen::Home: drawHome(c, nowMs); break;
    case Screen::Running: drawRunning(c, nowMs); break;
    case Screen::Results: drawResults(c, nowMs); break;
    case Screen::FindingDetail: drawFindingDetail(c); break;
    case Screen::DeviceDetail: drawDeviceDetail(c); break;
    case Screen::Monitor: drawMonitor(c, nowMs); break;
    case Screen::Share: drawShare(c); break;
    case Screen::Settings: drawSettings(c); break;
    case Screen::Help: drawHelp(c); break;
    case Screen::About: drawAbout(c); break;
  }
  if (nowMs < toastUntil_ && !toast_.empty()) {
    int w = Canvas::textW(toast_, fSmall()) + 24;
    int x = (kW - w) / 2, y = kBottom - 24;
    c.fillRound(x, y, w, 19, 9.5f, th::raised);
    c.strokeRound(x, y, w, 19, 9.5f, 1, th::border);
    c.textC(kW / 2, y + 2, toast_, fSmall(), th::text);
  }
  if (confirm_) drawConfirm(c);
  if (escDownAt_ && nowMs - escDownAt_ > 250) {
    float f = std::min(1.f, static_cast<float>(nowMs - escDownAt_) / kEscHoldMs);
    int w = 150, h = 24, x = (kW - w) / 2, y = 8;
    c.fillRound(x, y, w, h, 12, th::raised);
    c.strokeRound(x, y, w, h, 12, 1, th::border);
    c.arc(x + 14, y + 12, 6, 2.2f, 0, 360, th::surface2);
    c.arc(x + 14, y + 12, 6, 2.2f, 0, 360 * f, th::bad);
    c.text(x + 27, y + 4, "Keep holding to exit", fSmall(), th::text);
  }
}

void App::drawSplash(Canvas& c, uint32_t nowMs) {
  c.vgrad(0, 0, kW, kH, th::bg2, th::bg);
  float t = splashUntil_ ? 1.f - (static_cast<float>(splashUntil_ > nowMs ? splashUntil_ - nowMs : 0) / 1500.f) : 0;
  float draw = std::min(1.f, t * 1.6f);
  drawLogo(c, kW / 2 - 24, 34, 48, draw);
  float a = std::min(1.f, std::max(0.f, (t - 0.25f) * 2.5f));
  c.textC(kW / 2, 92, "NetPulse", fLarge(), th::text, a);
  c.textC(kW / 2, 120, "Network diagnostics for CardputerZero", fSmall(), th::text2, a);
}

void App::drawWelcome(Canvas& c) {
  c.vgrad(0, 0, kW, kH, th::bg2, th::bg);
  drawLogo(c, 10, 9, 22);
  c.text(40, 8, "Welcome to NetPulse", fTitle(), th::text);
  c.fillRound(10, 38, kW - 20, 26, 7, th::warn, 0.10f);
  drawIcon(c, Icon::Shield, 18, 43, 15, th::warn);
  c.text(40, 37, "Only test networks you own or are", fTiny(), th::text);
  c.text(40, 49, "allowed to test. Scans can trip alarms at work.", fTiny(), th::text2);
  c.text(10, 70, "Choose how results are shown (change anytime with P):", fTiny(), th::text2);
  struct Opt { const char* t; const char* d1; const char* d2; Icon i; Color col; } opts[] = {
      {"Home", "Plain-English results", "and simple fixes", Icon::Home, th::accent2},
      {"Pro", "Switch port, VLAN, DHCP,", "routes, ports, raw data", Icon::Wrench, th::pro}};
  for (int i = 0; i < 2; i++) {
    int x = 10 + i * 152, y = 84, w = 146, h = 58;
    bool on = welcomeSel_ == i;
    c.fillRound(x, y, w, h, 8, on ? th::raised : th::surface);
    if (on) c.strokeRound(x, y, w, h, 8, 1.5f, opts[i].col);
    c.fillRound(x + 8, y + 7, 22, 22, 6, opts[i].col, on ? 0.22f : 0.12f);
    drawIcon(c, opts[i].i, x + 12, y + 11, 14, opts[i].col);
    c.text(x + 38, y + 8, opts[i].t, fBody(), th::text);
    if (on) c.fillCircle(x + w - 14, y + 18, 4, opts[i].col);
    c.text(x + 9, y + 32, opts[i].d1, fTiny(), th::text2);
    c.text(x + 9, y + 44, opts[i].d2, fTiny(), th::text2);
  }
  drawFooter(c, {{"<>", "Choose"}, {"OK", "Agree & start"}, {"Esc", "Exit"}});
}

// ---------------------------------------------------------------- home
void App::drawHome(Canvas& c, uint32_t nowMs) {
  drawStatusBar(c, "NetPulse", nowMs);
  if (cfg_.proMode) drawHomePro(c, nowMs); else drawHomeHome(c, nowMs);
}

void App::drawHomeHome(Canvas& c, uint32_t nowMs) {
  // hero card
  int hx = 6, hy = 22, hw = 116, hh = 130;
  c.fillRound(hx, hy, hw, hh, 10, th::surface);
  if (haveResults_ && res_.overall >= 0) {
    scoreRing(c, hx + hw / 2, hy + 46, 30, 7, res_.overall, res_.grade);
    c.textC(hx + hw / 2, hy + 82, "Network health", fTiny(), th::text2);
    int issues = 0;
    for (auto& f : res_.findings) if (f.sev >= Severity::Warn) issues++;
    std::string s = issues ? fmt("%d to fix", issues) : "All good";
    c.textC(hx + hw / 2, hy + 96, s, fSmall(), issues ? th::warn : th::good);
    std::string when = res_.startedAt.size() >= 16 ? "Checked " + res_.startedAt.substr(11, 5) : "";
    c.textC(hx + hw / 2, hy + 112, when, fTiny(), th::text3);
  } else {
    bool ok = status.carrier || status.wifi;
    float pulse = ok ? 1.f : 0.55f + 0.45f * std::sin(nowMs / 260.0f);
    Color col = status.carrier ? th::good : status.wifi ? th::info : th::warn;
    c.fillCircle(hx + hw / 2, hy + 40, 24, col, 0.12f * pulse);
    drawIcon(c, status.carrier || !status.wifi ? Icon::Ethernet : Icon::Wifi, hx + hw / 2 - 13, hy + 27, 26, col, pulse);
    std::string l1 = status.carrier ? "Cable connected" : status.wifi ? "Using Wi-Fi" : "Plug in Ethernet";
    c.textC(hx + hw / 2, hy + 72, l1, fSmall(), th::text);
    std::string l2 = status.carrier ? (status.speedMbps > 0 ? fmt("%d Mbps link", status.speedMbps) : "Link up") : status.wifi ? "No cable detected" : "Waiting for link" NP_ELLIPSIS;
    c.textC(hx + hw / 2, hy + 88, l2, fTiny(), th::text2);
    if (!status.ip.empty()) c.textC(hx + hw / 2, hy + 104, status.ip, fMono(), th::text3);
  }
  // tiles
  for (int i = 0; i < 6; i++) {
    int col = i % 2, row = i / 2;
    int x = 128 + col * 95, y = 22 + row * 45, w = 89, h = 40;
    bool on = homeSel_ == i;
    c.fillRound(x, y, w, h, 8, on ? th::raised : th::surface);
    if (on) c.strokeRound(x, y, w, h, 8, 1.5f, th::accent);
    Color ic = on ? th::accent : th::text2;
    drawIcon(c, kHomeTiles[i].icon, x + 8, y + 7, 13, ic);
    c.text(x + 8, y + 22, kHomeTiles[i].label, fSmall(), th::text);
    if (i == 2 && haveResults_ && res_.discovery.status == Status::Pass) {
      std::string n = std::to_string(res_.discovery.hosts.size());
      chip(c, x + w - Canvas::textW(n, fTiny()) - 16, y + 6, n, th::accent, th::accent2 == 0 ? th::bg : rgb(18, 52, 72));
    }
    if (i == 5 && server_.running()) c.fillCircle(x + w - 10, y + 11, 3, th::good);
  }
  drawFooter(c, {{"OK", kHomeTiles[homeSel_].sub}, {"P", "Pro"}, {"S", "Settings"}});
}

void App::drawHomePro(Canvas& c, uint32_t nowMs) {
  (void)nowMs;
  const int rowH = 16, y0 = 21, visible = 8;
  if (proSel_ < proScroll_) proScroll_ = proSel_;
  if (proSel_ >= proScroll_ + visible) proScroll_ = proSel_ - visible + 1;
  for (int i = 0; i < visible && proScroll_ + i < kProCount; i++) {
    int idx = proScroll_ + i, y = y0 + i * rowH;
    bool on = idx == proSel_;
    if (on) { c.fillRound(3, y, 160, rowH - 1, 4, th::raised); c.fillRound(3, y + 3, 2.5f, rowH - 7, 1.2f, th::pro); }
    drawIcon(c, kProItems[idx].icon, 10, y + 2, 11, on ? th::pro : th::text3);
    c.text(26, y + 1, kProItems[idx].label, fSmall(), on ? th::text : th::text2);
  }
  scrollbar(c, 165, y0, visible * rowH - 2, proScroll_, visible, kProCount);
  // interface panel
  int px = 172, pw = kW - px - 5;
  c.fillRound(px, 21, pw, 131, 8, th::surface);
  int y = 25;
  auto kv = [&](const char* k, const std::string& v, Color vc = th::text) {
    c.text(px + 7, y, k, fTiny(), th::text3);
    c.textR(px + pw - 6, y - 1, Canvas::fit(v, pw - 50, fMono()), fMono(), vc);
    y += 14;
  };
  Iface ifc;
  bool have = pickInterface(ifc, cfg_.iface, cfg_.allowWifi);
  c.text(px + 7, y - 1, "INTERFACE", fTiny(), th::pro);
  y += 14;
  kv("Port", have ? ifc.name : "none", have ? th::text : th::bad);
  kv("Link", status.carrier ? (status.speedMbps > 0 ? fmt("%dM up", status.speedMbps) : "up") : status.wifi ? "wifi" : "down", status.carrier ? th::good : status.wifi ? th::info : th::bad);
  kv("IPv4", have && !ifc.ipv4.empty() ? ifc.ipv4 : "-");
  kv("Mask", have && ifc.prefix ? fmt("/%d", ifc.prefix) : "-");
  std::string gw = have ? defaultGateway(ifc.name) : "";
  kv("GW", gw.empty() ? "-" : gw);
  c.text(px + 7, y, "MAC", fTiny(), th::text3);
  c.textR(px + pw - 6, y, have ? ifc.mac : "-", fTiny(), th::text2);
  y += 14;
  if (haveResults_ && res_.overall >= 0) {
    c.hline(px + 7, y + 1, pw - 14, th::border, 0.6f);
    y += 5;
    c.text(px + 7, y, "LAST RUN", fTiny(), th::text3);
    c.textR(px + pw - 6, y - 1, res_.grade + fmt("  %d", res_.overall), fSmall(), scoreColor(res_.overall));
  }
  drawFooter(c, {{"OK", "Run"}, {"P", "Home"}, {"R", "Results"}, {"H", "Help"}});
}

// ---------------------------------------------------------------- running
void App::drawRunning(Canvas& c, uint32_t nowMs) {
  RunSnapshot s = fakeRun_ ? *fakeRun_ : runner_.snapshot();
  drawStatusBar(c, planName(s.plan), nowMs);
  bool speedPhase = s.current >= 0 && s.current < static_cast<int>(s.steps.size()) && s.steps[static_cast<size_t>(s.current)].name == "Speed" && !s.speedTrace.empty();
  int lx = 6, ly = 22, lw = 104, lh = 112;
  c.fillRound(lx, ly, lw, lh, 10, th::surface);
  uint32_t el = s.startedMs ? static_cast<uint32_t>((nowMs >= s.startedMs ? nowMs - s.startedMs : 0) / 1000) : 0;
  if (fakeRun_) el = 37;
  if (speedPhase) {
    bool up = std::string(s.speedLive.phase) == "upload";
    Color col = up ? th::pro : th::accent;
    c.text(lx + 9, ly + 6, up ? "UPLOAD" : "DOWNLOAD", fTiny(), col);
    c.text(lx + 9, ly + 18, fmt("%.1f", s.speedLive.mbps), fLarge(), th::text);
    c.text(lx + 9, ly + 44, "Mbps", fSmall(), th::text2);
    std::vector<double> v(s.speedTrace.begin(), s.speedTrace.end());
    sparkline(c, lx + 6, ly + 62, lw - 12, 34, v, col, 105);
    c.text(lx + 9, ly + 97, s.speedLive.pingMs >= 0 ? "Ping " + msText(s.speedLive.pingMs) + " ms" : "", fTiny(), th::text2);
  } else {
    float cx = lx + lw / 2.f, cy = ly + 48;
    c.arc(cx, cy, 33, 7, 0, 360, th::surface2);
    float sweep = 360.f * s.progress;
    if (sweep > 1) c.arc(cx, cy, 33, 7, 0, sweep, cfg_.proMode ? th::pro : th::accent);
    std::string pct = fmt("%d%%", static_cast<int>(s.progress * 100 + 0.5f));
    c.textC(static_cast<int>(cx), static_cast<int>(cy) - 15, pct, fLarge(), th::text);
    c.textC(static_cast<int>(cx), ly + 92, fmt("%u:%02u elapsed", el / 60, el % 60), fTiny(), th::text2);
  }
  // steps
  int sx = 118, sy = 22, rowH = 14;
  int visible = 8, n = static_cast<int>(s.steps.size());
  int first = std::max(0, std::min(n - visible, s.current - 3));
  for (int i = 0; i < visible && first + i < n; i++) {
    const Step& st = s.steps[static_cast<size_t>(first + i)];
    int y = sy + i * rowH;
    bool cur = first + i == s.current && s.running;
    float cx = sx + 5, cy = y + 7;
    switch (st.status) {
      case Status::Pass: c.fillCircle(cx, cy, 5, th::good); c.line(cx - 2.4f, cy, cx - 0.6f, cy + 1.8f, 1.4f, th::bg); c.line(cx - 0.6f, cy + 1.8f, cx + 2.6f, cy - 1.8f, 1.4f, th::bg); break;
      case Status::Warn: c.fillCircle(cx, cy, 5, th::warn); c.line(cx, cy - 2.5f, cx, cy + 0.5f, 1.4f, th::bg); c.fillCircle(cx, cy + 2.6f, 0.8f, th::bg); break;
      case Status::Fail: c.fillCircle(cx, cy, 5, th::bad); c.line(cx - 2, cy - 2, cx + 2, cy + 2, 1.4f, th::bg); c.line(cx + 2, cy - 2, cx - 2, cy + 2, 1.4f, th::bg); break;
      case Status::Skipped: c.strokeCircle(cx, cy, 4.5f, 1.2f, th::off); c.line(cx - 2, cy, cx + 2, cy, 1.2f, th::off); break;
      case Status::Running: spinner(c, cx, cy, 4.5f, nowMs); break;
      default: c.strokeCircle(cx, cy, 4.5f, 1.2f, th::off); break;
    }
    if (cur) c.fillRound(sx + 13, y, kW - sx - 18, rowH - 1, 4, th::surface, 0.9f);
    Color tc = st.status == Status::NotRun ? th::text3 : st.status == Status::Skipped ? th::text3 : th::text;
    c.text(sx + 16, y, st.name, fSmall(), tc);
    if (!st.detail.empty()) c.textR(kW - 8, y + 1, Canvas::fit(st.detail, 70, fTiny()), fTiny(), th::text3);
  }
  // phase line
  c.fillRound(6, 137, kW - 12, 16, 5, th::bg2);
  if (s.running) spinner(c, 15, 145, 4, nowMs, th::text2);
  c.text(24, 138, Canvas::fit(s.phase, kW - 36, fSmall()), fSmall(), th::text2);
  drawFooter(c, {{"Esc", "Stop test"}, {"H", "Help"}});
}

// ---------------------------------------------------------------- results
void App::drawResults(Canvas& c, uint32_t nowMs) {
  drawStatusBar(c, lastPlan_ == Plan::Quick || lastPlan_ == Plan::Full ? std::string(planName(lastPlan_)) + " results" : planName(lastPlan_), nowMs);
  drawTabs(c, kTop + 1);
  int y0 = kTop + 18, y1 = kBottom - 1;
  c.setClip(0, y0, kW, y1 - y0);
  std::string t = tabId();
  if (t == "Overview" || t == "Summary") tabOverview(c, y0, y1, nowMs);
  else if (t == "Fixes" || t == "Findings") tabFindings(c, y0, y1);
  else if (t == "Devices" || t == "Hosts") tabDevices(c, y0, y1);
  else if (t == "Details") tabDetails(c, y0, y1);
  else if (t == "Link") tabLink(c, y0, y1);
  else if (t == "DHCP") tabDhcp(c, y0, y1);
  else if (t == "DNS") tabDns(c, y0, y1);
  else if (t == "Path") tabPath(c, y0, y1);
  else if (t == "Wi-Fi") tabWifi(c, y0, y1);
  else if (t == "Perf") tabSpeed(c, y0, y1);
  c.resetClip();
  bool list = t == "Fixes" || t == "Findings" || t == "Devices" || t == "Hosts";
  if (t == "Wi-Fi") drawFooter(c, {{"<>", "Tabs"}, {"OK", "Band"}, {"^v", "Scroll"}, {"R", "Re-run"}, {"Esc", "Home"}});
  else if (list) drawFooter(c, {{"<>", "Tabs"}, {"OK", "Details"}, {"R", "Re-run"}, {"S", "Share"}});
  else drawFooter(c, {{"<>", "Tabs"}, {"^v", "Scroll"}, {"R", "Re-run"}, {"S", "Share"}, {"Esc", "Home"}});
}

void App::tabOverview(Canvas& c, int y0, int y1, uint32_t nowMs) {
  (void)y1; (void)nowMs;
  int crit = 0, warn = 0;
  for (auto& f : res_.findings) { crit += f.sev == Severity::Critical; warn += f.sev == Severity::Warn; }
  c.fillRound(6, y0 + 3, 96, 112, 10, th::surface);
  scoreRing(c, 54, y0 + 48, 32, 7, res_.overall, res_.grade);
  c.textC(54, y0 + 86, res_.overall >= 0 ? fmt("%d / 100", res_.overall) : "", fSmall(), th::text2);
  c.textC(54, y0 + 100, fmt("%.0f s test", res_.durationS), fTiny(), th::text3);
  std::string head = crit ? (crit + warn == 1 ? "1 problem to fix" : fmt("%d issues to fix", crit + warn))
                          : warn ? (warn == 1 ? "1 thing to improve" : fmt("%d things to improve", warn)) : "Your network looks healthy";
  if (res_.overall < 0) head = "Not enough data";
  c.text(110, y0 + 1, head, fBody(), crit ? th::bad : warn ? th::warn : th::good);
  std::string sub = res_.viaWifi ? "Tested over Wi-Fi " NP_DASH " plug in a cable for link tests" : res_.networkLabel + "  " NP_BULLET "  " + res_.iface.name;
  c.text(110, y0 + 17, Canvas::fit(sub, kW - 116, fTiny()), fTiny(), th::text3);
  int y = y0 + 33;
  for (auto& cs : res_.scores) {
    bool tested = cs.score >= 0;
    Color col = tested ? scoreColor(cs.score) : th::off;
    drawIcon(c, catIcon(cs.cat), 111, y + 1, 11, tested ? th::text2 : th::off);
    c.text(127, y, categoryName(cs.cat), fSmall(), tested ? th::text : th::text3);
    if (tested) {
      int bx = 205, bw = 78;
      c.fillRound(bx, y + 5, bw, 4, 2, th::surface2);
      c.fillRound(bx, y + 5, std::max(4.f, bw * cs.score / 100.f), 4, 2, col);
      c.textR(kW - 7, y, std::to_string(cs.score), fSmall(), col);
    } else c.textR(kW - 7, y + 1, "not tested", fTiny(), th::text3);
    y += 14;
  }
}

void App::tabFindings(Canvas& c, int y0, int y1) {
  const auto& fs = res_.findings;
  if (fs.empty()) { c.textC(kW / 2, y0 + 40, "No findings", fBody(), th::text2); return; }
  const int rowH = 29;
  int visible = (y1 - y0 - 2) / rowH;
  if (sel_ < scroll_) scroll_ = sel_;
  if (sel_ >= scroll_ + visible) scroll_ = sel_ - visible + 1;
  for (int i = 0; i < visible && scroll_ + i < static_cast<int>(fs.size()); i++) {
    const Finding& f = fs[static_cast<size_t>(scroll_ + i)];
    int y = y0 + 2 + i * rowH;
    bool on = scroll_ + i == sel_;
    c.fillRound(5, y, kW - 16, rowH - 3, 6, on ? th::raised : th::surface);
    if (on) c.fillRound(5, y + 4, 3, rowH - 11, 1.5f, sevColor(f.sev));
    drawIcon(c, sevIcon(f.sev), 13, y + 6, 14, sevColor(f.sev));
    c.text(34, y + 0, Canvas::fit(f.title, kW - 54, fSmall()), fSmall(), th::text);
    std::string sub = cfg_.proMode && !f.proDetail.empty() ? f.proDetail : f.fix.empty() ? f.detail : f.fix;
    c.text(34, y + 13, Canvas::fit(sub, kW - 54, fTiny()), fTiny(), cfg_.proMode ? th::text3 : th::text2);
  }
  scrollbar(c, kW - 7, y0 + 2, y1 - y0 - 6, scroll_, visible, static_cast<int>(fs.size()));
}

void App::tabDevices(Canvas& c, int y0, int y1) {
  auto hs = visibleHosts();
  if (hs.empty()) {
    c.textC(kW / 2, y0 + 34, "No device scan in this run", fBody(), th::text2);
    c.textC(kW / 2, y0 + 54, "Run a Full Audit or press D on the home screen", fTiny(), th::text3);
    return;
  }
  const int rowH = 25;
  int visible = (y1 - y0 - 2) / rowH;
  if (sel_ < scroll_) scroll_ = sel_;
  if (sel_ >= scroll_ + visible) scroll_ = sel_ - visible + 1;
  for (int i = 0; i < visible && scroll_ + i < static_cast<int>(hs.size()); i++) {
    const Host& h = *hs[static_cast<size_t>(scroll_ + i)];
    int y = y0 + 2 + i * rowH;
    bool on = scroll_ + i == sel_;
    c.fillRound(5, y, kW - 16, rowH - 2, 6, on ? th::raised : th::surface);
    Color ic = h.risks.empty() ? (on ? th::accent : th::text2) : th::warn;
    c.fillCircle(19, y + 11.5f, 9, ic, 0.14f);
    drawIcon(c, kindIcon(h.kind), 13, y + 5.5f, 12, ic);
    std::string name = h.name.empty() ? (h.vendor.empty() ? (h.randomMac ? "Private device" : "Unknown device") : h.vendor + " device") : h.name;
    int badgeW = 0;
    if (h.isNew) badgeW += Canvas::textW("NEW", fTiny()) + 14;
    if (!h.risks.empty()) badgeW += 16;
    if (cfg_.proMode) {
      c.text(34, y - 1, Canvas::fit(name, 160 - badgeW, fSmall()), fSmall(), th::text);
      c.textR(kW - 16, y, h.ip, fMono(), th::text);
      c.text(34, y + 11, h.mac, fMono(), th::text3);
      std::string v = h.vendor.empty() ? (h.randomMac ? "private MAC" : "") : h.vendor;
      c.textR(kW - 16, y + 12, Canvas::fit(v, 80, fTiny()), fTiny(), th::text3);
    } else {
      c.text(34, y - 1, Canvas::fit(name, 200 - badgeW, fSmall()), fSmall(), th::text);
      std::string sub = kindLabel(h.kind);
      if (!h.vendor.empty() && h.name != h.vendor) sub += " " NP_BULLET " " + h.vendor;
      c.text(34, y + 11, Canvas::fit(sub, 190, fTiny()), fTiny(), th::text3);
      c.textR(kW - 16, y + 5, h.ip, fTiny(), th::text2);
    }
    int bx = 34 + std::min(Canvas::textW(name, fSmall()), (cfg_.proMode ? 160 : 200) - badgeW) + 5;
    if (h.isNew) bx += chip(c, bx, y + 1, "NEW", th::bg, th::accent) + 4;
    if (!h.risks.empty()) drawIcon(c, Icon::Warn, bx, y + 1, 11, th::warn);
  }
  scrollbar(c, kW - 7, y0 + 2, y1 - y0 - 6, scroll_, visible, static_cast<int>(hs.size()));
}

void App::tabDetails(Canvas& c, int y0, int y1) {
  (void)y1;
  struct Cell { std::string label, value; Color col; };
  const SpeedInfo& s = res_.speed;
  std::vector<Cell> cells;
  cells.push_back({"Download", s.downMbps >= 0 ? fmt("%.0f Mbps", s.downMbps) + (s.capped ? "+" : "") : NP_DASH, s.downMbps < 0 ? th::text3 : s.downMbps < 10 ? th::bad : s.downMbps < 25 ? th::warn : th::good});
  cells.push_back({"Upload", s.upMbps >= 0 ? fmt("%.0f Mbps", s.upMbps) : NP_DASH, s.upMbps < 0 ? th::text3 : s.upMbps < 3 ? th::warn : th::good});
  const PingStats& p = res_.internetPing;
  cells.push_back({"Internet ping", p.ok() ? msText(p.avgMs) + " ms" : NP_DASH, !p.ok() ? th::text3 : p.avgMs > 70 ? th::warn : th::good});
  cells.push_back({"Lag under load", s.bloatGrade.empty() ? NP_DASH : "Grade " + s.bloatGrade, s.bloatGrade.empty() ? th::text3 : (s.bloatGrade[0] == 'A' ? th::good : s.bloatGrade == "B" ? th::good : s.bloatGrade == "C" ? th::warn : th::bad)});
  const PingStats& g = res_.gatewayPing;
  cells.push_back({"Router reply", g.ok() ? msText(g.avgMs) + " ms" : NP_DASH, !g.ok() ? th::text3 : g.avgMs > 15 ? th::warn : th::good});
  int dnsMs = -1;
  for (auto& d : res_.dns.resolvers) if (d.configured && d.medianMs >= 0 && (dnsMs < 0 || d.medianMs < dnsMs)) dnsMs = d.medianMs;
  cells.push_back({"Website lookup", dnsMs >= 0 ? fmt("%d ms", dnsMs) : NP_DASH, dnsMs < 0 ? th::text3 : dnsMs > 60 ? th::warn : th::good});
  cells.push_back({"Devices", res_.discovery.status == Status::Pass ? std::to_string(res_.discovery.hosts.size()) : NP_DASH, th::text});
  cells.push_back({"Public IP", res_.path.publicIp.empty() ? NP_DASH : res_.path.publicIp, th::text});
  for (size_t i = 0; i < cells.size(); i++) {
    int col = static_cast<int>(i % 2), row = static_cast<int>(i / 2);
    int x = 6 + col * 156, y = y0 + 3 + row * 29, w = 152, h = 26;
    c.fillRound(x, y, w, h, 6, th::surface);
    c.text(x + 8, y + 0, cells[i].label, fTiny(), th::text3);
    c.text(x + 8, y + 10, Canvas::fit(cells[i].value, w - 14, fSmall()), fSmall(), cells[i].col);
  }
}

// --- Pro tabs: key/value tables
namespace {
struct KvList {
  Canvas& c; int y0, y1, scroll; int y; int row = 0; int total = 0;
  KvList(Canvas& cv, int a, int b, int s) : c(cv), y0(a), y1(b), scroll(s), y(a + 2) {}
  bool visible() { return row >= scroll && y + 12 <= y1; }
  void head(const std::string& t, Color col = th::pro) {
    if (visible()) { c.text(8, y, t, fTiny(), col); c.hline(8 + Canvas::textW(t, fTiny()) + 6, y + 7, kW - 24 - Canvas::textW(t, fTiny()), th::border, 0.5f); y += 13; }
    row++; total++;
  }
  void kv(const std::string& k, const std::string& v, Color vc = th::text) {
    if (v.empty()) return;
    if (visible()) {
      c.text(8, y, k, fTiny(), th::text3);
      c.text(106, y - 1, Canvas::fit(v, kW - 120, fMono()), fMono(), vc);
      y += 13;
    }
    row++; total++;
  }
  void note(const std::string& t, Color col = th::text2) { if (visible()) { c.text(8, y, Canvas::fit(t, kW - 20, fTiny()), fTiny(), col); y += 13; } row++; total++; }
};
}  // namespace

static void clampScroll(int& scroll, int total, int visibleRows) { scroll = std::max(0, std::min(scroll, std::max(0, total - visibleRows))); }

void App::tabLink(Canvas& c, int y0, int y1) {
  KvList k(c, y0, y1, scroll_);
  const LinkInfo& l = res_.link;
  k.head("ETHERNET LINK");
  if (res_.viaWifi) k.note("Tested over Wi-Fi: plug in a cable for link tests", th::warn);
  k.kv("Interface", res_.iface.name + (l.driver.empty() ? "" : " (" + l.driver + ")"));
  k.kv("MAC", res_.iface.mac);
  k.kv("IPv4", res_.iface.ipv4.empty() ? "none" : res_.iface.ipv4 + fmt("/%d", res_.iface.prefix));
  if (!res_.viaWifi) {
    k.kv("Link", l.carrier ? fmt("%d Mbps %s duplex", l.speedMbps, l.duplex.c_str()) : "NO CARRIER", l.carrier && l.duplex != "half" && l.speedMbps >= 100 ? th::good : th::bad);
    k.kv("Autoneg", l.autoneg ? "on" : "off", l.autoneg ? th::text : th::warn);
    if (l.partnerMaxMbps > 0) k.kv("Switch max", fmt("%d Mbps", l.partnerMaxMbps));
    k.kv("RX / TX pkts", fmt("%llu / %llu", static_cast<unsigned long long>(l.rxPackets), static_cast<unsigned long long>(l.txPackets)));
    k.kv("Errors", fmt("rx %llu  crc %llu  tx %llu", static_cast<unsigned long long>(l.rxErrors), static_cast<unsigned long long>(l.rxCrc), static_cast<unsigned long long>(l.txErrors)), l.rxErrors + l.rxCrc ? th::warn : th::text);
    k.kv("Drops", fmt("%llu", static_cast<unsigned long long>(l.rxDropped)));
    k.kv("Carrier chg", fmt("%u", l.carrierChanges));
  }
  k.head("GATEWAY");
  k.kv("Address", res_.arp.gatewayIp.empty() ? "none" : res_.arp.gatewayIp);
  k.kv("MAC", res_.arp.gatewayMac);
  k.kv("Maker", res_.arp.gatewayVendor);
  k.kv("IP conflict", res_.arp.status == Status::NotRun ? "" : res_.arp.conflict ? "YES " + res_.arp.conflictMac : "none", res_.arp.conflict ? th::bad : th::good);
  if (res_.gatewayPing.sent) k.kv("Latency", fmt("%.1f avg %.1f p95 %.0f%% loss", res_.gatewayPing.avgMs, res_.gatewayPing.p95Ms, res_.gatewayPing.lossPct()));
  const LldpInfo& d = res_.lldp;
  k.head(d.protocol.empty() ? "SWITCH (LLDP / CDP)" : "SWITCH (" + d.protocol + ")");
  if (d.status == Status::Pass) {
    k.kv("System", d.systemName.empty() ? d.chassisId : d.systemName, th::accent);
    k.kv("Port", d.portId, th::accent);
    k.kv("Port desc", d.portDesc);
    k.kv("VLAN", d.vlan > 0 ? fmt("%d", d.vlan) : "");
    k.kv("Voice VLAN", d.voiceVlan);
    k.kv("PoE", d.poe);
    k.kv("Mgmt IP", d.mgmtAddr);
    k.kv("Caps", d.capabilities);
    k.kv("Model", d.platform.empty() ? d.systemDesc : d.platform);
    k.kv("Chassis", d.chassisId);
  } else if (d.status == Status::NotRun) k.note("Not run " NP_DASH " use Link & Switch Port or Full Audit");
  else k.note(fmt("Nothing heard in %d s (unmanaged switch, or LLDP off)", d.listenSeconds), th::text3);
  int vis = (y1 - y0) / 13;
  clampScroll(scroll_, k.total, vis);
  scrollbar(c, kW - 5, y0 + 2, y1 - y0 - 4, scroll_, vis, k.total);
}

void App::tabDhcp(Canvas& c, int y0, int y1) {
  KvList k(c, y0, y1, scroll_);
  const DhcpInfo& d = res_.dhcp;
  if (d.status == Status::NotRun) { k.note("Not run " NP_DASH " use DHCP Test or Full Audit"); return; }
  if (d.status == Status::Skipped) { k.note(d.note, th::warn); return; }
  if (d.rogue) k.note(fmt("%zu DHCP servers answered " NP_DASH " rogue or duplicate server!", d.servers.size()), th::bad);
  if (d.servers.empty()) k.note("No DHCP server answered our DISCOVER", th::bad);
  int i = 0;
  for (auto& s : d.servers) {
    k.head(fmt("OFFER %d", ++i), d.rogue ? th::bad : th::pro);
    k.kv("Server", s.serverId);
    k.kv("Server MAC", s.mac);
    k.kv("Maker", oui_.lookup(s.mac));
    k.kv("Reply time", fmt("%d ms", s.replyMs), s.replyMs > 1500 ? th::warn : th::good);
    k.kv("Offered IP", s.offeredIp);
    k.kv("Subnet", s.subnet);
    k.kv("Router", s.router);
    std::string dns;
    for (auto& x : s.dns) dns += (dns.empty() ? "" : " ") + x;
    k.kv("DNS", dns);
    k.kv("Domain", s.domain);
    k.kv("Lease", s.leaseText + fmt(" (%us)", s.leaseSeconds));
  }
  int vis = (y1 - y0) / 13;
  clampScroll(scroll_, k.total, vis);
  scrollbar(c, kW - 5, y0 + 2, y1 - y0 - 4, scroll_, vis, k.total);
}

void App::tabDns(Canvas& c, int y0, int y1) {
  const DnsInfo& d = res_.dns;
  if (d.resolvers.empty()) { c.text(8, y0 + 4, "Not run " NP_DASH " use DNS Benchmark or Full Audit", fTiny(), th::text2); return; }
  int mx = 1;
  for (auto& r : d.resolvers) mx = std::max(mx, r.medianMs);
  int y = y0 + 4;
  c.text(8, y, "RESOLVER", fTiny(), th::pro);
  if (d.hijack) chip(c, kW - 8 - Canvas::textW("NXDOMAIN HIJACK", fTiny()) - 10, y, "NXDOMAIN HIJACK", th::bg, th::warn);
  else c.textR(kW - 8, y, "median of 6 lookups", fTiny(), th::text3);
  y += 15;
  for (auto& r : d.resolvers) {
    if (y + 22 > y1) break;
    bool fastest = r.addr == d.fastest;
    c.text(8, y - 1, r.label, fSmall(), th::text);
    if (r.configured) chip(c, 12 + Canvas::textW(r.label, fSmall()), y + 1, "IN USE", th::bg, th::accent);
    c.text(8, y + 12, r.addr, fTiny(), th::text3);
    int bx = 150, bw = 112;
    c.fillRound(bx, y + 7, bw, 6, 3, th::surface2);
    if (r.medianMs >= 0) {
      Color col = r.medianMs <= 30 ? th::good : r.medianMs <= 80 ? th::warn : th::bad;
      c.fillRound(bx, y + 7, std::max(6.f, bw * static_cast<float>(r.medianMs) / mx), 6, 3, col);
      c.textR(kW - 8, y + 2, fmt("%d ms", r.medianMs), fSmall(), fastest ? th::good : th::text);
    } else c.textR(kW - 8, y + 2, "FAIL", fSmall(), th::bad);
    y += 24;
  }
}

void App::tabPath(Canvas& c, int y0, int y1) {
  const PathInfo& p = res_.path;
  if (p.status == Status::NotRun) { c.text(8, y0 + 4, "Not run " NP_DASH " use Traceroute & MTU or Full Audit", fTiny(), th::text2); return; }
  int y = y0 + 3;
  int x = 8;
  x += chip(c, x, y, p.publicIp.empty() ? "Public IP ?" : "WAN " + p.publicIp, th::text, th::surface2) + 4;
  if (p.pathMtu > 0) x += chip(c, x, y, fmt("MTU %d", p.pathMtu), p.pathMtu < 1500 ? th::bg : th::text, p.pathMtu < 1500 ? th::warn : th::surface2) + 4;
  if (p.doubleNat) x += chip(c, x, y, "DOUBLE NAT", th::bg, th::warn) + 4;
  if (p.cgnat) x += chip(c, x, y, "CGNAT", th::bg, th::warn) + 4;
  y += 16;
  c.text(8, y, "#", fTiny(), th::text3);
  c.text(24, y, "HOP", fTiny(), th::text3);
  c.textR(250, y, "AVG ms", fTiny(), th::text3);
  c.textR(kW - 10, y, "LOSS", fTiny(), th::text3);
  y += 12;
  int vis = (y1 - y) / 12;
  int n = static_cast<int>(p.hops.size());
  clampScroll(scroll_, n, vis);
  double mx = 1;
  for (auto& h : p.hops) mx = std::max(mx, h.avgMs);
  for (int i = 0; i < vis && scroll_ + i < n; i++) {
    const Hop& h = p.hops[static_cast<size_t>(scroll_ + i)];
    c.text(8, y, std::to_string(h.ttl), fMono(), th::text3);
    Color ac = h.addr.empty() ? th::text3 : h.isCgnat ? th::warn : h.isPrivate ? th::text2 : th::text;
    c.text(24, y - 1, h.addr.empty() ? "*" : h.addr, fMono(), ac);
    if (h.avgMs >= 0) {
      c.fillRound(150, y + 4, static_cast<float>(60 * h.avgMs / mx) + 2, 4, 2, th::accent, 0.5f);
      c.textR(250, y - 1, fmt("%.1f", h.avgMs), fMono(), th::text);
    }
    double loss = h.lossPct();
    c.textR(kW - 10, y - 1, h.addr.empty() ? NP_DASH : fmt("%.0f%%", loss), fMono(), loss > 0 && !h.addr.empty() ? th::warn : th::text3);
    y += 12;
  }
  scrollbar(c, kW - 5, y0 + 30, y1 - y0 - 32, scroll_, vis, n);
}

void App::tabWifi(Canvas& c, int y0, int y1) {
  const WifiInfo& w = res_.wifi;
  if (w.status != Status::Pass) { c.text(8, y0 + 4, w.status == Status::NotRun ? "Not run " NP_DASH " use Wi-Fi Survey" : w.note, fTiny(), th::text2); return; }
  auto scanned = [&](int b) { return std::find(w.scannedBands.begin(), w.scannedBands.end(), b) != w.scannedBands.end() || (w.scannedBands.empty() && b == 2); };
  if (!scanned(wifiBand_)) wifiBand_ = 2;
  // band selector
  int x = 8, y = y0 + 3;
  for (int b : {2, 5, 6}) {
    std::string t = b == 2 ? "2.4 GHz" : b == 5 ? "5 GHz" : "6 GHz";
    bool on = b == wifiBand_, ok = scanned(b);
    int n = 0;
    for (auto& a : w.aps) if (a.band == b) n++;
    std::string label = ok ? t + fmt(" " NP_BULLET " %d", n) : t;
    int cw = Canvas::textW(label, fTiny()) + 12;
    c.fillRound(x, y, cw, 13, 6.5f, on ? (cfg_.proMode ? th::pro : th::accent) : th::surface2, ok ? 1.f : 0.5f);
    c.textC(x + cw / 2, y, label, fTiny(), on ? th::bg : ok ? th::text2 : th::text3);
    if (!ok) c.hline(x + 5, y + 6, cw - 10, th::text3);
    x += cw + 4;
  }
  if (cfg_.proMode) c.textR(kW - 8, y, Canvas::fit(w.scanIface + (w.source.empty() ? "" : " " NP_BULLET " " + w.source), kW - x - 12, fTiny()), fTiny(), th::text3);
  // chart
  int cy = y0 + 20, chH = 40;
  bool connHere = w.connectedBand == wifiBand_;
  std::string summary;
  if (wifiBand_ == 2) {
    int mx = 1;
    for (int i = 1; i <= 13; i++) mx = std::max(mx, w.channelLoad[i]);
    float bw = (kW - 20) / 13.f;
    for (int i = 1; i <= 13; i++) {
      float h = std::max(2.f, (chH - 11) * static_cast<float>(w.channelLoad[i]) / mx);
      bool best = i == w.bestChannel, conn = connHere && i == w.connectedChannel;
      Color col = best ? th::good : (i == 1 || i == 6 || i == 11) ? th::accent : th::off;
      float bx = 10 + (i - 1) * bw + 2;
      c.fillRound(bx, cy + chH - 11 - h, bw - 4, h, 2, col, best || conn ? 0.95f : 0.55f);
      if (conn) c.strokeRound(bx - 1.5f, cy + chH - 12.5f - h, bw - 1, h + 3, 3, 1.2f, th::text);
      c.textC(static_cast<int>(bx + (bw - 4) / 2), cy + chH - 10, std::to_string(i), fTiny(), best ? th::good : th::text3);
    }
    summary = fmt("Best channel %d", w.bestChannel);
  } else if (wifiBand_ == 5) {
    const auto& chs = channels5();
    int n = static_cast<int>(chs.size()), mx = 1;
    for (int ch : chs) { auto it = w.load5.find(ch); if (it != w.load5.end()) mx = std::max(mx, it->second); }
    float bw = (kW - 20) / static_cast<float>(n);
    // DFS (radar) region backdrop
    float dx0 = 10 + 4 * bw, dx1 = 10 + 20 * bw;
    c.fillRound(dx0, cy - 1, dx1 - dx0, chH - 10, 3, th::warn, 0.07f);
    c.text(static_cast<int>(dx0) + 3, cy - 2, "DFS / radar", fTiny(), th::warn, 0.8f);
    for (int k = 0; k < n; k++) {
      int ch = chs[static_cast<size_t>(k)];
      auto it = w.load5.find(ch);
      int load = it == w.load5.end() ? 0 : it->second;
      float h = std::max(2.f, (chH - 13) * static_cast<float>(load) / mx);
      bool best = ch >= w.best5BlockNoDfs && ch <= w.best5BlockNoDfs + 12;
      bool conn = connHere && ch == w.connectedChannel;
      Color col = best ? th::good : isDfsChannel(ch) ? th::warn : th::accent;
      float bx = 10 + k * bw + 1;
      c.fillRound(bx, cy + chH - 11 - h, bw - 2, h, 1.5f, col, best || conn ? 0.95f : 0.5f);
      if (conn) c.strokeRound(bx - 1, cy + chH - 12.5f - h, bw, h + 3, 2, 1.2f, th::text);
      if (ch == 36 || ch == 52 || ch == 100 || ch == 132 || ch == 149 || ch == 165) c.textC(static_cast<int>(bx + bw / 2), cy + chH - 10, std::to_string(ch), fTiny(), best ? th::good : th::text3);
    }
    summary = w.best5BlockNoDfs ? fmt("Best %d-%d", w.best5BlockNoDfs, w.best5BlockNoDfs + 12) : "";
    if (w.best5Block && w.best5Block != w.best5BlockNoDfs) summary += fmt("  (DFS %d-%d)", w.best5Block, w.best5Block + 12);
  } else {
    c.textC(kW / 2, cy + 12, scanned(6) ? "6 GHz networks listed below" : "This adapter cannot hear 6 GHz", fSmall(), th::text3);
  }
  int yy = cy + chH + 1;
  if (connHere && w.connectedChannel) summary += fmt("   You: ch %d", w.connectedChannel);
  c.text(10, yy, summary, fTiny(), th::text2);
  yy += 13;
  // network list for this band
  std::vector<const WifiAp*> list;
  for (auto& a : w.aps) if (a.band == wifiBand_) list.push_back(&a);
  int vis = std::max(1, (y1 - yy) / 12);
  int n = static_cast<int>(list.size());
  clampScroll(scroll_, n, vis);
  if (list.empty()) c.text(10, yy, "No networks heard on this band", fTiny(), th::text3);
  for (int i = 0; i < vis && scroll_ + i < n; i++) {
    const WifiAp& a = *list[static_cast<size_t>(scroll_ + i)];
    bool mine = !w.connectedSsid.empty() && a.ssid == w.connectedSsid;
    c.text(10, yy, Canvas::fit(a.ssid.empty() ? "(hidden)" : a.ssid, 118, fTiny()), fTiny(), mine ? th::accent : th::text);
    c.textR(150, yy, fmt("%d", a.channel), fTiny(), th::text2);
    if (a.widthMhz) c.text(155, yy, fmt("%d", a.widthMhz), fTiny(), th::text3);
    c.fillRound(176, yy + 4, 44, 4, 2, th::surface2);
    c.fillRound(176, yy + 4, std::max(3.f, 44.f * a.signal / 100.f), 4, 2, a.signal >= 60 ? th::good : a.signal >= 35 ? th::warn : th::bad);
    bool weak = a.security == "Open" || a.security.find("WEP") != std::string::npos;
    c.textR(kW - 10, yy, Canvas::fit(a.security, 82, fTiny()), fTiny(), weak ? th::bad : th::text3);
    yy += 12;
  }
  scrollbar(c, kW - 5, cy + chH + 14, y1 - cy - chH - 16, scroll_, vis, n);
}

void App::tabSpeed(Canvas& c, int y0, int y1) {
  KvList k(c, y0, y1, scroll_);
  const SpeedInfo& s = res_.speed;
  k.head("THROUGHPUT");
  if (s.status == Status::Pass) {
    k.kv("Download", fmt("%.1f Mbps", s.downMbps) + (s.capped ? "  (port limit)" : ""), s.downMbps < 25 ? th::warn : th::good);
    k.kv("Upload", s.upMbps >= 0 ? fmt("%.1f Mbps", s.upMbps) : "-");
    k.kv("Idle latency", msText(s.idleMs) + " ms");
    k.kv("Loaded down", msText(s.loadedDownMs) + " ms");
    k.kv("Loaded up", msText(s.loadedUpMs) + " ms");
    k.kv("Bufferbloat", s.bloatGrade, s.bloatGrade.empty() ? th::text : (s.bloatGrade[0] == 'A' || s.bloatGrade == "B") ? th::good : s.bloatGrade == "C" ? th::warn : th::bad);
    k.kv("Server", s.server);
  } else k.note(s.status == Status::NotRun ? "Not run " NP_DASH " use Speed & Bufferbloat" : s.note.empty() ? "Speed test failed" : s.note, th::text2);
  for (const PingStats* p : {&res_.gatewayPing, &res_.internetPing, &res_.internetPing2, &res_.udpProbe}) {
    if (!p->sent) continue;
    k.head(p == &res_.udpProbe ? "LOSS CHECK: DNS OVER UDP" : "PING " + p->label + " " + p->target);
    k.kv("Replies", fmt("%d / %d  (%.0f%% loss)", p->received, p->sent, p->lossPct()), p->lossPct() > 0 ? th::warn : th::good);
    if (p->ok()) {
      k.kv("Min/avg/max", fmt("%.1f / %.1f / %.1f ms", p->minMs, p->avgMs, p->maxMs));
      k.kv("p95 / jitter", fmt("%.1f / %.1f ms", p->p95Ms, p->jitterMs));
    }
  }
  if (res_.ipv6.status != Status::NotRun) {
    k.head("IPV6");
    k.kv("Global", res_.ipv6.hasGlobal ? res_.ipv6.globalAddr : "none", res_.ipv6.hasGlobal ? th::text : th::text3);
    k.kv("Internet", res_.ipv6.reachable ? msText(res_.ipv6.rttMs) + " ms" : "unreachable", res_.ipv6.reachable ? th::good : th::warn);
  }
  int vis = (y1 - y0) / 13;
  clampScroll(scroll_, k.total, vis);
  scrollbar(c, kW - 5, y0 + 2, y1 - y0 - 4, scroll_, vis, k.total);
}

// ---------------------------------------------------------------- details
void App::drawFindingDetail(Canvas& c) {
  if (res_.findings.empty()) { screen_ = Screen::Results; return; }
  detailIdx_ = std::max(0, std::min(detailIdx_, static_cast<int>(res_.findings.size()) - 1));
  const Finding& f = res_.findings[static_cast<size_t>(detailIdx_)];
  drawStatusBar(c, fmt("%s  %d/%zu", categoryName(f.cat), detailIdx_ + 1, res_.findings.size()), now_);
  // build lines
  struct Line { std::string t; const FontData* f; Color col; int indent; int gap; };
  std::vector<Line> lines;
  for (auto& l : Canvas::wrap(f.title, kW - 44, fBody())) lines.push_back({l, &fBody(), th::text, 34, 0});
  lines.push_back({severityName(f.sev), &fTiny(), sevColor(f.sev), 34, 2});
  for (auto& l : Canvas::wrap(f.detail, kW - 20, fSmall())) lines.push_back({l, &fSmall(), th::text2, 8, 0});
  if (!f.fix.empty()) {
    lines.push_back({"HOW TO FIX", &fTiny(), th::accent, 24, 6});
    for (auto& l : Canvas::wrap(f.fix, kW - 20, fSmall())) lines.push_back({l, &fSmall(), th::text, 8, 0});
  }
  if (cfg_.proMode && !f.proDetail.empty()) {
    lines.push_back({"EVIDENCE", &fTiny(), th::pro, 8, 6});
    for (auto& l : Canvas::wrap(f.proDetail, kW - 20, fTiny())) lines.push_back({l, &fTiny(), th::text3, 8, 0});
  }
  int total = static_cast<int>(lines.size());
  int y0 = kTop + 4, y1 = kBottom - 2;
  scroll_ = std::max(0, std::min(scroll_, total - 3));
  c.setClip(0, kTop, kW, y1 - kTop);
  int y = y0;
  if (scroll_ == 0) drawIcon(c, sevIcon(f.sev), 9, y + 2, 18, sevColor(f.sev));
  for (int i = scroll_; i < total && y < y1; i++) {
    const Line& l = lines[static_cast<size_t>(i)];
    y += l.gap;
    if (l.t == "HOW TO FIX") drawIcon(c, Icon::Lightbulb, 8, y + 1, 11, th::accent);
    c.text(l.indent, y, l.t, *l.f, l.col);
    y += Canvas::lineH(*l.f) - (l.f == &fBody() ? 2 : 1);
  }
  c.resetClip();
  drawFooter(c, {{"<>", "Prev / next"}, {"^v", "Scroll"}, {"Esc", "Back"}});
}

void App::drawDeviceDetail(Canvas& c) {
  if (res_.discovery.hosts.empty()) { screen_ = Screen::Results; return; }
  detailIdx_ = std::max(0, std::min(detailIdx_, static_cast<int>(res_.discovery.hosts.size()) - 1));
  const Host& h = res_.discovery.hosts[static_cast<size_t>(detailIdx_)];
  drawStatusBar(c, fmt("Device %d/%zu", detailIdx_ + 1, res_.discovery.hosts.size()), now_);
  Color ic = h.risks.empty() ? th::accent : th::warn;
  c.fillRound(8, 23, 34, 34, 9, ic, 0.15f);
  drawIcon(c, kindIcon(h.kind), 15, 30, 20, ic);
  std::string name = h.name.empty() ? (h.vendor.empty() ? "Unknown device" : h.vendor + " device") : h.name;
  c.text(50, 22, Canvas::fit(name, kW - 60, fTitle()), fTitle(), th::text);
  std::string sub = kindLabel(h.kind) + (h.model.empty() ? "" : " " NP_BULLET " " + h.model);
  c.text(50, 42, Canvas::fit(sub, kW - 100, fTiny()), fTiny(), th::text2);
  int bx = kW - 8;
  if (h.isNew) { int w = Canvas::textW("NEW", fTiny()) + 10; bx -= w; chip(c, bx, 43, "NEW", th::bg, th::accent); }
  int y = 62;
  auto kv = [&](const std::string& k, const std::string& v, Color col = th::text) {
    if (v.empty() || y > kBottom - 14) return;
    c.text(10, y, k, fTiny(), th::text3);
    c.text(80, y - 1, Canvas::fit(v, kW - 90, fMono()), fMono(), col);
    y += 13;
  };
  kv("IP address", h.ip);
  kv("MAC", h.mac + (h.randomMac ? "  (private)" : ""));
  kv("Maker", h.vendor.empty() ? (h.randomMac ? "Hidden (private Wi-Fi address)" : "Unknown") : h.vendor);
  if (h.rttMs >= 0) kv("Response", fmt("%d ms", h.rttMs));
  if (!h.openPorts.empty() && y <= kBottom - 14) {
    c.text(10, y + 1, "Services", fTiny(), th::text3);
    int x = 80;
    for (int p : h.openPorts) {
      std::string t = cfg_.proMode ? fmt("%d", p) + " " + portName(p) : portName(p);
      int w = Canvas::textW(t, fTiny()) + 10;
      if (x + w > kW - 6) { x = 80; y += 14; if (y > kBottom - 14) break; }
      bool risky = p == 23 || p == 2323 || p == 21 || p == 3389 || p == 5900;
      chip(c, x, y + 1, t, risky ? th::bg : th::text2, risky ? th::warn : th::surface2);
      x += w + 3;
    }
    y += 15;
  }
  for (auto& r : h.risks) {
    if (y > kBottom - 14) break;
    drawIcon(c, Icon::Warn, 10, y + 1, 11, th::warn);
    c.text(26, y, Canvas::fit(r, kW - 34, fSmall()), fSmall(), th::warn);
    y += 14;
  }
  if (cfg_.proMode && y <= kBottom - 14 && !h.services.empty()) {
    std::string s;
    for (auto& x : h.services) s += (s.empty() ? "" : "  ") + x;
    kv("mDNS/UPnP", s, th::text3);
  }
  drawFooter(c, {{"<>", "Prev / next"}, {"Esc", "Back"}});
}

// ---------------------------------------------------------------- monitor
void App::drawMonitor(Canvas& c, uint32_t nowMs) {
  drawStatusBar(c, "Live Monitor", nowMs);
  std::vector<MonitorSample> h = fakeMon_.empty() ? monitor_.history() : fakeMon_;
  Monitor::Stats st = fakeMon_.empty() ? monitor_.stats() : fakeMonStats_;
  auto panel = [&](int y, const char* label, const std::string& target, bool gw) {
    int hgt = 58;
    c.fillRound(6, y, kW - 12, hgt, 8, th::surface);
    std::vector<double> v;
    size_t start = h.size() > 120 ? h.size() - 120 : 0;
    for (size_t i = start; i < h.size(); i++) v.push_back(gw ? h[i].gwMs : h[i].netMs);
    double cur = v.empty() ? -1 : v.back();
    Color col = gw ? th::accent2 : th::accent;
    c.text(14, y + 3, label, fSmall(), th::text);
    c.text(14 + Canvas::textW(label, fSmall()) + 6, y + 5, target, fTiny(), th::text3);
    std::string big = cur < 0 ? (v.empty() ? NP_DASH : "LOST") : msText(cur);
    int bxr = kW - 14;
    c.textR(bxr, y + 2, "ms", fTiny(), th::text3);
    c.textR(bxr - 14, y - 2, big, fTitle(), cur < 0 && !v.empty() ? th::bad : th::text);
    double avg = gw ? st.gwAvg : st.netAvg;
    int lost = gw ? st.gwLost : st.netLost;
    double lossPct = st.samples ? 100.0 * lost / st.samples : 0;
    std::string stat = fmt("avg %s ms  " NP_BULLET "  loss %.1f%%", msText(avg).c_str(), lossPct);
    c.text(14, y + hgt - 14, stat, fTiny(), lossPct > 0 ? th::warn : th::text2);
    double mx = 0;
    for (double d : v) mx = std::max(mx, d);
    mx = std::max(gw ? 5.0 : 40.0, mx * 1.2);
    sparkline(c, 14, y + 18, kW - 28, hgt - 34, v, col, mx);
  };
  std::string gw = h.empty() ? "" : "";
  panel(21, "Router", "gateway", true);
  panel(82, "Internet", pingTargetAddr(cfg_.pingTarget), false);
  uint64_t secs = st.sinceMs && nowMs > st.sinceMs ? (nowMs - st.sinceMs) / 1000 : static_cast<uint64_t>(st.samples);
  std::string s = fmt("%llu:%02llu  " NP_BULLET "  %d outage%s  " NP_BULLET "  %d spike%s", static_cast<unsigned long long>(secs / 60), static_cast<unsigned long long>(secs % 60), st.outages, st.outages == 1 ? "" : "s", st.spikes, st.spikes == 1 ? "" : "s");
  c.text(8, 142, s, fTiny(), st.outages ? th::bad : th::text2);
  c.textR(kW - 8, 142, "Logging to CSV", fTiny(), th::text3);
  drawFooter(c, {{"Esc", "Stop"}, {"H", "Help"}});
}

// ---------------------------------------------------------------- share
void App::drawShare(Canvas& c) {
  drawStatusBar(c, "Share Report", now_);
  Iface ifc;
  std::string ip = pickInterface(ifc, cfg_.iface, true) ? ifc.ipv4 : "";
  if (!server_.running()) {
    drawIcon(c, Icon::Report, 14, 30, 30, th::accent);
    c.text(56, 26, "View reports on your phone", fBody(), th::text);
    auto lines = Canvas::wrap("Turns on a small read-only web page on this network so any phone or PC can open your saved reports. Nothing leaves your network.", kW - 66, fTiny());
    int y = 44;
    for (auto& l : lines) { c.text(56, y, l, fTiny(), th::text2); y += 12; }
    int bw = 6 + 21 + 5 + Canvas::textW("Turn on sharing", fSmall()) + 10;
    c.fillRound(56, y + 8, bw, 20, 7, th::accent);
    keycap(c, 62, y + 12, "OK");
    c.text(62 + 21 + 5, y + 9, "Turn on sharing", fSmall(), th::bg);
    if (lastReport_.empty() && !haveResults_) c.text(56, y + 36, "Tip: run a Quick Check first to have a report.", fTiny(), th::text3);
    drawFooter(c, {{"OK", "Turn on"}, {"Esc", "Back"}});
    return;
  }
  std::string url = ip.empty() ? "" : fmt("http://%s:%d/", ip.c_str(), server_.port());
  int qx = 8, qy = 23, qs = 124;
  c.fillRound(qx, qy, qs, qs, 8, rgb(255, 255, 255));
  if (!url.empty()) {
    qrcodegen::QrCode qr = qrcodegen::QrCode::encodeText(url.c_str(), qrcodegen::QrCode::Ecc::MEDIUM);
    int n = qr.getSize();
    int scale = std::max(1, (qs - 12) / n);
    int off = (qs - n * scale) / 2;
    for (int y = 0; y < n; y++)
      for (int x = 0; x < n; x++)
        if (qr.getModule(x, y)) c.fillRect(qx + off + x * scale, qy + off + y * scale, scale, scale, rgb(8, 12, 20));
  }
  int tx = qx + qs + 10;
  c.fillCircle(tx + 4, 31, 3.5f, th::good);
  c.text(tx + 12, 23, "Sharing is on", fBody(), th::good);
  c.text(tx, 42, "Scan, or open in a browser:", fTiny(), th::text2);
  auto parts = Canvas::wrap(url.empty() ? "No IP address" : url, kW - tx - 6, fMono());
  int y = 56;
  for (auto& p : parts) { c.text(tx, y, p, fMono(), th::accent); y += 13; }
  y += 4;
  c.text(tx, y, "/ " NP_DASH " latest report", fTiny(), th::text2); y += 12;
  c.text(tx, y, "/reports " NP_DASH " all saved", fTiny(), th::text2); y += 12;
  c.text(tx, y, fmt("%d page views", server_.requests()), fTiny(), th::text3); y += 16;
  c.text(tx, y, "Same network only.", fTiny(), th::text3);
  drawFooter(c, {{"OK", "Turn off"}, {"Esc", "Back (keeps sharing)"}});
}

// ---------------------------------------------------------------- settings / help / about
void App::drawSettings(Canvas& c) {
  drawStatusBar(c, "Settings", now_);
  auto rows = settingRows();
  const int rowH = 19, y0 = 21, visible = 7;
  int n = static_cast<int>(rows.size());
  if (settingsSel_ < settingsScroll_) settingsScroll_ = settingsSel_;
  if (settingsSel_ >= settingsScroll_ + visible) settingsScroll_ = settingsSel_ - visible + 1;
  for (int i = 0; i < visible && settingsScroll_ + i < n; i++) {
    int idx = settingsScroll_ + i, y = y0 + i * rowH;
    const auto& r = rows[static_cast<size_t>(idx)];
    bool on = idx == settingsSel_;
    c.fillRound(5, y, kW - 16, rowH - 2, 5, on ? th::raised : th::surface);
    c.text(13, y + 1, r.label, fSmall(), th::text);
    int xr = kW - 20;
    if (r.action) drawIcon(c, Icon::Play, xr - 7, y + 5, 7, on ? th::accent : th::text3);
    else if (r.value == "On" || r.value == "Off") {
      bool v = r.value == "On";
      c.fillRound(xr - 24, y + 3, 24, 11, 5.5f, v ? th::good : th::off);
      c.fillCircle(v ? xr - 6 : xr - 18, y + 8.5f, 4, th::text);
    } else if (r.label == "Volume") {
      for (int k = 0; k < 3; k++) c.fillRound(xr - 30 + k * 11, y + 9 - k * 2, 8, 4 + k * 2, 1.5f, k < cfg_.volume ? th::accent : th::off);
    } else {
      std::string v = r.value;
      int w = Canvas::textW(v, fSmall());
      c.text(xr - w, y + 1, v, fSmall(), on ? th::accent : th::text2);
      if (on) { c.text(xr - w - 10, y + 1, "<", fSmall(), th::text3); c.text(xr + 3, y + 1, ">", fSmall(), th::text3); }
    }
  }
  scrollbar(c, kW - 7, y0, visible * rowH - 2, settingsScroll_, visible, n);
  drawFooter(c, {{"^v", "Choose"}, {"<>", "Change"}, {"Esc", "Save"}});
}

void App::drawHelp(Canvas& c) {
  drawStatusBar(c, "Keys", now_);
  struct K { const char* k; const char* d; } keys[] = {
      {"Arrows", "Move (also F X Z C)"}, {"OK", "Select (Enter or Space)"}, {"Esc", "Back, hold to exit"},
      {"Q", "Quick Check"}, {"A", "Full Audit"}, {"D", "Devices"}, {"W", "Wi-Fi survey"}, {"M", "Live monitor"},
      {"R", "Results / re-run"}, {"S", "Settings / share"}, {"P", "Switch Home / Pro mode"}};
  int y = 22;
  for (int i = 0; i < 11; i++) {
    int col = i < 6 ? 0 : 1;
    int row = i < 6 ? i : i - 6;
    int x = 8 + col * 158;
    int yy = y + row * 21;
    int w = keycap(c, x, yy + 2, keys[i].k);
    c.text(x + w + 6, yy, Canvas::fit(keys[i].d, 150 - w - 8, fTiny()), fTiny(), th::text2);
  }
  drawFooter(c, {{"Esc", "Back"}});
}

void App::drawAbout(Canvas& c) {
  drawStatusBar(c, "About", now_);
  drawLogo(c, 10, 24, 30);
  c.text(48, 22, "NetPulse 1.0.2", fTitle(), th::text);
  c.text(48, 41, "Network diagnostics for M5Stack CardputerZero", fTiny(), th::text2);
  int y = 60;
  for (auto& l : Canvas::wrap("Tests link, LLDP/CDP, DHCP, ARP, ping, DNS, traceroute, MTU, IPv6, device discovery (mDNS, SSDP, NetBIOS), open services, Wi-Fi channels, speed and bufferbloat.", kW - 20, fTiny())) { c.text(10, y, l, fTiny(), th::text2); y += 12; }
  for (auto& l : Canvas::wrap("Speed test: speed.cloudflare.com. Vendor data: IEEE registry. Fonts: Inter (OFL), DejaVu Sans Mono. QR codes: Nayuki (MIT).", kW - 20, fTiny())) { c.text(10, y, l, fTiny(), th::text3); y += 12; }
  c.text(10, y + 2, "Only test networks you own or are authorised to test.", fTiny(), th::warn);
  y += 12;
  drawFooter(c, {{"Esc", "Back"}});
}

}  // namespace np
