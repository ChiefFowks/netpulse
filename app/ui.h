// NetPulse user interface: every screen, both modes (Home = plain-English, Pro = technical), key handling.
// Pure logic + drawing into a Canvas (no framebuffer / evdev / sound here), so it renders identically in tests.
#pragma once
#include <functional>
#include <memory>
#include <string>
#include <vector>
#include "../net/httpd.h"
#include "../net/inventory.h"
#include "../net/runner.h"
#include "config.h"
#include "gfx.h"
#include "platform.h"

namespace np {

enum class Screen : uint8_t { Splash, Welcome, Home, Running, Results, FindingDetail, DeviceDetail, Monitor, Share, Settings, Help, About };
enum class UiEvent : uint8_t { None, Quit, SaveConfig, SoundStart, SoundGood, SoundIssues, SoundBad, SoundClick };

struct DeviceStatus {                 // live header info, refreshed by the app loop
  std::string iface, ip;
  bool wired = false, carrier = false, wifi = false;
  int speedMbps = -1;
  int battery = -1;
  bool charging = false;
  std::string clock;                  // "14:52"
};

class App {
 public:
  App(AppConfig& cfg, const std::string& dataDir, const OuiDb& oui);
  ~App();

  void handleKey(const KeyEvent& k, uint32_t nowMs);
  void tick(uint32_t nowMs);                         // background work (runner completion etc.)
  void render(Canvas& c, uint32_t nowMs);
  bool animating() const;                            // true while something on screen moves (render faster)
  std::vector<UiEvent> takeEvents() { auto e = std::move(events_); events_.clear(); return e; }

  DeviceStatus status;
  // testing / demo hooks
  void loadResults(const Results& r, Plan p);        // jump to the results screen with these results
  void goTo(Screen s) { screen_ = s; }
  void setTab(int t) { tab_ = t; }
  void setSel(int s) { sel_ = s; }
  void setScroll(int s) { scroll_ = s; }
  void setFakeRun(const RunSnapshot& s) { fakeRun_ = std::make_unique<RunSnapshot>(s); screen_ = Screen::Running; }
  void setFakeMonitor(const std::vector<MonitorSample>& h, const Monitor::Stats& st) { fakeMon_ = h; fakeMonStats_ = st; screen_ = Screen::Monitor; }
  void setConfirm(int which) { confirm_ = which; }
  void setWifiBand(int b) { wifiBand_ = b; }
  Screen screen() const { return screen_; }
  bool hasResults() const { return haveResults_; }
  const Results& results() const { return res_; }
  bool quitRequested() const { return quit_; }
  bool escHeld() const { return escDownAt_ != 0; }

 private:
  // navigation
  void startPlan(Plan p);
  void openResults();
  void back();
  void emit(UiEvent e) { events_.push_back(e); }
  std::vector<std::string> tabNames() const;
  int tabCount() const { return static_cast<int>(tabNames().size()); }
  std::string tabId() const;
  int listLen() const;                               // rows in the current list (for selection bounds)

  // drawing helpers
  void drawStatusBar(Canvas& c, const std::string& title, uint32_t nowMs);
  void drawFooter(Canvas& c, const std::vector<std::pair<std::string, std::string>>& hints);
  void drawTabs(Canvas& c, int y);
  void drawConfirm(Canvas& c);

  // screens
  void drawSplash(Canvas& c, uint32_t nowMs);
  void drawWelcome(Canvas& c);
  void drawHome(Canvas& c, uint32_t nowMs);
  void drawHomeHome(Canvas& c, uint32_t nowMs);
  void drawHomePro(Canvas& c, uint32_t nowMs);
  void drawRunning(Canvas& c, uint32_t nowMs);
  void drawResults(Canvas& c, uint32_t nowMs);
  void drawFindingDetail(Canvas& c);
  void drawDeviceDetail(Canvas& c);
  void drawMonitor(Canvas& c, uint32_t nowMs);
  void drawShare(Canvas& c);
  void drawSettings(Canvas& c);
  void drawHelp(Canvas& c);
  void drawAbout(Canvas& c);

  // result tabs
  void tabOverview(Canvas& c, int y0, int y1, uint32_t nowMs);
  void tabFindings(Canvas& c, int y0, int y1);
  void tabDevices(Canvas& c, int y0, int y1);
  void tabDetails(Canvas& c, int y0, int y1);
  void tabLink(Canvas& c, int y0, int y1);
  void tabDhcp(Canvas& c, int y0, int y1);
  void tabDns(Canvas& c, int y0, int y1);
  void tabPath(Canvas& c, int y0, int y1);
  void tabWifi(Canvas& c, int y0, int y1);
  void tabSpeed(Canvas& c, int y0, int y1);

  // settings model
  struct SettingRow { std::string label, value; std::function<void(int)> change; bool action = false; };
  std::vector<SettingRow> settingRows();
  std::vector<Finding> visibleFindings() const;
  std::vector<const Host*> visibleHosts() const;

  AppConfig& cfg_;
  std::string dataDir_;
  const OuiDb& oui_;
  Runner runner_;
  Monitor monitor_;
  ReportServer server_;
  Screen screen_ = Screen::Splash;
  Screen beforeHelp_ = Screen::Home;
  uint32_t splashUntil_ = 0;
  int homeSel_ = 0, proSel_ = 0, proScroll_ = 0;
  int tab_ = 0, sel_ = 0, scroll_ = 0;
  int settingsSel_ = 0, settingsScroll_ = 0;
  int welcomeSel_ = 0;
  int confirm_ = 0;                                  // 0 none, 1 quit, 2 stop test, 3 reset baselines
  bool quit_ = false;
  bool haveResults_ = false;
  Results res_;
  Plan lastPlan_ = Plan::Quick;
  std::string lastReport_;
  int detailIdx_ = 0;
  int wifiBand_ = 2;
  uint32_t escDownAt_ = 0;                           // when Esc went down (hold Esc = exit), 0 = not held
  static constexpr uint32_t kEscHoldMs = 1500;                                 // band shown on the Wi-Fi tab
  std::unique_ptr<RunSnapshot> fakeRun_;
  std::vector<MonitorSample> fakeMon_;
  Monitor::Stats fakeMonStats_;
  std::vector<UiEvent> events_;
  uint32_t now_ = 0;
  std::string toast_;
  uint32_t toastUntil_ = 0;
};

}  // namespace np
