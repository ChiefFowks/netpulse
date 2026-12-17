// Renders every NetPulse screen with sample data to PPM files, for checking layout without a device
// and for the store screenshots.   ./build/ui_shot OUTDIR
#include <cstdio>
#include <string>
#include "../app/ui.h"
#include "../net/demo.h"

using namespace np;

int main(int argc, char** argv) {
  std::string dir = argc > 1 ? argv[1] : ".";
  OuiDb oui;
  oui.add("A040A0", "Netgear");
  AppConfig cfg;
  cfg.acceptedNotice = true;
  cfg.sound = false;
  Canvas c;
  int n = 0;
  auto shot = [&](App& a, const std::string& name, uint32_t t = 100000) { a.render(c, t); c.savePpm(dir + "/" + name + ".ppm"); n++; };
  auto mk = [&](bool pro) {
    cfg.proMode = pro;
    auto* a = new App(cfg, "/tmp/netpulse-shot", oui);
    a->status.iface = "eth0"; a->status.ip = "192.168.1.57"; a->status.wired = a->status.carrier = true; a->status.speedMbps = 100;
    a->status.battery = 82; a->status.clock = "14:52";
    return a;
  };
  Results demo = demoResults(true);
  // ---------- Home mode
  {
    App* a = mk(false);
    a->goTo(Screen::Splash); a->tick(1000); a->render(c, 1000 + 1100); c.savePpm(dir + "/00-splash.ppm"); n++;
    a->goTo(Screen::Welcome); shot(*a, "01-welcome");
    a->goTo(Screen::Home); shot(*a, "02-home-fresh");
    a->status.carrier = false; a->status.speedMbps = -1; a->status.ip = ""; shot(*a, "03-home-nocable", 100260);
    a->status.carrier = true; a->status.speedMbps = 100; a->status.ip = "192.168.1.57";
    RunSnapshot rs;
    rs.plan = Plan::Quick; rs.running = true; rs.progress = 0.58f; rs.current = 5; rs.startedMs = 1;
    const char* names[] = {"Network adapter", "Router", "Internet", "DNS", "Path & NAT", "IPv6", "Devices", "Speed", "Analysis"};
    for (int i = 0; i < 9; i++) { Step s; s.name = names[i]; s.status = i < 5 ? Status::Pass : i == 5 ? Status::Running : Status::NotRun; rs.steps.push_back(s); }
    rs.steps[0].detail = "eth0"; rs.steps[4].status = Status::Warn;
    rs.phase = "Checking IPv6";
    a->setFakeRun(rs); shot(*a, "04-running", 100300);
    rs.current = 7; rs.progress = 0.81f; rs.steps[5].status = Status::Pass; rs.steps[6].status = Status::Pass; rs.steps[7].status = Status::Running;
    rs.speedLive.phase = "download"; rs.speedLive.mbps = 93.4; rs.speedLive.pingMs = 41;
    for (int i = 0; i < 40; i++) rs.speedTrace.push_back(i < 6 ? i * 15.0 : 88 + (i * 37 % 9));
    rs.phase = "Download 93.4 Mbps";
    a->setFakeRun(rs); shot(*a, "05-running-speed", 100300);
    a->loadResults(demo, Plan::Full); shot(*a, "06-results-overview");
    a->setTab(1); shot(*a, "07-results-fixes");
    a->goTo(Screen::FindingDetail); a->handleKey(KeyEvent{Key::None, 0}, 100000);
    a->goTo(Screen::Results); a->setTab(1); a->handleKey(KeyEvent{Key::Enter, 0}, 100000); shot(*a, "08-finding-detail");
    a->goTo(Screen::Results); a->setTab(2); a->setSel(0); shot(*a, "09-results-devices");
    a->setSel(8); a->handleKey(KeyEvent{Key::Enter, 0}, 100000); shot(*a, "10-device-detail");
    a->goTo(Screen::Results); a->setTab(3); a->setScroll(0); shot(*a, "11-results-details");
    a->setTab(4); a->setWifiBand(2); shot(*a, "12-results-wifi");
    a->setWifiBand(5); shot(*a, "12b-results-wifi5");
    a->setWifiBand(2);
    a->goTo(Screen::Home); shot(*a, "13-home-after");
    std::vector<MonitorSample> h;
    for (int i = 0; i < 120; i++) { MonitorSample s; s.gwMs = 0.7 + (i * 13 % 7) * 0.15; s.netMs = (i == 70 || i == 71) ? -1 : 11 + (i * 17 % 11) + (i > 95 && i < 102 ? 60 : 0); h.push_back(s); }
    Monitor::Stats st; st.samples = 312; st.gwAvg = 0.9; st.netAvg = 14.2; st.netLost = 2; st.outages = 1; st.spikes = 1; st.sinceMs = 0;
    a->setFakeMonitor(h, st); shot(*a, "14-monitor");
    a->goTo(Screen::Share); shot(*a, "15-share-off");
    a->goTo(Screen::Settings); shot(*a, "16-settings");
    a->goTo(Screen::Help); shot(*a, "17-help");
    a->goTo(Screen::Home); a->setConfirm(1); shot(*a, "18-confirm-quit"); a->setConfirm(0);
    a->goTo(Screen::About); shot(*a, "19-about");
    delete a;
  }
  // ---------- Pro mode
  {
    App* a = mk(true);
    a->goTo(Screen::Home); shot(*a, "20-pro-home");
    a->loadResults(demo, Plan::Full);
    const char* tabs[] = {"summary", "findings", "link", "dhcp", "dns", "path", "hosts", "wifi", "perf"};
    for (int t = 0; t < 9; t++) { a->goTo(Screen::Results); a->setTab(t); a->setSel(0); a->setScroll(0); shot(*a, std::string("2") + std::to_string(1 + t / 10) + "-pro-" + std::to_string(t) + "-" + tabs[t]); }
    a->goTo(Screen::Results); a->setTab(1); a->setSel(0); a->handleKey(KeyEvent{Key::Enter, 0}, 100000); shot(*a, "30-pro-finding");
    a->goTo(Screen::Results); a->setTab(6); a->setSel(8); a->handleKey(KeyEvent{Key::Enter, 0}, 100000); shot(*a, "31-pro-device");
    a->goTo(Screen::Results); a->setTab(2); a->setScroll(14); shot(*a, "32-pro-link-scrolled");
    a->goTo(Screen::Results); a->setTab(7); a->setScroll(0); a->setWifiBand(5); shot(*a, "33-pro-wifi5");
    delete a;
  }
  // ---------- healthy network
  {
    App* a = mk(false);
    a->loadResults(demoResults(false), Plan::Quick); shot(*a, "40-healthy-overview");
    delete a;
  }
  std::printf("%d screens\n", n);
  return 0;
}
