#include "platform.h"
#include <dirent.h>
#include <fcntl.h>
#include <linux/fb.h>
#include <linux/input.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include "../net/sys.h"

namespace np {

std::string homeDir() { const char* h = std::getenv("HOME"); return h && *h ? h : "/tmp"; }
bool makeDirs(const std::string& path) {
  std::string cur;
  for (size_t i = 0; i <= path.size(); i++) {
    if (i == path.size() || path[i] == '/') { if (!cur.empty() && ::mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) return false; }
    if (i < path.size()) cur += path[i];
  }
  return true;
}

// ---------------------------------------------------------------- framebuffer
static std::string findPanel() {
  if (::access("/dev/fb_lcd", F_OK) == 0) return "/dev/fb_lcd";
  std::ifstream f("/proc/fb");
  std::string line;
  while (std::getline(f, line))
    if (line.find("st7789") != std::string::npos) return "/dev/fb" + std::to_string(std::atoi(line.c_str()));
  return "/dev/fb0";
}

bool Framebuffer::open(const std::string& want) {
  std::string path = want.empty() ? findPanel() : want;
  // The launcher hands the screen to external programs through this lock (see APPLaunch packaging guide).
  lockFd_ = ::open("/tmp/M5CardputerZero-APPLaunch_fcntl.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0666);
  if (lockFd_ >= 0) {
    for (int i = 0; i < 40; i++) { if (::flock(lockFd_, LOCK_EX | LOCK_NB) == 0) break; ::usleep(50000); }
  }
  fd_ = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
  if (fd_ < 0) { err_ = path + ": " + std::strerror(errno); close(); return false; }
  fb_var_screeninfo v;
  fb_fix_screeninfo f;
  if (::ioctl(fd_, FBIOGET_VSCREENINFO, &v) < 0 || ::ioctl(fd_, FBIOGET_FSCREENINFO, &f) < 0) { err_ = "cannot query framebuffer"; close(); return false; }
  if (v.bits_per_pixel != 16 || v.xres < static_cast<unsigned>(kW) || v.yres < static_cast<unsigned>(kH)) {
    err_ = "unsupported display " + std::to_string(v.xres) + "x" + std::to_string(v.yres) + "@" + std::to_string(v.bits_per_pixel);
    close();
    return false;
  }
  stride_ = f.line_length;
  len_ = stride_ * v.yres;
  void* m = ::mmap(nullptr, len_, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
  if (m == MAP_FAILED) { err_ = std::string("mmap: ") + std::strerror(errno); close(); return false; }
  mem_ = static_cast<uint8_t*>(m);
  return true;
}
void Framebuffer::close() {
  if (mem_) ::munmap(mem_, len_);
  mem_ = nullptr;
  if (fd_ >= 0) ::close(fd_);
  fd_ = -1;
  if (lockFd_ >= 0) { ::flock(lockFd_, LOCK_UN); ::close(lockFd_); }
  lockFd_ = -1;
}
void Framebuffer::present(const Canvas& c) {
  if (!mem_) return;
  uint64_t h = 1469598103934665603ull;
  const uint32_t* p = c.data();
  for (int i = 0; i < kW * kH; i++) h = (h ^ p[i]) * 1099511628211ull;
  if (h == lastHash_) return;
  lastHash_ = h;
  c.toRGB565(mem_, stride_);
}

// ---------------------------------------------------------------- keyboard
KeyEvent Keyboard::map(int code) {
  KeyEvent e;
  switch (code) {
    case KEY_UP: case KEY_SEMICOLON: case KEY_F: e.key = Key::Up; break;          // ; . , / carry the arrow legends; F X Z C as in Civ Zero
    case KEY_DOWN: case KEY_DOT: case KEY_X: e.key = Key::Down; break;
    case KEY_LEFT: case KEY_COMMA: case KEY_Z: e.key = Key::Left; break;
    case KEY_RIGHT: case KEY_SLASH: case KEY_C: e.key = Key::Right; break;
    case KEY_ENTER: case KEY_KPENTER: case KEY_SPACE: e.key = Key::Enter; break;
    case KEY_ESC: case KEY_GRAVE: case KEY_BACKSPACE: e.key = Key::Back; break;
    case KEY_TAB: e.key = Key::Tab; break;
    default: break;
  }
  static const char row1[] = "qwertyuiop", row2[] = "asdfghjkl", row3[] = "zxcvbnm";
  if (code >= KEY_Q && code <= KEY_P) e.ch = row1[code - KEY_Q];
  else if (code >= KEY_A && code <= KEY_L) e.ch = row2[code - KEY_A];
  else if (code >= KEY_Z && code <= KEY_M) e.ch = row3[code - KEY_Z];
  else if (code >= KEY_1 && code <= KEY_9) e.ch = static_cast<char>('1' + (code - KEY_1));
  else if (code == KEY_0) e.ch = '0';
  if (e.key == Key::None && e.ch) e.key = Key::Char;
  return e;
}

bool Keyboard::open() {
  DIR* d = ::opendir("/sys/class/input");
  if (!d) { err_ = "no /sys/class/input"; return false; }
  std::string found;
  while (dirent* e = ::readdir(d)) {
    std::string n = e->d_name;
    if (n.compare(0, 5, "event") != 0) continue;
    std::ifstream f("/sys/class/input/" + n + "/device/name");
    std::string name;
    std::getline(f, name);
    if (name.find("tca8418") != std::string::npos) { found = "/dev/input/" + n; break; }
  }
  ::closedir(d);
  if (found.empty() && ::access("/dev/input/by-path/platform-3f804000.i2c-event", F_OK) == 0) found = "/dev/input/by-path/platform-3f804000.i2c-event";
  if (found.empty()) { err_ = "keyboard (tca8418) not found"; return false; }
  fd_ = ::open(found.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd_ < 0) { err_ = found + ": " + std::strerror(errno) + " (user must be in the input group)"; return false; }
  ::ioctl(fd_, EVIOCGRAB, 1);
  return true;
}
void Keyboard::close() {
  if (fd_ >= 0) { ::ioctl(fd_, EVIOCGRAB, 0); ::close(fd_); }
  fd_ = -1;
}
std::vector<KeyEvent> Keyboard::poll() {
  std::vector<KeyEvent> out;
  if (fd_ < 0) return out;
  input_event ev[32];
  for (;;) {
    ssize_t n = ::read(fd_, ev, sizeof ev);
    if (n <= 0) break;
    for (size_t i = 0; i < static_cast<size_t>(n) / sizeof(input_event); i++)
      if (ev[i].type == EV_KEY) {
        KeyEvent e = map(ev[i].code);
        if (e.key == Key::None) continue;
        if (ev[i].value == 0) { if (e.key == Key::Back) { e.release = true; out.push_back(e); } continue; }
        e.repeat = ev[i].value == 2;
        out.push_back(e);
      }
  }
  return out;
}

// ---------------------------------------------------------------- sound
std::vector<int16_t> synthTone(Tone t, int volume, int rate) {
  struct N { double f, dur; };
  static const N start[] = {{880, 0.06}}, good[] = {{784, 0.09}, {988, 0.09}, {1319, 0.18}},   // G5 B5 E6: bright, resolved
                 issues[] = {{880, 0.12}, {698, 0.2}}, bad[] = {{392, 0.16}, {294, 0.3}}, click[] = {{1600, 0.015}};
  const N* notes = start;
  size_t count = 1;
  switch (t) {
    case Tone::Start: notes = start; count = 1; break;
    case Tone::Good: notes = good; count = 3; break;
    case Tone::Issues: notes = issues; count = 2; break;   // A5 F5: "look at this"
    case Tone::Bad: notes = bad; count = 2; break;         // low, falling
    case Tone::Click: notes = click; count = 1; break;
  }
  double amp = volume <= 0 ? 0 : 3000.0 * volume;
  std::vector<int16_t> pcm;
  for (size_t k = 0; k < count; k++) {
    const N& n = notes[k];
    int len = static_cast<int>(n.dur * rate);
    for (int i = 0; i < len; i++) {
      double tt = static_cast<double>(i) / rate;
      double env = std::min(1.0, i / (0.004 * rate)) * std::exp(-3.0 * tt / n.dur);
      double s = std::sin(2 * M_PI * n.f * tt) + 0.25 * std::sin(4 * M_PI * n.f * tt);
      pcm.push_back(static_cast<int16_t>(amp * env * s));
    }
    for (int i = 0; i < rate / 100; i++) pcm.push_back(0);
  }
  return pcm;
}

std::vector<uint8_t> wavBytes(const std::vector<int16_t>& pcm, int rate) {
  std::vector<uint8_t> w;
  auto u32 = [&](uint32_t v) { for (int i = 0; i < 4; i++) w.push_back(static_cast<uint8_t>(v >> (8 * i))); };
  auto u16 = [&](uint16_t v) { w.push_back(static_cast<uint8_t>(v)); w.push_back(static_cast<uint8_t>(v >> 8)); };
  uint32_t data = static_cast<uint32_t>(pcm.size() * 2);
  w.insert(w.end(), {'R', 'I', 'F', 'F'}); u32(36 + data);
  w.insert(w.end(), {'W', 'A', 'V', 'E', 'f', 'm', 't', ' '}); u32(16); u16(1); u16(1); u32(static_cast<uint32_t>(rate)); u32(static_cast<uint32_t>(rate * 2)); u16(2); u16(16);
  w.insert(w.end(), {'d', 'a', 't', 'a'}); u32(data);
  for (int16_t s : pcm) u16(static_cast<uint16_t>(s));
  return w;
}

Speaker::Speaker(std::string device) { devices_.push_back(std::move(device)); devices_.push_back("default"); }
Speaker::~Speaker() { if (pid_ > 0) { ::kill(pid_, SIGKILL); ::waitpid(pid_, nullptr, WNOHANG); } }
void Speaker::reap() {
  if (pid_ <= 0) return;
  int st = 0;
  if (::waitpid(pid_, &st, WNOHANG) == pid_) {
    pid_ = 0;
    if (!(WIFEXITED(st) && WEXITSTATUS(st) == 0) && devIdx_ + 1 < devices_.size()) devIdx_++;
  }
}
void Speaker::play(Tone t, int volume) {
  reap();
  if (volume <= 0) return;
  if (pid_ > 0) { ::kill(pid_, SIGKILL); ::waitpid(pid_, nullptr, WNOHANG); pid_ = 0; }   // never block the UI on a stuck aplay
  std::string file = "/tmp/netpulse-tone-" + std::to_string(static_cast<int>(t)) + "-" + std::to_string(volume) + ".wav";
  struct stat st;
  if (::stat(file.c_str(), &st) != 0) {
    auto w = wavBytes(synthTone(t, volume));
    FILE* f = std::fopen(file.c_str(), "wb");
    if (!f) return;
    std::fwrite(w.data(), 1, w.size(), f);
    std::fclose(f);
  }
  pid_t p = ::fork();
  if (p == 0) {
    int dn = ::open("/dev/null", O_RDWR);
    if (dn >= 0) { ::dup2(dn, 0); ::dup2(dn, 1); ::dup2(dn, 2); }
    ::execlp("aplay", "aplay", "-q", "-D", devices_[devIdx_].c_str(), file.c_str(), static_cast<char*>(nullptr));
    ::_exit(127);
  }
  pid_ = p > 0 ? p : 0;
}

// ---------------------------------------------------------------- battery
static std::string batteryDir() {
  DIR* d = ::opendir("/sys/class/power_supply");
  if (!d) return "";
  std::string res;
  while (dirent* e = ::readdir(d)) {
    std::string n = e->d_name;
    if (n[0] == '.') continue;
    if (trim(readFile("/sys/class/power_supply/" + n + "/type", 64)) == "Battery") { res = "/sys/class/power_supply/" + n; break; }
  }
  ::closedir(d);
  return res;
}
int batteryPercent() {
  static std::string dir = batteryDir();
  if (dir.empty()) return -1;
  std::string v = trim(readFile(dir + "/capacity", 32));
  return v.empty() ? -1 : std::atoi(v.c_str());
}
bool charging() {
  static std::string dir = batteryDir();
  return !dir.empty() && trim(readFile(dir + "/status", 32)) == "Charging";
}

}  // namespace np
