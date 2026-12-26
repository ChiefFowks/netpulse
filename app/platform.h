// CardputerZero device glue: LCD framebuffer, keyboard (evdev), speaker (aplay), battery.
// Based on the Civ Zero platform layer, plus the APPLaunch framebuffer lock and RGB888->RGB565 dithering.
#pragma once
#include <string>
#include <vector>
#include "gfx.h"

namespace np {

enum class Key : uint8_t { None, Up, Down, Left, Right, Enter, Back, Tab, Char };
struct KeyEvent {
  Key key = Key::None;
  char ch = 0;            // lower-case letter/digit for shortcuts (also set for Char)
  bool repeat = false;    // auto-repeat while the key is held down
  bool release = false;   // key let go (reported for Back only, to time "hold Esc to exit")
};

class Framebuffer {
 public:
  ~Framebuffer() { close(); }
  bool open(const std::string& path = "");      // "" = find the ST7789 panel like the launcher does
  void close();
  bool isOpen() const { return mem_ != nullptr; }
  void present(const Canvas& c);                // converts + copies only when the picture changed
  const std::string& error() const { return err_; }
 private:
  int fd_ = -1, lockFd_ = -1;
  uint8_t* mem_ = nullptr;
  size_t len_ = 0, stride_ = 0;
  uint64_t lastHash_ = 0;
  std::string err_;
};

class Keyboard {
 public:
  ~Keyboard() { close(); }
  bool open();                                  // the built-in "tca8418" keypad, grabbed exclusively
  void close();
  bool isOpen() const { return fd_ >= 0; }
  std::vector<KeyEvent> poll();
  const std::string& error() const { return err_; }
  static KeyEvent map(int linuxCode);
 private:
  int fd_ = -1;
  std::string err_;
};

enum class Tone : uint8_t { Start, Good, Issues, Bad, Click };
class Speaker {
 public:
  explicit Speaker(std::string device);
  ~Speaker();
  void play(Tone t, int volume);
  void reap();
 private:
  std::vector<std::string> devices_;
  size_t devIdx_ = 0;
  int pid_ = 0;
};
std::vector<int16_t> synthTone(Tone t, int volume, int rate = 22050);
std::vector<uint8_t> wavBytes(const std::vector<int16_t>& pcm, int rate = 22050);

int batteryPercent();                           // -1 unknown
bool charging();
std::string homeDir();
bool makeDirs(const std::string& path);

}  // namespace np
