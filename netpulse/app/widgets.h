// Reusable drawing pieces shared by all screens.
#pragma once
#include <deque>
#include <string>
#include <vector>
#include "../net/model.h"
#include "../net/sys.h"
#include "gfx.h"
#include "icons.h"

namespace np {

inline Color sevColor(Severity s) { return s == Severity::Critical ? th::bad : s == Severity::Warn ? th::warn : s == Severity::Good ? th::good : th::info; }
inline Icon sevIcon(Severity s) { return s == Severity::Critical ? Icon::Cross : s == Severity::Warn ? Icon::Warn : s == Severity::Good ? Icon::Check : Icon::Info; }
inline Color scoreColor(int s) { return s < 0 ? th::off : s >= 88 ? th::good : s >= 65 ? th::warn : th::bad; }
inline Color statusColor(Status s) {
  switch (s) {
    case Status::Pass: return th::good;
    case Status::Warn: return th::warn;
    case Status::Fail: return th::bad;
    case Status::Running: return th::accent;
    default: return th::off;
  }
}
inline Icon catIcon(Category c) {
  switch (c) {
    case Category::Connection: return Icon::Ethernet;
    case Category::Internet: return Icon::Globe;
    case Category::Speed: return Icon::Gauge;
    case Category::Devices: return Icon::Devices;
    case Category::Security: return Icon::Shield;
    case Category::WiFi: return Icon::Wifi;
  }
  return Icon::Info;
}
inline Icon kindIcon(const std::string& k) {
  if (k == "Router") return Icon::Router;
  if (k == "Network") return Icon::Switch;
  if (k == "Phone") return Icon::Phone;
  if (k == "Computer") return Icon::Laptop;
  if (k == "TV") return Icon::Tv;
  if (k == "Speaker") return Icon::Speaker;
  if (k == "Printer") return Icon::Printer;
  if (k == "Camera") return Icon::Camera;
  if (k == "SmartHome") return Icon::Lightbulb;
  if (k == "NAS") return Icon::Server;
  if (k == "Console") return Icon::Plug;
  if (k == "Self") return Icon::Chip;
  return Icon::Question;
}

// App mark: rounded square with a gradient and a heartbeat line; `draw` 0..1 animates the line.
inline void drawLogo(Canvas& c, float x, float y, float s, float draw = 1) {
  int n = static_cast<int>(s);
  for (int j = 0; j < n; j++) {
    Color row = lerp(th::accent, th::accent2, static_cast<float>(j) / std::max(1, n - 1));
    for (int i = 0; i < n; i++) {
      float d = Canvas::sdRound(x + i + 0.5f, y + j + 0.5f, x, y, s, s, s * 0.26f);
      if (d < 0.5f) c.blend(static_cast<int>(x) + i, static_cast<int>(y) + j, lerp(row, th::accent2, static_cast<float>(i) / std::max(1, n - 1) * 0.35f), std::min(1.f, 0.5f - d));
    }
  }
  const float px[] = {0.10f, 0.32f, 0.44f, 0.60f, 0.72f, 0.90f};
  const float py[] = {0.56f, 0.56f, 0.24f, 0.82f, 0.48f, 0.48f};
  float t = s * 0.085f;
  float total = 5 * draw;
  for (int k = 0; k < 5; k++) {
    float f = std::max(0.f, std::min(1.f, total - k));
    if (f <= 0) break;
    float x0 = x + px[k] * s, y0 = y + py[k] * s, x1 = x + px[k + 1] * s, y1 = y + py[k + 1] * s;
    c.line(x0, y0, x0 + (x1 - x0) * f, y0 + (y1 - y0) * f, t, rgb(6, 16, 28));
  }
}

inline int keycap(Canvas& c, int x, int y, const std::string& k) {
  int w = std::max(13, Canvas::textW(k, fTiny()) + 8);
  c.fillRound(x, y, w, 11, 3, th::raised);
  c.hline(x + 2, y + 10, w - 4, th::bg, 0.5f);
  c.textC(x + w / 2, y - 1, k, fTiny(), th::text);
  return w;
}

inline int chip(Canvas& c, int x, int y, const std::string& t, Color fg, Color bg, const FontData& f = fTiny()) {
  int w = Canvas::textW(t, f) + 10;
  int h = Canvas::lineH(f) + 1;
  c.fillRound(x, y, w, h, h / 2.f, bg);
  c.textC(x + w / 2, y, t, f, fg);
  return w;
}

inline void scoreRing(Canvas& c, float cx, float cy, float r, float t, int score, const std::string& grade, float anim = 1) {
  c.arc(cx, cy, r, t, 0, 360, th::surface2);
  if (score >= 0) {
    float sweep = 360.f * std::max(0.f, std::min(1.f, score / 100.f * anim));
    if (sweep > 1) c.arc(cx, cy, r, t, 0, sweep, scoreColor(score));
  }
  const FontData& f = r >= 30 ? fLarge() : fTitle();
  c.textC(static_cast<int>(cx), static_cast<int>(cy) - Canvas::lineH(f) / 2 - 1, grade, f, th::text);
}

inline void spinner(Canvas& c, float cx, float cy, float r, uint32_t nowMs, Color col = th::accent) {
  float a = (nowMs % 900) / 900.f * 360.f;
  c.arc(cx, cy, r, 1.6f, a, a + 250, col);
}

inline void scrollbar(Canvas& c, int x, int y, int h, int offset, int visible, int total) {
  if (total <= visible || total <= 0) return;
  c.fillRound(x, y, 3, h, 1.5f, th::surface2);
  int th_ = std::max(8, h * visible / total);
  int ty = y + (h - th_) * offset / std::max(1, total - visible);
  c.fillRound(x, ty, 3, th_, 1.5f, th::text3);
}

// Line chart of values (negative = gap/loss marker). maxV <= 0: autoscale.
inline void sparkline(Canvas& c, int x, int y, int w, int h, const std::vector<double>& v, Color col, double maxV = 0, bool fill = true) {
  if (v.empty()) return;
  double mx = maxV;
  if (mx <= 0) { for (double d : v) mx = std::max(mx, d); mx = mx <= 0 ? 1 : mx * 1.15; }
  int n = static_cast<int>(v.size());
  float step = n > 1 ? static_cast<float>(w - 1) / (n - 1) : 0;
  float px = -1, py = -1;
  for (int i = 0; i < n; i++) {
    float X = x + i * step;
    if (v[static_cast<size_t>(i)] < 0) { c.fillRect(static_cast<int>(X), y + h - 3, std::max(1, static_cast<int>(step)), 3, th::bad); px = -1; continue; }
    float Y = y + h - 1 - static_cast<float>(std::min(1.0, v[static_cast<size_t>(i)] / mx)) * (h - 2);
    if (fill) for (int yy = static_cast<int>(Y); yy < y + h; yy++) c.fillRect(static_cast<int>(X), yy, std::max(1, static_cast<int>(step + 1)), 1, col, 0.12f);
    if (px >= 0) c.line(px, py, X, Y, 1.5f, col);
    px = X; py = Y;
  }
}

inline std::string msText(double ms) {
  if (ms < 0) return NP_DASH;
  if (ms < 10) return fmt("%.1f", ms);
  return std::to_string(static_cast<int>(ms + 0.5));
}

}  // namespace np
