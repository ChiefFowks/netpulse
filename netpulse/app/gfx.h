// Software canvas for the CardputerZero LCD (320x170). Draws in 24-bit colour with anti-aliased shapes and
// proportional anti-aliased text, then converts to the panel's RGB565 with ordered dithering (smooth gradients).
// No dependencies, so the whole UI renders identically on a PC (tests, screenshots) and on the device.
#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include "font_data.h"

namespace np {

constexpr int kW = 320, kH = 170;
using Color = uint32_t;  // 0x00RRGGBB

constexpr Color rgb(int r, int g, int b) { return (static_cast<uint32_t>(r) << 16) | (static_cast<uint32_t>(g) << 8) | static_cast<uint32_t>(b); }
inline int cr(Color c) { return (c >> 16) & 255; }
inline int cg(Color c) { return (c >> 8) & 255; }
inline int cb(Color c) { return c & 255; }
inline Color lerp(Color a, Color b, float t) {
  t = t < 0 ? 0 : t > 1 ? 1 : t;
  return rgb(static_cast<int>(cr(a) + (cr(b) - cr(a)) * t + 0.5f), static_cast<int>(cg(a) + (cg(b) - cg(a)) * t + 0.5f),
             static_cast<int>(cb(a) + (cb(b) - cb(a)) * t + 0.5f));
}

// Theme: a calm dark "instrument" look. Status colours are reserved for meaning (good / warn / bad).
namespace th {
constexpr Color bg = rgb(9, 12, 19), bg2 = rgb(13, 17, 27), surface = rgb(20, 26, 38), surface2 = rgb(28, 35, 50), raised = rgb(36, 45, 63),
                border = rgb(44, 54, 74), text = rgb(236, 240, 247), text2 = rgb(158, 168, 186), text3 = rgb(98, 110, 132),
                accent = rgb(56, 189, 248), accent2 = rgb(45, 212, 191), pro = rgb(167, 139, 250),
                good = rgb(52, 211, 153), warn = rgb(251, 191, 36), bad = rgb(248, 113, 113), info = rgb(96, 165, 250), off = rgb(71, 82, 104);
}

using font::FontData;
inline const FontData& fTiny() { return font::kTiny; }
inline const FontData& fSmall() { return font::kSmall; }
inline const FontData& fBody() { return font::kBody; }
inline const FontData& fTitle() { return font::kTitle; }
inline const FontData& fLarge() { return font::kLarge; }
inline const FontData& fHuge() { return font::kHuge; }
inline const FontData& fMono() { return font::kMono; }

// Special glyphs available in every font (mapped to control codes so strings stay plain ASCII bytes).
#define NP_BULLET "\x01"
#define NP_UP "\x02"
#define NP_DOWN "\x03"
#define NP_DEG "\x04"
#define NP_DASH "\x05"
#define NP_MICRO "\x06"
#define NP_ARROW "\x07"
#define NP_ELLIPSIS "\x08"

class Canvas {
 public:
  explicit Canvas(int w = kW, int h = kH) : w_(w), h_(h), px_(static_cast<size_t>(w) * h, th::bg) { resetClip(); }
  int w() const { return w_; }
  int h() const { return h_; }
  const uint32_t* data() const { return px_.data(); }
  Color get(int x, int y) const { return px_[static_cast<size_t>(y) * w_ + x]; }

  void clear(Color c = th::bg) { std::fill(px_.begin(), px_.end(), c); }
  void setClip(int x, int y, int w, int h) { cx0_ = std::max(0, x); cy0_ = std::max(0, y); cx1_ = std::min(w_, x + w); cy1_ = std::min(h_, y + h); }
  void resetClip() { cx0_ = 0; cy0_ = 0; cx1_ = w_; cy1_ = h_; }

  void blend(int x, int y, Color c, float a) {
    if (x < cx0_ || y < cy0_ || x >= cx1_ || y >= cy1_ || a <= 0.003f) return;
    uint32_t& d = px_[static_cast<size_t>(y) * w_ + x];
    d = a >= 0.997f ? c : lerp(d, c, a);
  }
  void fillRect(int x, int y, int w, int h, Color c, float a = 1) {
    int x0 = std::max(cx0_, x), y0 = std::max(cy0_, y), x1 = std::min(cx1_, x + w), y1 = std::min(cy1_, y + h);
    for (int j = y0; j < y1; j++)
      for (int i = x0; i < x1; i++) blend(i, j, c, a);
  }
  void hline(int x, int y, int w, Color c, float a = 1) { fillRect(x, y, w, 1, c, a); }
  void vline(int x, int y, int h, Color c, float a = 1) { fillRect(x, y, 1, h, c, a); }
  void vgrad(int x, int y, int w, int h, Color top, Color bottom, float a = 1) {
    for (int j = 0; j < h; j++) fillRect(x, y + j, w, 1, lerp(top, bottom, h > 1 ? static_cast<float>(j) / (h - 1) : 0), a);
  }
  void hgrad(int x, int y, int w, int h, Color left, Color right, float a = 1) {
    for (int i = 0; i < w; i++) fillRect(x + i, y, 1, h, lerp(left, right, w > 1 ? static_cast<float>(i) / (w - 1) : 0), a);
  }

  // Signed distance to a rounded rectangle (negative inside).
  static float sdRound(float px, float py, float x, float y, float w, float h, float r) {
    float hx = w * 0.5f, hy = h * 0.5f, cx = x + hx, cy = y + hy;
    r = std::min(r, std::min(hx, hy));
    float qx = std::fabs(px - cx) - hx + r, qy = std::fabs(py - cy) - hy + r;
    float ox = std::max(qx, 0.f), oy = std::max(qy, 0.f);
    return std::sqrt(ox * ox + oy * oy) + std::min(std::max(qx, qy), 0.f) - r;
  }
  void fillRound(float x, float y, float w, float h, float r, Color c, float a = 1) {
    int x0 = static_cast<int>(std::floor(x)), y0 = static_cast<int>(std::floor(y)), x1 = static_cast<int>(std::ceil(x + w)), y1 = static_cast<int>(std::ceil(y + h));
    for (int j = std::max(y0, cy0_); j < std::min(y1, cy1_); j++)
      for (int i = std::max(x0, cx0_); i < std::min(x1, cx1_); i++) {
        float d = sdRound(i + 0.5f, j + 0.5f, x, y, w, h, r);
        if (d < 0.5f) blend(i, j, c, a * std::min(1.f, 0.5f - d));
      }
  }
  void strokeRound(float x, float y, float w, float h, float r, float t, Color c, float a = 1) {
    int x0 = static_cast<int>(std::floor(x - 1)), y0 = static_cast<int>(std::floor(y - 1)), x1 = static_cast<int>(std::ceil(x + w + 1)), y1 = static_cast<int>(std::ceil(y + h + 1));
    for (int j = std::max(y0, cy0_); j < std::min(y1, cy1_); j++)
      for (int i = std::max(x0, cx0_); i < std::min(x1, cx1_); i++) {
        float d = std::fabs(sdRound(i + 0.5f, j + 0.5f, x + t * 0.5f, y + t * 0.5f, w - t, h - t, std::max(0.f, r - t * 0.5f))) - t * 0.5f;
        if (d < 0.5f) blend(i, j, c, a * std::min(1.f, 0.5f - d));
      }
  }
  void fillCircle(float cx, float cy, float r, Color c, float a = 1) { fillRound(cx - r, cy - r, r * 2, r * 2, r, c, a); }
  void strokeCircle(float cx, float cy, float r, float t, Color c, float a = 1) { strokeRound(cx - r, cy - r, r * 2, r * 2, r, t, c, a); }

  // Arc band centred on radius r, thickness t, from angle a0 to a1 (degrees, 0 = up, clockwise), round caps.
  void arc(float cx, float cy, float r, float t, float a0, float a1, Color c, float alpha = 1) {
    if (a1 < a0) std::swap(a0, a1);
    if (a1 - a0 < 0.01f) return;
    const float PI = 3.14159265f;
    float ro = r + t * 0.5f + 1;
    auto pt = [&](float deg, float& x, float& y) { float rad = deg * PI / 180.f; x = cx + std::sin(rad) * r; y = cy - std::cos(rad) * r; };
    float sx, sy, ex, ey; pt(a0, sx, sy); pt(a1, ex, ey);
    for (int j = static_cast<int>(cy - ro); j <= static_cast<int>(cy + ro); j++)
      for (int i = static_cast<int>(cx - ro); i <= static_cast<int>(cx + ro); i++) {
        float px = i + 0.5f - cx, py = j + 0.5f - cy;
        float ang = std::atan2(px, -py) * 180.f / PI; if (ang < 0) ang += 360;
        float d;
        bool inside = (a1 - a0 >= 360) || (ang >= a0 && ang <= a1) || (ang - 360 >= a0 && ang - 360 <= a1) || (ang + 360 >= a0 && ang + 360 <= a1);
        if (inside) d = std::fabs(std::sqrt(px * px + py * py) - r) - t * 0.5f;
        else {
          float d1 = std::hypot(i + 0.5f - sx, j + 0.5f - sy), d2 = std::hypot(i + 0.5f - ex, j + 0.5f - ey);
          d = std::min(d1, d2) - t * 0.5f;
        }
        if (d < 0.5f) blend(i, j, c, alpha * std::min(1.f, 0.5f - d));
      }
  }
  // Anti-aliased thick line with round caps.
  void line(float x0, float y0, float x1, float y1, float t, Color c, float a = 1) {
    float m = t * 0.5f + 1;
    int ix0 = static_cast<int>(std::floor(std::min(x0, x1) - m)), ix1 = static_cast<int>(std::ceil(std::max(x0, x1) + m));
    int iy0 = static_cast<int>(std::floor(std::min(y0, y1) - m)), iy1 = static_cast<int>(std::ceil(std::max(y0, y1) + m));
    float dx = x1 - x0, dy = y1 - y0, L2 = dx * dx + dy * dy;
    for (int j = std::max(iy0, cy0_); j < std::min(iy1, cy1_); j++)
      for (int i = std::max(ix0, cx0_); i < std::min(ix1, cx1_); i++) {
        float px = i + 0.5f - x0, py = j + 0.5f - y0;
        float u = L2 > 0 ? std::max(0.f, std::min(1.f, (px * dx + py * dy) / L2)) : 0;
        float d = std::hypot(px - u * dx, py - u * dy) - t * 0.5f;
        if (d < 0.5f) blend(i, j, c, a * std::min(1.f, 0.5f - d));
      }
  }
  void triangle(float x0, float y0, float x1, float y1, float x2, float y2, Color c, float a = 1) {
    int ix0 = static_cast<int>(std::floor(std::min({x0, x1, x2}))) - 1, ix1 = static_cast<int>(std::ceil(std::max({x0, x1, x2}))) + 1;
    int iy0 = static_cast<int>(std::floor(std::min({y0, y1, y2}))) - 1, iy1 = static_cast<int>(std::ceil(std::max({y0, y1, y2}))) + 1;
    auto edge = [](float ax, float ay, float bx, float by, float px, float py) {
      float ex = bx - ax, ey = by - ay, L = std::sqrt(ex * ex + ey * ey);
      return L > 0 ? ((px - ax) * ey - (py - ay) * ex) / L : 0.f;
    };
    float area = (x1 - x0) * (y2 - y0) - (x2 - x0) * (y1 - y0);
    float s = area > 0 ? 1.f : -1.f;
    for (int j = iy0; j <= iy1; j++)
      for (int i = ix0; i <= ix1; i++) {
        float px = i + 0.5f, py = j + 0.5f;
        float d = std::max({s * edge(x0, y0, x1, y1, px, py), s * edge(x1, y1, x2, y2, px, py), s * edge(x2, y2, x0, y0, px, py)});
        if (d < 0.5f) blend(i, j, c, a * std::min(1.f, 0.5f - d));
      }
  }

  // ---------------------------------------------------------------- text (y = top of the line box)
  static const font::Glyph* glyph(const FontData& f, unsigned char ch) {
    int idx = (ch >= 32 && ch <= 126) ? ch - 32 : (ch >= 1 && ch <= 8) ? 95 + (ch - 1) : '?' - 32;
    return idx < f.count ? &f.glyphs[idx] : &f.glyphs['?' - 32];
  }
  static int lineH(const FontData& f) { return f.ascent + f.descent; }
  static int textW(const std::string& s, const FontData& f) {
    int w = 0;
    for (unsigned char ch : s) w += glyph(f, ch)->adv;
    return w;
  }
  int text(int x, int y, const std::string& s, const FontData& f, Color c, float a = 1) {
    int base = y + f.ascent;
    for (unsigned char ch : s) {
      const font::Glyph* g = glyph(f, ch);
      const unsigned char* bits = f.bits + g->off;
      for (int j = 0; j < g->h; j++)
        for (int i = 0; i < g->w; i++) {
          int v = bits[j * g->w + i];
          if (v) blend(x + g->xoff + i, base + g->yoff + j, c, a * v / 255.f);
        }
      x += g->adv;
    }
    return x;
  }
  int textR(int xr, int y, const std::string& s, const FontData& f, Color c, float a = 1) { return text(xr - textW(s, f), y, s, f, c, a); }
  int textC(int xc, int y, const std::string& s, const FontData& f, Color c, float a = 1) { return text(xc - textW(s, f) / 2, y, s, f, c, a); }
  // Shorten with an ellipsis so the text fits maxW pixels.
  static std::string fit(const std::string& s, int maxW, const FontData& f) {
    if (textW(s, f) <= maxW) return s;
    std::string out = s;
    int ell = glyph(f, 8)->adv;
    while (!out.empty() && textW(out, f) + ell > maxW) out.pop_back();
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out + NP_ELLIPSIS;
  }
  // Greedy word wrap into lines no wider than maxW.
  static std::vector<std::string> wrap(const std::string& s, int maxW, const FontData& f) {
    std::vector<std::string> lines;
    std::string cur, word;
    auto flushWord = [&]() {
      if (word.empty()) return;
      std::string trial = cur.empty() ? word : cur + " " + word;
      if (textW(trial, f) <= maxW || cur.empty()) cur = trial;
      else { lines.push_back(cur); cur = word; }
      word.clear();
    };
    for (char ch : s) {
      if (ch == ' ') flushWord();
      else if (ch == '\n') { flushWord(); lines.push_back(cur); cur.clear(); }
      else word += ch;
    }
    flushWord();
    if (!cur.empty()) lines.push_back(cur);
    for (auto& l : lines) if (textW(l, f) > maxW) l = fit(l, maxW, f);
    return lines;
  }

  // ---------------------------------------------------------------- output
  // RGB565 with a 4x4 Bayer dither (removes banding on gradients). dst rows are `stride` bytes apart.
  void toRGB565(uint8_t* dst, size_t stride) const {
    static const int bayer[4][4] = {{0, 8, 2, 10}, {12, 4, 14, 6}, {3, 11, 1, 9}, {15, 7, 13, 5}};
    for (int y = 0; y < h_; y++) {
      uint16_t* row = reinterpret_cast<uint16_t*>(dst + y * stride);
      for (int x = 0; x < w_; x++) {
        Color c = px_[static_cast<size_t>(y) * w_ + x];
        int t = bayer[y & 3][x & 3];
        int r = std::min(255, cr(c) + t / 2), g = std::min(255, cg(c) + t / 4), b = std::min(255, cb(c) + t / 2);
        row[x] = static_cast<uint16_t>(((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3));
      }
    }
  }
  bool savePpm(const std::string& path) const {
    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) return false;
    std::fprintf(f, "P6\n%d %d\n255\n", w_, h_);
    for (Color c : px_) { unsigned char o[3] = {static_cast<unsigned char>(cr(c)), static_cast<unsigned char>(cg(c)), static_cast<unsigned char>(cb(c))}; std::fwrite(o, 1, 3, f); }
    std::fclose(f);
    return true;
  }

 private:
  int w_, h_;
  std::vector<uint32_t> px_;
  int cx0_ = 0, cy0_ = 0, cx1_ = 0, cy1_ = 0;
};

}  // namespace np
