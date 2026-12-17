// Vector icon set drawn with the canvas primitives (crisp at any size, no image files).
// Every icon fits a square box at (x, y) of side s.
#pragma once
#include "gfx.h"

namespace np {

enum class Icon : uint8_t {
  Ethernet, Globe, Gauge, Devices, Shield, Wifi, Server, Route, Pulse, Report, Gear, Switch, Check, Cross, Warn, Info,
  Play, Chip, Lock, Bolt, Phone, Laptop, Tv, Camera, Printer, Router, Speaker, Plug, Question, Clock, Home, Wrench, Search, Lightbulb
};

inline void drawIcon(Canvas& c, Icon ic, float x, float y, float s, Color col, float a = 1) {
  const float u = s / 16.f;  // design grid: 16 units
  auto X = [&](float v) { return x + v * u; };
  auto Y = [&](float v) { return y + v * u; };
  const float t = std::max(1.2f, 1.5f * u);
  switch (ic) {
    case Icon::Ethernet:  // RJ45 socket
      c.strokeRound(X(2), Y(3), 12 * u, 10 * u, 1.5f * u, t, col, a);
      c.fillRect(static_cast<int>(X(6)), static_cast<int>(Y(10)), static_cast<int>(4 * u + 0.5f), static_cast<int>(3 * u + 0.5f), col, a);
      for (int i = 0; i < 4; i++) c.line(X(5 + i * 2), Y(5.5f), X(5 + i * 2), Y(7.5f), std::max(1.f, u), col, a);
      break;
    case Icon::Globe:
      c.strokeCircle(X(8), Y(8), 6.3f * u, t, col, a);
      c.strokeRound(X(5.2f), Y(1.7f), 5.6f * u, 12.6f * u, 2.8f * u, t * 0.9f, col, a);
      c.line(X(2), Y(8), X(14), Y(8), t * 0.9f, col, a);
      break;
    case Icon::Gauge:
      c.arc(X(8), Y(10), 6 * u, t, -100, 100, col, a);
      c.line(X(8), Y(10), X(11.5f), Y(5.5f), t, col, a);
      c.fillCircle(X(8), Y(10), 1.6f * u, col, a);
      break;
    case Icon::Devices:
      c.strokeRound(X(1), Y(3), 10 * u, 7.5f * u, 1 * u, t, col, a);
      c.line(X(4), Y(13), X(8), Y(13), t, col, a);
      c.line(X(6), Y(10.5f), X(6), Y(13), t, col, a);
      c.fillRound(X(11), Y(6), 4.5f * u, 8 * u, 1 * u, col, a);
      c.fillRound(X(12), Y(7), 2.5f * u, 5 * u, 0.5f * u, th::bg, a);
      break;
    case Icon::Shield:
      c.triangle(X(2.5f), Y(6), X(13.5f), Y(6), X(8), Y(15), col, a);
      c.fillRound(X(2.5f), Y(1.5f), 11 * u, 6 * u, 1.5f * u, col, a);
      c.line(X(5.5f), Y(7.5f), X(7.5f), Y(9.5f), t, th::bg, a);
      c.line(X(7.5f), Y(9.5f), X(11), Y(5.5f), t, th::bg, a);
      break;
    case Icon::Wifi:
      c.arc(X(8), Y(13), 10 * u, t, -45, 45, col, a);
      c.arc(X(8), Y(13), 6.5f * u, t, -45, 45, col, a);
      c.arc(X(8), Y(13), 3 * u, t, -45, 45, col, a);
      c.fillCircle(X(8), Y(13), 1.3f * u, col, a);
      break;
    case Icon::Server:
      for (int i = 0; i < 3; i++) {
        c.strokeRound(X(2), Y(1.5f + i * 4.6f), 12 * u, 4 * u, 1 * u, t, col, a);
        c.fillCircle(X(4.5f), Y(3.5f + i * 4.6f), 0.9f * u, col, a);
      }
      break;
    case Icon::Route:
      c.fillCircle(X(3), Y(13), 2 * u, col, a);
      c.fillCircle(X(13), Y(3), 2 * u, col, a);
      c.line(X(3), Y(13), X(3), Y(8), t, col, a);
      c.line(X(3), Y(8), X(13), Y(8), t, col, a);
      c.line(X(13), Y(8), X(13), Y(3), t, col, a);
      break;
    case Icon::Pulse:
      c.line(X(1), Y(9), X(4.5f), Y(9), t, col, a);
      c.line(X(4.5f), Y(9), X(6.5f), Y(3), t, col, a);
      c.line(X(6.5f), Y(3), X(9.5f), Y(14), t, col, a);
      c.line(X(9.5f), Y(14), X(11.5f), Y(8), t, col, a);
      c.line(X(11.5f), Y(8), X(15), Y(8), t, col, a);
      break;
    case Icon::Report:
      c.strokeRound(X(3), Y(1.5f), 10 * u, 13 * u, 1.5f * u, t, col, a);
      for (int i = 0; i < 3; i++) c.line(X(5.5f), Y(5.5f + i * 3), X(i == 2 ? 8.5f : 10.5f), Y(5.5f + i * 3), t * 0.85f, col, a);
      break;
    case Icon::Gear:
      for (int i = 0; i < 8; i++) {
        float ang = i * 3.14159265f / 4;
        c.line(X(8 + std::sin(ang) * 4), Y(8 - std::cos(ang) * 4), X(8 + std::sin(ang) * 6.6f), Y(8 - std::cos(ang) * 6.6f), 2.4f * u, col, a);
      }
      c.fillCircle(X(8), Y(8), 4.8f * u, col, a);
      c.fillCircle(X(8), Y(8), 2 * u, th::bg, a);
      break;
    case Icon::Switch:
      c.strokeRound(X(1), Y(4), 14 * u, 8 * u, 1.5f * u, t, col, a);
      for (int i = 0; i < 4; i++) c.fillRect(static_cast<int>(X(3.2f + i * 2.6f)), static_cast<int>(Y(7)), std::max(1, static_cast<int>(1.6f * u)), std::max(1, static_cast<int>(2.2f * u)), col, a);
      break;
    case Icon::Check:
      c.fillCircle(X(8), Y(8), 7 * u, col, a);
      c.line(X(4.8f), Y(8.2f), X(7), Y(10.4f), 1.8f * u, th::bg, a);
      c.line(X(7), Y(10.4f), X(11.3f), Y(5.8f), 1.8f * u, th::bg, a);
      break;
    case Icon::Cross:
      c.fillCircle(X(8), Y(8), 7 * u, col, a);
      c.line(X(5.5f), Y(5.5f), X(10.5f), Y(10.5f), 1.8f * u, th::bg, a);
      c.line(X(10.5f), Y(5.5f), X(5.5f), Y(10.5f), 1.8f * u, th::bg, a);
      break;
    case Icon::Warn:
      c.triangle(X(8), Y(1), X(15.5f), Y(14.5f), X(0.5f), Y(14.5f), col, a);
      c.line(X(8), Y(5.8f), X(8), Y(9.8f), 1.8f * u, th::bg, a);
      c.fillCircle(X(8), Y(12.2f), 1.1f * u, th::bg, a);
      break;
    case Icon::Info:
      c.fillCircle(X(8), Y(8), 7 * u, col, a);
      c.line(X(8), Y(7.3f), X(8), Y(11.5f), 1.8f * u, th::bg, a);
      c.fillCircle(X(8), Y(4.6f), 1.1f * u, th::bg, a);
      break;
    case Icon::Play:
      c.triangle(X(4), Y(2), X(14), Y(8), X(4), Y(14), col, a);
      break;
    case Icon::Chip:
      c.strokeRound(X(3.5f), Y(3.5f), 9 * u, 9 * u, 1.5f * u, t, col, a);
      for (int i = 0; i < 3; i++) {
        float p = 5.5f + i * 2.5f;
        c.line(X(p), Y(1), X(p), Y(3), t * 0.8f, col, a); c.line(X(p), Y(13), X(p), Y(15), t * 0.8f, col, a);
        c.line(X(1), Y(p), X(3), Y(p), t * 0.8f, col, a); c.line(X(13), Y(p), X(15), Y(p), t * 0.8f, col, a);
      }
      break;
    case Icon::Lock:
      c.arc(X(8), Y(7), 3.5f * u, t, -90, 90, col, a);
      c.line(X(4.5f), Y(7), X(4.5f), Y(8), t, col, a); c.line(X(11.5f), Y(7), X(11.5f), Y(8), t, col, a);
      c.fillRound(X(3), Y(7.5f), 10 * u, 7.5f * u, 1.5f * u, col, a);
      break;
    case Icon::Bolt:
      c.triangle(X(9.5f), Y(0.5f), X(3), Y(9.5f), X(8.5f), Y(9.5f), col, a);
      c.triangle(X(7.5f), Y(6.5f), X(13), Y(6.5f), X(6.5f), Y(15.5f), col, a);
      break;
    case Icon::Phone:
      c.strokeRound(X(4.5f), Y(1), 7 * u, 14 * u, 1.8f * u, t, col, a);
      c.line(X(7), Y(12.5f), X(9), Y(12.5f), t, col, a);
      break;
    case Icon::Laptop:
      c.strokeRound(X(3), Y(3), 10 * u, 7.5f * u, 1 * u, t, col, a);
      c.fillRound(X(1), Y(11.5f), 14 * u, 2 * u, 1 * u, col, a);
      break;
    case Icon::Tv:
      c.strokeRound(X(1), Y(2.5f), 14 * u, 9.5f * u, 1.2f * u, t, col, a);
      c.line(X(5), Y(14), X(11), Y(14), t, col, a);
      break;
    case Icon::Camera:
      c.strokeRound(X(1), Y(4), 14 * u, 10 * u, 2 * u, t, col, a);
      c.strokeCircle(X(8), Y(9), 2.8f * u, t, col, a);
      c.fillRound(X(5), Y(2), 6 * u, 3 * u, 1 * u, col, a);
      break;
    case Icon::Printer:
      c.strokeRound(X(1), Y(5.5f), 14 * u, 6.5f * u, 1.5f * u, t, col, a);
      c.strokeRound(X(4), Y(1), 8 * u, 4.5f * u, 0.5f * u, t, col, a);
      c.fillRect(static_cast<int>(X(4)), static_cast<int>(Y(10)), static_cast<int>(8 * u), static_cast<int>(5 * u), col, a);
      break;
    case Icon::Router:
      c.strokeRound(X(1), Y(9), 14 * u, 5.5f * u, 1.5f * u, t, col, a);
      c.line(X(4), Y(9), X(2.5f), Y(2), t, col, a);
      c.line(X(12), Y(9), X(13.5f), Y(2), t, col, a);
      c.fillCircle(X(4.5f), Y(11.75f), 0.9f * u, col, a);
      c.fillCircle(X(7.5f), Y(11.75f), 0.9f * u, col, a);
      break;
    case Icon::Speaker:
      c.strokeRound(X(3.5f), Y(1), 9 * u, 14 * u, 2 * u, t, col, a);
      c.strokeCircle(X(8), Y(10), 2.6f * u, t, col, a);
      c.fillCircle(X(8), Y(4.3f), 1.1f * u, col, a);
      break;
    case Icon::Plug:
      c.line(X(5.5f), Y(1), X(5.5f), Y(5), t, col, a);
      c.line(X(10.5f), Y(1), X(10.5f), Y(5), t, col, a);
      c.fillRound(X(3), Y(4.5f), 10 * u, 5.5f * u, 2 * u, col, a);
      c.line(X(8), Y(10), X(8), Y(15), t, col, a);
      break;
    case Icon::Question:
      c.fillCircle(X(8), Y(8), 7 * u, col, a);
      c.arc(X(8), Y(6.2f), 2.3f * u, 1.7f * u, -80, 150, th::bg, a);
      c.line(X(8.9f), Y(8.4f), X(8), Y(9.6f), 1.7f * u, th::bg, a);
      c.fillCircle(X(8), Y(12), 1 * u, th::bg, a);
      break;
    case Icon::Clock:
      c.strokeCircle(X(8), Y(8), 6.5f * u, t, col, a);
      c.line(X(8), Y(8), X(8), Y(4.2f), t, col, a);
      c.line(X(8), Y(8), X(10.8f), Y(9.6f), t, col, a);
      break;
    case Icon::Home:
      c.triangle(X(8), Y(1.5f), X(15), Y(8), X(1), Y(8), col, a);
      c.fillRect(static_cast<int>(X(3)), static_cast<int>(Y(7.5f)), static_cast<int>(10 * u), static_cast<int>(7 * u), col, a);
      c.fillRect(static_cast<int>(X(6.6f)), static_cast<int>(Y(10)), static_cast<int>(2.8f * u + 0.5f), static_cast<int>(4.5f * u), th::bg, a);
      break;
    case Icon::Wrench:
      c.line(X(3), Y(13), X(9.5f), Y(6.5f), 2.6f * u, col, a);
      c.arc(X(11), Y(5), 3.2f * u, 2.2f * u, 100, 350, col, a);
      break;
    case Icon::Search:
      c.strokeCircle(X(6.5f), Y(6.5f), 4.6f * u, t, col, a);
      c.line(X(10), Y(10), X(14.5f), Y(14.5f), 2.2f * u, col, a);
      break;
    case Icon::Lightbulb:
      c.fillCircle(X(8), Y(6.3f), 5 * u, col, a);
      c.fillRound(X(5.5f), Y(9), 5 * u, 3.4f * u, 1 * u, col, a);
      c.line(X(6), Y(14.2f), X(10), Y(14.2f), t, col, a);
      break;
  }
}

}  // namespace np
