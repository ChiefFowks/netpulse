# NetPulse: network diagnostics for the M5Stack CardputerZero

Plug the CardputerZero into a network with an Ethernet cable and NetPulse checks it end to end. You get a health
score from 0 to 100, a list of problems with plain-English fixes (**Home mode**) or the full technical detail
(**Pro mode**), and a report you can open on your phone.

    make            # app, tests, screenshot tool
    make test       # 132 checks (parsers, analysis rules, config, reports, every UI screen)
    make shots      # renders every screen with sample data to build/shots/ (python3 tools/ppm2png.py build/shots 2)

It is a self-contained C++17 program in the same style as Civ Zero. It draws straight to the LCD (320x170, with
dithered RGB565), reads the keyboard from evdev and synthesises its own alert tones. It needs no graphics library.
The fonts (Inter and DejaVu Sans Mono) are built in.

## What it tests

| Area | Tests | Needs |
|---|---|---|
| **Cable link** | carrier, negotiated speed and duplex, auto-negotiation, the switch port's best speed, CRC/RX errors, link flaps | ethtool ioctl |
| **Switch port** | LLDP and CDP: switch name, port, port description, VLAN, voice VLAN, PoE class and watts, management IP, model | raw socket |
| **DHCP** | sends a DHCPDISCOVER without taking a lease: reply time, offer, router, DNS, lease, **rogue/duplicate DHCP servers** | raw socket |
| **Addressing** | IP conflict (RFC 5227 ARP probe), self-assigned 169.254 address, gateway MAC and maker | raw socket |
| **Latency** | router and internet ping: loss, avg, p95, jitter (1.1.1.1 + 8.8.8.8, target selectable) | ICMP |
| **DNS** | median of 6 lookups against your DNS vs Cloudflare/Google/Quad9; NXDOMAIN hijack detection | UDP |
| **Path** | ICMP traceroute (all hops in parallel, 4 rounds, mtr-style loss/latency), **double NAT**, **CGNAT**, public IP (via DNS), path MTU | ICMP |
| **IPv6** | global address, default route, reachability | ICMPv6 |
| **Devices** | ARP sweep (up to 1,024 addresses), names via mDNS/Bonjour, SSDP/UPnP (with device XML), NetBIOS; maker from the IEEE OUI list; type guessing; **new devices since last scan** | raw socket |
| **Services** | 42 common TCP ports on every device (Full Audit); flags Telnet, FTP, RDP, VNC, SMB on appliances, MQTT, databases; router admin on plain HTTP; UPnP port-forwarding enabled | TCP |
| **Wi-Fi** | Survey of every band the best adapter can hear (built-in: 2.4 GHz; a dual-band USB adapter such as the ALFA AWUS036ACH adds 5 GHz): channel congestion weighted by channel width, best 2.4 GHz channel (1/6/11), best 80 MHz 5 GHz block with and without radar (DFS) channels, your network's channels, width and signal, weak security | nmcli or iw |
| **Speed** | download/upload against speed.cloudflare.com, measured from the interface counters with slow start skipped; **bufferbloat grade** (latency under load) | curl |
| **Monitor** | router + internet ping every second, 5 minutes of history on screen, outage and spike counts, CSV log | ICMP |

Every result goes through `net/analyze.cpp`. It turns the numbers into findings, each with a severity, a title, a
detail, a fix and evidence, then into category scores (Connection, Internet, Speed, Devices, Security, Wi-Fi) and an
overall grade. Any critical problem caps the overall grade at D.

### Hardware limits (shown in the app)
* The Ethernet port is **10/100** (SR9900A over USB 2.0), so speed results top out at about 94 Mbps. When that
  happens NetPulse says "at least as fast as this tester" instead of blaming your connection.
* The built-in Wi-Fi is **2.4 GHz only**. Plug in a dual-band USB Wi-Fi adapter (USB switch on Host) and the survey uses it automatically for 5 GHz; set `wifi_interface` to force one.

## Using it

**Home screen (Home mode):** six tiles: Quick Check (~30-45 s), Full Audit (~3 min), Devices, Wi-Fi, Monitor, Share.
**Home screen (Pro mode):** a tool list (Quick, Full, Link & Switch Port, DHCP, Ping, DNS, Traceroute & MTU, Device
Scan, Wi-Fi Survey, Speed & Bufferbloat, Monitor, Share, Settings) plus a live interface panel.

**Results:** Home mode has the tabs Overview (score ring and categories), Fixes, Devices, Details and Wi-Fi. Pro mode
has Summary, Findings, Link, DHCP, DNS, Path, Hosts, Wi-Fi and Perf. Press Enter on a finding or device for its full
page.

**Keys:** arrow keys (or `F` `X` `Z` `C`, the same as Civ Zero, or `;` `.` `,` `/`) move, `Enter`/`Space` select,
`Esc`/`` ` ``/`Del` go back. Shortcuts: `Q` Quick Check, `A` Full Audit, `D` Devices, `W` Wi-Fi, `M` Monitor,
`R` results / re-run, `S` settings / share, `P` switch Home/Pro mode, `H` help.

If no cable is plugged in, NetPulse tests over Wi-Fi instead and says so. This can be turned off in Settings.

**Reports:** every Quick Check and Full Audit saves `~/NetPulse/reports/netpulse-<time>.html` and `.json`, plus
`latest.html`. **Share** turns on a small read-only web server (port 8088, off by default) and shows a QR code, so
you can open the report on your phone. It serves only files from the reports folder.

**Over SSH:**

    netpulse --cli quick            # or: full link dhcp ping dns trace scan wifi speed
    netpulse --cli full --json      # machine-readable
    netpulse --demo                 # the UI with sample results (no network needed)

### Settings: `~/.config/netpulse/netpulse.conf` (written by the app, all optional)

    mode = home                 # home | pro
    sound = 1
    volume = 2                  # 1..3
    speed_in_quick = 1
    port_scan = 1               # service scan in Full Audit
    allow_wifi = 1              # test over Wi-Fi when no cable is plugged in
    ping_target = 0             # 0 Cloudflare, 1 Google, 2 Quad9, 3 OpenDNS
    web_server = 0
    web_port = 8088
    lldp_seconds = 35           # LLDP is sent every 30 s by default, CDP every 60 s
    speed_down_seconds = 10
    speed_up_seconds = 8
    interface =                 # empty = automatic (wired with link first)
    wifi_interface =            # empty = the Wi-Fi adapter that hears the most bands
    audio_device = plughw:CARD=ES8389Audio,DEV=0

Data lives in `~/NetPulse/`: `reports/`, `baselines/` (devices seen per network, keyed by router MAC) and `monitor/` (CSV logs).

## Permissions

ARP, DHCP and LLDP/CDP need raw sockets. `packaging/postinst` gives the binary
`cap_net_raw,cap_net_admin+eip`, the same approach as Civ Zero's Bluetooth. Without it, the app still runs: ping and
traceroute fall back to unprivileged ICMP sockets, and device discovery falls back to a ping sweep plus the kernel's
neighbour table. DHCP and switch-port tests are then skipped and the app says why.

The speed test uses `curl` (`sudo apt install curl` if it is missing). The Wi-Fi survey uses `nmcli` (NetworkManager)
or `iw`.

## Install

* **Developer install** (on the device, from this folder): `sh packaging/install-dev.sh`. Undo with `uninstall-dev.sh`.
* **Store package**: `MAINTAINER="Name <email>" sh packaging/build-deb.sh`, then see `packaging/PUBLISHING.md`.

## Layout

| Path | Role |
|---|---|
| `net/model.h` | All result structs |
| `net/packet.*` | DNS/mDNS, DHCP, LLDP, CDP, SSDP, NetBIOS builders and bounds-checked parsers |
| `net/probes.*` | Everything that touches the wire: ICMP (raw + unprivileged), ARP, DHCP, LLDP, DNS, TCP, HTTP, mDNS, SSDP, NBNS, Wi-Fi, speed |
| `net/sys.*` | Interfaces, routes, resolvers, `/sys` counters, ethtool, running helper programs with timeouts |
| `net/inventory.*` | OUI lookup, device type guessing, risk flags, per-network baselines |
| `net/analyze.*` | Findings, fixes, scores, grade |
| `net/runner.*` | Test plans on a background thread with progress snapshots; continuous monitor |
| `net/report.*`, `net/httpd.*` | HTML/JSON reports, read-only report server |
| `app/ui.*`, `app/widgets.h`, `app/icons.h`, `app/gfx.h` | Screens, widgets, vector icons, anti-aliased canvas and text |
| `app/platform.*` | Framebuffer (with the APPLaunch screen lock), keyboard, speaker, battery |
| `data/oui.txt` | MAC vendor prefixes (IEEE registry) |

## Not yet verified on a device
I built this against the CardputerZero docs, the launcher source and your Civ Zero platform layer, but have not run it
on the hardware. In particular, check:
* the Ethernet adapter's driver name and that `/sys/class/net/<if>/speed` is reported,
* ethtool partner advertisement (some USB adapters don't report it, in which case "Switch max" is hidden),
* the keyboard mapping and sound output (same code paths as Civ Zero),
* `nmcli` rescans as the normal user (falls back to the cached list).

Speed tests, LLDP/CDP and DHCP were exercised in tests with captured-format frames, not against live switches.

Only test networks you own or are authorised to test.
