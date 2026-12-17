#!/bin/sh
# Builds the store package (.deb). Run it ON THE CARDPUTERZERO (so the program matches its CPU):
#   MAINTAINER="Your Name <you@example.com>" sh packaging/build-deb.sh
# Result: build/netpulse_<version>_<arch>.deb
set -e
cd "$(dirname "$0")/.."
: "${MAINTAINER:?Set MAINTAINER, e.g. MAINTAINER=\"Your Name <you@example.com>\"}"
PKG=netpulse
VER=$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' packaging/app-builder.json | head -1)
ARCH=${ARCH:-$(dpkg --print-architecture)}
make build/netpulse
ROOT=build/deb/${PKG}_${VER}_${ARCH}
rm -rf "$ROOT"
mkdir -p "$ROOT/DEBIAN" "$ROOT/usr/share/APPLaunch/bin" "$ROOT/usr/share/APPLaunch/applications" \
         "$ROOT/usr/share/APPLaunch/share/images" "$ROOT/usr/share/APPLaunch/share/netpulse"
install -m 0755 build/netpulse "$ROOT/usr/share/APPLaunch/bin/netpulse"
install -m 0644 packaging/icon.png "$ROOT/usr/share/APPLaunch/share/images/netpulse.png"
install -m 0644 packaging/netpulse.desktop "$ROOT/usr/share/APPLaunch/applications/netpulse.desktop"
install -m 0644 data/oui.txt "$ROOT/usr/share/APPLaunch/share/netpulse/oui.txt"
install -m 0644 THIRD_PARTY_NOTICES.md "$ROOT/usr/share/APPLaunch/share/netpulse/THIRD_PARTY_NOTICES.md"
install -m 0755 packaging/postinst "$ROOT/DEBIAN/postinst"
printf '#!/bin/sh\nexit 0\n' > "$ROOT/DEBIAN/prerm"; chmod 0755 "$ROOT/DEBIAN/prerm"
SIZE=$(du -sk "$ROOT/usr" | cut -f1)
cat > "$ROOT/DEBIAN/control" <<CTL
Package: $PKG
Version: $VER
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: $MAINTAINER
Installed-Size: $SIZE
Depends: libcap2-bin
Recommends: curl, alsa-utils
Description: NetPulse - network diagnostics for the CardputerZero
 Plug the CardputerZero into Ethernet and get a health score, plain-English fixes
 (Home mode) or full technical detail (Pro mode): link and switch port (LLDP/CDP),
 DHCP, latency, DNS, traceroute, MTU, IPv6, device discovery, Wi-Fi channels,
 speed and bufferbloat, live monitoring and shareable reports.
CTL
dpkg-deb --root-owner-group --build "$ROOT" "build/${PKG}_${VER}_${ARCH}.deb"
echo; echo "Built build/${PKG}_${VER}_${ARCH}.deb"; dpkg-deb -I "build/${PKG}_${VER}_${ARCH}.deb" | head -14
