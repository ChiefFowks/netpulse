#!/bin/sh
# Developer install on a CardputerZero (no store needed). Run from the project folder:  sh packaging/install-dev.sh
# Builds, installs the launcher entry and vendor list, grants raw-network permission. Needs sudo. Undo: sh packaging/uninstall-dev.sh
set -e
cd "$(dirname "$0")/.."
make build/netpulse
sudo install -m 0755 build/netpulse /usr/share/APPLaunch/bin/netpulse
sudo install -m 0644 packaging/icon.png /usr/share/APPLaunch/share/images/netpulse.png
sudo install -d /usr/share/APPLaunch/share/netpulse
sudo install -m 0644 data/oui.txt /usr/share/APPLaunch/share/netpulse/oui.txt
sudo install -m 0644 packaging/netpulse.desktop /usr/share/APPLaunch/applications/netpulse.desktop
sudo sh packaging/postinst
command -v curl >/dev/null 2>&1 || echo "Tip: sudo apt install curl   (needed for the speed test)"
echo "Installed. NetPulse appears in the launcher within a few seconds (restart the launcher or reboot if not)."
