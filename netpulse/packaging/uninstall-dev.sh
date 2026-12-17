#!/bin/sh
sudo rm -f /usr/share/APPLaunch/bin/netpulse /usr/share/APPLaunch/share/images/netpulse.png /usr/share/APPLaunch/applications/netpulse.desktop
sudo rm -rf /usr/share/APPLaunch/share/netpulse
echo "Removed. Your reports and settings are kept in ~/NetPulse and ~/.config/netpulse (delete them to remove everything)."
