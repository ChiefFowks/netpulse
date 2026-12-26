# Publishing NetPulse

There are two places to publish: **GitHub** (the public source code) and the **CardputerZero store** (the .deb
package, uploaded with M5Stack's `czdev` tool). Do GitHub first.

The store listing is in `app-builder.json` at the project root (`czdev` looks for it in the folder you run it
from). It already passes the store's metadata policy check: summary, categories (System Tools, Security), six
320x170 screenshots, a 256 px icon (`packaging/store-icon.png`), MIT licence, share code `NPLS`, permissions, and
Chinese and Japanese titles.

## 1. GitHub (on your PC)
1. On github.com click **New repository**. Name it `netpulse`, set it **Public**, and do NOT add a README.
2. Unzip the project to `C:\Users\<you>\netpulse`, then in PowerShell:
   ```
   cd $HOME\netpulse
   git init
   git add .
   git commit -m "NetPulse 1.0.0"
   git branch -M main
   git remote add origin https://github.com/ChiefFowks/netpulse.git
   git push -u origin main
   ```

## 2. Build the .deb (on the CardputerZero)
```
sudo apt install -y git python3
git clone https://github.com/ChiefFowks/netpulse.git ~/netpulse-release
cd ~/netpulse-release
MAINTAINER="Your Name <your-real-email>" sh packaging/build-deb.sh
```
The Maintainer must be a real name and email. Placeholders such as `you@example.com` are rejected.

## 3. Publish to the store (on the CardputerZero)
```
git clone https://github.com/CardputerZero/CardputerZero-AppBuilder.git ~/CardputerZero-AppBuilder
~/CardputerZero-AppBuilder/czdev login
cd ~/netpulse-release
~/CardputerZero-AppBuilder/czdev publish --deb build/netpulse_1.0.0_arm64.deb
```
`czdev login` prints a code. Enter it at github.com/login/device on any browser.
`czdev publish` checks the package, uploads it and prints a pull-request link.

**First release:** M5Stack merges a new app by hand. Record a short video of NetPulse running on the device (for
example a Quick Check and the results screens) and post it as a comment on that pull request. Later version
updates merge automatically.

GitHub limits videos in comments to **10 MB**. Keep the clip short (30-45 s), or shrink it first, for example
with ffmpeg: `ffmpeg -i in.mp4 -vf scale=-2:720 -c:v libx264 -crf 30 -an out.mp4`.

## 4. Releasing an update
1. Raise `version` in `app-builder.json` and `kVersion` in `app/main.cpp` (and the About screen in `app/ui.cpp`).
2. Push to GitHub, pull on the device, rebuild the .deb, then run `czdev publish` again.
   To change only the store text or images, run `czdev publish --meta-only`.

To regenerate screenshots: `make shots && python3 tools/ppm2png.py build/shots`.
