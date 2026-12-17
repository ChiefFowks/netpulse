# Publishing NetPulse

The flow is the same as Civ Zero: **GitHub** first (the source, public), then the **CardputerZero store** (the .deb,
through M5Stack's `czdev` tool).

## 0. Check your details (once)
- `LICENSE`: the copyright line says `TheWebWard`. Change it if you want another name.
- `packaging/app-builder.json`: `source_repo` is `https://github.com/ChiefFowks/netpulse` and the author is
  `ChiefFowks` / `TheWebWard`, copied from Civ Zero. Change them if needed.

## 1. GitHub
1. On github.com click **New repository**. Name it `netpulse`, set it **Public**, and do NOT tick "add a README".
2. Unzip the project on your PC, open PowerShell in the folder and run:
   ```
   git init
   git add .
   git status
   git commit -m "NetPulse 1.0.0"
   git branch -M main
   git remote add origin https://github.com/YOUR-NAME/netpulse.git
   git push -u origin main
   ```

## 2. Build the store package (on the CardputerZero)
```
sudo apt install git git-lfs curl
MAINTAINER="Your Name <you@example.com>" sh packaging/build-deb.sh
```
This writes `build/netpulse_1.0.0_<arch>.deb`. Use a real email address, because the store checks it.

## 3. Upload to the store (czdev)
```
git clone https://github.com/m5stack/CardputerZero-AppBuilder
cd CardputerZero-AppBuilder
./czdev login
./czdev bump --deb ~/netpulse/build/netpulse_1.0.0_*.deb
./czdev publish --deb ~/netpulse/build/netpulse_1.0.0_*.deb
```
Preflight needs a `.desktop` file, a valid version, a size under the limit and at least one 320x170 screenshot. All
of these are provided (`packaging/screenshots/`). The package is about 0.5 MB, most of it the vendor list.
`app-builder.json` declares `"network": true`, because the app sends network traffic.

The `postinst` script grants raw-network permission with `setcap`. If a store reviewer asks, the reason is: ARP
sweep, DHCP discover and LLDP/CDP listening need `CAP_NET_RAW`, and the alternative would be running as root.

## 4. Releasing an update
1. Raise `version` in `packaging/app-builder.json` and `kVersion` in `app/main.cpp` (and the About screen text in
   `app/ui.cpp`).
2. Rebuild the .deb, then `czdev bump` and `czdev publish` again. To change only the store text or screenshots, use
   `./czdev publish --meta-only`.

To regenerate screenshots: `make shots && python3 tools/ppm2png.py build/shots`, then copy the PNGs you want into
`packaging/screenshots/`.
