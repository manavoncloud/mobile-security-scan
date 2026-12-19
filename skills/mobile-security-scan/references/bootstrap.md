# Zero-setup bootstrap (do it for the user; ask before each install)
Goal: the user installs nothing by hand. Check first, install only what's missing, tell them what and why, keep everything in `~/.mobile-security-scan/`.

## Android: adb (Google platform-tools, official, ~10 MB)
1. Check: `adb version`, else `~/.mobile-security-scan/platform-tools/adb`.
2. Download `https://dl.google.com/android/repository/platform-tools-latest-{windows|darwin|linux}.zip` into `~/.mobile-security-scan/`, unzip (`tar -xf` works on Windows 10+/macOS; `unzip` on Linux). Add nothing to PATH; call the full path.
3. `adb start-server`, `adb devices -l`. States: `device` ready · `unauthorized` → unlock phone and tap **Allow** · empty → see guided steps.
4. **Guided steps for the user** (no bypass exists; it is Android's security prompt): Settings → About phone → tap *Build number* 7× → Settings → System → Developer options → **USB debugging** ON → plug in a data cable → pull the notification shade → USB → *File transfer* → tap **Allow** on the phone ("Always allow" optional). Build-number location varies: Samsung = About phone → Software information; Xiaomi = tap *OS/MIUI version*; OnePlus = About device. Poll `adb devices` every few seconds until ready.
5. If Windows never lists the phone: install the maker's USB driver (Motorola/Samsung/Xiaomi) or try another cable/port. After the scan tell the user to turn USB debugging **off** again.

## iOS
- Easiest everywhere (ask the user first): `node extras/cli/bin/cli.js --setup-ios` creates `~/.mobile-security-scan/ios-venv` and installs `pymobiledevice3` there. Nothing goes on the phone and nothing global changes on the computer.
- Windows also needs **Apple Devices** (Microsoft Store) or iTunes for the USB driver. Linux needs `usbmuxd`.
- Alternative: macOS `brew install libimobiledevice ideviceinstaller`; Linux `apt install libimobiledevice-utils ideviceinstaller usbmuxd`.
- Deep scan: `pipx install mvt` (Amnesty MVT). MVT is not supported natively on Windows → use WSL.

## Analysis tools (only for `app-deep-dive`, install on demand)
`pip install androguard` (pure Python; no Java) · optional: `apktool`, `jadx` (need Java 17+), `apkid`, `aapt2` (Android build-tools). Prefer androguard/`unzip` first; they need nothing else.

## Optional accelerator
`extras/cli` contains a Node CLI (`--quick-scan`, `--full-scan`, …, and `--ios`) that automates the cookbook and writes the HTML report. Not required; the skill works without it.
