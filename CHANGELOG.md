# Changelog

## 1.0.0 (2026-12-19)
First release.

- **Scans:** quick, full, apps, stalkerware, privacy, network, device and list-apps modes for Android over USB, with an optional zero-dependency Node tool and `--doctor` to diagnose connection problems.
- **Read-only, enforced:** every adb command passes an allowlist guard; each scan writes `commands.log`.
- **Honest reports:** skipped or failed checks show "Not checked", never clean. A wrong phone clock is detected and corrected.
- **Impostor detection:** an app's signing key is compared with the phone's own system apps; maker preloads are recognised from where they are installed.
- **What apps can learn about you:** battery, phone model, network, Wi-Fi name, installed apps, advertising ID, location, clipboard and screen recording, plus experiment and pricing tools, shown as capability with evidence strength. A price-probe protocol covers going from suspicion to evidence.
- **Live research:** a research queue, sourced answers imported with validation, rating changes with reasons, and a list of flagged items nobody researched.
- **Report:** one offline HTML file with light and dark themes, print, and a share-safe copy that also scrubs the phone model.
- **Installer:** `npx mobile-security-scan` detects Claude Code, Codex, Gemini CLI and Antigravity; any other agent works with `--dir`. Also a Claude Code plugin and marketplace.
- **iPhone (early):** device facts, app signing and declared access, profiles and MDM, jailbreak signs, App Privacy Report import. Not yet run on a real iPhone.
- Tested on two real phones (Android 16 and Android 11) and with a stub phone that runs every mode through the guard.
