# Scan profiles
User may say them in words ("quick scan", "scan everything", "am I being spied on?"). Announce which profile you chose and roughly how long it takes. Always run the **Preflight** first.

**Research pass:** after any profile that flags something, run the online research loop in `research.md` (full-scan: always; quick-scan: for medium and above).

**iPhone:** every profile maps to the single iOS scan (`cli.js --ios`, see `ios-collect.md`); iOS cannot expose the per-app network, sensor or code data the Android profiles use, apart from what the user exports from App Privacy Report.

**Preflight:** authorization question → tools ready → device authorized → `getprop` model/Android/patch (Android) or device info (iOS) → create scan folder.

| Profile | ~Time | Runs |
|---|---|---|
| `quick-scan` | 1–2 min | device-posture basics + user-installed app inventory (installer, first-install date, granted sensitive perms) + special-access lists (accessibility, notification listeners, device admins, install-apps, overlay) + hidden-icon apps + stalkerware IOC match |
| `full-scan` | 6–10 min | quick + live per-app network watch + sensor-access audit + log review + account/lock checklist + clean-up plan + changes since last scan +  per-app traffic history (foreground/background, hour-of-day, ~2 weeks) + scheduled jobs & alarms + deep APK analysis (manifest, packers, hidden code, SDKs, servers with country/owner) + developer/company/email for every app +  system/OEM app inventory + proxy/VPN/DNS/Play Protect + privacy view + network usage per app + hash every sideloaded/suspect APK + app-deep-dive on top suspects + online reputation (Play listing, VirusTotal hash, Exodus, vendor history) |
| `stalkerware-scan` | 2 min | IOC match, hidden-icon apps, accessibility/admin/listener holders, apps with mic+camera+location+SMS granted, recent unexplained installs, monitoring-style package names |
| `privacy-scan` | 3 min | per-permission holders (mic, camera, location, background location, SMS, call log, contacts, files), trackers (Exodus) for top apps, advice per app |
| `network-scan` | 3 min | per-app bytes sent/received, proxy/VPN/private DNS, optional traffic capture guidance (PCAPdroid, on-device VPN, user-consented) |
| `device-scan` | 1 min | patch age, Android/iOS version support, root/jailbreak, bootloader, verified boot, debuggable build, Play Protect, lock-screen hints |
| `app-deep-dive <pkg>` | 3–10 min | `references/app-analysis.md` on one app + maker history |
| `network-watch` | 3-6 min | the live per-app watch (§6e): rhythm per app ("every ~N s"), pattern class, correlated destinations with confidence, timeline chart. The AI runs it itself; nothing is installed |
| `changes` | 10 s | compare with the previous saved scan: new apps/permissions/access/findings, apps uploading more, resolved items |
| `traffic-capture` | 15–40 min | consented PCAPdroid capture imported per `references/traffic-capture.md`: real servers, purpose, country/owner, how often each app connects |
| `list-apps` | 1 min | plain inventory, no judgement |

Time budget: on a phone with 500 apps, use on-device loops (one adb call) over per-app calls from the PC.
