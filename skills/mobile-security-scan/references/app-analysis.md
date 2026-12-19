# App deep-dive (is this specific app malicious or spying?)
Method adapted from public Android pentesting skills (decode → manifest → packer → strings → sinks), re-aimed at *malware/spyware triage* of an app on the user's own phone. Static only. Don't run Frida/objection/SSL-bypass/repackaging unless the user explicitly asks and uses a spare device.

## Android (APK pulled with `android-collect.md` §7)
1. **Identity:** sha256; signing cert (`apksigner verify --print-certs` or androguard `get_signature_name`); compare cert SHA-1 with the IOC list (`certificates:` in the stalkerware feed). Same package name but different cert than the Play version = repackaged.
2. **Manifest** (`aapt2 dump badging`, `androguard axml`, or `unzip` + decode): permissions; `BIND_ACCESSIBILITY_SERVICE`, `BIND_DEVICE_ADMIN`, `BIND_NOTIFICATION_LISTENER_SERVICE`; receivers for `BOOT_COMPLETED`, `SMS_RECEIVED`, `NEW_OUTGOING_CALL`; `debuggable`, `usesCleartextTraffic`, `allowBackup`, exported components without permission; launcher activity absent or `<activity-alias>` disabled (hiding).
3. **Packers/obfuscation:** `apkid`; encrypted/packed dex, native-only logic, tiny dex + big assets blob = suspicious for a simple app.
4. **Endpoints & secrets:** `strings`/androguard over dex & assets for URLs, raw IPs, domains, Telegram/Discord/Firebase endpoints, `api_key`, base64 blobs. Look up each domain (age, owner, reputation, hosting). Raw IPs and paste/telegram bot URLs are red flags.
5. **Behavior APIs (grep in jadx/androguard):** `DexClassLoader`/`PathClassLoader` (dynamic code), `Runtime.exec`, reflection on `TelephonyManager`/`SmsManager`, `AccessibilityService`, `MediaRecorder`/`AudioRecord`/`Camera`, `LocationManager`, `ContentResolver` queries on SMS/contacts/call-log, `DevicePolicyManager`, `WindowManager TYPE_APPLICATION_OVERLAY`, anti-emulator/anti-root checks, uploads (`HttpURLConnection`, OkHttp, sockets) near collected data.
6. **Trace source → sink** before reporting: data collected (SMS/contacts/location/audio) → network send. Bare string hits are not findings. Mark unconfirmed items "needs dynamic confirmation".
7. **Trackers & reputation:** Exodus Privacy report for the package; VirusTotal by hash (hash lookup only); Play listing (developer, installs, reviews, removals); then `threat-intel.md`.

## iOS
Store apps are FairPlay-encrypted: no static decompile without a jailbreak, so rely on: bundle ID/publisher on the App Store, privacy "nutrition label", App Privacy Report domains, requested permissions (Settings → app), tracker domains, MVT backup findings, and the maker's history. Enterprise/sideloaded IPAs the user can supply: `unzip`, read `Info.plist` (permissions, URL schemes, ATS exceptions), `embedded.mobileprovision` (who signed it), strings for endpoints.

## Verdict per app
`Clean-looking` · `Needs attention` (privacy-heavy but legitimate) · `Suspicious` · `Malicious (confirmed)` — with evidence lines and a confidence level.
