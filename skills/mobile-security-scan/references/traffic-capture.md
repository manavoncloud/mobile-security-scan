# OPTIONAL: user-run traffic capture (real per-app destinations + frequency)
**The AI does not install capture tools and does not tap consent dialogs.** Tried and rejected: installing PCAPdroid over adb needs two on-device consent prompts (control request + VPN) that must be accepted by the user. Direct-read alternatives gave no per-app destinations on Android 16 (`netd_listener` empty, `connmetrics` Wi-Fi events only, `ss` has no owner, logs carry no URLs). So per-app *servers* stay at "can connect" (APK analysis) unless the user chooses to run a capture themselves and hands over the CSV. Everything below is for that opt-in case only.
Use when the user asks "where exactly is app X sending my data, and how often?" and the static evidence is not enough. It is the only honest way to attribute connections to apps without root. **It needs the user's explicit OK and their hands**; do not do it silently.

## Why not do it over adb
Android hides which app owns a connection (`ss` shows peers only; `logcat` carries almost no URLs; `dnsresolver` is unavailable). A MITM certificate would break TLS for the whole phone and weakens security: **never install one**.

## Steps (tell the user in plain words)
1. Install **PCAPdroid** (open source) from Google Play. It uses Android's VPN slot to *watch* traffic locally. Nothing is uploaded; no root; no certificate. Capture runs only while they press Start.
2. Pick the apps to watch (or All), press **Start**, use the phone normally 10-30 minutes (open the apps in question; then leave it idle 5 minutes to see background chatter), press **Stop**.
3. **Connections → ⋮ → Export CSV**. Copy the file to the computer (USB file transfer, or share to cloud/email themselves).
4. Import: `node extras/cli/bin/import-capture.js connections.csv <scan>/report.json`, then `node extras/cli/bin/render.js <scan>/report.json` (and `--redact` for the shareable copy). Each app then shows: servers (host/SNI), purpose class, country + network owner, connection count, bytes sent, **median gap between connections** and connections/hour.
5. Tell the user to stop/uninstall PCAPdroid when done.

## Reading the result
- Group by purpose: Analytics / Advertising / Crash reporting / Push / Cloud-CDN / Payments / Social. A calculator or torch app talking to many ad hosts every minute is a finding; a messenger talking to its own cloud every few minutes is normal.
- Frequency: median gap < 60 s for non-streaming apps, or constant activity while the phone is idle, is worth flagging. Compare with `references/android-collect.md` §6b-6c (jobs, alarms).
- Limits: encrypted payloads stay unreadable (we see where and how much, not what); an app using a hard-coded IP shows no host; the capture covers only the minutes it ran; `CSV` column names can differ between PCAPdroid versions, the importer is header-driven and reports what it could not match.
