# Android collection cookbook (read-only)
All commands tested on Android 16 (Motorola) over adb. They run on the phone's own shell via `adb shell '…'`, so quoting works the same from PowerShell, cmd, bash and zsh. Use **single quotes outside** in bash/zsh; in PowerShell/cmd use double quotes outside and escape `$` as `` `$ `` (PowerShell) — or run the whole thing from Git Bash/WSL if quoting gets painful.
Set `adb` to the platform-tools binary (see `bootstrap.md`). Save each output into the scan folder.

## Safety: allowed vs. forbidden
**Allowed (scan):** `adb devices|start-server|version|pull <apk>`; inside `adb shell`: `dumpsys netstats --poll` (asks the system to fold its live counters into its own latest bucket; internal bookkeeping, changes nothing you can see), `getprop`, `settings get`, `dumpsys …`, `cmd appops query-op|get`, `cmd package query-activities`, `pm list …`, `pm path`, `pm dump`, `ls`, `cat /proc/...`, `ss`, `date`, `id`, `wc/grep/awk/sed/sort/head/cut/tr` (filters).
**Forbidden during a scan:** `adb install|uninstall|push|sync|backup|restore|reboot|root|remount|sideload|tcpip|forward|reverse`, `adb shell` with `pm uninstall|disable*|clear|hide|suspend|grant|revoke`, `settings put|delete`, `am force-stop|start*|broadcast`, `rm|mv|cp|dd|su`, `svc`, `input`, `wm`, `cmd appops set`, anything writing to `/sdcard`. If a step seems to need one, stop and ask.

## 1. Device posture
```
adb shell 'getprop ro.product.manufacturer; getprop ro.product.model; getprop ro.build.version.release; getprop ro.build.version.sdk; getprop ro.build.version.security_patch; getprop ro.build.tags; getprop ro.debuggable; getprop ro.boot.verifiedbootstate; getprop ro.boot.flash.locked; date +%F'
adb shell 'ls /system/xbin/su /system/bin/su /sbin/su /data/adb/magisk 2>/dev/null'
```
Judge: patch > 12 months old = high, > 6 = medium; Android ≤ 12 (sdk ≤ 32) = end of support; `verifiedbootstate` orange/red or `flash.locked=0` = bootloader unlocked/modified (medium); `debuggable=1` or `test-keys` = non-production; any `su` = rooted (high).

## 2. Settings & special access
```
adb shell 'settings get secure enabled_accessibility_services; settings get secure enabled_notification_listeners; settings get global http_proxy; settings get global private_dns_mode; settings get global package_verifier_enable; settings get global adb_enabled; settings get secure install_non_market_apps'
adb shell 'dumpsys device_policy | grep -E "admin=|Device Owner|Profile Owner"'
adb shell 'for op in REQUEST_INSTALL_PACKAGES SYSTEM_ALERT_WINDOW GET_USAGE_STATS MANAGE_EXTERNAL_STORAGE; do echo "== $op"; cmd appops query-op $op allow; done'
adb shell 'dumpsys connectivity | grep -ciE "type: VPN|VpnService"'
```
`null` = none set. Accessibility / listeners / admins held by a non-system app are the highest-value signal. `proxy` other than null/`:0` = traffic interception risk.

## 3. App inventory (one call; adjust `-3` = user apps, `-s` = system, `-d` = disabled)
```
adb shell 'for p in $(pm list packages -3 | cut -d: -f2); do d=$(dumpsys package $p 2>/dev/null); echo "$p | $(echo "$d" | grep -o "installerPackageName=[^ ]*" | head -n1) | $(echo "$d" | grep -o "firstInstallTime=.*" | head -n1)"; done'
```
Installer: `com.android.vending` store · `com.dti.<brand>` OEM preload · `com.android.chrome` web-app shortcut · `null`, `com.google.android.packageinstaller`, `com.android.shell` or unknown = **sideloaded**. Flag packages installed in the last weeks that the user doesn't recognise.

> Android 16 note: the app's uid is printed as `appId=` (older versions `userId=`). Match either when mapping uid → package.

## 4. Granted sensitive permissions per user app (granted only, compact)
```
adb shell 'for p in $(pm list packages -3 | cut -d: -f2); do s=$(dumpsys package $p 2>/dev/null | grep "granted=true" | grep -oE "(RECORD_AUDIO|CAMERA|ACCESS_BACKGROUND_LOCATION|ACCESS_FINE_LOCATION|READ_SMS|RECEIVE_SMS|READ_CALL_LOG|READ_CONTACTS|SYSTEM_ALERT_WINDOW|REQUEST_INSTALL_PACKAGES|MANAGE_EXTERNAL_STORAGE)" | sort -u | tr "\n" " "); [ -n "$s" ] && echo "$p: $s"; done'
```
## 5. System vs. updated-system, disabled, hidden-icon
```
adb shell 'pm list packages -s | wc -l; pm list packages -d'
adb shell 'L=$(cmd package query-activities --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER | sed -n "s/^ *\([A-Za-z0-9._]*\)\/.*/\1/p" | sort -u); for p in $(pm list packages -3 | cut -d: -f2); do echo "$L" | grep -qx "$p" || echo "NOICON $p"; done'
adb shell 'dumpsys package PKG | grep -E "flags=|installerPackageName|firstInstallTime|lastUpdateTime|versionName|targetSdk|userId"'
```
`UPDATED_SYSTEM_APP` in flags = Google/OEM app updated through Play (trusted origin). NOICON + sideloaded + sensitive access = spyware pattern; NOICON + Play + known publisher = background service.

## 6. Network usage per app (aggregated on the phone; raw dump is ~30k lines)
```
adb shell "dumpsys netstats detail 2>/dev/null | awk '/uid=[0-9]+ set=[A-Z]+ tag=0x0/{match(\$0,/uid=[0-9]+/);u=substr(\$0,RSTART+4,RLENGTH-4);next} /^ *st=/&&u!=\"\"{for(i=1;i<=NF;i++){if(\$i~/^rb=/)rx[u]+=substr(\$i,4);if(\$i~/^tb=/)tx[u]+=substr(\$i,4)}} END{for(u in tx)printf \"%d %d %s\n\",tx[u]/1048576,rx[u]/1048576,u}' | sort -rn | head -15"
adb shell 'pm list packages -U'        # map uid -> package
adb shell 'ss -tun 2>&1 | head -40'     # live connections (partial without root; ignore "Permission denied")
```
Columns: MB sent, MB received, uid. Explain anomalies before flagging: Android Auto/Cast/hotspot/backup/video-call apps upload a lot legitimately (on the test phone Android Auto showed ~4 GB up). Suspicious = unknown or sideloaded app with large background upload, or raw-IP destinations. For destinations/domains use consented traffic capture (PCAPdroid on the phone, no root) — never intercept with a MITM cert.


## 6b. Traffic history per app: when, how often, foreground vs background (tested, Android 16)
`dumpsys netstats detail` keeps ~2 weeks of **2-hour buckets** per uid and per `set`: `FOREGROUND` (you were using the app) vs `DEFAULT` (background), and `transports={0}` mobile / `{1}` Wi-Fi. Aggregate on the phone so the output is small. Hour-of-day histogram of upload for one uid (replace 10364, add your UTC offset in seconds for local time):
```
adb shell "dumpsys netstats detail 2>/dev/null | awk '/uid=10364 set=[A-Z]+ tag=0x0/{match(\$0,/set=[A-Z]+/);s=substr(\$0,RSTART+4,RLENGTH-4);f=1;next} /ident=/{f=0} f&&/ st=/{split(\$1,a,\"=\");h=int(((a[2]+19800)%86400)/3600);split(\$4,b,\"=\");tx[s\" \"h]+=b[2]} END{for(k in tx)printf \"%s %d KB\n\",k,tx[k]/1024}' | sort"
```
Interpretation: mostly FOREGROUND = tied to your use; large DEFAULT share on a simple app = background uploading. Active in most buckets around the clock = constant chatter.
## 6c. Scheduled background work (cadence evidence)
```
adb shell 'dumpsys jobscheduler | grep -E "JOB #|Network type|periodMillis|PERSISTED" | head -400'   # jobs by package, whether they need internet, repeat period
adb shell 'dumpsys alarm | sed -n "/Alarm Stats:/,\$p" | head -300'                                   # wake-up alarms per package since boot: "<n> wakes <m> alarms" + tag
adb shell 'cat /proc/uptime'                                                                           # divide alarms by uptime hours for a rate
```
Job/alarm tag names are real clues: `action_batch_upload`, `*Upload*Service`, `Analytics`, `Crash`, `Beacon`, `Heartbeat`. Instagram on the test phone: 340 `action_batch_upload` alarms in 302 h (~1.1/h).
## 6d. Counting what an app can do without root
`dumpsys package PKG` → `appId=` (Android 16) / `userId=` for the uid; granted perms via `granted=true`; special access via section 2.


## 6e. LIVE per-app network watch (the "this app sends data every N seconds" evidence)
Tested on Android 16. Loop every ~2 s for 2-5 minutes while the phone is used normally:
```
adb shell 'dumpsys netstats --poll'                       # refresh the system's counters
adb shell "dumpsys netstats detail | awk '<sum rb/tb per uid+set for buckets with st >= now-7200>'"   # exact per-app FOREGROUND vs background bytes; deltas between loops = per-app traffic timeline
adb shell 'ss -tun'                                       # device-wide recent peers (no owner shown); lingering FIN-WAIT/TIME-WAIT peers reveal short HTTPS requests
```
Derive per app: bursts, median gap, regularity (1 - coefficient of variation), active share, foreground/background share → pattern: *regular beacon* (≥4 bursts, regularity high, gap ≥6 s), *continuous*, *user-driven bursts*, *background bursts*, *rare*. Correlate each burst with peers that first appear within -1 s..+6 s, weight by 1/(apps active), drop DNS resolvers and system uids, and compare with the app's code-hosts (same IP = high, same network owner = medium). **Timing is exact; destinations are correlated, never "proven".** Reference implementation: `extras/cli/lib/watch.js`.
## 6f. Sensor audit log and logs (direct reads)
```
adb shell 'dumpsys appops'     # per package/op: "Access: [state-flags] <time> (-<ago>) duration=..." state = top|fg|fgsvc|bg|cch; background mic/camera/location is the signal
adb shell 'logcat -b all -d -v threadtime'   # crashes ("FATAL EXCEPTION"/"Process:"), "Background activity launch blocked" (callingPackage), "avc: denied ... scontext=...untrusted_app:s0:c<N>" (app uid = 10000+N), "Permission Denial"
```
Explain before flagging: caller-ID, UPI/banking (OTP read), messaging and contact-sync apps legitimately read SMS/contacts/call log in the background.

## 7. Get an APK for analysis (copies FROM the phone; nothing changes on it)
```
adb shell 'pm path PKG'                    # lists base.apk + splits
adb pull /data/app/…/base.apk ./scan/PKG.apk
```
Then `sha256sum` / `certutil -hashfile … SHA256` (Windows) / `shasum -a 256` (macOS). See `app-analysis.md`.

## 8. Optional deeper forensics
`mvt-android check-adb` (Amnesty MVT; IOC-based, needs Python; use WSL on Windows). Run `mvt-android download-iocs` first. Pegasus-class hits → stop and see `hardening.md`.

## 9. Evidence limits (say these out loud in the report)
Without root, Android does **not** expose which app owns a connection: `ss` shows peers but `ino:0`/no uid, `logcat` held ~0 URLs in 28k lines, `dnsresolver` is unavailable. So "where does app X send data" has three evidence levels, never mixed up:
1. **Bytes per app** (`dumpsys netstats`): real, per uid.
2. **Servers inside the APK** (static strings from the pulled APK, then DNS + IP geolocation): where the app *can* connect.
3. **Live connections** (`ss` sampling): real but device-wide. True per-app domains need an opt-in on-device capture (PCAPdroid, user-installed, user-consented) — never a MITM certificate.
Developer name, support email, website, address and install count come from the app's Google Play page (`play.google.com/store/apps/details?id=<pkg>&hl=en`): developer link `/store/apps/developer?id=`, `mailto:` links, and the "About the developer" block. Apps not on Play only get a package-name guess; research those on the web.
