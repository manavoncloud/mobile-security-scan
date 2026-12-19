# iOS collection cookbook (read-only)

iOS sandboxes apps, so a computer cannot read another app's code, network use or sensor log. What it **can** read: device facts, the installed-app list with signing info and each app's declared capabilities, configuration profiles/MDM, and jailbreak signs. The user's own **App Privacy Report** adds per-app domains and mic/camera/location use. An encrypted backup + MVT is the deepest check.

**Status: built from documented tool formats and fixture-tested (`extras/cli/test/ios.test.js`); not yet run on a real iPhone.** Say so in the report. If a command's output does not look as described here, adapt, and never present an empty read as "nothing found".

## Fast path
```
node extras/cli/bin/cli.js --setup-ios          # once; ask the user first. Installs pymobiledevice3 into ~/.mobile-security-scan/ios-venv (computer only)
node extras/cli/bin/cli.js --ios                # scan; add --ios-privacy <AppActivity.ndjson> and/or --offline
```
Windows also needs **Apple Devices** (Microsoft Store) or iTunes for the USB driver; Linux needs `usbmuxd`. libimobiledevice (`ideviceinfo`, `ideviceinstaller`) is used as a fallback if it is on PATH. The scan refuses to produce a report if the app list cannot be read, and reports unreadable profiles as "could not be read" rather than "none".

## Allowed / forbidden
**Allowed:** `pymobiledevice3 usbmux list | lockdown info | apps list | profile list`, `idevice_id -l`, `ideviceinfo`, `ideviceinstaller -l`, `idevicebackup2 backup` (copies the user's data to this PC: tell them and use encryption), `mvt-ios check-backup`.
**Forbidden:** `restore`, `erase`, `install`/`uninstall`, `profile install`, `developer …`, jailbreak tools, sharing `idevicesyslog` output online. Never tap through Trust/consent dialogs for the user.

## Steps (manual equivalent)
1. **Pair:** the user unlocks the phone and taps **Trust**, then enters the passcode. `pymobiledevice3 usbmux list` must show the device.
2. **Device:** `pymobiledevice3 lockdown info`. Read `ProductType`, `ProductVersion`, `PasswordProtected`, `DeveloperModeStatus`. Do not keep the device name, serial, UDID or MAC in the report. Compare `ProductVersion` with Apple's **current security releases (search live)**; an old version is exposure to known exploits.
3. **Apps:** `pymobiledevice3 apps list`. Per app: `ApplicationType`, `SignerIdentity` (`Apple iPhone OS Application Signing` = App Store; `iPhone Distribution…` = enterprise or ad-hoc; `Apple Development…` or `get-task-allow` = developer/sideload such as AltStore), `Entitlements` (`beta-reports-active` = TestFlight), the `NS…UsageDescription` keys (what the app can ask for: camera, microphone, location, contacts, photos, tracking), `UIBackgroundModes` (location, audio, voip, fetch), and `NSAppTransportSecurity`. Flag: enterprise or developer-signed apps, hidden apps, jailbreak apps (Cydia, Sileo, Zebra, Filza…), a sideloaded app with background location, microphone or VoIP.
4. **Profiles/MDM:** `pymobiledevice3 profile list`. Any unknown profile is a finding; a root-certificate profile (traffic interception) or an MDM profile on a personal phone is high. Also ask the user to open Settings → General → **VPN & Device Management**, and check Wi-Fi → ⓘ → Configure Proxy.
5. **Apple Account (the usual stalking route):** Settings → [name] → list of signed-in devices; Settings → Privacy & Security → **Safety Check** (Apple's tool to review who can see their location and data, with an emergency reset); Find My → People/Devices sharing. These cannot be read over USB; walk the user through them.
6. **App Privacy Report:** Settings → Privacy & Security → App Privacy Report → turn on, wait about a week, then *Save App Activity* (an `.ndjson` file). Pass it with `--ios-privacy`. It gives per-app domains contacted (with cadence) and when each app used the camera, microphone or location. Ask the user to send you only that file.
7. **Backup scan (deepest):** `idevicebackup2 -i backup --full <dir>` after the user sets a backup password in Finder/iTunes, then `mvt-ios download-iocs` and `mvt-ios check-backup --output <out> -p <password> <dir>/<UDID>`. Read `*_detected.json`. MVT is not native on Windows: use WSL.
8. **Lockdown Mode** (Settings → Privacy & Security) is Apple's extreme protection for people at risk of targeted spyware; recommend it to those users.

## Reading the result
- Store-signed apps are not "safe", only reviewed. Judge declared access against purpose.
- No jailbreak sign is not proof; many tools hide. State it as "no indicators found by these checks".
- Findings the script cannot decide (is this iOS version old?) are `info`; raise them after you look it up.
