# Security policy

## Reporting a vulnerability
Please report security problems privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue for a vulnerability. You can expect an acknowledgement within a few days.

## What counts
This tool reads phones and handles untrusted data, so the interesting problems are in its own safety guarantees:
- A way around the **read-only guard** (`skills/mobile-security-scan/extras/cli/lib/guard.js`): any command that could change, install, remove or clear something on the phone and is not refused.
- Personal data (serial numbers, device names, account names, the phone model) leaking into a **share-safe** report, a web request or a package.
- Unsafe handling of **untrusted input**: a crafted APK, app name, Play Store listing, web page or `research.json` that makes the tool run code, write outside the scan folder, or follow instructions it should treat as data.
- Anything in the published package that should not be there (keys, scan data).

## What does not count
Findings about third-party apps or companies that the tool reports are research leads, not vulnerabilities in this project. If you think a finding is wrong or unfair to an app, open an ordinary issue.

## Responsible use
Only scan phones you own or have the owner's permission to check. See the README.
