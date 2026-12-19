# mobile-security-scan

[![npm version](https://img.shields.io/npm/v/mobile-security-scan)](https://www.npmjs.com/package/mobile-security-scan) [![license: MIT](https://img.shields.io/npm/l/mobile-security-scan)](LICENSE) [![node](https://img.shields.io/node/v/mobile-security-scan)](https://nodejs.org)

**An AI-agent skill that checks a USB-connected phone for malware, spyware and stalkerware, shows what each app can learn about you and where data goes, researches what it finds on the web, and writes a clear report.**

Connect your Android phone (iPhone support is early), tell your AI agent *"scan my phone"*, and it does the rest: it reads the phone with **read-only** commands, opens app files on your computer, looks up who makes each app, and **researches every finding live on the web**, with sources. You get one printable, shareable HTML report with a plain-language verdict.

It works with agents that read skills: the installer detects Claude Code, Codex, Gemini CLI and Antigravity, and any other agent that can read files and run shell commands can use it through `--dir`. Version 1.0.0: the Android scanner is tested on real phones; iPhone support is early.

![The result page: a verdict, tick-box actions and a lab-style test table](https://raw.githubusercontent.com/manavoncloud/mobile-security-scan/main/docs/report-verdict.png)

## Why it is different
- **Read-only, enforced.** Nothing is installed on or changed on the phone. Every command passes a guard that allows only known read-only commands, and each scan writes `commands.log` as proof. [Details](#built-in-safety)
- **Your agent does the research, live.** The skill ships no pre-written claims about any company or app. For each finding the agent searches the web, reads the pages, and records sourced answers, including the searches that found nothing.
- **Honest labels.** A check that did not run or failed on your phone shows **Not checked**, never a green tick. A web result is a lead, not a verdict. "Nothing found" means these checks found nothing, not that the phone is clean.
- **Goes beyond malware.** It also shows what apps are *able* to learn about you (battery, phone model, network, installed apps, location) and whether they carry tools for tailoring prices or recording your screen. [Details](#apps-that-can-work-against-you)
- **Zero setup.** Your agent downloads Google's official `adb` itself and walks you through switching on USB debugging.

## Install
Pick one.

**npm** (needs Node 18 or newer):
```
npx mobile-security-scan
```
This copies the skill into the skills folder of every agent it finds on your computer (`~/.claude`, `~/.codex`, `~/.gemini` and Antigravity's folder, plus the shared `~/.agents`). Then **start a new session** in your agent so it picks the skill up. It does not scan anything by itself.

```
npx mobile-security-scan --list                   # show where it would install, install nothing
npx mobile-security-scan --dir <skills folder>    # any other agent
npx mobile-security-scan --uninstall              # remove it again
```

**Claude Code plugin marketplace:**
```
/plugin marketplace add manavoncloud/mobile-security-scan
/plugin install mobile-security-scan@mobile-security-scan
```

**By hand:** copy `skills/mobile-security-scan/` into your agent's skills folder.

## Use
Plug the phone in and tell your agent:

> *quick scan my phone* · *full scan* · *am I being spied on?* · *which apps send data in the background?* · *which apps collect more than they need?*

The agent asks whether the phone is yours (it will not scan someone else's phone without their consent), downloads `adb` on first use after asking, guides you through USB debugging, runs the scan, researches what it found, and hands you the report. Turn USB debugging off afterwards.

### Scan modes
| Mode | About | What it covers |
|---|---|---|
| `--quick-scan` | 1 min | Phone settings, every user-installed app, stalkerware indicators, sensor audit, logs |
| `--full-scan` | 2 to 6 min | Everything: maker lookup, app-code analysis, servers, live network watch |
| `--apps-scan` | 1 to 3 min | User apps: permissions, code, traffic |
| `--stalkerware-scan` | 1 to 3 min | Known stalkerware, hidden apps, accessibility, admin and notification abuse |
| `--privacy-scan` | 1 min | Who used the microphone, camera, location, SMS and contacts, and when |
| `--network-scan` | 2 to 5 min | Per-app traffic, background schedules, servers inside each app, live watch |
| `--device-scan` | seconds | Patch level, root, bootloader, proxy, lock screen |
| `--list-apps` | seconds | Plain inventory of every app |

A report always says which checks a mode did not run.

### Run it yourself (optional)
The skill needs no script, but a zero-dependency Node tool is included. After `npx mobile-security-scan` it sits inside the skill folder; from a clone it is under `skills/`:
```
# after npx (Claude Code shown; use your agent's skills folder)
node ~/.claude/skills/mobile-security-scan/extras/cli/bin/cli.js --quick-scan

# from a clone of this repository
node skills/mobile-security-scan/extras/cli/bin/cli.js --quick-scan
node skills/mobile-security-scan/extras/cli/bin/cli.js --doctor        # why is my phone not found?
```
The commands below use the clone path; swap in the skill folder if you installed with npx.
| Option | Effect |
|---|---|
| `--out <dir>` | Report folder (default `./mobile-scan-<model>-<date>`) |
| `--offline` | No internet lookups at all |
| `--watch <seconds>` | Length of the live network watch (default 120) |
| `--serial <id>` | Choose a phone when several are connected |
| `--vt-key <key>` | VirusTotal lookups (sends file hashes only) |
| `--ios`, `--setup-ios`, `--ios-privacy <file>` | iPhone scan, one-time setup, App Privacy Report import |
| `--doctor` | Diagnose the connection and say exactly what to fix |

After a scan, `bin/research-queue.js` lists the questions worth researching, `bin/add-research.js` attaches the agent's sourced answers, `bin/accept.js` records a finding you reviewed and accepted, and `bin/render.js <report.json> [--redact]` re-renders the report (use `--redact` for a copy that is safe to share).

## What it checks
| Area | Evidence |
|---|---|
| Phone health | Patch age, Android support, root, bootloader, proxy, Play Protect, screen lock, encryption, a wrong phone clock |
| Spyware and malware | 600+ known stalkerware package names, hidden icons, sideloaded apps, accessibility, admin and notification access, hidden code, packers, impostor apps (an app's signing key is compared with the phone's own system apps) |
| Privacy | When each app used camera, microphone, location, SMS, contacts, call log or clipboard (from the phone's own access log), and whether it was in the background |
| Network | Exact per-app traffic for about two weeks, foreground vs background, a live watch of each app's rhythm, scheduled jobs and alarms, servers found inside each app with their country and network owner |
| What apps can learn about you | From each app's code: battery, phone model and hardware, network and carrier, Wi-Fi name, installed apps, advertising ID, location, clipboard, screen recording, and experiment or pricing tools |
| Makers | Developer, contact email, website and address from Google Play, plus live web research by your agent |
| Research | Sourced answers to the questions the scan raises, with the searches that found nothing and a list of flagged items nobody researched yet |
| Report | One offline HTML file: verdict, tick-box actions, lab-style tests, findings, app ledger, changes since the last scan. Light and dark. Print and a share-safe copy |

## Apps that can work against you
Permissions are only the start. An app with ordinary permissions can still use what it learns, such as battery level, phone model, network type or the list of apps you own, to tailor prices and offers, push you to spend, or profile you.

The report's **What apps can learn about you** table shows, from each app's code, what it can read and whether it carries the machinery to act on it (experiment tools, pricing terms, session replay).

![A table of which apps can read which kinds of information](https://raw.githubusercontent.com/manavoncloud/mobile-security-scan/main/docs/report-data-access.png)

**This shows what an app is able to do, not what it does with it.** Large apps read these signals for ordinary reasons (tuning speed on weak phones, fraud checks), and some of the code may come from third-party libraries bundled inside the app. The skill labels evidence as strong, likely or a weak hint, says when an innocent explanation exists, and never writes "manipulates" or "steals" on its own authority. To go from suspicion to evidence it carries a **price-probe protocol** you and your agent can run: change one factor at a time, measure the natural noise first, swap accounts to separate cause from luck, and record the result in the report as an experiment. See [`references/manipulation.md`](skills/mobile-security-scan/references/manipulation.md).

## Research, with sources
After the scan, your agent turns each finding into a question, searches the web, reads the pages, and records the answer with its sources, a verdict (explained, concerning, unresolved or nothing found) and a confidence. The importer refuses conclusions without a source. Rating changes need a reason, and the original rating stays visible.

![A research entry: question, answer, verdict, sources and the searches that were run](https://raw.githubusercontent.com/manavoncloud/mobile-security-scan/main/docs/report-research.png)

*Screenshots are from the share-safe copy of a scan of a test phone.*

## iPhone (early support)
A computer cannot read other iOS apps' code, network use or sensor log, so an iPhone scan covers: passcode, jailbreak signs, configuration profiles and MDM, developer mode, every app with who signed it (App Store, TestFlight, enterprise or sideloaded) and what it declares it can access, plus developer and website from the App Store. For per-app domains and microphone, camera and location use, turn on **Settings → Privacy & Security → App Privacy Report** for a week, choose *Save App Activity*, and pass the file with `--ios-privacy`.

One-time setup: `--setup-ios` (the same tool as above) installs `pymobiledevice3` into `~/.mobile-security-scan` on your computer only (Windows also needs Apple Devices or iTunes for the USB driver). The iPhone path is covered by fixture tests but **has not been run on a real iPhone yet**.

## Built-in safety
- **Read-only guard.** Every adb command is checked against an allowlist before it runs. Installs, removals, settings changes, log clearing, reboots, redirection to files and command substitution are refused. If the guard ever refuses a command the scan needs, the scan stops loudly.
- **Proof.** Each scan writes `commands.log` listing every command it ran, and the report says how many were checked and refused.
- **No dialogs clicked for you.** The skill never taps through permission or consent prompts, never roots or jailbreaks, and never installs anything (not even helper apps) on the phone.
- **Changes need a separate yes.** Removing an app or changing a setting happens only after you approve that specific action.
- **Failures are visible.** If a check breaks on an unfamiliar Android version, the scan carries on and the report says that check failed and was not run.
- **Share-safe copy.** `--redact` removes the phone model, dates, unflagged apps and the model name from the research text.

## Privacy: what leaves your computer
Phone data stays on your computer. The tool makes these outside requests, all skippable with `--offline`:

| Request | Sent | Why |
|---|---|---|
| dl.google.com | nothing | One-time download of Google's `adb` |
| raw.githubusercontent.com (Coalition Against Stalkerware list) | nothing | Up-to-date spyware package names, cached 7 days |
| play.google.com | app package names | Developer, email, website |
| itunes.apple.com (iPhone scans) | app bundle ids | Developer and website from the App Store |
| ipwho.is | public server IP addresses found in app code | Country and network owner |
| Regional internet registries (rdap.apnic.net, rdap.arin.net, rdap.db.ripe.net, rdap.lacnic.net, rdap.afrinic.net) | public server IP addresses, during research | Who a server address is registered to |
| virustotal.com | file hashes, only if you pass `--vt-key` | Known-malware check |
| Your agent's web searches | Maker and app names, public server addresses; never your serial number or personal data | Live research |

App files are copied to your computer for analysis and deleted afterwards (`--keep-apks` keeps them). The report lists the apps you have installed, so send the **share-safe copy** to anyone else.

## Responsible use
Scan only a phone that is **yours or that you have the owner's permission to check**. Scanning someone else's phone without consent (a partner, ex or employee) is stalking, and the skill is built to refuse it. If you think someone is monitoring you, a tech-safety service or a domestic-violence helpline can help you plan a safe response.

A result of "nothing found" means no indicators were found by these checks. It is not proof that a phone is clean, and it cannot see firmware or baseband implants or memory-only attacks. Company information comes from public sources and store listings: verify it before acting on it, and treat claims about companies as leads. Provided as is, without warranty (see [LICENSE](LICENSE)).

## Requirements
- **Android:** Node 18 or newer, a data-capable USB cable, and USB debugging switched on. No Python, Java or other installs.
- **iPhone:** also Python 3 for the one-time setup.

## Status and limits
Version 1.0.0. The Android scanner is tested end to end on two real phones from different makers (Android 16 and Android 11), including ten real shopping, delivery and ride apps. Output formats still differ across phone makers and Android versions, so please [report problems](https://github.com/manavoncloud/mobile-security-scan/issues): a check that fails on your phone is reported as "not checked", never as clean.

Known limits:
- Android hides which app owns a network connection without root. The report shows exact per-app timing and volume, plus servers found in each app's code, and labels the strength of every claim.
- The behaviour analysis shows capability, not misuse, and has not yet caught an app that actually personalises prices.
- iPhone support is new and untested on a real device.

## Repository layout
```
skills/mobile-security-scan/   the skill itself (SKILL.md, references/, extras/cli/)
installer/                     the npx installer
.claude-plugin/                Claude Code plugin and marketplace manifests
docs/                          README screenshots
```
`SKILL.md` is the entry point an agent reads. `references/` holds the playbooks (collection, research, manipulation, hardening, report format). `extras/cli/` is the optional Node tooling.

## Development
```
npm test        # offline tests, no phone needed
```
The tests include a stub phone that runs every scan mode through the read-only guard, and fixtures captured from a real Android 11 phone. The IBM Plex fonts embedded in reports are under the SIL Open Font License (`skills/mobile-security-scan/extras/cli/assets/fonts/LICENSE-fonts.txt`).

Found a security problem in this tool? See [SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License
[MIT](LICENSE)
