#!/usr/bin/env node
'use strict';
// One entry point for every scan mode. Read-only on the phone: it never installs, changes or removes anything.
const fs = require('fs'), path = require('path'), readline = require('readline');
const { ensureAdb, make, listDevices } = require('../lib/adb');
const { fullScan, PROFILES } = require('../lib/fullscan');
const { diffReports, applyAccepted } = require('../lib/extras');
const { render } = require('../lib/render');
const guide = require('../lib/guide'), ios = require('../lib/ios');
const VERSION = require('../package.json').version;

const HELP = `mobile-security-scan v${VERSION}  - zero-setup phone malware/spyware/privacy scanner (USB, read-only)

USAGE  node bin/cli.js [scan] [options]        (no scan flag = menu)

SCANS
  --quick-scan        ~1 min   Phone settings + every user app: spyware, sideloads, risky access, sensor audit
  --full-scan         ~5 min   Everything: + Play Store/maker lookup, APK deep analysis, servers, live network watch
  --apps-scan         User-installed apps: permissions, code, traffic
  --stalkerware-scan  Focus: known stalkerware, hidden apps, accessibility/admin/notification abuse
  --privacy-scan      Who used the mic/camera/location/SMS/contacts, and when
  --network-scan      Per-app traffic, background schedules, servers inside each app, live watch
  --device-scan       Phone health: patch level, root, bootloader, proxy, Play Protect
  --list-apps         Plain inventory of every app (user + system)

OPTIONS
  --out <dir>      Report folder (default ./mobile-scan-<model>-<date>)     --serial <id>  Pick a device
  --offline        No internet lookups at all                                --watch <sec>  Live watch length (default 120)
  --vt-key <key>   VirusTotal key (sends APK hashes only)                    --keep-apks    Keep APK copies on this PC
  --json           Print the JSON report to stdout                           --no-wait      Do not wait for a phone
  --ios            Scan an iPhone/iPad instead (auto-chosen when no Android phone is found)
  --ios-privacy <file>  Add the iPhone's own App Privacy Report export (.ndjson) to an iOS scan
  --doctor         Check the connection and say exactly what to fix if the phone is not found
  --setup-ios      One-time: install pymobiledevice3 into ~/.mobile-security-scan/ios-venv (on this PC only)
  --help
Nothing is installed on or changed on the phone. Reports stay on this computer.`;

const MODES = { '--quick-scan': 'quick', '--full-scan': 'full', '--apps-scan': 'apps', '--stalkerware-scan': 'stalkerware', '--privacy-scan': 'privacy', '--network-scan': 'network', '--device-scan': 'device', '--list-apps': 'list' };
const argv = process.argv.slice(2), flag = f => argv.includes(f), val = f => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined; };
const log = m => console.log(m);
const ask = q => new Promise(res => { const rl = readline.createInterface({ input: process.stdin, output: process.stdout }); rl.question(q, a => { rl.close(); res(a.trim()); }); });

async function connect(bin) {
  const wait = !flag('--no-wait'), want = val('--serial'); let shown = false; const t0 = Date.now();
  for (;;) {
    const ds = listDevices(bin), ready = ds.filter(d => d.state === 'device');
    if (want) { const d = ds.find(x => x.serial === want && x.state === 'device'); if (d) return d; }
    else if (ready.length === 1) return ready[0];
    else if (ready.length > 1) { log('Several phones are connected: ' + ready.map(d => `${d.serial} (${d.model})`).join(', ') + '\nRe-run with --serial <id>'); process.exit(1); }
    const unauth = ds.find(d => d.state === 'unauthorized');
    if (!shown) {
      log(unauth ? '\nPhone found but NOT authorised. Unlock it and tap ALLOW on the "Allow USB debugging?" popup.\n(No popup? Unplug and replug, or Developer options → Revoke USB debugging authorisations.)\nWaiting...' : guide.steps(''));
      shown = true;
    }
    if (!wait || Date.now() - t0 > 300000) { log('\nNo authorised phone found.'); process.exit(1); }
    await new Promise(r => setTimeout(r, 2000));
  }
}

const devName = d => { const m = d.manufacturer || '', n = d.model || ''; return n.toLowerCase().startsWith(m.toLowerCase()) ? n : `${m} ${n}`.trim(); };
const IOS_HELP = `No iPhone tooling found on this computer.\nRun once:  node bin/cli.js --setup-ios     (installs pymobiledevice3 into ~/.mobile-security-scan/ios-venv; nothing goes on the phone)\nWindows also needs "Apple Devices" (Microsoft Store) or iTunes for the USB driver. Linux needs usbmuxd.`;
const SEVTXT = { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'low', info: 'info' };
function summary(rep, paths) {
  const n = s => rep.findings.filter(f => f.sev === s).length, out = [];
  out.push(`\n${rep.meta.mode} of ${devName(rep.meta.device)} (Android ${rep.meta.device.android}) finished in ${rep.meta.seconds}s`);
  out.push(`Verdict: ${rep.verdict.level}   |   critical ${n('critical')}  high ${n('high')}  medium ${n('medium')}  low ${n('low')}  info ${n('info')}`);
  out.push(`Apps: ${rep.counts.apps} total, ${rep.counts.user} user-installed, ${rep.counts.system} system`);
  const top = rep.findings.filter(f => ['critical', 'high', 'medium'].includes(f.sev)).slice(0, 8);
  if (top.length) { out.push('\nNeeds a look:'); top.forEach(f => out.push(`  [${SEVTXT[f.sev]}] ${f.pkg ? f.pkg + ': ' : ''}${f.title}`)); }
  else out.push('\nNothing needs urgent action.');
  out.push(`\nReport (open in a browser): ${paths.html}\nShare-safe copy (phone model, dates and unflagged apps removed):  ${paths.safe}\nRaw data: ${paths.json}`);
  return out.join('\n');
}

async function main() {
  if (flag('--help') || flag('-h')) return log(HELP);
  if (flag('--remove') || flag('--restore')) { log('This tool is read-only and no longer removes apps. Review the report and make changes on the phone yourself (Settings → Apps).'); process.exit(1); }
  if (flag('--setup-ios')) return setupIos();
  if (flag('--ios')) return iosMain();
  let key = Object.keys(MODES).find(flag);
  const bin = await ensureAdb(log);
  if (flag('--setup') || flag('--doctor')) { const D = require('../lib/doctor'), ds = listDevices(bin), r = D.diagnose({ adbPath: bin, devices: ds, seenByOs: ds.length ? null : D.windowsPhones(), iosTools: ios.tools() }); log('\nmobile-security-scan check\n' + r.lines.join('\n') + '\n\n' + (r.ready ? 'Ready to scan.' : 'Fix the items marked FIX, then run --doctor again.')); return; }
  const it = ios.tools(); if (!listDevices(bin).length && (it.pmd3 || it.ideviceinfo) && ios.listDevices(it).length) return iosMain();
  if (!key) {
    if (!process.stdin.isTTY) return log(HELP);
    log('\nWhat would you like to do?\n  1) Quick scan        (~1 min, recommended)\n  2) Full scan         (~5 min, deepest)\n  3) Stalkerware scan  (am I being spied on?)\n  4) Privacy scan      (who used my mic/camera/location)\n  5) Phone health check\n  6) Network scan');
    key = { 1: '--quick-scan', 2: '--full-scan', 3: '--stalkerware-scan', 4: '--privacy-scan', 5: '--device-scan', 6: '--network-scan' }[await ask('Choose 1-6: ')];
    if (!key) return log('Cancelled.');
  }
  const profile = MODES[key], dev = await connect(bin), adb = make(bin, dev.serial);
  const offline = flag('--offline'), watchArg = val('--watch');
  log(`\nConnected: ${dev.model}. Running ${PROFILES[profile].name} (read-only; keep the phone plugged in)...`);
  const outDir = path.resolve(val('--out') || `mobile-scan-${(dev.model || 'device').replace(/\W+/g, '_')}-${new Date().toISOString().slice(0, 10)}`);
  fs.mkdirSync(outDir, { recursive: true });
  const rep = await fullScan({ adb, outDir, log: flag('--json') ? () => {} : log, offline, profile, keepApks: flag('--keep-apks'), vtKey: val('--vt-key') || null, watchSeconds: watchArg ? +watchArg : (profile === 'network' ? 90 : 120), liveSeconds: offline ? 0 : 30 });
  finish(rep, outDir);
}

function finish(rep, outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const jsonPath = path.join(outDir, 'report.json'); let prev = null;
  try { applyAccepted(rep, JSON.parse(fs.readFileSync(path.join(outDir, 'accepted.json'), 'utf8'))); } catch { /* no accepted.json yet */ } try { prev = JSON.parse(fs.readFileSync(jsonPath, 'utf8')); } catch { /* first scan here */ }
  rep.changes = diffReports(prev, rep);
  if (prev && prev.meta) { const hd = path.join(outDir, 'history'); fs.mkdirSync(hd, { recursive: true }); fs.writeFileSync(path.join(hd, `report-${(prev.meta.date || 'prev').slice(0, 16).replace(/[:T]/g, '-')}.json`), JSON.stringify(prev)); }
  const paths = { json: jsonPath, html: path.join(outDir, 'report.html'), safe: path.join(outDir, 'report-share-safe.html') };
  fs.writeFileSync(paths.json, JSON.stringify(rep, null, 2));
  fs.writeFileSync(paths.html, render(rep, { redact: false })); fs.writeFileSync(paths.safe, render(rep, { redact: true }));
  if (flag('--json')) console.log(JSON.stringify(rep, null, 2)); else log(summary(rep, paths));
}

function setupIos() {
  const cp = require('child_process'), os = require('os'), venv = path.join(os.homedir(), '.mobile-security-scan', 'ios-venv');
  const py = ['python', 'python3', 'py'].find(c => cp.spawnSync(c, ['--version']).status === 0); if (!py) { log('Python 3 is needed to install the iPhone reader. Install it from python.org, then re-run.'); process.exit(1); }
  log(`Creating ${venv} and installing pymobiledevice3 there (only on this computer)...`);
  for (const a of [['-m', 'venv', venv], [path.join(venv, process.platform === 'win32' ? 'Scripts' : 'bin', process.platform === 'win32' ? 'python.exe' : 'python'), '-m', 'pip', 'install', '--upgrade', 'pymobiledevice3']]) {
    const r = cp.spawnSync(a[0] === '-m' ? py : a[0], a[0] === '-m' ? a : a.slice(1), { stdio: 'inherit' }); if (r.status !== 0) { log('Setup failed (see above).'); process.exit(1); }
  }
  log('iPhone tooling ready. Unlock the iPhone, tap "Trust This Computer", then run:  node bin/cli.js --ios');
}

async function iosMain() {
  const t = ios.tools(); if (!t.pmd3 && !t.ideviceinfo) { log(IOS_HELP); process.exit(1); }
  const ds = ios.listDevices(t);
  if (!ds.length) { log('\nNo iPhone found. Plug it in with a cable, unlock it and tap "Trust This Computer" (enter your passcode). Then run this again.'); process.exit(1); }
  const udid = val('--serial') || ds[0].udid; log(`\nConnected: iPhone. Running iOS scan (read-only; keep the phone unlocked and plugged in)...`);
  const rep = await ios.scanIos({ udid, offline: flag('--offline'), log: flag('--json') ? () => {} : log });
  if (val('--ios-privacy')) { ios.importPrivacyReport(rep, fs.readFileSync(val('--ios-privacy'), 'utf8')); log(`• Imported the App Privacy Report (${rep.iosPrivacy.domains} domains, ${rep.iosPrivacy.span}).`); }
  finish(rep, path.resolve(val('--out') || `mobile-scan-iPhone-${new Date().toISOString().slice(0, 10)}`));
}
main().catch(e => { console.error('Error: ' + e.message); process.exit(1); });
