'use strict';
// `--doctor`: works out why a phone is not scannable and says exactly what to do. diagnose() is pure so it can be tested.
const cp = require('child_process');

// Phones Windows can see (portable-device / Android USB classes), so we can tell "not plugged in" from "plugged in but not authorised".
function windowsPhones() {
  if (process.platform !== 'win32') return null;
  const r = cp.spawnSync('powershell', ['-NoProfile', '-Command', "Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.Class -in 'WPD','AndroidUsbDeviceClass' -or $_.FriendlyName -match 'ADB|Android|Composite ADB' } | ForEach-Object { $_.FriendlyName + '|' + $_.Status }"], { encoding: 'utf8', timeout: 20000 });
  if (r.status !== 0) return null;
  return r.stdout.split(/\r?\n/).map(l => l.trim()).filter(Boolean).map(l => { const [name, status] = l.split('|'); return { name, status }; });
}

function diagnose({ adbPath, devices = [], seenByOs = null, platform = process.platform, iosTools = {} }) {
  const out = [], ok = m => out.push('  OK    ' + m), bad = m => out.push('  FIX   ' + m), info = m => out.push('        ' + m);
  adbPath ? ok(`adb found: ${adbPath}`) : bad('adb is not installed yet. Run any scan once and it downloads Google\'s official platform-tools automatically.');
  const ready = devices.filter(d => d.state === 'device'), unauth = devices.filter(d => d.state === 'unauthorized'), offline = devices.filter(d => d.state === 'offline');
  if (ready.length) { ready.forEach(d => ok(`phone ready: ${d.model || d.serial}`)); if (ready.length > 1) info('Several phones are connected: pass --serial <id> to choose one.'); }
  if (unauth.length) { bad('A phone is connected but has not allowed this computer. Unlock it and tap ALLOW on the "Allow USB debugging?" popup.'); info('No popup? Unplug and replug, or Settings → Developer options → Revoke USB debugging authorizations, then replug.'); }
  if (offline.length) { bad('A phone shows as offline. Unplug the cable, wait 5 seconds, plug it in again, and unlock the screen.'); info('Still offline? Try another cable or port; some cables only charge.'); }
  if (!devices.length) {
    if (seenByOs && seenByOs.length) {
      bad('Your computer sees a phone, but adb does not. Almost always one of these:');
      info('1. USB debugging is off: Settings → About phone → tap "Build number" 7 times → Settings → System → Developer options → USB debugging ON.');
      info('2. The USB mode is "Charging only": pull down the notification shade → USB → choose "File transfer".');
      if (platform === 'win32') info('3. Windows is missing the phone maker\'s driver: install the USB driver from the maker (Motorola, Samsung, Xiaomi…) or Windows Update → optional drivers.');
      info('Seen by Windows: ' + seenByOs.map(p => `${p.name} (${p.status})`).join(', '));
    } else {
      bad(seenByOs === null ? 'No phone found over USB.' : 'No phone is visible to your computer at all.');
      info('Plug it in with a cable that carries data (a charge-only cable shows nothing), try another port, and unlock the screen.');
      info('iPhone? Tap "Trust This Computer" and run with --ios.');
    }
  }
  if (iosTools.pmd3 || iosTools.ideviceinfo) ok('iPhone tooling present'); else info('iPhone tooling not installed (only needed for iPhones): run --setup-ios.');
  return { lines: out, ready: ready.length > 0 };
}
module.exports = { diagnose, windowsPhones };
