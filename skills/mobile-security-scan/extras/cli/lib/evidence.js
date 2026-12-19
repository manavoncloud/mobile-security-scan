'use strict';
// Read-only behavioural evidence from the phone's own audit trails:
//  - App-ops: when each app last used mic/camera/location/contacts/SMS/call log/clipboard, and in WHICH process state (top/fg/fgsvc/bg/cch)
//  - Logs: crashes, background-activity launches Android blocked, SELinux denials attributed to apps, permission denials

const SENSORS = { CAMERA: 'camera', RECORD_AUDIO: 'microphone', COARSE_LOCATION: 'location', FINE_LOCATION: 'location', READ_CONTACTS: 'contacts', READ_SMS: 'sms', READ_CALL_LOG: 'callLog', READ_CLIPBOARD: 'clipboard' };
const SENSOR_LABEL = { camera: 'Camera', microphone: 'Microphone', location: 'Location', contacts: 'Contacts', sms: 'SMS', callLog: 'Call log', clipboard: 'Clipboard' };
const agoSeconds = s => { let t = 0; for (const m of String(s).matchAll(/(\d+)(ms|d|h|m|s)/g)) { const n = +m[1]; t += m[2] === 'd' ? n * 86400 : m[2] === 'h' ? n * 3600 : m[2] === 'm' ? n * 60 : m[2] === 's' ? n : n / 1000; } return t; };
const stateKind = st => { const s = st.split('-')[0]; return s === 'top' || s === 'fg' ? 'foreground' : s === 'fgsvc' ? 'foreground-service' : s === 'pers' ? 'system' : 'background'; };

// -> { pkg: { camera:[{state,kind,time,agoH}], ... } }
function parseSensorAccess(adb) {
  const out = adb.run(['shell', 'dumpsys appops'], { timeout: 120000 }).out;
  const res = {}; let pkg = null, op = null;
  for (const l of out.split('\n')) {
    let m = l.match(/^    Package ([\w.]+):/); if (m) { pkg = m[1]; op = null; continue; }
    if (/^  Uid /.test(l)) { pkg = null; continue; }
    m = l.match(/^      ([A-Z_]+) \((\w+)\):/); if (m && pkg) { op = m[1]; continue; }
    m = l.match(/Access: \[([^\]]+)\] (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\.\d+ \(([-+])([^)]+)\)/);
    // A "+" age means the event is dated after the phone's own clock (the clock was reset or is wrong): its age cannot be trusted, so it is skipped.
    if (m && m[3] === '+') continue;
    if (m && pkg && op && SENSORS[op]) { const k = SENSORS[op]; ((res[pkg] ||= {})[k] ||= []).push({ state: m[1].split('-')[0], kind: stateKind(m[1]), time: m[2], agoH: +(agoSeconds(m[4]) / 3600).toFixed(1) }); }
  }
  for (const p of Object.values(res)) for (const k of Object.keys(p)) p[k].sort((a, b) => a.agoH - b.agoH);
  return res;
}

// -> { window, crashes, balBlocked, selinux, denials }
function parseLogs(adb, uidToPkg) {
  const txt = adb.run(['shell', 'logcat -b all -d -v threadtime'], { timeout: 120000 }).out; const lines = txt.split('\n');
  const stamps = lines.map(l => (l.match(/^(\d\d-\d\d \d\d:\d\d:\d\d)/) || [])[1]).filter(Boolean);
  const res = { window: { from: stamps[0] || null, to: stamps[stamps.length - 1] || null, lines: lines.length }, crashes: [], balBlocked: [], selinux: [], denials: [] };
  const crash = {}, bal = {}, se = {}, den = {};
  for (const l of lines) {
    let m;
    if ((m = l.match(/AndroidRuntime: Process: ([^,]+), PID/))) crash[m[1]] = (crash[m[1]] || 0) + 1;
    else if ((m = l.match(/Background activity launch blocked.*?callingPackage: ([\w.]+).*?cmp=([\w./$]+)/))) { const b = bal[m[1]] ||= { pkg: m[1], count: 0, target: m[2] }; b.count++; }
    else if ((m = l.match(/avc:\s+denied\s+\{ ([^}]+) \}.*?(?:name="([^"]*)")?.*?scontext=u:r:untrusted_app[a-z_]*:s0:c(\d+),.*?tcontext=u:object_r:([\w]+):s0 tclass=(\w+)/))) {
      const uid = 10000 + +m[3]; const s = se[uid] ||= { uid, count: 0, samples: new Set() }; s.count++; if (s.samples.size < 4) s.samples.add(`${m[1].trim()} ${m[5]} ${m[2] || m[4]}`.trim());
    } else if ((m = l.match(/Permission Denial: (.{0,120}?) from ProcessRecord\{[^ ]+ \d+:([\w.:]+)\/u0a(\d+)\} .*?requires (\S+)/))) { const k = m[3] + ' ' + m[4]; const d = den[k] ||= { uid: 10000 + +m[3], what: m[1], needs: m[4], count: 0 }; d.count++; }
  }
  res.crashes = Object.entries(crash).map(([proc, count]) => ({ proc, count })).sort((a, b) => b.count - a.count).slice(0, 12);
  res.balBlocked = Object.values(bal).sort((a, b) => b.count - a.count);
  res.selinux = Object.values(se).map(s => ({ uid: s.uid, pkg: uidToPkg[s.uid] || null, count: s.count, samples: [...s.samples] })).sort((a, b) => b.count - a.count).slice(0, 12);
  res.denials = Object.values(den).map(d => ({ ...d, pkg: uidToPkg[d.uid] || null })).sort((a, b) => b.count - a.count).slice(0, 10);
  return res;
}
module.exports = { parseSensorAccess, parseLogs, SENSOR_LABEL };
