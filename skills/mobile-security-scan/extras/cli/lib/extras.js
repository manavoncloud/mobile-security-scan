'use strict';
// Read-only account/lock checklist, scan-over-time comparison, and a clean-up PLAN (proposes only; executes nothing).

function securityChecklist(adb, device) {
  const g = c => (adb.sh(c) || '').trim();
  const acct = g('dumpsys account 2>/dev/null | grep -oE "type=[A-Za-z0-9._]+" | sort | uniq -c | sort -rn | head -12');
  const types = acct.split('\n').map(l => l.trim().match(/^(\d+)\s+type=(.+)$/)).filter(Boolean).map(m => ({ type: m[2], count: +m[1] }));
  const lockDisabled = g('cmd lock_settings get-disabled 2>&1 | head -1');
  const items = [
    { check: 'Screen lock', value: lockDisabled === 'false' ? 'Enabled (type not readable over USB)' : lockDisabled === 'true' ? 'DISABLED' : 'Unknown', status: lockDisabled === 'false' ? 'ok' : lockDisabled === 'true' ? 'bad' : 'info', why: 'Without a lock, anyone holding the phone can read everything.' },
    { check: 'Device encryption', value: device.encryption === 'encrypted' ? 'File-based encryption on' : device.encryption || 'unknown', status: device.encryption === 'encrypted' ? 'ok' : 'warn', why: 'Protects data if the phone is lost.' },
    { check: 'Google Play Protect consent', value: g('settings get global package_verifier_user_consent') === '1' ? 'Opted in' : 'Not confirmed', status: g('settings get global package_verifier_user_consent') === '1' ? 'ok' : 'info', why: 'Play Protect scans apps for known malware.' },
    { check: 'Accounts signed in on this phone', value: types.length ? types.map(t => `${t.type} ×${t.count}`).slice(0, 6).join(', ') : 'none read', status: 'info', why: 'Each signed-in account is a door. Remove accounts you no longer use. (Names are not read or shown.)' },
    { check: 'User-installed CA certificates', value: 'Cannot be read over USB', status: 'info', why: 'A rogue certificate allows traffic interception. Check manually: Settings → Security → Encryption & credentials → User credentials; it should be empty.' },
    { check: 'Find My Device', value: 'Not checked', status: 'info', why: 'Confirm in Settings → Google → Find My Device that it is on.' },
  ];
  return { items, accountTypes: types };
}

// ---- scan over time ----
function diffReports(prev, cur) {
  if (!prev) return { baseline: true, items: [] };
  const P = new Map(prev.apps.map(a => [a.pkg, a])), C = new Map(cur.apps.map(a => [a.pkg, a])); const items = [];
  for (const [p, a] of C) { const o = P.get(p); if (!o) { items.push({ kind: 'new-app', sev: a.origin === 'sideloaded' ? 'high' : 'info', text: `New app installed: ${a.name} (${a.originText.toLowerCase()})` }); continue; }
    const np = a.perms.filter(x => !o.perms.includes(x)); if (np.length) items.push({ kind: 'new-permission', sev: 'medium', text: `${a.name} gained: ${np.map(x => x).join(', ')}` });
    const ns = a.special.filter(x => !o.special.includes(x)); if (ns.length) items.push({ kind: 'new-special', sev: 'high', text: `${a.name} gained special access: ${ns.join(', ')}` });
    if (o.version && a.version && o.version !== a.version) items.push({ kind: 'updated', sev: 'info', text: `${a.name} updated ${o.version} → ${a.version}` });
    if (a.origin !== o.origin) items.push({ kind: 'origin', sev: 'medium', text: `${a.name} install source changed: ${o.origin} → ${a.origin}` });
    if (o.txMB > 20 && a.txMB > o.txMB * 1.5 + 20) items.push({ kind: 'upload-up', sev: 'low', text: `${a.name} is uploading much more (${o.txMB} → ${a.txMB} MB over the stats window)` }); }
  for (const [p, o] of P) if (!C.has(p)) items.push({ kind: 'removed-app', sev: 'info', text: `App removed: ${o.name}` });
  const pk = f => `${f.pkg || ''}|${String(f.title).replace(/\d+(\.\d+)?/g, '#')}`;
  /* numbers in titles (hours ago, counts) change every scan, so they are ignored */
  const PF = new Set(prev.findings.map(pk));
  for (const f of cur.findings) if (!PF.has(pk(f)) && f.sev !== 'info') items.push({ kind: 'new-finding', sev: f.sev, text: `New finding: ${f.pkg ? (C.get(f.pkg) || {}).name || f.pkg : 'phone'}: ${f.title}` });
  const CF = new Set(cur.findings.map(pk)); for (const f of prev.findings) if (!CF.has(pk(f)) && f.sev !== 'info') items.push({ kind: 'resolved', sev: 'ok', text: `Resolved: ${f.pkg ? (P.get(f.pkg) || {}).name || f.pkg : 'phone'}: ${f.title}` });
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4, ok: 5 }; items.sort((a, b) => order[a.sev] - order[b.sev]);
  return { baseline: false, since: prev.meta && prev.meta.date, items };
}

// ---- clean-up plan: proposals only ----
function cleanupPlan(rep) {
  const plan = []; const add = (priority, title, why, commands, reversible) => plan.push({ priority, title, why, commands, reversible });
  const pre = rep.apps.filter(a => a.origin === 'oem-preload'); if (pre.length) add(2, `Remove ${pre.length} apps pre-installed by the phone maker's channel`, pre.map(a => a.name).join(', ') + '. Not malware, but pushed apps with ad/analytics SDKs.', pre.map(a => `adb shell pm uninstall --user 0 ${a.pkg}`), 'Yes: restore with `adb shell cmd package install-existing <package>`');
  const bgU = [...new Set(rep.findings.filter(f => f.tag === 'data-bg' || f.tag === 'sensor-bg').map(f => f.pkg).filter(Boolean))];
  if (bgU.length) add(3, 'Review which apps should keep reading SMS and contacts in the background', rep.apps.filter(a => bgU.includes(a.pkg)).map(a => a.name).join(', ') + '. Caller-ID, payment and messaging apps legitimately need this; revoke it for anything you do not expect.', bgU.flatMap(p => [`adb shell pm revoke ${p} android.permission.READ_SMS`, `adb shell pm revoke ${p} android.permission.READ_CONTACTS`]), 'Yes: the app asks again, or re-grant in Settings, Apps, Permissions');
  const heavy = rep.apps.filter(a => a.apk && a.apk.trackers.length >= 10); if (heavy.length) add(4, `Consider replacing ${heavy.length} apps that embed 10+ ad/analytics SDKs`, heavy.map(a => `${a.name} (${a.apk.trackers.length} SDKs)`).join(', '), [], 'Manual: choose lighter alternatives');
  const bgh = (rep.liveWatch ? rep.liveWatch.apps : []).filter(w => w.pattern === 'regular beacon' && w.bgShare >= .5 && !w.system && w.pkg); if (bgh.length) add(5, 'Restrict background data for apps that beacon regularly', bgh.map(w => w.name).join(', '), bgh.map(w => `adb shell cmd netpolicy add restrict-background-blacklist ${w.uid}`), 'Yes: `cmd netpolicy remove restrict-background-blacklist <uid>`');
  add(1, 'Turn USB debugging and Developer options off', 'Closes the door used for this scan.', ['Settings → System → Developer options → toggle off (done on the phone)'], 'Yes');
  add(6, 'Review signed-in accounts and the user-credentials store', 'Remove accounts you no longer use; user-installed certificates should be empty.', ['Settings → Passwords & accounts', 'Settings → Security → Encryption & credentials → User credentials'], 'Manual');
  return plan.sort((a, b) => a.priority - b.priority);
}
// ---- findings the user has reviewed and accepted (accepted.json in the scan folder) ----
// Accepted items leave the verdict and the to-do list but stay visible, with reason and date, under "Reviewed and accepted".
// Never accepted: critical findings. An accepted item comes back if it gets worse than the level that was accepted.
function applyAccepted(rep, rules) {
  const RANK = { info: 1, low: 2, medium: 3, high: 4, critical: 5 }, norm = t => String(t).replace(/\d+(\.\d+)?/g, '#').toLowerCase();
  rep.accepted = []; const keep = [];
  for (const f of rep.findings) {
    const r = f.sev === 'critical' ? null : (rules || []).find(x => x && x.pkg === f.pkg && x.reason && (!x.finding || norm(f.title).includes(norm(x.finding))) && (RANK[f.sev] || 0) <= (RANK[x.severity || 'medium'] || 3));
    if (r) rep.accepted.push({ pkg: f.pkg, name: (rep.apps.find(a => a.pkg === f.pkg) || {}).name || f.pkg, title: f.title, sev: f.sev, reason: String(r.reason), date: String(r.date || '') }); else keep.push(f);
  }
  if (!rep.accepted.length) return rep;
  rep.findings = keep; const worst = fl => fl.reduce((m, f) => (RANK[f.sev] || 0) > (RANK[m] || 0) ? f.sev : m, 'ok');
  for (const a of rep.apps) { a.findings = a.findings.filter(f => !rep.accepted.some(x => x.pkg === a.pkg && x.title === f.title)); a.sev = worst(a.findings); }
  rep.verdict = require('./rules').verdict(rep.findings); return rep;
}
module.exports = { securityChecklist, diffReports, cleanupPlan, applyAccepted };
