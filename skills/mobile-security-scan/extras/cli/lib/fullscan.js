'use strict';
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const A = require('./android'), R = require('./rules'), E = require('./enrich'), T = require('./traffic'), D = require('./apkdeep'), V = require('./evidence'), W = require('./watch'), X = require('./extras'), O = require('./online');
const B = require('./behavior');
const { loadIoc, TRUSTED_INSTALLERS, OEM_INSTALLERS, BROWSER_INSTALLERS } = require('./intel');

const PERM_LABEL = { RECORD_AUDIO: 'Microphone', CAMERA: 'Camera', ACCESS_FINE_LOCATION: 'Precise location', ACCESS_BACKGROUND_LOCATION: 'Location in background', READ_SMS: 'Read SMS', RECEIVE_SMS: 'Receive SMS', READ_CALL_LOG: 'Call history', READ_CONTACTS: 'Contacts', SYSTEM_ALERT_WINDOW: 'Draw over other apps', REQUEST_INSTALL_PACKAGES: 'Install other apps', MANAGE_EXTERNAL_STORAGE: 'All files access' };
const SENS = Object.keys(PERM_LABEL);
const origin = a => a.system ? (a.updatedSystem ? 'system-updated' : 'system') : OEM_INSTALLERS.has(a.installer) ? 'oem-preload' : ((!a.installer || a.installer === 'null') && a.preloadPath) ? 'maker-preload' : BROWSER_INSTALLERS.has(a.installer) ? 'browser-app' : TRUSTED_INSTALLERS.has(a.installer) ? 'store' : 'sideloaded';
const ORIGIN_TXT = { store: 'Installed from an app store', 'oem-preload': 'Pre-installed by the phone maker/carrier', 'maker-preload': 'Part of the phone\'s pre-installed software', 'browser-app': 'Web-app shortcut created by your browser', sideloaded: 'Installed from outside an app store', system: 'Part of Android / phone firmware', 'system-updated': 'System app updated through the store' };
const SEVN = { critical: 5, high: 4, medium: 3, low: 2, info: 1, ok: 0 };
const worst = fs => fs.reduce((m, f) => SEVN[f.sev] > SEVN[m] ? f.sev : m, 'ok');
const guessCompany = pkg => { const p = pkg.split('.'); return p.length > 1 ? p.slice(0, 2).reverse().join('.') + ' (guessed from package name)' : pkg; };
const uniq = a => [...new Set(a.filter(Boolean))];

// Every profile always reads device + settings + the app list + stalkerware indicators; `st` lists the extra stages it runs.
const ALL_STAGES = ['traffic', 'jobs', 'sensors', 'logs', 'play', 'apk', 'geo', 'watch', 'vt'];
const PROFILES = {
  quick: { name: 'Quick scan', st: ['traffic', 'sensors', 'logs'] },
  full: { name: 'Full scan', st: ALL_STAGES },
  apps: { name: 'Apps scan', st: ['traffic', 'sensors', 'play', 'apk'] },
  stalkerware: { name: 'Stalkerware scan', st: ['sensors', 'logs', 'apk'], only: /Accessibility|Administrator|[Nn]otification access|Hidden|spy|[Kk]nown|stalkerware|at boot|camera|microphone|install apps|overlay/ },
  privacy: { name: 'Privacy scan', st: ['sensors', 'logs'] },
  network: { name: 'Network scan', st: ['traffic', 'jobs', 'play', 'apk', 'geo', 'watch'] },
  device: { name: 'Device health scan', st: [] },
  list: { name: 'App inventory', st: ['play'] },
};
async function fullScan({ adb, outDir, log, offline = false, liveSeconds = 30, watchSeconds = 120, vtKey = null, profile = 'full', keepApks = false, maxApks = 60 }) {
  const P = PROFILES[profile]; if (!P) throw new Error('unknown scan profile: ' + profile);
  const failed = [];
  // One broken check (an unfamiliar Android version, a changed output format) must not kill the scan: record it and carry on. Guard violations always abort.
  const safe = async (name, fn, fallback) => { try { return await fn(); } catch (e) { if (e && e.name === 'Blocked') throw e; failed.push({ stage: name, error: String((e && e.message) || e).slice(0, 200) }); log(`  ! ${name} failed (${String((e && e.message) || e).slice(0, 80)}); continuing without it`); return fallback; } };
  const has = s => P.st.includes(s) && !failed.some(f => f.stage === s), mode = P.name;
  const t0 = Date.now(); fs.mkdirSync(outDir, { recursive: true });
  log('• Reading device & settings...'); const device = A.parseDevice(adb), settings = A.parseSettings(adb);
  // A phone whose clock is wrong (never set, or reset) would make every age calculation wrong: use this computer's date and say so.
  const pcToday = new Date().toISOString().slice(0, 10); let clock = null;
  if (device.today && Math.abs(new Date(device.today) - new Date(pcToday)) > 3 * 864e5) { clock = { phone: device.today, computer: pcToday }; device.today = pcToday; device.clock = clock; }
  const sim = (adb.sh('getprop gsm.sim.operator.iso-country') || '').split(',')[0].trim().toUpperCase();
  const locale = ((adb.sh('getprop persist.sys.locale') || adb.sh('getprop ro.product.locale')).split(/[-_]/)[1] || '').toUpperCase();
  const regions = uniq([sim, locale, 'US', 'GB', 'IN']).slice(0, 4);
  log('• Reading all installed apps...'); const apps = A.parsePackages(adb); const all = Object.values(apps); const user = all.filter(a => !a.system);
  log(`  ${all.length} apps (${user.length} user-installed). Play storefronts to check: ${regions.join(', ')}`);
  const ioc = await loadIoc({ online: !offline, log }); log(`• Stalkerware indicators: ${ioc.count} packages (${ioc.source})`);

  let traffic = {}, jobs = {}, alarms = {}, sensors = {}; const upH = T.uptimeHours(adb);
  if (has('traffic')) { log('• Reading traffic history (foreground/background, hour-of-day, ~2 weeks)...'); traffic = await safe('traffic', () => T.parseTraffic(adb), {}); }
  if (has('jobs')) { log('• Reading scheduled background jobs and wake-up alarms...'); jobs = await safe('jobs', () => T.parseJobs(adb), {}); alarms = await safe('jobs', () => T.parseAlarms(adb, upH), {}); }
  if (has('sensors')) { log('• Reading the phone\'s sensor-access audit log (who used mic/camera/location/SMS, and when)...'); sensors = await safe('sensors', () => V.parseSensorAccess(adb), {}); }
  const uidToPkg = {}; all.forEach(a => { if (a.uid && !uidToPkg[a.uid]) uidToPkg[a.uid] = a.pkg; });
  let logs = { window: { from: null, to: null, lines: 0 }, crashes: [], balBlocked: [], selinux: [], denials: [] };
  if (has('logs')) { log('• Reviewing system logs (crashes, blocked background launches, SELinux denials)...'); logs = await safe('logs', () => V.parseLogs(adb, uidToPkg), logs); }
  const trafficOf = a => a.uid && traffic[a.uid] ? traffic[a.uid] : null;
  const pkgsByUid = {}; all.forEach(a => { if (a.uid) (pkgsByUid[a.uid] ||= []).push(a.pkg); });
  const topUp = new Set(Object.entries(traffic).sort((x, y) => y[1].txMB - x[1].txMB).slice(0, 14).flatMap(([u]) => pkgsByUid[u] || []));

  if (!offline && has('play')) {
    log(`• Looking up developer, email & company for ${user.length} apps on Google Play...`); let d = 0;
    await safe('play', async () => { await E.pool(user, 5, async a => { a.play = await E.playInfo(a.pkg, regions); if (++d % 20 === 0) log(`  ${d}/${user.length}`); }); E.saveCache(); });
  }

  const sensCount = a => a.granted.filter(p => SENS.includes(p)).length;
  const isRisk = a => !TRUSTED_INSTALLERS.has(a.installer) || OEM_INSTALLERS.has(a.installer) || sensCount(a) >= 2 || topUp.has(a.pkg) || settings.accessibility.includes(a.pkg) || settings.deviceAdmins.includes(a.pkg) || settings.notificationListeners.includes(a.pkg);
  // Risky apps first, then every other user app (ordinary store apps are exactly where data collection and tailoring happen), most sensitive/talkative first; capped so large phones stay quick.
  const rest = user.filter(a => !isRisk(a)).sort((x, y) => sensCount(y) - sensCount(x) || ((trafficOf(y) || {}).txMB || 0) - ((trafficOf(x) || {}).txMB || 0));
  const cand = !has('apk') ? [] : [...user.filter(isRisk), ...rest].slice(0, maxApks);
  if (cand.length) log(`• Opening ${cand.length} APKs read-only (copied to this PC; nothing changes on the phone)...`);
  const apkDir = path.join(outDir, 'apks'); if (cand.length) fs.mkdirSync(apkDir, { recursive: true });
  for (const a of cand) {
    const paths = adb.sh(`pm path ${a.pkg}`).split('\n').map(l => l.replace('package:', '').trim()).filter(x => /\.apk$/.test(x)); // preloads are not always called base.apk (e.g. /data/app/Drive/Drive.apk)
    const base = paths.find(x => /base\.apk$/.test(x)) || paths.find(x => !/split_/.test(x)) || paths[0]; if (!base) { a.apk = { skipped: 'no APK path reported by the phone' }; continue; }
    const size = +adb.sh(`stat -c %s "${base}"`) || 0; if (size > 400 * 1048576) { a.apk = { skipped: `too large (${Math.round(size / 1048576)} MB)` }; continue; }
    const dst = path.join(apkDir, a.pkg + '.apk');
    if (adb.pull(base, dst)) {
      try { a.apk = { sizeMB: +(size / 1048576).toFixed(1), sha256: crypto.createHash('sha256').update(fs.readFileSync(dst)).digest('hex'), ...E.apkInsight(dst, new Set(a.requested)), deep: D.inspectApk(dst) }; } catch (e) { a.apk = { error: e.message }; }
    }
    log(`  ${a.pkg} ${a.apk && a.apk.hosts ? `(${a.apk.hosts.length} endpoints, ${a.apk.trackers.length} SDKs, ${a.apk.deep && a.apk.deep.manifest ? a.apk.deep.manifest.components + ' components' : 'manifest n/a'})` : ''}`);
  }
  if (!offline && has('geo')) {
    const hosts = uniq(cand.flatMap(a => (a.apk && a.apk.hosts || []).slice(0, 15).map(h => h.host)));
    log(`• Locating ${hosts.length} destination servers (country / hosting company)...`); const loc = {};
    await safe('geo', async () => { await E.pool(hosts, 8, async h => { loc[h] = await E.locateHost(h); }); E.saveCache(); });
    for (const a of cand) if (a.apk && a.apk.hosts) { a.apk.hosts.forEach(h => { if (loc[h.host]) h.loc = loc[h.host]; h.kind = E.hostKind(h.host); }); a.apk.rawIpUrls = await Promise.all(a.apk.rawIpUrls.map(async ip => ({ ip, ...(await E.geo(ip) || {}) }))); }
  }
  let live = [], watch = null;
  if (has('watch') && watchSeconds > 0) {
    const codeHosts = {}; for (const a of cand) if (a.apk && a.apk.hosts) { const ips = new Set(), orgs = new Set(); a.apk.hosts.forEach(h => { if (h.loc && h.loc.ip) ips.add(h.loc.ip); if (h.loc && h.loc.org) orgs.add(h.loc.org); }); codeHosts[a.pkg] = { ips, orgs }; }
    log(`• Watching per-app network activity live for ${watchSeconds}s (read-only; keep using your phone normally)...`);
    watch = await safe('watch', () => W.liveWatch(adb, { seconds: watchSeconds, uidToPkg: Object.fromEntries(all.filter(a => a.uid).map(a => [a.uid, a.pkg])), codeHosts, log }), null);
    live = !watch ? [] : watch.peers.map(p => ({ ip: p.ip, port: p.port, country: p.country, org: p.org, rdns: p.rdns, hits: 1 }));
  } else if (!offline && has('watch') && liveSeconds > 0) { log(`• Sampling live connections for ${liveSeconds}s (use your phone normally)...`); live = await E.liveDestinations(adb, liveSeconds, log); E.saveCache(); }
  if (!keepApks && cand.length) { try { fs.rmSync(apkDir, { recursive: true, force: true }); log('• Removed temporary APK copies from this PC (hashes kept in the report; --keep-apks to keep them).'); } catch { /* ignore */ } }

  if (vtKey && !offline && has('vt')) {
    const hashes = {}; cand.filter(a => a.apk && a.apk.sha256 && (origin(a) !== 'store' || topUp.has(a.pkg))).slice(0, 12).forEach(a => { hashes[a.pkg] = a.apk.sha256; });
    log(`• VirusTotal lookups for ${Object.keys(hashes).length} APK hashes (hashes only; free tier is slow)...`); await O.vtLookup(apps, hashes, vtKey, log);
  }
  // ---------------- findings ----------------
  const findings = [...R.deviceFindings(device, settings), ...R.appFindings(apps, settings, ioc, { privacy: true })];
  if (clock) findings.push({ sev: 'low', area: 'device', title: `The phone's clock is wrong (it says ${clock.phone}; today is ${clock.computer})`, detail: 'A wrong date makes secure (HTTPS) connections fail and makes the phone\'s own logs unreliable. It usually means the phone was reset or has never been online.', action: 'Settings → System → Date & time → turn on automatic date and time. This report used the computer\'s date for patch age.' });
  const add = (sev, a, title, detail, action, tag) => findings.push({ sev, area: 'app', pkg: a.pkg, title, detail, action, tag });
  const accSet = new Set(settings.accessibility), nlSet = new Set(settings.notificationListeners), admSet = new Set(settings.deviceAdmins);
  for (const a of user) {
    const org = origin(a), side = org === 'sideloaded', tr = trafficOf(a), j = jobs[a.pkg] || [], al = alarms[a.pkg];
    if (tr && tr.txMB > 50 && tr.bgShare > 0.6 && !a.updatedSystem) add(side ? 'medium' : 'low', a, `Most of its uploads (${Math.round(tr.bgShare * 100)}%) happen while you are NOT using it`, `${tr.bgTxMB} MB uploaded in the background over ${tr.windowDays} days (${tr.avgTxMBPerDay} MB/day average).`, 'Normal for sync/backup/messaging apps. Unexpected for games or utilities: restrict background data in Settings → Apps → the app → Mobile data & Wi-Fi.', 'background-upload');
    if (tr && tr.txMB > 30 && tr.nightShare > 0.45) add('low', a, `Uploads mostly at night (${Math.round(tr.nightShare * 100)}% between 00:00 and 06:00)`, `${tr.txMB} MB uploaded in total.`, 'Backups often run overnight. Otherwise investigate.', 'night-upload');
    const tjobs = j.filter(x => x.network && x.telemetryLike);
    if (tjobs.length >= 3 && !a.updatedSystem) add('info', a, `Schedules ${tjobs.length} telemetry/reporting-style background jobs`, tjobs.slice(0, 4).map(x => x.service.split('.').pop()).join(', '), 'Normal for big apps; just be aware they report in the background.', 'jobs');
  }
  for (const a of cand) {
    if (!a.apk || !a.apk.hosts) continue; const side = origin(a) === 'sideloaded'; const dp = a.apk.deep, m = dp && dp.manifest;
    if (a.apk.rawIpUrls.length) add(side ? 'high' : 'low', a, 'Code contains URLs that point to raw public IP addresses', a.apk.rawIpUrls.map(x => typeof x === 'string' ? x : `${x.ip} (${x.country || 'unknown'}, ${x.org || 'unknown host'})`).join('; '), 'Most apps use domain names. Large vendors sometimes hard-code their own servers; verify the owner shown matches the app maker.');
    if (a.apk.apis.includes('loads code at runtime') && side) add('high', a, 'Sideloaded app can load extra code at runtime', 'DexClassLoader present; behaviour can change after install.', 'Remove unless you trust the source.');
    if (a.apk.trackers.length >= 6) add('low', a, `Embeds ${a.apk.trackers.length} advertising/analytics SDKs`, a.apk.trackers.join(', '), 'Heavy data sharing with ad/analytics companies. Consider a lighter alternative.');
    if (dp && dp.hiddenCode && dp.hiddenCode.length) { const genuine = a.signerNsPeers >= 1 && ['oem-preload', 'maker-preload'].includes(origin(a)); add(side ? 'high' : genuine ? 'low' : 'medium', a, genuine ? 'Ships another app or code file inside its assets (genuine maker app)' : 'Contains hidden executable code inside its assets', dp.hiddenCode.join(', ') + (genuine ? '. Signed with the same key as other system apps from the same maker; phone-transfer and installer tools often carry a companion app.' : ''), 'Code that is shipped as a data file can be a way to hide behaviour. Verify the app maker, or remove.'); }
    if (dp && dp.packers && dp.packers.length) add(side ? 'high' : 'medium', a, 'Uses a commercial packer/protector', dp.packers.join(', '), 'Packers hide the real code from analysis; common in both banking apps and malware. Check the maker.');
    for (const bf of B.findings(a.apk.behavior, a.name || a.pkg, origin(a))) add(bf.sev, a, bf.title, bf.detail, bf.action, bf.tag);
    const home = uniq([sim, locale]); const abroad = (a.apk.rawIpUrls || []).filter(x => x && x.code && home.length && !home.includes(x.code));
    if (nlSet.has(a.pkg) && !a.updatedSystem && abroad.length && m && m.flags.cleartext) add('medium', a, 'Can read all your notifications, allows unencrypted traffic, and its code has a fixed server address abroad', abroad.map(x => `${x.ip} (${x.country}, ${x.org || 'unknown host'})`).join('; '), 'Notifications can carry one-time codes. Confirm the maker is who you expect (the Makers section), and if you do not use the feature that needs it (for example a smartwatch), switch its notification access off: Settings → Notifications → Device & app notifications.', 'notif-abroad');
    if (m) {
      const c = m.capabilities;
      if (m.flags.debuggable && !a.updatedSystem) add('medium', a, 'Release build is marked debuggable', '', 'A debuggable app can be inspected/hijacked; the maker should ship non-debug builds.');
      if (side && c.smsReceiver && c.runsAtBoot) add('high', a, 'Sideloaded app listens for SMS and starts at boot', 'SMS-receiver + RECEIVE_BOOT_COMPLETED is the classic OTP-stealer/stalkerware combination.', 'Remove unless you trust the source.');
      if (c.accessibilityService && !accSet.has(a.pkg)) add('info', a, 'Declares an accessibility service (not enabled)', '', 'Not active. Keep it off unless you need it.');
      if (c.deviceAdmin && !admSet.has(a.pkg)) add('info', a, 'Declares a device-admin receiver (not enabled)', '', 'Not active.');
      if (m.flags.cleartext) add('low', a, 'Allows unencrypted (HTTP) network traffic', '', 'Data could be read on public Wi-Fi.');
    }
  }
  for (const a of user) if (a.play && a.play.listed === false && origin(a) === 'store' && a.installer === 'com.android.vending' && !/_\d{6,}$|trichromelibrary/.test(a.pkg) && (a.play.tried || []).length >= 3) add('info', a, `Not found on Google Play in ${a.play.tried.join(', ')} storefronts`, 'May be region-restricted, removed, or a private/enterprise app. (Unverified: not proof of removal.)', 'If you do not recognise the app, research the developer.');


  // ---- sensor access audit + log findings (direct evidence from the phone) ----
  for (const a of user) {
    const sa = sensors[a.pkg]; if (!sa) continue; const side = origin(a) === 'sideloaded';
    for (const k of ['camera', 'microphone']) { const bgHit = (sa[k] || []).find(x => x.kind === 'background' && x.agoH < 168); if (bgHit) add(side ? 'high' : 'medium', a, `Used the ${k} while in the background (${bgHit.agoH} h ago)`, `process state "${bgHit.state}" (background)`, 'Apps rarely need the camera or microphone when you are not using them. Revoke it in Settings → Privacy → Permission manager unless this is a call/recording app you started.', 'sensor-bg'); }
    const loc = (sa.location || []).find(x => x.kind === 'background' && x.agoH < 72); if (loc) add(side ? 'medium' : 'low', a, `Read your location in the background (${loc.agoH} h ago)`, `process state "${loc.state}" (background)`, 'Set location to "Only while using the app" unless it is navigation/ride-hailing/delivery.', 'sensor-bg');
    const data = ['sms', 'callLog', 'contacts'].map(k => ({ k, hit: (sa[k] || []).find(x => x.kind === 'background' && x.agoH < 168) })).filter(x => x.hit);
    if (data.length) add(side ? 'high' : 'low', a, `Read your ${data.map(x => ({ sms: 'SMS', callLog: 'call log', contacts: 'contacts' })[x.k]).join(', ')} in the background (latest ${Math.min(...data.map(x => x.hit.agoH))} h ago)`, data.map(x => `${x.k}: ${x.hit.agoH} h ago [${x.hit.state}]`).join('; '), 'Expected for caller-ID, UPI/banking (OTP read) and messaging apps. For anything else, revoke the permission.', 'data-bg');
  }
  for (const b of logs.balBlocked) { const a = apps[b.pkg]; if (a && !a.system) add(origin(a) === 'sideloaded' ? 'high' : 'low', a, `Tried to open a screen from the background ${b.count}x (Android blocked it)`, b.target, 'Background pop-ups are used by adware and phishing overlays, but also by legitimate login/notification flows.', 'bal'); }

  // ---- live watch findings ----
  if (watch) for (const w of watch.apps) { const a = w.pkg && apps[w.pkg]; if (!a || a.system) continue; const side = origin(a) === 'sideloaded';
    if (w.pattern === 'regular beacon' && w.bgShare >= 0.5 && w.medianGapSec <= 90) add(side ? 'medium' : 'low', a, `Phones home about every ${w.medianGapSec}s while in the background`, `${w.bursts} regular bursts in ${watch.seconds}s, ${w.avgBurstTxKB} KB sent each, regularity ${Math.round((w.regularity || 0) * 100)}%`, 'A steady heartbeat is normal for messaging/sync, unusual for a game or utility. Restrict background data if you do not need it.', 'beacon');
    if (w.pattern === 'continuous' && w.bgShare >= 0.5 && w.txKB > 300) add(side ? 'medium' : 'low', a, `Sends data continuously in the background (${w.txKB} KB in ${watch.seconds}s)`, '', 'Expected for calls/streaming you started; otherwise restrict background data.', 'beacon'); }
  if (P.only) { const keep = findings.filter(f => f.sev === 'critical' || P.only.test(f.title)); findings.length = 0; findings.push(...keep); }
  findings.sort((x, y) => SEVN[y.sev] - SEVN[x.sev]);
  const fByPkg = {}; findings.filter(f => f.pkg).forEach(f => (fByPkg[f.pkg] ||= []).push(f));
  const special = a => [accSet.has(a.pkg) && 'Accessibility service', nlSet.has(a.pkg) && 'Notification access', admSet.has(a.pkg) && 'Device administrator', settings.canInstallApps.includes(a.pkg) && 'Can install apps', settings.canOverlay.includes(a.pkg) && 'Draw over apps', settings.usageAccess.includes(a.pkg) && 'Usage access', settings.allFilesAccess.includes(a.pkg) && 'All files access'].filter(Boolean);

  const toApp = a => {
    const fl = fByPkg[a.pkg] || [], tr = trafficOf(a), org = origin(a), sens = SENS.filter(p => a.granted.includes(p)), sp = special(a), pl = a.play || {};
    const co = pl.developer ? { name: pl.developer, email: pl.email, supportEmail: pl.supportEmail, website: pl.website, address: pl.address, installs: pl.installs, rating: pl.rating, region: pl.region, source: 'Google Play listing' } : { name: guessCompany(a.pkg), source: 'package name only' };
    const dp = a.apk && a.apk.deep;
    return {
      apkNote: a.apk && a.apk.skipped ? 'APK skipped: ' + a.apk.skipped : null,
      liveWatch: watch ? (watch.apps.find(w => w.pkg === a.pkg) || null) : null,
      sensors: sensors[a.pkg] ? Object.fromEntries(Object.entries(sensors[a.pkg]).map(([k, v]) => [k, v.slice(0, 4)])) : null,
      pkg: a.pkg, name: pl.title || a.pkg, description: pl.description || '', sev: worst(fl), origin: org, originText: ORIGIN_TXT[org], installer: a.installer, version: a.version, firstInstall: a.firstInstall, lastUpdate: a.lastUpdate, launcher: a.launcher,
      collects: sens.map(p => PERM_LABEL[p]), perms: sens, special: sp, listed: pl.listed ?? null, company: co,
      txMB: tr ? tr.txMB : 0, rxMB: tr ? tr.rxMB : 0,
      traffic: tr ? { windowDays: tr.windowDays, activeShare: tr.activeShare, activeBuckets: tr.activeBuckets, totalBuckets: tr.totalBuckets, fgTxMB: tr.fgTxMB, bgTxMB: tr.bgTxMB, bgShare: tr.bgShare, cellTxMB: tr.cellTxMB, nightShare: tr.nightShare, avgTxMBPerDay: tr.avgTxMBPerDay, peak: tr.peak, hourTxKB: tr.hourTxKB, hourBgTxKB: tr.hourBgTxKB, daily: tr.daily } : null,
      background: { jobs: (jobs[a.pkg] || []).slice(0, 12).map(j => ({ service: j.service, network: j.network, telemetryLike: j.telemetryLike, periodMs: j.periodMs })), jobCount: (jobs[a.pkg] || []).length, alarms: alarms[a.pkg] ? { alarms: alarms[a.pkg].alarms, wakeups: alarms[a.pkg].wakeups, perHour: alarms[a.pkg].perHour, tags: alarms[a.pkg].tags } : null },
      apk: a.apk && a.apk.hosts ? { sizeMB: a.apk.sizeMB, sha256: a.apk.sha256, behavior: a.apk.behavior, trackers: a.apk.trackers, apis: a.apk.apis, hosts: a.apk.hosts.slice(0, 18), rawIpUrls: a.apk.rawIpUrls,
        deep: dp ? { dexCount: dp.dexCount, nativeLibCount: dp.nativeLibCount, nativeLibs: dp.nativeLibs.slice(0, 12), packers: dp.packers, embeddedBinaries: dp.embeddedBinaries, hiddenCode: dp.hiddenCode, v1Signed: dp.v1Signed, manifest: dp.manifest ? { minSdk: dp.manifest.minSdk, targetSdk: dp.manifest.targetSdk, permissionCount: dp.manifest.permissionCount, components: dp.manifest.components, exportedNoPerm: dp.manifest.exportedNoPerm, flags: dp.manifest.flags, capabilities: dp.manifest.capabilities } : null } : null } : null,
      findings: fl.map(f => ({ sev: f.sev, title: f.title, detail: f.detail, action: f.action })),
    };
  };
  const userApps = user.map(toApp).sort((a, b) => SEVN[b.sev] - SEVN[a.sev] || (b.perms.length + b.special.length) - (a.perms.length + a.special.length) || a.name.localeCompare(b.name));
  const FRIENDLY = { 'com.google.android.projection.gearhead': 'Android Auto', 'com.google.android.gms': 'Google Play services', 'com.android.vending': 'Google Play Store', 'com.android.chrome': 'Chrome', 'com.google.android.gm': 'Gmail', 'com.google.android.youtube': 'YouTube', 'com.google.android.apps.photos': 'Google Photos', 'com.google.android.apps.messaging': 'Google Messages', 'com.google.android.googlequicksearchbox': 'Google app', 'com.google.android.apps.maps': 'Google Maps', 'com.google.android.gsf': 'Google Services Framework', 'com.android.providers.media.module': 'Media storage', 'com.google.android.as': 'Android System Intelligence', 'com.google.android.dialer': 'Phone (Google)', 'com.android.systemui': 'System UI', 'com.google.android.apps.nbu.files': 'Files by Google', 'com.google.android.apps.docs': 'Google Drive', 'com.google.android.apps.wellbeing': 'Digital Wellbeing' };
  const nameOf = p => FRIENDLY[p] || (apps[p] && apps[p].play && apps[p].play.title) || p;
  const netRows = Object.entries(traffic).map(([uid, t]) => { const pk = pkgsByUid[uid] || []; return pk.length ? { pkgs: pk, name: nameOf(pk[0]), txMB: t.txMB, rxMB: t.rxMB, bgTxMB: t.bgTxMB, fgTxMB: t.fgTxMB, bgShare: t.bgShare, system: !!(apps[pk[0]] && apps[pk[0]].system) } : null; }).filter(Boolean).sort((x, y) => y.txMB - x.txMB).slice(0, 25);
  const sysSens = all.filter(a => a.system).map(a => ({ pkg: a.pkg, updated: a.updatedSystem, perms: SENS.filter(p => a.granted.includes(p)), special: special(a), installer: a.installer, txMB: trafficOf(a) ? trafficOf(a).txMB : 0 })).filter(a => a.perms.length >= 3 || a.special.length);
  const grp = {}; all.filter(a => a.system).forEach(a => { const g = a.pkg.split('.').slice(0, 3).join('.'); grp[g] = (grp[g] || 0) + 1; });
  const rep = {
    meta: { tool: 'mobile-security-scan', mode, profile, stages: P.st.filter(x => !failed.some(f => f.stage === x)), failed, offline, date: new Date().toISOString(), seconds: Math.round((Date.now() - t0) / 1000), iocSource: ioc.source, iocCount: ioc.count, uptimeHours: +upH.toFixed(0), playRegions: regions, trafficWindowDays: Object.values(traffic).reduce((m, t) => Math.max(m, t.windowDays), 0), device: { manufacturer: device.manufacturer, model: device.model, android: device.android, sdk: device.sdk, patch: device.patch, bootloaderLocked: device.bootloaderLocked, verifiedBoot: device.verifiedBoot, debuggable: device.debuggable, root: !!device.su, today: device.today } },
    verdict: R.verdict(findings), findings, counts: { apps: all.length, user: user.length, system: all.length - user.length, byOrigin: userApps.reduce((m, a) => (m[a.origin] = (m[a.origin] || 0) + 1, m), {}), systemUpdated: all.filter(a => a.updatedSystem).length },
    settings: { accessibility: settings.accessibility, notificationListeners: settings.notificationListeners, deviceAdmins: settings.deviceAdmins, httpProxy: settings.httpProxy, privateDns: settings.privateDns.trim(), playProtect: settings.verifier, adb: settings.adbEnabled, devOptions: settings.devOptions, unknownSources: settings.unknownSourcesLegacy, vpnActive: /type: VPN|VpnService/i.test(settings.vpn) },
    apps: userApps, systemSensitive: sysSens, systemGroups: Object.entries(grp).sort((a, b) => b[1] - a[1]).slice(0, 12),
    liveWatch: watch ? { seconds: watch.seconds, cycles: watch.cycles, intervalSec: watch.intervalSec, peersSeen: watch.peersSeen, note: watch.note, apps: watch.apps.slice(0, 25).map(w => ({ ...w, name: w.pkg ? nameOf(w.pkg) : 'uid ' + w.uid, system: !!(w.pkg && apps[w.pkg] && apps[w.pkg].system) })) } : null,
    security: await safe('security checklist', async () => X.securityChecklist(adb, device), { items: [], accountTypes: [] }),
    network: netRows, liveDestinations: live.slice(0, 40), vendors: [], notes: [],
    sensorLog: Object.entries(sensors).filter(([p]) => apps[p] && !apps[p].system).flatMap(([p, ops]) => Object.entries(ops).flatMap(([k, v]) => v.filter(x => x.agoH < 168).map(x => ({ pkg: p, name: nameOf(p), sensor: k, state: x.state, kind: x.kind, time: x.time, agoH: x.agoH })))).sort((x, y) => x.agoH - y.agoH).slice(0, 150),
    logReview: { window: logs.window, crashes: logs.crashes, balBlocked: logs.balBlocked.map(b => ({ ...b, name: nameOf(b.pkg) })), selinux: logs.selinux.map(x => ({ ...x, name: x.pkg ? nameOf(x.pkg) : 'uid ' + x.uid })), denials: logs.denials.map(x => ({ ...x, name: x.pkg ? nameOf(x.pkg) : 'uid ' + x.uid })) },
  };
  rep.cleanupPlan = X.cleanupPlan(rep);
  const au = adb.audit || { commands: [], blocked: [] };
  rep.meta.readOnly = { commands: au.commands.length, blocked: au.blocked.length };
  try { fs.writeFileSync(path.join(outDir, 'commands.log'), `# Every adb command this scan ran (${au.commands.length}); ${au.blocked.length} blocked by the read-only guard.\n` + au.commands.map(c => `${c.time} ${c.command}`).join('\n') + (au.blocked.length ? '\n# BLOCKED\n' + au.blocked.map(b => `${b.time} ${b.command}  <- ${b.reason}`).join('\n') : '') + '\n'); } catch { /* log is best effort */ }
  return rep;
}
module.exports = { fullScan, PROFILES, PERM_LABEL, SEVN };
