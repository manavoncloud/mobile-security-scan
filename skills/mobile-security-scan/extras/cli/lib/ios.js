'use strict';
// iOS support. Read-only. iOS does not let a computer read other apps' traffic, sensor log or code, so this covers what it DOES expose:
// device facts, the installed-app list with signing info and each app's declared capabilities, configuration profiles, and jailbreak signs.
// The pure functions (parse*, iosFindings, buildIosReport) are unit-tested against fixtures; collect() drives the real tools and has not been run on a real iPhone yet.
const fs = require('fs'), os = require('os'), path = require('path'), cp = require('child_process');
const HOME = path.join(os.homedir(), '.mobile-security-scan');

// ---------- tool discovery & runners ----------
const exe = n => process.platform === 'win32' ? n + '.exe' : n;
function which(name) {
  const venv = path.join(HOME, 'ios-venv', process.platform === 'win32' ? 'Scripts' : 'bin', exe(name)); if (fs.existsSync(venv)) return venv;
  const r = cp.spawnSync(process.platform === 'win32' ? 'where' : 'which', [name], { encoding: 'utf8' }); return r.status === 0 ? r.stdout.split(/\r?\n/)[0].trim() : null;
}
function tools() { return { pmd3: which('pymobiledevice3'), idevice_id: which('idevice_id'), ideviceinfo: which('ideviceinfo'), ideviceinstaller: which('ideviceinstaller') }; }
function run(bin, args, timeout = 120000) { const r = cp.spawnSync(bin, args, { encoding: 'utf8', timeout, maxBuffer: 256 * 1024 * 1024 }); return { out: r.stdout || '', err: r.stderr || '', code: r.status }; }

// ---------- parsers ----------
// First complete JSON value in text that may have log lines around it.
function extractJson(text) {
  const t = String(text || '');
  for (let s = 0; s < t.length; s++) {
    const c = t[s]; if (c !== '{' && c !== '[') continue;
    let depth = 0, inStr = false;
    for (let e = s; e < t.length; e++) {
      const ch = t[e];
      if (inStr) { if (ch === '\\') e++; else if (ch === '"') inStr = false; continue; }
      if (ch === '"') inStr = true; else if (ch === '{' || ch === '[') depth++; else if (ch === '}' || ch === ']') { depth--; if (!depth) { try { return JSON.parse(t.slice(s, e + 1)); } catch { break; } } }
    }
  }
  return null;
}
// Minimal XML plist reader (dict, array, string, integer, real, true, false, date, data).
function parsePlist(xml) {
  const toks = String(xml).replace(/<\?xml[^>]*\?>|<!DOCTYPE[^>]*>|<!--[\s\S]*?-->/g, '').match(/<[^>]+>|[^<]+/g) || []; let i = 0;
  const un = s => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
  function val() {
    while (i < toks.length && !/^<(?!\/)/.test(toks[i])) i++; const t = toks[i++]; if (!t) return null; const name = (t.match(/^<([\w]+)/) || [])[1]; const selfClose = /\/>$/.test(t);
    if (name === 'plist') return val();
    if (name === 'true') return true; if (name === 'false') return false;
    if (name === 'dict') { const o = {}; if (selfClose) return o; while (!/^<\/dict>/.test(toks[i])) { if (i >= toks.length) break; const k = toks[i + 1]; i += 3; o[un(k)] = val(); } i++; return o; }
    if (name === 'array') { const a = []; if (selfClose) return a; while (!/^<\/array>/.test(toks[i])) { if (i >= toks.length) break; a.push(val()); } i++; return a; }
    if (selfClose) return name === 'string' ? '' : null;
    const txt = /^<\//.test(toks[i]) ? '' : toks[i++]; i++;
    return name === 'integer' ? parseInt(txt, 10) : name === 'real' ? parseFloat(txt) : name === 'string' ? un(txt) : txt;
  }
  return val();
}
const asObj = x => (x && typeof x === 'object' && !Array.isArray(x)) ? x : {};
// "Key: value" lines from plain `ideviceinfo`.
function parseKeyValue(text) { const o = {}; for (const l of String(text).split(/\r?\n/)) { const m = l.match(/^([A-Za-z0-9_.-]+):\s?(.*)$/); if (m) o[m[1]] = m[2] === 'true' ? true : m[2] === 'false' ? false : m[2]; } return o; }

function normalizeDevice(info) {
  // Deliberately NOT kept: device name (usually the owner's name), serial, UDID, MAC addresses.
  const i = asObj(info), ver = String(i.ProductVersion || ''), major = parseInt(ver, 10) || 0;
  return { platform: 'ios', manufacturer: 'Apple', model: i.ProductType || 'iPhone', productType: i.ProductType || null, android: ver || 'unknown', osName: 'iOS', sdk: major, patch: null, build: i.BuildVersion || null, today: new Date().toISOString().slice(0, 10),
    passcode: i.PasswordProtected === undefined ? null : !!i.PasswordProtected, developerMode: i.DeveloperModeStatus === undefined ? null : !!i.DeveloperModeStatus, activation: i.ActivationState || null,
    root: false, bootloaderLocked: '1', verifiedBoot: 'green', debuggable: '0' };
}

const USAGE = { NSCameraUsageDescription: 'Camera', NSMicrophoneUsageDescription: 'Microphone', NSLocationAlwaysAndWhenInUseUsageDescription: 'Location in background', NSLocationAlwaysUsageDescription: 'Location in background', NSLocationWhenInUseUsageDescription: 'Precise location', NSContactsUsageDescription: 'Contacts', NSPhotoLibraryUsageDescription: 'Photos', NSPhotoLibraryAddUsageDescription: 'Save photos', NSBluetoothAlwaysUsageDescription: 'Bluetooth', NSUserTrackingUsageDescription: 'Tracking across apps', NSHealthShareUsageDescription: 'Health data', NSFaceIDUsageDescription: 'Face ID', NSLocalNetworkUsageDescription: 'Devices on your network', NSCalendarsUsageDescription: 'Calendar', NSSpeechRecognitionUsageDescription: 'Speech' };
const JAILBREAK_IDS = ['com.saurik.cydia', 'org.coolstar.sileostore', 'xyz.willy.zebra', 'me.apptapp.installer', 'com.tigisoftware.filza', 'org.checkra.loader', 'com.opa334.dopamine', 'in.palera.loader'];
const SENSITIVE = ['Camera', 'Microphone', 'Location in background', 'Precise location', 'Contacts', 'Photos', 'Tracking across apps', 'Health data'];

function normalizeApps(raw) {
  const list = Array.isArray(raw) ? raw : Object.entries(asObj(raw)).map(([id, v]) => ({ CFBundleIdentifier: id, ...asObj(v) }));
  return list.map(a => {
    const signer = String(a.SignerIdentity || ''), ent = asObj(a.Entitlements), type = a.ApplicationType || 'User';
    const store = /Apple iPhone OS Application Signing/i.test(signer), dev = /iPhone Developer|Apple Development|get-task-allow/i.test(signer) || ent['get-task-allow'] === true, ent2 = /Distribution|Enterprise|In-House/i.test(signer) && !store;
    const testflight = store && (ent['beta-reports-active'] === true || /TestFlight/i.test(String(a.Path || '')));
    const origin = type === 'System' || type === 'Internal' ? 'system' : testflight ? 'store' : store ? 'store' : (dev || ent2) ? 'sideloaded' : (type === 'User' && !signer ? 'unknown' : 'sideloaded');
    const declared = Object.keys(USAGE).filter(k => a[k] !== undefined).map(k => USAGE[k]); const bg = Array.isArray(a.UIBackgroundModes) ? a.UIBackgroundModes : [];
    const ats = asObj(a.NSAppTransportSecurity);
    return { pkg: a.CFBundleIdentifier, name: a.CFBundleDisplayName || a.CFBundleName || a.CFBundleIdentifier, version: a.CFBundleShortVersionString || a.CFBundleVersion || '', type, signer, origin, how: enterpriseOrDev(signer, dev, ent2, testflight, store), team: ent['com.apple.developer.team-identifier'] || a.TeamID || null, debuggable: ent['get-task-allow'] === true,
      declared: [...new Set(declared)], bgModes: bg, cleartext: ats.NSAllowsArbitraryLoads === true, dataMB: Math.round(((a.DynamicDiskUsage || 0) + (a.StaticDiskUsage || 0)) / 1048576), hidden: a.IsHidden === true || a.SBAppTags && a.SBAppTags.includes && a.SBAppTags.includes('hidden'), clip: !!a.IsAppClip };
  }).filter(a => a.pkg);
}
function enterpriseOrDev(signer, dev, ent, tf, store) { return tf ? 'TestFlight beta build' : store ? 'App Store' : ent ? 'Enterprise-signed (installed outside the App Store)' : dev ? 'Developer-signed (sideloaded, e.g. AltStore/Sideloadly)' : signer ? 'Signed by ' + signer : 'Signing unknown'; }

function normalizeProfiles(raw) {
  const r = asObj(raw), meta = asObj(r.ProfileMetadata), ids = r.OrderedIdentifiers || Object.keys(meta); const out = [];
  for (const id of ids) { const m = asObj(meta[id]); out.push({ id, name: m.PayloadDisplayName || id, org: m.PayloadOrganization || '', description: m.PayloadDescription || '', version: m.PayloadVersion || null, types: [].concat(m.PayloadContentTypes || []), content: m.PayloadContent && Object.keys(asObj(m.PayloadContent)).length ? Object.keys(m.PayloadContent) : [] }); }
  if (!out.length && Array.isArray(raw)) for (const p of raw) out.push({ id: p.PayloadIdentifier || p.id || '?', name: p.PayloadDisplayName || p.name || '?', org: p.PayloadOrganization || '', description: '', version: null, types: [], content: [] });
  return out;
}

// ---------- findings ----------
function iosFindings(device, apps, profiles) {
  const F = []; const add = (sev, pkg, title, detail, action, area = pkg ? 'app' : 'device') => F.push({ sev, area, pkg, title, detail, action });
  if (device.passcode === false) add('high', null, 'No passcode is set', 'PasswordProtected is false.', 'Set a passcode: Settings → Face ID & Passcode. Without one, data protection and Stolen Device Protection cannot work.');
  if (device.developerMode) add('medium', null, 'Developer Mode is on', 'Developer Mode lets unsigned and developer-signed apps run.', 'Turn it off unless you build apps: Settings → Privacy & Security → Developer Mode.');
  if (device.profilesRead === false) add('low', null, 'Configuration profiles could not be read', 'The reader returned nothing for the profile list, so an installed profile or MDM would not show here.', 'Check by hand: Settings → General → VPN & Device Management. It should say nothing is installed unless set up by work or school.');
  add('info', null, `iOS ${device.android}: confirm it is current`, 'The scan cannot know Apple’s latest release; the assistant should compare this version with Apple’s current security releases and raise this to a finding if it is old.', 'Settings → General → Software Update.');
  for (const a of apps) if (JAILBREAK_IDS.includes(String(a.pkg).toLowerCase())) add('critical', a.pkg, `Jailbreak tool installed: ${a.name}`, 'A jailbroken phone has Apple’s protections switched off; spyware can then read every app.', 'If you did not jailbreak this phone yourself, treat it as compromised. Back up, then restore it from Apple’s recovery mode.');
  for (const p of profiles) {
    const t = (p.types.concat(p.content)).join(' ');
    if (/com\.apple\.security\.(root|pkcs1)|certificate/i.test(t)) add('high', null, `Configuration profile installs a certificate: ${p.name}`, `${p.org || 'unknown organisation'}. A root certificate allows traffic interception.`, 'If you did not install it for work or school, remove it: Settings → General → VPN & Device Management.');
    else if (/mdm/i.test(t)) add('high', null, `Phone is managed (MDM): ${p.name}`, `${p.org || 'unknown organisation'} can see and control parts of this phone.`, 'Expected for a work phone. If this is personal, remove the profile in Settings → General → VPN & Device Management.');
    else add('medium', null, `Configuration profile installed: ${p.name}`, `${p.org || 'unknown organisation'}. ${p.description}`.trim(), 'Check that you know why it is there: Settings → General → VPN & Device Management.');
  }
  for (const a of apps) {
    if (a.type !== 'User') continue; const side = a.origin === 'sideloaded';
    if (side) add(/Enterprise/.test(a.how) ? 'high' : 'medium', a.pkg, `${/Enterprise/.test(a.how) ? 'Enterprise-signed' : 'Sideloaded'} app: ${a.name}`, `${a.how}${a.team ? ', team ' + a.team : ''}. Not reviewed by the App Store.`, 'Remove unless you installed it deliberately and trust the source.');
    if (a.origin === 'unknown') add('low', a.pkg, `Signing information not readable: ${a.name}`, '', 'Verify the app in the App Store.');
    if (a.hidden) add('high', a.pkg, `Hidden app: ${a.name}`, 'The app is not shown on the Home Screen.', 'Find it in Settings → Apps, and check why it is hidden.');
    if (a.debuggable && !side) add('low', a.pkg, `Developer build of ${a.name}`, 'get-task-allow entitlement present.', 'Developer builds can be inspected and hijacked.');
    if (a.cleartext) add('low', a.pkg, `${a.name} allows unencrypted (HTTP) traffic`, 'NSAllowsArbitraryLoads is on.', 'Data could be read on public Wi-Fi.');
    const bgLoc = a.declared.includes('Location in background'), mic = a.declared.includes('Microphone'), cam = a.declared.includes('Camera');
    if (side && (bgLoc || mic || a.bgModes.includes('location') || a.bgModes.includes('voip'))) add('high', a.pkg, `Sideloaded app can use ${[bgLoc && 'background location', mic && 'the microphone', a.bgModes.includes('voip') && 'background calls'].filter(Boolean).join(', ') || 'background location'}`, `Declared: ${a.declared.join(', ') || 'none'}; background modes: ${a.bgModes.join(', ') || 'none'}.`, 'Sideloaded apps with these abilities are a common spyware shape. Remove unless you trust the source.');
    else if (bgLoc && mic && cam) add('info', a.pkg, `${a.name} can ask for camera, microphone and background location`, 'Declared in the app, not necessarily granted.', 'Check what you allowed: Settings → Privacy & Security.');
  }
  const order = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }; return F.sort((x, y) => order[y.sev] - order[x.sev]);
}

// ---------- App Store lookup (public iTunes lookup API; sends only the bundle id) ----------
async function appStoreInfo(bundleId, regions) {
  for (const cc of regions) {
    try {
      const r = await fetch(`https://itunes.apple.com/lookup?bundleId=${encodeURIComponent(bundleId)}&country=${cc.toLowerCase()}`, { signal: AbortSignal.timeout(12000) }); if (!r.ok) continue;
      const j = await r.json(); const x = j.results && j.results[0]; if (x) return { listed: true, region: cc.toUpperCase(), title: x.trackName, developer: x.sellerName || x.artistName, website: x.sellerUrl || null, rating: x.averageUserRating ? +x.averageUserRating.toFixed(1) : null, installs: x.userRatingCount ? `${x.userRatingCount} ratings` : null, description: (x.description || '').slice(0, 280), url: x.trackViewUrl, tried: [cc] };
    } catch { /* try next */ }
  }
  return { listed: false, tried: regions };
}
async function pool(items, n, fn) { let i = 0; await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (i < items.length) { const x = items[i++]; await fn(x); } })); }

// ---------- report ----------
function buildIosReport({ device, apps, profiles, findings, regions, seconds, offline, tool }) {
  const SEV = { critical: 5, high: 4, medium: 3, low: 2, info: 1, ok: 0 }; const worst = fl => fl.reduce((m, f) => SEV[f.sev] > SEV[m] ? f.sev : m, 'ok');
  const R = require('./rules'); const by = {}; findings.filter(f => f.pkg).forEach(f => (by[f.pkg] ||= []).push(f));
  const ORIGIN_TXT = { store: 'Installed from the App Store', sideloaded: 'Installed from outside the App Store', system: 'Part of iOS', unknown: 'Signing unknown' };
  const user = apps.filter(a => a.type === 'User');
  const userApps = user.map(a => { const fl = by[a.pkg] || [], pl = a.store || {}; const sens = a.declared.filter(c => SENSITIVE.includes(c));
    return { pkg: a.pkg, name: pl.title || a.name, description: pl.description || '', sev: worst(fl), origin: a.origin === 'unknown' ? 'sideloaded' : a.origin, originText: ORIGIN_TXT[a.origin] + (a.how ? ` (${a.how})` : ''), installer: a.how, version: a.version, firstInstall: null, lastUpdate: null, launcher: !a.hidden,
      collects: sens, perms: sens, special: a.bgModes.map(m => 'Background: ' + m), listed: pl.listed ?? null, company: pl.developer ? { name: pl.developer, email: null, website: pl.website, installs: pl.installs, rating: pl.rating, region: pl.region, source: 'App Store listing' } : { name: a.team ? 'Developer team ' + a.team : a.pkg.split('.').slice(0, 2).reverse().join('.') + ' (guessed from bundle id)', source: 'bundle id only' },
      platform: 'ios', storeUrl: pl.url || null, txMB: 0, rxMB: 0, traffic: null, background: { jobs: [], jobCount: 0, alarms: null }, apk: null, sensors: null, liveWatch: null, apkNote: 'iOS keeps other apps’ code and network use private from a computer. Turn on Settings → Privacy & Security → App Privacy Report for a week, save it, and import it to see which domains this app contacted.', findings: fl.map(f => ({ sev: f.sev, title: f.title, detail: f.detail, action: f.action })), dataMB: a.dataMB }; })
    .sort((a, b) => SEV[b.sev] - SEV[a.sev] || b.perms.length - a.perms.length || a.name.localeCompare(b.name));
  return {
    meta: { tool: 'mobile-security-scan', mode: 'iOS scan', profile: 'ios', stages: [], offline: !!offline, date: new Date().toISOString(), seconds, iocSource: 'jailbreak signatures', iocCount: JAILBREAK_IDS.length, uptimeHours: 0, playRegions: regions, trafficWindowDays: 0, collector: tool, device },
    verdict: R.verdict(findings), findings, counts: { apps: apps.length, user: user.length, system: apps.length - user.length, byOrigin: userApps.reduce((m, a) => (m[a.origin] = (m[a.origin] || 0) + 1, m), {}), systemUpdated: 0 },
    settings: { accessibility: [], notificationListeners: [], deviceAdmins: [], httpProxy: null, privateDns: '', playProtect: null, adb: '0', devOptions: device.developerMode ? '1' : '0', unknownSources: null, vpnActive: false },
    apps: userApps, systemSensitive: [], systemGroups: [], liveWatch: null, network: [], liveDestinations: [], vendors: [], notes: [], sensorLog: [], logReview: { window: { from: null, to: null, lines: 0 }, crashes: [], balBlocked: [], selinux: [], denials: [] },
    iosProfiles: profiles, security: { items: iosChecklist(device, profiles), accountTypes: [] }, cleanupPlan: [],
  };
}
function iosChecklist(d, profiles) {
  return [
    { check: 'Passcode', value: d.passcode === null ? 'Unknown' : d.passcode ? 'Set' : 'NOT SET', status: d.passcode ? 'ok' : d.passcode === false ? 'bad' : 'info', why: 'Without a passcode, anyone holding the phone sees everything.' },
    { check: 'Configuration profiles', value: String(profiles.length), status: profiles.length ? 'warn' : 'ok', why: 'Profiles can route traffic, install certificates or hand control to an organisation.' },
    { check: 'Developer Mode', value: d.developerMode === null ? 'Not reported' : d.developerMode ? 'On' : 'Off', status: d.developerMode ? 'warn' : 'ok', why: 'Allows developer-signed and sideloaded apps to run.' },
    { check: 'Safety Check (Settings → Privacy & Security → Safety Check)', value: 'Cannot be read over USB', status: 'info', why: 'Apple’s own tool to see who can see your location and data, and to cut access fast. Open it on the phone.' },
    { check: 'Apple Account devices and Find My sharing', value: 'Cannot be read over USB', status: 'info', why: 'Most iPhone stalking uses someone else knowing your Apple Account password. Settings → [your name] shows every signed-in device; remove ones you do not know and change the password.' },
    { check: 'Lockdown Mode', value: 'Cannot be read over USB', status: 'info', why: 'Extreme protection for people at risk of targeted spyware: Settings → Privacy & Security → Lockdown Mode.' },
  ];
}

// ---------- App Privacy Report import (the iPhone's own on-device log, exported by the user via Settings > Privacy & Security > App Privacy Report > Save App Activity) ----------
const median = a => { if (!a.length) return null; const b = [...a].sort((x, y) => x - y), m = b.length >> 1; return b.length % 2 ? b[m] : (b[m - 1] + b[m]) / 2; };
function importPrivacyReport(rep, text) {
  const recs = String(text).split(/\r?\n/).map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  const mine = new Map(rep.apps.map(a => [a.pkg, a])); const per = {}, domains = new Set(), sens = []; let min = Infinity, max = -Infinity;
  for (const r of recs) {
    const t = Date.parse(r.timeStamp || r.timestamp); if (!isNaN(t)) { min = Math.min(min, t); max = Math.max(max, t); }
    if (r.type === 'networkActivity' && r.bundleID && r.domain) { domains.add(r.domain); if (!mine.has(r.bundleID)) continue; const d = ((per[r.bundleID] ||= {})[r.domain] ||= { domain: r.domain, hits: 0, owner: '', kind: '', times: [] }); d.hits += +r.hits || 1; if (r.domainOwner) d.owner = r.domainOwner; if (r.domainType) d.kind = r.domainType; if (!isNaN(t)) d.times.push(t); }
    else if (r.type === 'access' && r.accessor && mine.has(r.accessor.identifier) && /^(camera|microphone|location|photos|contacts|bluetooth|clipboard)$/.test(r.category) && (!r.kind || /intervalBegin|access/i.test(r.kind))) sens.push({ pkg: r.accessor.identifier, sensor: r.category, t });
  }
  const span = isFinite(min) ? `${new Date(min).toISOString().slice(0, 10)} to ${new Date(max).toISOString().slice(0, 10)}` : 'dates unknown';
  for (const [id, ds] of Object.entries(per)) { const a = mine.get(id); a.iosNetwork = Object.values(ds).sort((x, y) => y.hits - x.hits).map(d => { const ts = [...new Set(d.times)].sort((x, y) => x - y), gaps = ts.slice(1).map((x, i) => (x - ts[i]) / 1000); return { domain: d.domain, hits: d.hits, owner: d.owner, kind: d.kind, medianGapSec: ts.length >= 4 ? Math.round(median(gaps)) : null }; }); a.iosNetworkNote = span; }
  const now = Date.now(); rep.sensorLog = sens.filter(x => !isNaN(x.t)).map(x => ({ pkg: x.pkg, name: mine.get(x.pkg).name, sensor: x.sensor, state: '', kind: 'access', time: new Date(x.t).toISOString(), agoH: Math.round((now - x.t) / 36e5) })).sort((a, b) => a.agoH - b.agoH).slice(0, 150);
  rep.iosPrivacy = { days: isFinite(min) ? Math.max(1, Math.round((max - min) / 864e5)) : 0, domains: domains.size, records: recs.length, span };
  const extra = []; for (const a of rep.apps) { if (a.origin === 'sideloaded' && a.iosNetwork && a.iosNetwork.length) extra.push({ sev: 'medium', area: 'app', pkg: a.pkg, title: `Sideloaded app contacted ${a.iosNetwork.length} domains`, detail: a.iosNetwork.slice(0, 5).map(d => `${d.domain}${d.owner ? ' (' + d.owner + ')' : ''}`).join(', '), action: 'Check the owners shown match the app’s maker; remove the app if you do not trust the source.' }); if (a.origin === 'sideloaded' && rep.sensorLog.some(x => x.pkg === a.pkg && /camera|microphone|location/.test(x.sensor))) extra.push({ sev: 'high', area: 'app', pkg: a.pkg, title: 'Sideloaded app used the camera, microphone or location', detail: rep.sensorLog.filter(x => x.pkg === a.pkg).slice(0, 4).map(x => `${x.sensor} ${x.agoH} h ago`).join(', '), action: 'Remove unless you trust the source.' }); }
  rep.findings = [...rep.findings, ...extra].sort((x, y) => ({ critical: 5, high: 4, medium: 3, low: 2, info: 1 }[y.sev] - { critical: 5, high: 4, medium: 3, low: 2, info: 1 }[x.sev])); for (const f of extra) { const a = mine.get(f.pkg); a.findings.push({ sev: f.sev, title: f.title, detail: f.detail, action: f.action }); if ({ high: 4, medium: 3 }[f.sev] > ({ critical: 5, high: 4, medium: 3, low: 2, info: 1, ok: 0 }[a.sev] || 0)) a.sev = f.sev; }
  rep.verdict = require('./rules').verdict(rep.findings); return rep;
}

// ---------- collection (drives real tools) ----------
function listDevices(t = tools()) {
  if (t.pmd3) { const j = extractJson(run(t.pmd3, ['usbmux', 'list']).out); if (Array.isArray(j)) return j.map(d => ({ udid: d.Identifier || d.UniqueDeviceID, name: d.DeviceName, type: d.ProductType, conn: d.ConnectionType })); }
  if (t.idevice_id) return run(t.idevice_id, ['-l']).out.split(/\r?\n/).filter(Boolean).map(u => ({ udid: u.trim() }));
  return [];
}
function collect(udid, t = tools(), log = () => {}) {
  let info = null, apps = null, profiles = null, tool = null;
  if (t.pmd3) {
    tool = 'pymobiledevice3'; const u = udid ? ['--udid', udid] : [];
    log('• Reading device facts...'); info = extractJson(run(t.pmd3, ['lockdown', 'info', ...u]).out);
    log('• Listing installed apps with signing info and declared access...'); apps = extractJson(run(t.pmd3, ['apps', 'list', ...u], 300000).out);
    log('• Reading configuration profiles...'); profiles = extractJson(run(t.pmd3, ['profile', 'list', ...u]).out);
  }
  if ((!info || !apps) && t.ideviceinfo) {
    tool = 'libimobiledevice'; const u = udid ? ['-u', udid] : [];
    info = info || parsePlist(run(t.ideviceinfo, ['-x', ...u]).out) || parseKeyValue(run(t.ideviceinfo, u).out);
    if (!apps && t.ideviceinstaller) { const x = run(t.ideviceinstaller, [...u, '-l', '-o', 'list_all', '-o', 'xml'], 300000).out || run(t.ideviceinstaller, [...u, 'list', '--all', '--xml'], 300000).out; apps = parsePlist(x); }
  }
  if (!info) throw new Error('Could not read the iPhone. Unlock it, tap "Trust This Computer", and make sure Apple Devices/iTunes (Windows) or usbmuxd (Linux) is installed.');
  return { info, apps: apps || [], profiles: profiles || null, tool };
}
async function scanIos({ udid, log = console.log, offline = false } = {}) {
  const t0 = Date.now(), t = tools(); if (!t.pmd3 && !t.ideviceinfo) throw new Error('NO_IOS_TOOLS');
  const c = collect(udid, t, log); const device = normalizeDevice(c.info); const apps = normalizeApps(c.apps); const profiles = normalizeProfiles(c.profiles || {});
  if (!apps.length) throw new Error('The iPhone answered but its app list could not be read, so no scan was produced (an empty report would wrongly look clean). Update the reader (pymobiledevice3) and retry, or use the manual steps in references/ios-collect.md.');
  device.profilesRead = c.profiles !== null && c.profiles !== undefined;
  const country = String((c.info && (c.info.RegionInfo || '')) || '').replace(/[A-Z]+\/(\w+)$/, '$1').slice(-2).toUpperCase(); const regions = [...new Set([/^[A-Z]{2}$/.test(country) ? country : '', 'US', 'GB', 'IN'].filter(Boolean))].slice(0, 4);
  const user = apps.filter(a => a.type === 'User');
  if (!offline) { log(`• Looking up developer and website for ${user.length} apps in the App Store...`); await pool(user, 5, async a => { a.store = await appStoreInfo(a.pkg, regions); }); }
  const findings = iosFindings(device, apps, profiles);
  return buildIosReport({ device, apps, profiles, findings, regions, seconds: Math.round((Date.now() - t0) / 1000), offline, tool: c.tool });
}
module.exports = { importPrivacyReport, tools, listDevices, collect, scanIos, extractJson, parsePlist, parseKeyValue, normalizeDevice, normalizeApps, normalizeProfiles, iosFindings, buildIosReport, appStoreInfo, JAILBREAK_IDS };
