'use strict';
// Android collection (read-only adb queries). Each collector returns plain data.
const fs = require('fs'), path = require('path'), crypto = require('crypto');

function parseDevice(adb) {
  const p = k => adb.sh(`getprop ${k}`);
  return { manufacturer: p('ro.product.manufacturer'), brand: p('ro.product.brand'), model: p('ro.product.model'),
    android: p('ro.build.version.release'), sdk: +p('ro.build.version.sdk') || 0, patch: p('ro.build.version.security_patch'),
    buildTags: p('ro.build.tags'), debuggable: p('ro.debuggable'), verifiedBoot: p('ro.boot.verifiedbootstate'),
    bootloaderLocked: p('ro.boot.flash.locked'), fingerprint: p('ro.build.fingerprint'),
    su: adb.sh('ls /system/xbin/su /system/bin/su /sbin/su /system/app/Superuser.apk /data/adb/magisk 2>/dev/null'),
    encryption: p('ro.crypto.state'), today: adb.sh('date +%Y-%m-%d') };
}

function parseSettings(adb) {
  const g = (ns, k) => { const v = adb.sh(`settings get ${ns} ${k}`); return v === 'null' ? '' : v; };
  const comps = s => s ? s.split(':').map(x => x.split('/')[0]).filter(Boolean) : [];
  const dp = adb.sh('dumpsys device_policy');
  const admins = [...new Set([...dp.matchAll(/admin=ComponentInfo\{([^/}]+)\//g)].map(m => m[1]))];
  const query = op => adb.sh(`cmd appops query-op ${op} allow`).split('\n').map(l => l.trim()).filter(l => /^[\w.]+$/.test(l));
  return {
    accessibility: comps(g('secure', 'enabled_accessibility_services')),
    notificationListeners: comps(g('secure', 'enabled_notification_listeners')),
    deviceAdmins: admins,
    inputMethod: g('secure', 'default_input_method'),
    unknownSourcesLegacy: g('secure', 'install_non_market_apps'),
    adbEnabled: g('global', 'adb_enabled'), devOptions: g('global', 'development_settings_enabled'),
    httpProxy: g('global', 'http_proxy'), privateDns: g('global', 'private_dns_mode') + ' ' + g('global', 'private_dns_specifier'),
    verifier: g('global', 'package_verifier_enable'), playProtectAdb: g('global', 'verifier_verify_adb_installs'),
    vpn: adb.sh('dumpsys connectivity | grep -i "VPN" | head -8'),
    canInstallApps: query('REQUEST_INSTALL_PACKAGES'), canOverlay: query('SYSTEM_ALERT_WINDOW'),
    usageAccess: query('GET_USAGE_STATS'), allFilesAccess: query('MANAGE_EXTERNAL_STORAGE'),
    defaultSms: g('secure', 'sms_default_application'), defaultAssistant: g('secure', 'assistant'),
  };
}

// One big dumpsys instead of N calls (fast), split per package.
function parsePackages(adb) {
  const dump = adb.run(['shell', 'dumpsys package packages'], { timeout: 180000 }).out;
  const launcherOut = adb.sh('cmd package query-activities --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER');
  const launchable = new Set([...launcherOut.matchAll(/^\s*([a-z][\w.]*)\//gim)].map(m => m[1]));
  const blocks = dump.split(/\n  Package \[/).slice(1);
  const apps = {};
  for (const b of blocks) {
    const name = b.slice(0, b.indexOf(']'));
    if (!name || apps[name]) continue;
    const grab = re => (b.match(re) || [])[1];
    const flags = grab(/\n\s+(?:pkgFlags|flags)=\[ ([^\]]*)\]/) || '';
    const installed = /User 0:[^\n]*installed=(true|false)/.exec(b);
    if (installed && installed[1] === 'false') continue; // removed for this user
    const runtime = new Set([...b.matchAll(/(android\.permission[\w.]*|com\.[\w.]+\.permission\.[\w.]+)\.?[\w.]*: granted=true/g)].map(m => m[1].split('.').pop()));
    const installPerm = new Set([...b.matchAll(/\n\s+([\w.]+): granted=true/g)].map(m => m[1].split('.').pop()));
    const requested = new Set(); const rq = b.match(/requested permissions:\n((?:\s{6,}[^\n]+\n)+)/);
    if (rq) rq[1].split('\n').forEach(l => { const t = l.trim().split(':')[0]; if (t) requested.add(t.split('.').pop()); });
    apps[name] = {
      pkg: name, uid: +(grab(/\buserId=(\d+)/) || grab(/\bappId=(\d+)/)) || null, version: grab(/versionName=(\S+)/), targetSdk: +grab(/targetSdk=(\d+)/) || null,
      system: /\bSYSTEM\b/.test(flags), updatedSystem: /UPDATED_SYSTEM_APP/.test(flags),
      installer: grab(/installerPackageName=(\S+)/) || 'null', initiator: grab(/initiatingPackageName=(\S+)/) || null,
      firstInstall: grab(/firstInstallTime=(.+)/), lastUpdate: grab(/lastUpdateTime=(.+)/),
      codePath: grab(/codePath=(\S+)/), granted: [...new Set([...runtime, ...installPerm])].sort(), requested: [...requested].sort(),
      launcher: launchable.size ? launchable.has(name) : null,
      disabled: /User 0:[^\n]*enabled=([23])/.test(b) || /User 0:[^\n]*hidden=true/.test(b),
      debuggable: /DEBUGGABLE/.test(flags), cert: grab(/signatures=PackageSignatures\{[^\[]*\[([0-9a-f]+)\]/i) || null,
    };
  }
  // Where an app lives tells who installed it. Apps a user installs get a randomized folder (/data/app/~~x==/pkg-y== or pkg-y==);
  // a plain folder such as /data/app/Drive means the phone maker copied it there at provisioning.
  const randomized = p => /~~/.test(p) || /-([A-Za-z0-9_-]{16,}={0,2}|\d+)(\/|$)/.test(p);
  const sysBySig = {}, nsCount = {};
  for (const a of Object.values(apps)) { a.preloadPath = !a.system && /^\/data\/app\/[^/]+\/?$/.test(a.codePath || '') && !randomized(a.codePath); if (a.system) { const ns = a.pkg.split('.').slice(0, 2).join('.'); nsCount[ns] = (nsCount[ns] || 0) + 1; if (a.cert) (sysBySig[a.cert] ||= []).push(a.pkg); } }
  // Same signing key as other system apps of the same maker (same namespace) on the same phone: evidence from the phone itself, no fingerprints shipped.
  for (const a of Object.values(apps)) { const ns = a.pkg.split('.').slice(0, 2).join('.'); a.nsSystemApps = nsCount[ns] || 0; a.signerNsPeers = a.cert ? (sysBySig[a.cert] || []).filter(p => p !== a.pkg && p.split('.').slice(0, 2).join('.') === ns).length : 0; a.signerSystemPeers = a.cert ? (sysBySig[a.cert] || []).filter(p => p !== a.pkg).length : 0; }
  return apps;
}

// Per-uid bytes from netstats (best effort; Android versions differ).
function parseNetstats(adb, apps) {
  const out = adb.run(['shell', 'dumpsys netstats detail'], { timeout: 120000 }).out;
  const byUid = {}; let uid = null, tag0 = false;
  for (const l of out.split('\n')) {
    const h = l.match(/\buid=(\d+)\s+set=(\w+)\s+tag=(0x\w+)/);
    if (h) { uid = +h[1]; tag0 = h[3] === '0x0'; continue; }
    const s = l.match(/^\s*(?:st|bucketStart)=\S+\s+rb=(\d+)\s+rp=\d+\s+tb=(\d+)/);
    if (s && uid != null && tag0) { const u = byUid[uid] ||= { rx: 0, tx: 0 }; u.rx += +s[1]; u.tx += +s[2]; }
  }
  const pkgByUid = {}; Object.values(apps).forEach(a => { if (a.uid) (pkgByUid[a.uid] ||= []).push(a.pkg); });
  return Object.entries(byUid).map(([u, v]) => ({ uid: +u, pkgs: pkgByUid[u] || [], ...v })).sort((a, b) => b.tx - a.tx);
}

function connections(adb) {
  const ss = adb.sh('ss -tun 2>/dev/null | head -60') || adb.sh('cat /proc/net/tcp6 /proc/net/tcp 2>/dev/null | head -60');
  return /denied|No such/i.test(ss) ? '' : ss;
}

function pullAndHash(adb, apps, list, outDir, log) {
  const dir = path.join(outDir, 'apks'); fs.mkdirSync(dir, { recursive: true }); const hashes = {};
  for (const p of list) {
    const paths = adb.sh(`pm path ${p}`).split('\n').map(l => l.replace('package:', '').trim()).filter(Boolean);
    const base = paths.find(x => /base\.apk$/.test(x)) || paths[0]; if (!base) continue;
    const dst = path.join(dir, p + '.apk');
    if (adb.pull(base, dst) && fs.existsSync(dst)) hashes[p] = crypto.createHash('sha256').update(fs.readFileSync(dst)).digest('hex');
    log && log(`  hashed ${p}`);
  }
  return hashes;
}

module.exports = { parseDevice, parseSettings, parsePackages, parseNetstats, connections, pullAndHash };
