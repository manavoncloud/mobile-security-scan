'use strict';
// Real package metadata captured from an Android 11 (ColorOS) phone, trimmed. Pins what the phone's own data taught us.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path');
const A = require('../lib/android'), R = require('../lib/rules');
const dump = fs.readFileSync(path.join(__dirname, 'fixtures', 'android11-packages.txt'), 'utf8');
const stub = { run: () => ({ out: dump }), sh: () => '' };
const apps = A.parsePackages(stub);
const settings = { accessibility: [], notificationListeners: [], deviceAdmins: [], canInstallApps: [], canOverlay: [], unknownSourcesLegacy: '1', verifier: '1', privateDns: '', vpn: '' };
const find = (re, pkg) => R.appFindings(apps, settings, { map: new Map() }).filter(f => (!pkg || f.pkg === pkg) && re.test(f.title));

test('plain /data/app/<Name> folders are maker preloads; randomized folders are real installs', () => {
  assert.strictEqual(apps['com.google.android.apps.docs'].preloadPath, true); assert.strictEqual(apps['com.coloros.backuprestore'].preloadPath, true);
  assert.strictEqual(apps['com.coloros.gamespaceui'].preloadPath, false, 'installed from a store into a randomized folder');
});
test('signing key of a preload matches other system apps of the same maker on the same phone', () => {
  assert.ok(apps['com.google.android.apps.docs'].signerNsPeers >= 1); assert.ok(apps['com.coloros.backuprestore'].signerNsPeers >= 1);
  assert.strictEqual(apps['com.google.ar.lens'].signerNsPeers, 0, 'a different key matches none of its namesakes');
});
test('genuine Google/ColorOS preloads are not flagged as sideloaded or impostors', () => {
  assert.strictEqual(find(/Non-system app using a system-looking package name/, 'com.google.android.apps.docs').length, 0);
  assert.strictEqual(find(/Installed outside an app store/, 'com.google.android.apps.docs').length, 0);
  assert.strictEqual(find(/Installed outside an app store/, 'com.coloros.backuprestore').length, 0);
  assert.ok(find(/Same signing key as/, 'com.google.android.apps.docs').length === 1);
});
test('a preload signed with a different key than its namesakes is a low note, not a high alarm', () => {
  const f = find(/different key|system-looking/, 'com.google.ar.lens'); assert.ok(f.length >= 1); assert.ok(f.every(x => x.sev === 'low'), JSON.stringify(f.map(x => x.sev)));
});
test('the first dumpsys entry wins when a package is listed twice (updated system app)', () => assert.ok(apps['com.google.android.gms'].cert));
test('Android 8+ ignores the legacy unknown-sources switch: info, not medium', () => {
  const f = R.deviceFindings({ sdk: 30, android: '11', patch: '2026-01-01', today: '2026-01-02' }, settings).find(x => /Legacy/.test(x.title)); assert.strictEqual(f.sev, 'info');
  assert.strictEqual(R.deviceFindings({ sdk: 24, android: '7', patch: '2026-01-01', today: '2026-01-02' }, settings).find(x => /Legacy/.test(x.title)).sev, 'medium');
});

test('sensor log: normal ages are parsed; events dated after the phone clock are skipped', () => {
  const { parseSensorAccess } = require('../lib/evidence');
  const text = ['    Package com.example.app:', '      CAMERA (allow): ', '        null=[', '          Access: [top-s] 2026-12-18 09:00:00.100 (-2h30m5s0ms)', '          Access: [bg-s] 2024-12-06 18:55:20.664 (+5452d11h33m19s62ms)', '        ]'].join('\n');
  const res = parseSensorAccess({ run: () => ({ out: text }) });
  assert.strictEqual(res['com.example.app'].camera.length, 1); assert.ok(res['com.example.app'].camera[0].agoH > 2 && res['com.example.app'].camera[0].agoH < 3);
});
