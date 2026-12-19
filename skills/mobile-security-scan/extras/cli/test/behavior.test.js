'use strict';
const test = require('node:test'), assert = require('node:assert');
const B = require('../lib/behavior'), { render } = require('../lib/render');
const dex = (...parts) => [parts.join('\u0000')]; // stands in for a dex string pool
// Secret-shaped test values are assembled at runtime so that no secret-looking literal sits in the source (scanners cannot tell fakes from real ones).
const FAKE_AWS = 'AK' + 'IA' + 'ABCDEFGHIJKLMNOP', PEM_HEAD = ['-----BEGIN', 'PRIVATE KEY-----'].join(' '), PEM_RSA = ['-----BEGIN RSA', 'PRIVATE KEY-----'].join(' ');
const PEM_BODY = ['MIIE', 'vQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj'].join('');

test('API plus a named field is strong; an API alone is likely; a lone field is a weak hint', () => {
  const strong = B.analyze(dex('Landroid/os/BatteryManager;', 'battery_level')).signals.find(s => s.id === 'battery'); assert.strictEqual(strong.confidence, 'high');
  const api = B.analyze(dex('Landroid/os/BatteryManager;')).signals.find(s => s.id === 'battery'); assert.strictEqual(api.confidence, 'medium');
  const key = B.analyze(dex('battery_level')).signals.find(s => s.id === 'battery'); assert.strictEqual(key.confidence, 'low');
  assert.strictEqual(B.analyze(dex('nothing relevant here')).signals.length, 0);
});

test('a lone common word does not count: "model" or "battery" alone are not signals', () => {
  const r = B.analyze(dex('model', 'battery', 'network', 'carrier', 'apps', 'device'));
  assert.strictEqual(r.signals.length, 0, JSON.stringify(r.signals.map(s => s.id)));
});

test('tailoring: explicit pricing language + several inputs + battery/apps is medium; machinery only is low; plain collection stays low', () => {
  const inputs = ['Landroid/os/BatteryManager;', 'battery_level', 'device_model', 'getInstalledPackages', 'network_type', 'Landroid/net/NetworkCapabilities;'];
  const explicit = B.findings(B.analyze(dex(...inputs, 'price_variant', 'personalized_price', 'Lcom/google/firebase/remoteconfig/FirebaseRemoteConfig;')), 'App', 'store');
  assert.ok(explicit.some(f => f.tag === 'tailoring' && f.sev === 'medium'), JSON.stringify(explicit.map(f => f.sev + f.tag)));
  assert.match(explicit.find(f => f.tag === 'tailoring').detail, /capability, not proof/);
  const machinery = B.findings(B.analyze(dex(...inputs, 'Lcom/google/firebase/remoteconfig/FirebaseRemoteConfig;')), 'App', 'store');
  assert.ok(machinery.some(f => f.tag === 'tailoring' && f.sev === 'low'));
  const plain = B.findings(B.analyze(dex('Landroid/os/BatteryManager;', 'battery_level', 'device_model')), 'App', 'store');
  assert.ok(!plain.some(f => f.sev === 'medium'), 'collection alone must not be medium');
});

test('a performance-tier library is mentioned as an innocent explanation', () => {
  const f = B.findings(B.analyze(dex('Landroid/os/BatteryManager;', 'battery_level', 'Landroid/net/NetworkCapabilities;', 'network_type', 'com/facebook/device/yearclass')), 'App', 'store');
  assert.match(f[0].detail, /performance-tier library/);
});

test('session replay, installed apps (sideload is worse), clipboard, secrets (masked) and disabled TLS checks are found', () => {
  const r = B.analyze(dex('com/uxcam/UXCam', 'getInstalledPackages', 'getPrimaryClip', FAKE_AWS, 'ALLOW_ALL_HOSTNAME_VERIFIER'));
  const f = B.findings(r, 'App', 'sideloaded'), tags = f.map(x => x.tag);
  for (const t of ['replay', 'apps-list', 'secret', 'tls']) assert.ok(tags.includes(t), t);
  assert.ok(!tags.includes('clipboard'), 'reading the clipboard is how paste works: shown in the table, not raised as a finding');
  assert.strictEqual(r.signals.find(x => x.id === 'clipboard').confidence, 'medium');
  assert.strictEqual(f.find(x => x.tag === 'apps-list').sev, 'medium'); assert.strictEqual(B.findings(r, 'App', 'store').find(x => x.tag === 'apps-list').sev, 'low');
  assert.ok(!JSON.stringify(r).includes(FAKE_AWS), 'secrets must never be stored in full');
});

test('report shows the data-access table and per-app evidence', () => {
  const mk = () => ({ meta: { mode: 'Full scan', profile: 'full', stages: ['apk'], date: '2026-01-01T00:00:00Z', seconds: 1, iocCount: 1, iocSource: 'c', uptimeHours: 1, trafficWindowDays: 1, playRegions: ['US'], device: { manufacturer: 'M', model: 'X', android: '16', sdk: 36, patch: '2026-01-01', bootloaderLocked: '1', verifiedBoot: 'green', debuggable: '0', root: false, today: '2026-01-02' } },
    verdict: { level: 'LOW', score: 0 }, findings: [], counts: { apps: 1, user: 1, system: 0, byOrigin: {}, systemUpdated: 0 }, settings: { accessibility: [], notificationListeners: [], deviceAdmins: [] }, network: [], liveDestinations: [], vendors: [], sensorLog: [], cleanupPlan: [], security: { items: [] }, logReview: { window: {}, crashes: [], balBlocked: [], selinux: [], denials: [] }, systemGroups: [], systemSensitive: [],
    apps: [{ pkg: 'a.b', name: 'Shop App', sev: 'ok', origin: 'store', originText: 'x', collects: [], perms: [], special: [], company: {}, background: { jobs: [] }, findings: [], apk: { hosts: [], trackers: [], apis: [], rawIpUrls: [], behavior: B.analyze(dex('Landroid/os/BatteryManager;', 'battery_level', 'getInstalledPackages', 'personalized_price')) } }] });
  const h = render(mk()); assert.match(h, /What apps can learn about you/); assert.match(h, /Shop App/); assert.match(h, /not what it does with it/); assert.match(h, /What it can learn about you/); assert.match(h, /personalized_price/); assert.match(h, /Battery level and charging state/);
});

// ---- regressions from the independent review (each was verified against real code) ----
const sig = (r, id) => r.signals.find(x => x.id === id);
test('an API name is not also counted as a "named data field" (one call must not become strong)', () => {
  for (const [api, id] of [['getInstalledPackages', 'apps'], ['isPowerSaveMode', 'battery'], ['getSimOperator', 'carrier'], ['AdvertisingIdClient', 'adid'], ['getSimSerialNumber', 'hwid'], ['queryUsageStats', 'usage']]) {
    const x = sig(B.analyze(dex(api)), id); assert.ok(x && x.confidence === 'medium' && x.keys.length === 0, `${api} -> ${x && x.confidence} keys=${x && x.keys}`);
  }
});
test('generic words do not make signals: AppList classes, isWifi/isRoaming, handset, rssi, model_name', () => {
  const r = B.analyze(dex('Lcom/google/api/services/drive/model/AppList;', 'backupAppList', 'APPS_LIST', 'isWifi', 'isRoaming', 'handset', 'rssi', 'model_name', 'modelName'));
  assert.strictEqual(r.signals.length, 0, JSON.stringify(r.signals.map(s => s.id + ':' + s.confidence)));
});
test('field names alone never exceed a weak hint, and spelling variants count once', () => {
  const r = B.analyze(dex('device_model', 'device_brand', 'battery_level', 'batteryLevel', 'network_type', 'networkType'));
  assert.ok(r.signals.every(s => s.confidence === 'low'), JSON.stringify(r.signals.map(s => s.id + ':' + s.confidence))); assert.strictEqual(sig(r, 'battery').keys.length, 1);
  assert.strictEqual(B.findings(r, 'App', 'store').length, 0);
});
test('isLowRamDevice (image libraries) is not a performance-tier library', () => {
  assert.strictEqual(B.analyze(dex('isLowRamDevice', 'low_end_device')).perfTier, false); assert.strictEqual(B.analyze(dex('com/facebook/device/yearclass/DeviceInfo')).perfTier, true);
});
test('product price fields and published fees are hints, not "pricing personalisation"; explicit terms are', () => {
  const hint = B.analyze(dex('price_variant', 'price_tier', 'small_cart_fee', 'surge_fee')); assert.strictEqual(hint.pricingKeys.length, 0); assert.ok(hint.pricingHints.length > 0); assert.strictEqual(hint.tailoring.machinery, false);
  for (const k of ['personalized_price', 'price_experiment', 'pricing_cohort', 'price_discrimination', 'willingness_to_pay']) assert.ok(B.analyze(dex(k)).pricingKeys.length === 1, k);
  const dyn = B.analyze(dex('dynamic_pricing_level', 'dynamic_price_bid', 'surge_multiplier')); assert.strictEqual(dyn.pricingKeys.length, 0, 'demand-based pricing is not personalisation'); assert.ok(dyn.tailoring.demandPricing);
});
test('the restricted see-all-apps permission alone is a likely signal and raises the apps finding', () => {
  const r = B.analyze(dex('nothing'), new Set(['QUERY_ALL_PACKAGES'])); assert.strictEqual(sig(r, 'apps').confidence, 'medium'); assert.ok(B.findings(r, 'App', 'store').some(f => f.tag === 'apps-list'));
  assert.strictEqual(sig(B.analyze(dex('nothing'), new Set(['ACCESS_FINE_LOCATION'])), 'location').confidence, 'low', 'ordinary location permission alone is only a hint');
});
test('secrets: PEM headers, docs example keys and look-alike substrings are not secrets; real-looking ones are, masked', () => {
  assert.strictEqual(B.analyze(dex(PEM_HEAD, PEM_RSA)).secrets.length, 0);
  assert.strictEqual(B.analyze(dex('AK' + 'IAIOSFODNN7EXAMPLE', 'XYZ' + FAKE_AWS + 'QRS')).secrets.length, 0);
  const pem = B.analyze(dex(PEM_HEAD + '\n' + PEM_BODY.repeat(2))); assert.strictEqual(pem.secrets.length, 1);
  assert.ok(!JSON.stringify(pem).includes(PEM_BODY.slice(0, 16))); assert.strictEqual(B.analyze(dex('\u0000' + FAKE_AWS + '\u0000')).secrets.length, 1);
});
test('SDK paths match whole segments: com/vwork is not VWO, com/seonghun is not SEON', () => {
  const r = B.analyze(dex('Lcom/vwork/x;', 'Lcom/seonghun/y;', 'Lcom/posthogx/z;')); assert.deepStrictEqual(r.sdks, {});
  assert.deepStrictEqual(B.analyze(dex('Lcom/vwo/Core;')).sdks.experiment, ['VWO']);
});
test('a word at the very start of a dex string is still found (length byte before it)', () => {
  assert.ok(sig(B.analyze(['\u0035imei']), 'hwid')); assert.ok(sig(B.analyze(['\u0034_bssid']), 'wifi'));
});
test('TLS wording is a lead, not an accusation; findings never assert misuse', () => {
  const f = B.findings(B.analyze(dex('ALLOW_ALL_HOSTNAME_VERIFIER')), 'App', 'store')[0]; assert.strictEqual(f.sev, 'low'); assert.match(f.detail, /lead, not a finding/);
});

test('a ride/delivery app with demand-based pricing and device signals is a low note, never a "could tailor to your phone" medium', () => {
  const r = B.analyze(dex('Landroid/os/BatteryManager;', 'battery_level', 'getInstalledPackages', 'Landroid/net/NetworkCapabilities;', 'network_type', 'dynamic_pricing_level', 'Lcom/google/firebase/remoteconfig/FirebaseRemoteConfig;'));
  const f = B.findings(r, 'Ride App', 'store'); assert.ok(!f.some(x => x.sev === 'medium')); const t = f.find(x => x.tag === 'tailoring'); assert.strictEqual(t.sev, 'low'); assert.match(t.detail, /does not by itself involve your phone/);
});
