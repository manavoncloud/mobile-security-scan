'use strict';
const test = require('node:test'), assert = require('node:assert');
const I = require('../lib/ios'), { render } = require('../lib/render');

const INFO = { DeviceName: "Zebediah Quillfeather's iPhone", ProductType: 'iPhone15,2', ProductVersion: '18.1', BuildVersion: '22B83', PasswordProtected: true, SerialNumber: 'F2LXXXXXXX', UniqueDeviceID: '00008110-000A1B2C3D4E', WiFiAddress: 'aa:bb:cc:dd:ee:ff' };
const APPS = {
  'com.apple.mobilesafari': { ApplicationType: 'System', CFBundleDisplayName: 'Safari' },
  'com.shop.app': { ApplicationType: 'User', CFBundleDisplayName: 'Shop', CFBundleShortVersionString: '5.2', SignerIdentity: 'Apple iPhone OS Application Signing', NSCameraUsageDescription: 'scan', NSLocationWhenInUseUsageDescription: 'near you', NSUserTrackingUsageDescription: 'ads', DynamicDiskUsage: 52428800 },
  'com.corp.sideload': { ApplicationType: 'User', CFBundleDisplayName: 'Totally Legit', SignerIdentity: 'iPhone Distribution: Unknown Trading Ltd', Entitlements: { 'com.apple.developer.team-identifier': 'ABCDE12345' }, NSMicrophoneUsageDescription: 'x', NSLocationAlwaysAndWhenInUseUsageDescription: 'x', UIBackgroundModes: ['location', 'audio'] },
  'com.dev.alt': { ApplicationType: 'User', CFBundleDisplayName: 'AltApp', SignerIdentity: 'Apple Development: someone', Entitlements: { 'get-task-allow': true } },
  'com.saurik.Cydia': { ApplicationType: 'User', CFBundleDisplayName: 'Cydia', SignerIdentity: 'Apple Development: x' },
  'com.beta.tf': { ApplicationType: 'User', CFBundleDisplayName: 'Beta', SignerIdentity: 'Apple iPhone OS Application Signing', Entitlements: { 'beta-reports-active': true } },
};
const PROFILES = { OrderedIdentifiers: ['p1', 'p2'], ProfileMetadata: { p1: { PayloadDisplayName: 'Free VPN', PayloadOrganization: 'ShadyCorp', PayloadContentTypes: ['com.apple.security.root'] }, p2: { PayloadDisplayName: 'Work MDM', PayloadOrganization: 'Acme', PayloadContentTypes: ['com.apple.mdm'] } } };

test('device facts keep the OS but never the owner name, serial, UDID or MAC', () => {
  const d = I.normalizeDevice(INFO); assert.strictEqual(d.android, '18.1'); assert.strictEqual(d.model, 'iPhone15,2'); assert.strictEqual(d.passcode, true);
  const j = JSON.stringify(d); for (const bad of ["Zebediah", 'F2LX', '00008110', 'aa:bb']) assert.ok(!j.includes(bad), bad);
});

test('app origin is read from the signer, entitlements and type', () => {
  const by = Object.fromEntries(I.normalizeApps(APPS).map(a => [a.pkg, a]));
  assert.strictEqual(by['com.apple.mobilesafari'].origin, 'system'); assert.strictEqual(by['com.shop.app'].origin, 'store');
  assert.strictEqual(by['com.corp.sideload'].origin, 'sideloaded'); assert.match(by['com.corp.sideload'].how, /Enterprise/);
  assert.strictEqual(by['com.dev.alt'].origin, 'sideloaded'); assert.match(by['com.dev.alt'].how, /Developer-signed/);
  assert.strictEqual(by['com.beta.tf'].origin, 'store'); assert.match(by['com.beta.tf'].how, /TestFlight/);
  assert.deepStrictEqual(by['com.shop.app'].declared.sort(), ['Precise location', 'Tracking across apps', 'Camera'].sort()); assert.strictEqual(by['com.shop.app'].dataMB, 50);
});

test('findings: jailbreak is critical, enterprise-signed with spy-shaped access is high, hostile profiles are flagged, no passcode is high', () => {
  const d = I.normalizeDevice({ ...INFO, PasswordProtected: false }), apps = I.normalizeApps(APPS), prof = I.normalizeProfiles(PROFILES), f = I.iosFindings(d, apps, prof);
  const has = (sev, re) => f.some(x => x.sev === sev && re.test(x.title));
  assert.ok(has('critical', /Jailbreak tool installed: Cydia/)); assert.ok(has('high', /No passcode/)); assert.ok(has('high', /Enterprise-signed app: Totally Legit/));
  assert.ok(has('high', /Sideloaded app can use background location, the microphone/)); assert.ok(has('high', /installs a certificate: Free VPN/)); assert.ok(has('high', /managed \(MDM\): Work MDM/));
  assert.ok(!f.some(x => /Shop|Beta/.test(x.title) && x.sev !== 'info'), 'store apps must not be flagged as sideloaded');
  assert.strictEqual(f[0].sev, 'critical');
});

test('an iOS report renders with iOS wording, jailbreak panel row and no owner name when redacted', () => {
  const d = I.normalizeDevice(INFO), apps = I.normalizeApps(APPS), prof = I.normalizeProfiles(PROFILES);
  const rep = I.buildIosReport({ device: d, apps, profiles: prof, findings: I.iosFindings(d, apps, prof), regions: ['IN', 'US'], seconds: 3, offline: true, tool: 'test' });
  const h = render(rep); assert.match(h, /iPhone scans see less than Android scans/); assert.match(h, /Jailbreak signs/); assert.match(h, /Cydia/); assert.match(h, /<dt>iOS<\/dt>/); assert.ok(!/Zebediah/.test(h));
  assert.ok(!/Your phone looks healthy/.test(h));
  const safe = render(rep, { redact: true }); assert.match(safe, /iPhone/); assert.ok(!/iPhone15,2/.test(safe));
});

test('App Privacy Report import adds domains, cadence and sensor use, and raises sideloaded apps', () => {
  const d = I.normalizeDevice(INFO), apps = I.normalizeApps(APPS), rep = I.buildIosReport({ device: d, apps, profiles: [], findings: I.iosFindings(d, apps, []), regions: ['US'], seconds: 1, offline: true, tool: 't' });
  const base = Date.parse('2026-12-10T10:00:00Z'), L = [];
  for (let i = 0; i < 6; i++) L.push({ type: 'networkActivity', bundleID: 'com.corp.sideload', domain: 'collect.example-track.net', domainOwner: 'ExampleTrack', hits: 2, timeStamp: new Date(base + i * 600000).toISOString() });
  L.push({ type: 'networkActivity', bundleID: 'com.apple.mobilesafari', domain: 'apple.com', hits: 1, timeStamp: new Date(base).toISOString() });
  L.push({ type: 'access', category: 'microphone', kind: 'intervalBegin', accessor: { identifier: 'com.corp.sideload', identifierType: 'bundleID' }, timeStamp: new Date(base).toISOString() });
  I.importPrivacyReport(rep, L.map(x => JSON.stringify(x)).join('\n') + '\nnot json\n');
  const a = rep.apps.find(x => x.pkg === 'com.corp.sideload'); assert.strictEqual(a.iosNetwork[0].domain, 'collect.example-track.net'); assert.strictEqual(a.iosNetwork[0].hits, 12); assert.strictEqual(a.iosNetwork[0].medianGapSec, 600);
  assert.ok(rep.findings.some(f => /used the camera, microphone or location/.test(f.title))); assert.strictEqual(rep.iosPrivacy.domains, 2);
  const h = render(rep); assert.match(h, /collect\.example-track\.net/); assert.match(h, /App Privacy Report/); assert.match(h, /10 min/);
});

test('parsers: JSON amid log noise and XML plists', () => {
  assert.deepStrictEqual(I.extractJson('INFO connecting\n{"a":[1,{"b":"}"}]}\nbye'), { a: [1, { b: '}' }] }); assert.strictEqual(I.extractJson('nothing'), null);
  const p = I.parsePlist('<?xml version="1.0"?><plist version="1.0"><array><dict><key>CFBundleIdentifier</key><string>a.b</string><key>X</key><true/><key>N</key><integer>7</integer></dict></array></plist>');
  assert.deepStrictEqual(p, [{ CFBundleIdentifier: 'a.b', X: true, N: 7 }]); assert.strictEqual(I.normalizeApps(p)[0].pkg, 'a.b');
  assert.deepStrictEqual(I.parseKeyValue('ProductVersion: 17.4\nPasswordProtected: true\n'), { ProductVersion: '17.4', PasswordProtected: true });
});

test('unreadable profiles are reported as unreadable, never as "None"', () => {
  const d = { ...I.normalizeDevice(INFO), profilesRead: false }, apps = I.normalizeApps(APPS), f = I.iosFindings(d, apps, []);
  assert.ok(f.some(x => /profiles could not be read/.test(x.title)));
  const rep = I.buildIosReport({ device: d, apps, profiles: [], findings: f, regions: ['US'], seconds: 1, offline: true, tool: 't' });
  assert.match(render(rep), /Could not be read: check Settings/);
});
