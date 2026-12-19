'use strict';
// node --test extras/cli/test   (no dependencies; synthetic fixtures only, no phone needed)
const test = require('node:test'), assert = require('node:assert/strict');
const R = require('../lib/rules'), E = require('../lib/enrich'), I = require('../lib/intel');
const { parseCsv, summarizeCapture, attachCapture } = require('../lib/capture');
const { diffReports, cleanupPlan } = require('../lib/extras');
const { render } = require('../lib/render');

const f = (sev, extra = {}) => ({ sev, title: 't', detail: '', action: 'a', ...extra });

test('verdict: many low notes cannot inflate the rating', () => {
  assert.equal(R.verdict(Array.from({ length: 40 }, () => f('low'))).level, 'LOW');
  assert.equal(R.verdict([f('medium'), f('medium')]).level, 'MEDIUM');
  assert.equal(R.verdict([f('high'), f('medium'), f('medium')]).level, 'HIGH');
  assert.equal(R.verdict([f('critical')]).level, 'CRITICAL');
  assert.equal(R.verdict([]).level, 'LOW');
});

test('hostKind classifies analytics/ads/crash/payments and leaves unknown alone', () => {
  assert.equal(E.hostKind('app-measurement.com'), 'Analytics');
  assert.equal(E.hostKind('x.doubleclick.net'), 'Advertising');
  assert.equal(E.hostKind('o123.ingest.sentry.io'), 'Crash reporting');
  assert.equal(E.hostKind('checkout.razorpay.com'), 'Payments');
  assert.equal(E.hostKind('api.someapp.example'), null);
});

test('stalkerware IOC yaml parser reads package lists per family', () => {
  const y = '- name: FamilyA\n  type: stalkerware\n  packages:\n  - com.bad.one\n  - com.bad.two\n  certificates:\n  - AABB\n- name: FamilyB\n  type: watchware\n  packages:\n  - org.other\n';
  const m = I.__parseIoc(y);
  assert.equal(m.size, 3); assert.equal(m.get('com.bad.one').family, 'FamilyA'); assert.equal(m.get('org.other').type, 'watchware');
});

test('csv parser handles quotes, commas and CRLF', () => {
  const rows = parseCsv('a,b,c\r\n1,"x, y",3\r\n"he said ""hi""",2,\r\n');
  assert.deepEqual(rows[1], ['1', 'x, y', '3']); assert.equal(rows[2][0], 'he said "hi"');
});

test('capture summary: per-app hosts, frequency and attach by name', async () => {
  const csv = 'UID,App,DstIP,DstPort,Info,BytesSent,BytesRcvd,FirstSeen,LastSeen\n1,Demo,1.2.3.4,443,api.demo.test,100,200,1700000000000,1700000001000\n1,Demo,1.2.3.4,443,api.demo.test,100,200,1700000060000,1700000061000\n';
  const c = await summarizeCapture(csv, { geoLookup: false });
  assert.equal(c.apps[0].connections, 2); assert.equal(c.apps[0].medianGapSec, 60); assert.equal(c.apps[0].hosts[0].host, 'api.demo.test');
  const rep = attachCapture({ meta: {}, apps: [{ pkg: 'com.demo', name: 'Demo' }] }, c); assert.ok(rep.apps[0].capture);
});

const app = (pkg, o = {}) => ({ pkg, name: pkg, perms: [], special: [], version: '1', origin: 'store', originText: 'Installed from an app store', txMB: 0, findings: [], ...o });
test('scan-over-time diff finds new apps, new permissions and new access', () => {
  const prev = { meta: { date: 'x' }, apps: [app('a'), app('gone')], findings: [] };
  const cur = { meta: {}, apps: [app('a', { perms: ['Microphone'], special: ['Accessibility service'] }), app('new', { origin: 'sideloaded' })], findings: [f('medium', { pkg: 'a', title: 'x' })] };
  const kinds = diffReports(prev, cur).items.map(i => i.kind);
  for (const k of ['new-app', 'new-permission', 'new-special', 'removed-app', 'new-finding']) assert.ok(kinds.includes(k), k);
  assert.equal(diffReports(null, cur).baseline, true);
});

test('clean-up plan only proposes; preloads become reversible commands', () => {
  const plan = cleanupPlan({ apps: [app('com.game', { name: 'Game', origin: 'oem-preload' })], findings: [], liveWatch: null });
  assert.ok(plan.some(p => p.commands.some(c => c.includes('pm uninstall --user 0 com.game')) && /install-existing/.test(p.reversible)));
});

const minimal = () => ({ meta: { mode: 'Full scan', date: '2026-01-01T00:00:00Z', seconds: 1, iocCount: 1, iocSource: 'cache', uptimeHours: 1, trafficWindowDays: 1, playRegions: ['US'], device: { manufacturer: 'M', model: 'X', android: '16', sdk: 36, patch: '2026-01-01', bootloaderLocked: '1', verifiedBoot: 'green', debuggable: '0', root: false, today: '2026-01-02' } },
  verdict: { level: 'LOW', score: 0 }, findings: [], counts: { apps: 1, user: 1, system: 0, byOrigin: { store: 1 }, systemUpdated: 0 }, settings: { accessibility: [], notificationListeners: [], deviceAdmins: [], httpProxy: '', privateDns: '', adb: '1', devOptions: '1', unknownSources: '0', vpnActive: false },
  apps: [app('com.demo', { name: 'Demo', sev: 'ok', collects: [], listed: true, company: { name: 'Demo Inc' }, traffic: null, background: { jobs: [], jobCount: 0, alarms: null }, apk: null, sensors: null, liveWatch: null })], systemSensitive: [], systemGroups: [], network: [], liveDestinations: [], vendors: [], sensorLog: [], logReview: { window: { lines: 0 }, crashes: [], balBlocked: [], selinux: [], denials: [] }, liveWatch: null, security: { items: [] }, cleanupPlan: [], changes: { baseline: true, items: [] } });
test('renderer survives a minimal report and a report with live-watch data; theme switch present', () => {
  let h = render(minimal()); assert.match(h, /Your phone looks healthy/); assert.match(h, /@font-face/); assert.match(h, /prefers-reduced-motion/); assert.match(h, /data-theme/); assert.match(h, /id="theme"/); assert.match(h, /Clean-up plan/);
  const r = minimal(); r.liveWatch = { seconds: 10, cycles: 5, intervalSec: 2, peersSeen: 1, note: '', apps: [{ uid: 10001, pkg: 'com.demo', name: 'Demo', system: false, pattern: 'regular beacon', bursts: 5, activeShare: .5, medianGapSec: 30, regularity: .9, txKB: 5, rxKB: 9, avgBurstTxKB: 1, bgShare: 1, burstTimes: [1, 2], likelyDestinations: [{ ip: '1.1.1.1', port: 443, country: 'US', org: 'X', host: 'h', matchesAppCode: true, confidence: 'high' }] }] };
  h = render(r); assert.match(h, /every ~30s/);
  assert.ok(!/Motorola|M X/.test(render(minimal(), { redact: true }).replace('Android phone', '')));
});

test('a known-stalkerware hit is shown in the spyware panel and the headline is not "healthy"', () => {
  const r = minimal(); r.findings = [{ sev: 'critical', area: 'app', pkg: 'com.bad.spy', title: 'Known stalkerware: DemoSpy', detail: '', action: '' }]; r.verdict = { level: 'CRITICAL', score: 40 };
  const h = render(r);
  assert.match(h, /com\.bad\.spy/); assert.ok(!/Your phone looks healthy/.test(h));
  assert.ok(!/<td[^>]*>\s*0 found/.test(h), 'panel must not claim 0 found when a known app is installed');
});

test('partial scans say what they did not check', () => {
  const r = minimal(); r.meta.profile = 'device'; r.meta.mode = 'Device health scan'; r.meta.stages = [];
  const h = render(r); assert.match(h, /not a full scan/); assert.match(h, /“not checked”, not “clean”/);
  const f = minimal(); f.meta.profile = 'full'; assert.ok(!/not a full scan/.test(render(f)));
});

test('diff does not call a finding new just because a number in its title changed', () => {
  const mk = t => ({ meta: {}, apps: [], findings: [{ sev: 'low', pkg: 'a.b', title: t }] });
  const { diffReports } = require('../lib/extras');
  assert.strictEqual(diffReports(mk('Read your SMS in the background (latest 2.6 h ago)'), mk('Read your SMS in the background (latest 9.1 h ago)')).items.filter(i => i.kind === 'new-finding').length, 0);
  assert.strictEqual(diffReports(mk('Read your SMS in the background (latest 2.6 h ago)'), mk('Used the camera in the background (3 h ago)')).items.filter(i => i.kind === 'new-finding').length, 1);
});

test('a mode that skipped a check shows "Not checked", never a green all-clear for it', () => {
  const r = minimal(); r.meta.profile = 'network'; r.meta.mode = 'Network scan'; r.meta.stages = ['traffic', 'jobs', 'apk', 'geo', 'watch'];
  const h = render(r); assert.match(h, /Camera and microphone use was not checked/); assert.ok(!/No app used the camera or microphone/.test(h)); assert.match(h, /Not checked in this scan/);
  const f = minimal(); assert.match(render(f), /No app used the camera or microphone/);
});

test('research import: no source, no conclusion; severity changes keep the original; report shows sources and unresearched items', () => {
  const { attach } = require('../bin/add-research');
  const mk = () => { const r = minimal(); r.apps = [{ pkg: 'a.b', name: 'AB', sev: 'medium', findings: [{ sev: 'medium', title: 'Odd server', detail: '', action: '' }], collects: [], perms: [], special: [], origin: 'store', originText: 'x', company: {}, background: { jobs: [] }, findings_: [] }, { pkg: 'c.d', name: 'CD', sev: 'medium', findings: [{ sev: 'medium', title: 'Other', detail: '', action: '' }], collects: [], perms: [], special: [], origin: 'store', originText: 'x', company: {}, background: { jobs: [] } }]; r.findings = [{ sev: 'medium', area: 'app', pkg: 'a.b', title: 'Odd server', detail: '', action: '' }, { sev: 'medium', area: 'app', pkg: 'c.d', title: 'Other', detail: '', action: '' }]; r.verdict = { level: 'MEDIUM', score: 10 }; return r; };
  const ok = { about: 'a.b', question: 'Who runs 1.2.3.4?', answer: 'It belongs to the maker’s cloud provider.', verdict: 'explained', confidence: 'high', checked: '2026-12-19', queries: ['1.2.3.4 whois'], sources: [{ title: 'Maker docs', publisher: 'Maker', url: 'https://example.com/docs', date: '2026-01-01' }], suggestedSeverity: 'low', severityReason: 'Vendor documents this endpoint.' };
  assert.throws(() => attach(mk(), [{ ...ok, sources: [] }]), /needs at least one source/);
  assert.throws(() => attach(mk(), [{ ...ok, queries: [] }]), /searches you ran/);
  assert.throws(() => attach(mk(), [{ ...ok, suggestedSeverity: 'low', severityReason: '' }]), /severityReason/);
  assert.doesNotThrow(() => attach(mk(), [{ ...ok, verdict: 'no-information', sources: [] }]));
  const r = attach(mk(), [ok]); assert.strictEqual(r.findings.find(f => f.pkg === 'a.b').sev, 'low'); assert.strictEqual(r.findings.find(f => f.pkg === 'a.b').sevOriginal, 'medium');
  const h = render(r); assert.match(h, /https:\/\/example\.com\/docs/); assert.match(h, /Rating changed after research/); assert.match(h, /Flagged but not yet researched/); assert.match(h, /CD/);
});

test('accepted findings leave the verdict but stay listed; critical ones and worse ones come back', () => {
  const { applyAccepted } = require('../lib/extras');
  const mk = () => { const r = minimal(); r.apps = [{ pkg: 'a.b', name: 'AB', sev: 'medium', findings: [{ sev: 'low', title: 'Read your SMS in the background (latest 3.1 h ago)' }, { sev: 'medium', title: 'Other thing' }], collects: [], perms: [], special: [], origin: 'store', originText: 'x', company: {}, background: { jobs: [] } }, { pkg: 'bad.spy', name: 'Spy', sev: 'critical', findings: [{ sev: 'critical', title: 'Known stalkerware: X' }], collects: [], perms: [], special: [], origin: 'store', originText: 'x', company: {}, background: { jobs: [] } }];
    r.findings = [{ sev: 'low', pkg: 'a.b', title: 'Read your SMS in the background (latest 3.1 h ago)' }, { sev: 'medium', pkg: 'a.b', title: 'Other thing' }, { sev: 'critical', pkg: 'bad.spy', title: 'Known stalkerware: X' }]; r.verdict = { level: 'CRITICAL', score: 50 }; return r; };
  const r = applyAccepted(mk(), [{ pkg: 'a.b', finding: 'read your sms', reason: 'Caller-ID app I use', severity: 'low', date: '2026-12-19' }, { pkg: 'bad.spy', reason: 'nope', severity: 'high' }]);
  assert.strictEqual(r.accepted.length, 1); assert.ok(!r.findings.some(f => /SMS/.test(f.title))); assert.ok(r.findings.some(f => f.sev === 'critical'), 'critical is never accepted'); assert.strictEqual(r.apps[0].sev, 'medium');
  assert.match(render(r), /Reviewed and accepted/); assert.match(render(r), /Caller-ID app I use/);
  const worse = mk(); worse.findings[0].sev = 'medium'; assert.strictEqual(applyAccepted(worse, [{ pkg: 'a.b', finding: 'read your sms', reason: 'x', severity: 'low' }]).accepted.length, 0, 'a finding that got worse returns');
});

test('share-safe copy scrubs the phone model out of research text and finding text', () => {
  const r = minimal(); r.meta.device.model = 'ZX-9000'; r.findings = [{ sev: 'low', area: 'device', title: 'Old patch on ZX-9000', detail: 'ZX-9000 is behind', action: '' }];
  r.research = [{ about: 'device', apps: [], question: 'Is the ZX-9000 supported?', answer: 'No official date for the ZX-9000.', verdict: 'unresolved', confidence: 'low', checked: '2026-01-01', queries: ['ZX-9000 support end'], sources: [], suggestedSeverity: null, severityReason: null, experiment: null }];
  const html = render(r, { redact: true }).replace(/base64,[A-Za-z0-9+\/=]+/g, ''); assert.ok(!html.includes('ZX-9000'), 'model leaked into the share-safe copy'); assert.match(html, /this phone/);
  assert.ok(render(r).includes('ZX-9000'), 'the normal copy keeps it');
});

test('genuine maker software (origin maker-preload) is never offered for removal; ad-channel preloads are', () => {
  const mk = origin => { const r = minimal(); r.apps = [{ pkg: 'a.b', name: 'Maker App', sev: 'ok', origin, originText: 'x', collects: [], perms: [], special: [], company: {}, background: { jobs: [] }, findings: [] }]; r.cleanupPlan = require('../lib/extras').cleanupPlan(r); return r; };
  assert.ok(!/Remove \d+ apps? pre-installed/.test(render(mk('maker-preload'))), 'maker software must not be offered for removal');
  assert.match(render(mk('oem-preload')), /Remove 1 apps pre-installed/);
});
