'use strict';
// Runs the whole full scan (every stage, including the live watch) against a stub adb that returns nothing.
// Proves two things without a phone: every command the scan builds passes the read-only guard, and empty/odd output never crashes a stage.
const cp = require('child_process'); const calls = []; let handler = null; // a test may install a handler to script the phone's answers
cp.spawnSync = (bin, args) => { calls.push(args); return (handler && handler(bin, args)) || { stdout: '', stderr: '', status: 0 }; };
const test = require('node:test'), assert = require('node:assert'), os = require('os'), path = require('path'), fs = require('fs');
const { make } = require('../lib/adb'); const { fullScan } = require('../lib/fullscan'); const { render } = require('../lib/render');

test('full scan against an empty phone: no command is blocked and a report is still produced', async () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'mss-guard-')); const adb = make('stub-adb', 'S');
  const rep = await fullScan({ adb, outDir: out, log: () => {}, offline: true, watchSeconds: 2, liveSeconds: 0, profile: 'full' });
  assert.deepStrictEqual(adb.audit.blocked, [], 'the guard refused a command the scan needs: ' + JSON.stringify(adb.audit.blocked[0]));
  assert.ok(adb.audit.commands.length > 10, 'scan should have run many commands');
  assert.ok(calls.every(a => a[0] === '-s' ? ['shell', 'pull'].includes(a[2]) : true));
  assert.strictEqual(rep.meta.readOnly.blocked, 0);
  assert.ok(fs.readFileSync(path.join(out, 'commands.log'), 'utf8').includes('dumpsys'));
  assert.match(render(rep), /A guard checked all \d+ commands/);
  fs.rmSync(out, { recursive: true, force: true });
});

for (const profile of ['quick', 'apps', 'stalkerware', 'privacy', 'network', 'device', 'list']) {
  test(`${profile} profile against an empty phone: no blocked command, no crash`, async () => {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'mss-guard-')); const adb = make('stub-adb', 'S');
    const rep = await fullScan({ adb, outDir: out, log: () => {}, offline: true, watchSeconds: 2, liveSeconds: 0, profile });
    assert.deepStrictEqual(adb.audit.blocked, []); assert.ok(render(rep).length > 1000);
    fs.rmSync(out, { recursive: true, force: true });
  });
}

test('a stage that throws is reported as failed and "not checked"; the scan still finishes', async () => {
  const T = require('../lib/traffic'), orig = T.parseTraffic; T.parseTraffic = () => { throw new Error('boom: unexpected output format'); };
  try {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'mss-guard-')); const adb = make('stub-adb', 'S');
    const rep = await fullScan({ adb, outDir: out, log: () => {}, offline: true, watchSeconds: 0, liveSeconds: 0, profile: 'full' });
    assert.deepStrictEqual(rep.meta.failed.map(f => f.stage), ['traffic']); assert.ok(!rep.meta.stages.includes('traffic'));
    const h = render(rep); assert.match(h, /One check failed on this phone/); assert.match(h, /Not checked in this scan/);
    fs.rmSync(out, { recursive: true, force: true });
  } finally { T.parseTraffic = orig; }
});

test('a guard violation is never swallowed by stage isolation', async () => {
  const V = require('../lib/evidence'), orig = V.parseSensorAccess, { Blocked } = require('../lib/guard');
  V.parseSensorAccess = () => { throw new Blocked('test', 'pm uninstall x'); };
  try {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'mss-guard-')); const adb = make('stub-adb', 'S');
    await assert.rejects(() => fullScan({ adb, outDir: out, log: () => {}, offline: true, watchSeconds: 0, liveSeconds: 0, profile: 'full' }), /Blocked by the read-only guard/);
    fs.rmSync(out, { recursive: true, force: true });
  } finally { V.parseSensorAccess = orig; }
});

test('apps whose APK is not called base.apk are still analysed (maker preloads: /data/app/Drive/Drive.apk)', async () => {
  // stub adb that reports one user app with a differently named APK, then fails the pull (no real file): the scan must TRY the right path
  const tried = [];
  handler = (bin, args) => { const a = args.join(' '); tried.push(a);
    if (/dumpsys package packages/.test(a)) return { stdout: '\n  Package [a.preload]\n    userId=10001\n    codePath=/data/app/Drive\n    versionName=1\n    flags=[ HAS_CODE ]\n    installerPackageName=null\n    firstInstallTime=2024-01-01 00:00:00\n    signatures=PackageSignatures{1 version:3, signatures:[abcd1234], past signatures:[]}\n', stderr: '', status: 0 };
    if (/pm path a\.preload/.test(a)) return { stdout: 'package:/data/app/Drive/Drive.apk\n', stderr: '', status: 0 };
    return null; };
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'mss-apk-')); const adb = make('stub-adb', 'S');
  const rep = await fullScan({ adb, outDir: out, log: () => {}, offline: true, watchSeconds: 0, liveSeconds: 0, profile: 'apps' });
  assert.ok(tried.some(a => /pull \/data\/app\/Drive\/Drive\.apk/.test(a)), 'should try to pull Drive.apk; tried: ' + tried.filter(a => /pull|pm path/.test(a)).join(' | '));
  assert.strictEqual(adb.audit.blocked.length, 0); fs.rmSync(out, { recursive: true, force: true }); handler = null;
});
