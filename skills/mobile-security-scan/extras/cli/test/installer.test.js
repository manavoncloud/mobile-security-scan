'use strict';
// Runs the real installer against a throwaway home folder, so nothing on the real machine is touched.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), os = require('os'), path = require('path'), cp = require('child_process');
const INSTALLER = path.join(__dirname, '..', '..', '..', '..', '..', 'installer', 'install.js');
const run = (home, ...args) => cp.spawnSync(process.execPath, [INSTALLER, ...args], { encoding: 'utf8', env: { ...process.env, HOME: home, USERPROFILE: home } });
const fresh = (...dirs) => { const h = fs.mkdtempSync(path.join(os.tmpdir(), 'mss-home-')); for (const d of dirs) fs.mkdirSync(path.join(h, d), { recursive: true }); return h; };

test('installs only for agents that exist, creates their skills folder, and ships no tests', () => {
  const h = fresh('.claude', path.join('.gemini', 'config'));
  const r = run(h); assert.strictEqual(r.status, 0, r.stderr); assert.match(r.stdout, /Installed for Claude Code/); assert.match(r.stdout, /Installed for Antigravity:/); assert.ok(!/Codex/.test(r.stdout));
  const skill = path.join(h, '.claude', 'skills', 'mobile-security-scan'); assert.ok(fs.existsSync(path.join(skill, 'SKILL.md'))); assert.ok(fs.existsSync(path.join(skill, 'extras', 'cli', 'bin', 'cli.js')));
  assert.ok(fs.existsSync(path.join(h, '.gemini', 'config', 'skills', 'mobile-security-scan', 'SKILL.md')));
  assert.ok(!fs.existsSync(path.join(skill, 'extras', 'cli', 'test')), 'tests must not be installed');
  fs.rmSync(h, { recursive: true, force: true });
});
test('--list shows targets without installing; --uninstall removes; re-install replaces', () => {
  const h = fresh('.codex'); const l = run(h, '--list'); assert.match(l.stdout, /Codex: .*mobile-security-scan/); assert.ok(!fs.existsSync(path.join(h, '.codex', 'skills')));
  run(h); const dest = path.join(h, '.codex', 'skills', 'mobile-security-scan'); assert.ok(fs.existsSync(dest)); assert.match(run(h, '--list').stdout, /\(installed\)/);
  fs.writeFileSync(path.join(dest, 'stale.txt'), 'x'); run(h); assert.ok(!fs.existsSync(path.join(dest, 'stale.txt')), 'a re-install replaces the old copy');
  assert.match(run(h, '--uninstall').stdout, /Removed from Codex/); assert.ok(!fs.existsSync(dest)); fs.rmSync(h, { recursive: true, force: true });
});
test('no agent found: says what to do instead of failing silently; --dir works anywhere', () => {
  const h = fresh(); const r = run(h); assert.strictEqual(r.status, 1); assert.match(r.stdout, /--dir/);
  const d = path.join(h, 'custom'); const ok = run(h, '--dir', d); assert.strictEqual(ok.status, 0); assert.ok(fs.existsSync(path.join(d, 'mobile-security-scan', 'SKILL.md'))); fs.rmSync(h, { recursive: true, force: true });
});
