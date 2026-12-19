#!/usr/bin/env node
'use strict';
// npx mobile-security-scan                 install the skill for every agent it finds (Claude Code, Codex, Gemini CLI, Antigravity, ~/.agents)
// npx mobile-security-scan --dir <path>    install into <path>/mobile-security-scan
// npx mobile-security-scan --list          show where it would install
// npx mobile-security-scan --uninstall     remove it from those folders
const fs = require('fs'), os = require('os'), path = require('path');
const src = path.join(__dirname, '..', 'skills', 'mobile-security-scan');
const args = process.argv.slice(2); const flag = f => args.includes(f); const di = args.indexOf('--dir');
const home = os.homedir();
const targets = di >= 0 ? [['custom folder', path.resolve(args[di + 1] || '.')]] : [
  ['Claude Code', path.join(home, '.claude', 'skills')], ['Codex', path.join(home, '.codex', 'skills')],
  ['Gemini CLI', path.join(home, '.gemini', 'skills')], ['Antigravity', path.join(home, '.gemini', 'config', 'skills')],
  ['Antigravity (older versions)', path.join(home, '.gemini', 'antigravity', 'skills')], ['Generic agents', path.join(home, '.agents', 'skills')],
].filter(([, d]) => fs.existsSync(path.dirname(d)));   // only agents that are actually installed

if (flag('--help') || flag('-h')) { console.log('Usage: npx mobile-security-scan [--dir <skills folder>] [--list] [--uninstall]'); process.exit(0); }
if (!targets.length) { console.log('No agent folders found. Re-run with: npx mobile-security-scan --dir <your agent\'s skills folder>'); process.exit(1); }
if (!fs.existsSync(path.join(src, 'SKILL.md'))) { console.error('Package is incomplete: skills/mobile-security-scan/SKILL.md is missing.'); process.exit(1); }
for (const [name, dir] of targets) {
  const dest = path.join(dir, 'mobile-security-scan');
  if (flag('--list')) { console.log(`${name}: ${dest}${fs.existsSync(dest) ? ' (installed)' : ''}`); continue; }
  if (flag('--uninstall')) { if (fs.existsSync(dest)) { fs.rmSync(dest, { recursive: true, force: true }); console.log(`Removed from ${name}: ${dest}`); } else console.log(`Not installed for ${name}`); continue; }
  fs.mkdirSync(dir, { recursive: true }); fs.rmSync(dest, { recursive: true, force: true });
  fs.cpSync(src, dest, { recursive: true, filter: p => !/[\\/]test([\\/]|$)/.test(p) });
  console.log(`Installed for ${name}: ${dest}`);
}
if (!flag('--list') && !flag('--uninstall')) console.log('\nDone. Connect your phone by USB and tell your AI: "scan my phone for malware" (or "quick scan" / "full scan").\nOnly scan a phone that is yours or that you have the owner\'s permission to check.');
