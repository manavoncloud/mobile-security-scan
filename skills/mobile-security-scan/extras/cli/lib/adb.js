'use strict';
// Finds adb, or downloads Google's official platform-tools once (~10 MB) into ~/.mobile-security-scan
const os = require('os'), path = require('path'), fs = require('fs');
const { spawnSync } = require('child_process');
const guard = require('./guard');

const HOME = path.join(os.homedir(), '.mobile-security-scan');
const EXE = process.platform === 'win32' ? 'adb.exe' : 'adb';
const PLAT = { win32: 'windows', darwin: 'darwin', linux: 'linux' }[process.platform];
const URL = `https://dl.google.com/android/repository/platform-tools-latest-${PLAT}.zip`;

function findAdb() {
  const local = path.join(HOME, 'platform-tools', EXE);
  if (fs.existsSync(local)) return local;
  const r = spawnSync(EXE, ['version'], { encoding: 'utf8' });
  return r.error ? null : EXE;
}

function unzip(zip, dest) {
  const tries = [['tar', ['-xf', zip, '-C', dest]], ['unzip', ['-q', '-o', zip, '-d', dest]],
                 ['python3', ['-m', 'zipfile', '-e', zip, dest]], ['python', ['-m', 'zipfile', '-e', zip, dest]]];
  for (const [c, a] of tries) { const r = spawnSync(c, a, { encoding: 'utf8' }); if (!r.error && r.status === 0) return true; }
  return false;
}

async function ensureAdb(log = console.log) {
  let bin = findAdb();
  if (bin) return bin;
  if (!PLAT) throw new Error('Unsupported OS for auto-setup. Install Android platform-tools manually.');
  log('First-time setup: downloading Google\'s official Android platform-tools (~10 MB)...');
  fs.mkdirSync(HOME, { recursive: true });
  const res = await fetch(URL);
  if (!res.ok) throw new Error(`Download failed (${res.status}). Check your internet connection.`);
  const zip = path.join(HOME, 'platform-tools.zip');
  fs.writeFileSync(zip, Buffer.from(await res.arrayBuffer()));
  if (!unzip(zip, HOME)) throw new Error('Could not unzip platform-tools. Unzip ' + zip + ' into ' + HOME + ' manually.');
  fs.unlinkSync(zip);
  bin = path.join(HOME, 'platform-tools', EXE);
  if (process.platform !== 'win32') fs.chmodSync(bin, 0o755);
  log('Setup done.');
  return bin;
}

function make(bin, serial) {
  // Every call is checked by the read-only guard and recorded, so a scan can prove what it did (commands.log).
  const audit = { commands: [], blocked: [] };
  const run = (args, { timeout = 60000 } = {}) => {
    const why = guard.check(args), line = args.join(' ').replace(/\s+/g, ' ').slice(0, 400);
    if (why) { audit.blocked.push({ time: new Date().toISOString(), command: line, reason: why }); throw new guard.Blocked(why, line); }
    audit.commands.push({ time: new Date().toISOString(), command: line });
    const a = serial ? ['-s', serial, ...args] : args;
    const r = spawnSync(bin, a, { encoding: 'utf8', timeout, maxBuffer: 512 * 1024 * 1024 });
    return { out: (r.stdout || '').replace(/\r/g, ''), err: (r.stderr || '').replace(/\r/g, '').trim(), code: r.status };
  };
  return { bin, serial, run, audit,
    sh: (cmd, o) => run(['shell', cmd], o).out.trim(),
    pull: (remote, local) => run(['pull', remote, local], { timeout: 180000 }).code === 0 };
}

function listDevices(bin) {
  spawnSync(bin, ['start-server'], { encoding: 'utf8' });
  const r = spawnSync(bin, ['devices', '-l'], { encoding: 'utf8' });
  return (r.stdout || '').replace(/\r/g, '').split('\n').slice(1).map(l => l.trim()).filter(Boolean).map(l => {
    const [serial, state] = l.split(/\s+/);
    return { serial, state, model: (l.match(/model:(\S+)/) || [])[1] };
  });
}

module.exports = { ensureAdb, make, listDevices, findAdb, HOME };
