'use strict';
// Read-only guard. Every adb call made by this tool passes through check(); anything that could change the phone is refused.
// Allowlist, not denylist: a command is allowed only if it is known to be read-only.

const ADB_OK = new Set(['shell', 'pull', 'devices', 'start-server', 'get-state', 'get-serialno', 'version']);
// First word of each shell pipeline segment
const BIN_OK = new Set(['dumpsys', 'getprop', 'settings', 'pm', 'cmd', 'cat', 'date', 'ls', 'ss', 'stat', 'logcat', 'grep', 'egrep', 'sed', 'awk', 'sort', 'uniq', 'head', 'tail', 'wc', 'tr', 'cut', 'echo', 'id', 'uptime', 'ip', 'getenforce', 'df', 'wm', 'true']);
const DUMP_OK = new Set(['alarm', 'appops', 'jobscheduler', 'netstats', 'package', 'connectivity', 'device_policy', 'account', 'activity', 'notification', 'usagestats', 'batterystats', 'battery', 'wifi', 'vpn_management', 'accessibility', 'input_method', 'user', 'role', 'permission', 'location', 'telephony.registry', 'netpolicy', 'window', 'display', 'power', 'trust', 'cpuinfo', 'meminfo', 'diskstats', 'lock_settings', 'media.camera', 'audio', 'content', 'package_verifier', 'overlay']);
const DUMP_BAD = new Set(['set', 'reset', 'unplug', 'suspend', 'force-idle', 'unforce', 'enable', 'disable', 'clear', 'write', 'trigger', 'start', 'stop', 'kill', 'override', 'simulate', 'set-', 'step', 'reload']);
// Subcommand rules for tools that can both read and write
const SUB = {
  settings: t => ['get', 'list'].includes(t[1]),
  pm: t => ['path', 'list', 'dump', 'resolve-activity'].includes(t[1]),
  wm: t => t.length === 2 && ['size', 'density'].includes(t[1]), // `wm size 1080x1920` would set it
  ip: t => ['route', 'addr', 'address', 'neigh', 'link', 'rule'].includes(t[1]) && !t.some(x => ['add', 'del', 'flush', 'set', 'change', 'replace'].includes(x)),
  cmd: t => (t[1] === 'package' && ['list', 'path', 'query-activities', 'resolve-activity', 'dump'].includes(t[2])) || (t[1] === 'appops' && ['get', 'query-op'].includes(t[2])) || (t[1] === 'lock_settings' && t[2] === 'get-disabled'),
  logcat: t => t.includes('-d') && !t.some(x => ['-c', '-G', '-P', '--clear'].includes(x)), // -d dumps and exits; -c would clear the log
  sed: t => !t.some(x => /^-[a-zA-Z]*i/.test(x) || x === '--in-place'),
  awk: () => true, // program text is quoted and is checked for redirection below
  // dumpsys has write subcommands on some services (battery set, deviceidle force-idle...): allow known read services, ban mutating words
  dumpsys: t => DUMP_OK.has(t[1]) && !t.slice(2).some(x => DUMP_BAD.has(x)),
};

// Replace '...' and "..." contents so separators and redirections inside quotes are not misread.
const stripQuotes = s => s.replace(/'[^']*'/g, "''").replace(/"[^"]*"/g, '""');

function checkShell(cmd) {
  const c = String(cmd);
  const noSingle = c.replace(/'[^']*'/g, "''");
  if (/`|\$\(/.test(noSingle)) return 'command substitution is not allowed';
  if (/\bawk\b/.test(c) && /system\s*\(|getline|\|\s*"/.test(c)) return 'awk programs may not run commands';
  const bare = stripQuotes(c).replace(/\d?>\s*\/dev\/null|2>&1|1>&2/g, '');
  if (/>|<</.test(bare)) return 'writing to files / redirection is not allowed';
  if (/\b(rm|mv|cp|dd|mkdir|touch|chmod|chown|tee|truncate|kill|killall|reboot|poweroff|su|sh|bash|eval|exec|nohup|am|svc|input|monkey|content|setprop|ln|mount|umount|iptables|ndc|dpm|wipe|format)\b/.test(' ' + bare.split(/[|;&\n]/).map(s => s.trim().split(/\s+/)[0]).join(' ') + ' ')) return 'a command that can change the phone';
  for (const seg of bare.split(/\|\||&&|;|\||\n/)) {
    const s = seg.trim(); if (!s) continue;
    const words = s.split(/\s+/); const b = words[0].replace(/^.*\//, '');
    if (/^\w+=/.test(b)) return 'environment assignment is not allowed';
    if (!BIN_OK.has(b)) return `"${b}" is not on the read-only allowlist`;
    if (SUB[b] && !SUB[b](words)) return `"${s.slice(0, 60)}" is not a read-only form of ${b}`;
  }
  return null;
}

function check(args) {
  const a = args.filter(x => typeof x === 'string');
  const i = a[0] === '-s' ? 2 : 0; const v = a[i]; // skip a leading "-s <serial>"
  if (!ADB_OK.has(v)) return `adb "${v}" is not allowed (read-only scanner)`;
  if (v === 'shell') return checkShell(a.slice(i + 1).join(' '));
  return null;
}

class Blocked extends Error { constructor(msg, cmd) { super(`Blocked by the read-only guard: ${msg}. Command: ${cmd}`); this.name = 'Blocked'; } }
module.exports = { check, checkShell, Blocked };
