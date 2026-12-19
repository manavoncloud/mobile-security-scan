'use strict';
const test = require('node:test'), assert = require('node:assert');
const g = require('../lib/guard');

// Commands the scanner really runs (kept in sync by hand; the live check below also guards every call at runtime).
const OK = ['dumpsys alarm', 'dumpsys appops', 'dumpsys jobscheduler', 'dumpsys netstats detail', 'dumpsys netstats --poll', 'dumpsys package packages', 'dumpsys device_policy', 'dumpsys connectivity | grep -i "VPN" | head -8',
  "dumpsys netstats detail 2>/dev/null | awk '/ident=/{n++} $3>0{print $1}'", 'logcat -b all -d -v threadtime', 'cat /proc/net/tcp6 /proc/net/tcp 2>/dev/null | head -60', 'cat /proc/uptime',
  'cmd package query-activities --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER', 'ls /system/xbin/su /system/bin/su /sbin/su /system/app/Superuser.apk /data/adb/magisk 2>/dev/null', 'ss -tun 2>/dev/null | head -60',
  'cmd appops query-op CAMERA allow', 'getprop ro.product.model', 'pm path com.x.y', 'settings get global adb_enabled', 'stat -c %s "/data/app/x/base.apk"', 'cmd lock_settings get-disabled 2>&1 | head -1',
  'dumpsys account 2>/dev/null | grep -oE "type=[A-Za-z0-9._]+" | sort | uniq -c | sort -rn | head -12', 'date +%Y-%m-%d', 'date +%z'];
const BAD = ['pm uninstall com.x', 'pm clear com.x', 'pm disable-user com.x', 'pm grant com.x android.permission.CAMERA', 'am force-stop com.x', 'settings put global adb_enabled 0', 'rm -rf /sdcard/x', 'cat /proc/uptime > /sdcard/x', 'logcat -c',
  'reboot', 'su -c id', 'svc wifi disable', 'input keyevent 4', 'cmd package install-existing x', 'cmd appops set com.x CAMERA deny', 'wm size 1080x1920', 'sed -i s/a/b/ /x', 'echo $(reboot)', 'echo x | tee /sdcard/y',
  'dumpsys battery set level 5', 'dumpsys deviceidle force-idle', 'getprop x; rm /x', 'ls && reboot', "awk 'BEGIN{system(\"reboot\")}'", 'pm list packages | xargs pm uninstall', 'content insert --uri x', 'setprop a b', 'cat /etc/hosts | sh'];

test('every command the scanner runs is allowed', () => { for (const c of OK) assert.strictEqual(g.check(['shell', c]), null, c); });
test('anything that could change the phone is refused', () => { for (const c of BAD) assert.ok(g.check(['shell', c]), 'should be blocked: ' + c); });
test('adb verbs: only read-only ones, with or without -s <serial>', () => {
  for (const a of [['install', 'x.apk'], ['uninstall', 'x'], ['push', 'a', 'b'], ['reboot'], ['root'], ['remount'], ['forward', 'tcp:1', 'tcp:2'], ['reverse', 'a', 'b'], ['tcpip', '5555'], ['sideload', 'x'], ['-s', 'S', 'install', 'x']]) assert.ok(g.check(a), a.join(' '));
  for (const a of [['-s', 'S', 'shell', 'getprop x'], ['pull', '/a', 'b'], ['devices', '-l'], ['start-server']]) assert.strictEqual(g.check(a), null, a.join(' '));
});
test('the adb wrapper enforces the guard and keeps an audit log', () => {
  const { make } = require('../lib/adb'); const a = make('adb-does-not-exist', 'S');
  assert.throws(() => a.run(['shell', 'pm uninstall com.x']), /Blocked by the read-only guard/);
  assert.throws(() => a.run(['install', 'x.apk']), /Blocked by the read-only guard/);
  assert.strictEqual(a.audit.blocked.length, 2); assert.strictEqual(a.audit.commands.length, 0);
});
