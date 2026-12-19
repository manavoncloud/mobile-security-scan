'use strict';
const test = require('node:test'), assert = require('node:assert'), { diagnose } = require('../lib/doctor');
const text = r => r.lines.join('\n');
test('ready phone', () => { const r = diagnose({ adbPath: 'adb', devices: [{ serial: 'S', state: 'device', model: 'moto' }] }); assert.ok(r.ready); assert.match(text(r), /phone ready: moto/); });
test('unauthorised phone: says tap Allow', () => { const r = diagnose({ adbPath: 'adb', devices: [{ serial: 'S', state: 'unauthorized' }] }); assert.ok(!r.ready); assert.match(text(r), /tap ALLOW/); });
test('offline phone: says replug', () => assert.match(text(diagnose({ adbPath: 'adb', devices: [{ serial: 'S', state: 'offline' }] })), /offline.*Unplug/s));
test('Windows sees a phone but adb does not: gives the three usual causes', () => { const t = text(diagnose({ adbPath: 'adb', devices: [], seenByOs: [{ name: 'moto edge', status: 'OK' }], platform: 'win32' })); assert.match(t, /USB debugging is off/); assert.match(t, /Charging only/); assert.match(t, /driver/); });
test('nothing visible: suggests cable and port, and mentions iPhone', () => { const t = text(diagnose({ adbPath: 'adb', devices: [], seenByOs: [] })); assert.match(t, /charge-only cable/); assert.match(t, /iPhone/); });
test('several phones: asks for --serial', () => assert.match(text(diagnose({ adbPath: 'adb', devices: [{ serial: 'A', state: 'device' }, { serial: 'B', state: 'device' }] })), /--serial/));
