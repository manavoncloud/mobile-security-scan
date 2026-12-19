'use strict';
const test = require('node:test'), assert = require('node:assert');
const { build, kindOf } = require('../bin/research-queue');
const rep = () => ({ meta: { date: '2026-12-18', device: { manufacturer: 'motorola', model: 'motorola edge 50 neo', patch: '2026-11-01', today: '2026-12-18' }, playRegions: ['IN', 'US'] },
  apps: [{ pkg: 'a.watch', name: 'Watch App', installer: 'com.android.vending', txMB: 5, company: { name: 'Acme Ltd', source: 'Google Play listing', website: 'https://acme.example' }, apk: { rawIpUrls: [{ ip: '203.0.113.7', country: 'China', code: 'CN', org: 'Some Cloud' }], hosts: [{ host: 'api.other.example', loc: { code: 'SG', country: 'Singapore', org: 'Hosting Co' } }] } },
    { pkg: 'bad.spy', name: 'bad.spy', company: { name: 'x', source: 'package name only' } }],
  findings: [{ sev: 'medium', pkg: 'a.watch', title: 'Can read all your notifications, allows unencrypted traffic, and its code has a fixed server address abroad' }, { sev: 'low', pkg: 'a.watch', title: 'Code contains URLs that point to raw public IP addresses' }, { sev: 'critical', pkg: 'bad.spy', title: 'Known stalkerware: DemoSpy' }, { sev: 'info', pkg: 'a.watch', title: 'ignored info' }] });

test('finding titles map to research kinds', () => {
  assert.strictEqual(kindOf({ title: 'Known stalkerware: X' }), 'ioc'); assert.strictEqual(kindOf({ title: 'Code contains URLs that point to raw public IP addresses' }), 'server');
  assert.strictEqual(kindOf({ title: 'Store app with sensitive access and no launcher icon' }), 'hidden'); assert.strictEqual(kindOf({ title: 'Embeds 9 advertising/analytics SDKs' }), 'sdk');
});

test('queue is ranked, has searches and sources, never repeats the maker name in the phone name, and skips info findings', async () => {
  const q = await build(rep(), { offline: true }), top = q.items[0];
  assert.strictEqual(top.about, 'bad.spy'); assert.strictEqual(top.priority, 5); assert.match(top.question, /stalkerware family/);
  const dev = q.items.find(i => i.about === 'device'); assert.ok(!/motorola motorola/.test(dev.question)); assert.ok(dev.queries.length >= 2);
  const srv = q.items.find(i => i.kind === 'server' && /203\.0\.113\.7/.test(i.question)); assert.ok(srv.queries.some(x => x.includes('203.0.113.7'))); assert.ok(srv.sources.some(x => x.includes('rdap')) || srv.sources.some(x => x.includes('bgp')));
  assert.ok(q.items.some(i => i.kind === 'access')); assert.ok(!q.items.some(i => (i.titles || []).includes('ignored info')));
  for (let i = 1; i < q.items.length; i++) assert.ok(q.items[i - 1].priority >= q.items[i].priority, 'sorted by priority');
});
