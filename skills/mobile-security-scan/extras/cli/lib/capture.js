'use strict';
// Turns a connection log exported from an on-device capture app (PCAPdroid "Connections" CSV) into per-app destination evidence.
// Header-driven, so column order/extra columns do not matter. Nothing here talks to the phone.
const E = require('./enrich');

function parseCsv(text) {
  const rows = []; let row = [], f = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; }
    else if (c === '"') q = true;
    else if (c === ',') { row.push(f); f = ''; }
    else if (c === '\n') { row.push(f.replace(/\r$/, '')); rows.push(row); row = []; f = ''; }
    else f += c;
  }
  if (f || row.length) { row.push(f.replace(/\r$/, '')); rows.push(row); }
  return rows.filter(r => r.some(x => x !== ''));
}
const ALIAS = {
  app: ['app', 'appname', 'app_name', 'application'], pkg: ['package', 'packagename', 'pkg', 'app_package'], uid: ['uid'],
  dstIp: ['dstip', 'dst_ip', 'destinationip', 'remoteip', 'dstaddr'], dstPort: ['dstport', 'dst_port', 'remoteport'],
  host: ['host', 'info', 'sni', 'hostname', 'domain', 'serverhost'], proto: ['proto', 'protocol', 'l7proto', 'l7'],
  tx: ['bytessent', 'bytes_sent', 'sentbytes', 'txbytes'], rx: ['bytesrcvd', 'bytes_rcvd', 'bytesreceived', 'rxbytes'],
  first: ['firstseen', 'first_seen', 'start', 'starttime'], last: ['lastseen', 'last_seen', 'end', 'endtime'],
};
const norm = s => String(s).toLowerCase().replace(/[^a-z0-9_]/g, '');
const toMs = v => { if (v == null || v === '') return null; const n = +v; if (!Number.isNaN(n)) return n < 1e11 ? n * 1000 : n; const t = Date.parse(v); return Number.isNaN(t) ? null : t; };

async function summarizeCapture(csvText, { geoLookup = true } = {}) {
  const rows = parseCsv(csvText); if (rows.length < 2) throw new Error('Capture file has no rows');
  const head = rows[0].map(norm); const col = {};
  for (const [k, al] of Object.entries(ALIAS)) { const i = head.findIndex(h => al.includes(h)); if (i >= 0) col[k] = i; }
  if (col.dstIp == null && col.host == null) throw new Error('Could not find destination columns (need DstIP and/or Host/Info). Export the "Connections" CSV from PCAPdroid.');
  const apps = {}; let minT = Infinity, maxT = 0, conns = 0;
  for (const r of rows.slice(1)) {
    const key = (col.pkg != null && r[col.pkg]) || (col.app != null && r[col.app]) || (col.uid != null && 'uid:' + r[col.uid]) || 'unknown';
    const a = apps[key] ||= { key, label: (col.app != null && r[col.app]) || key, pkg: col.pkg != null ? r[col.pkg] : null, hosts: new Map(), conns: 0, tx: 0, rx: 0, starts: [] };
    const host = ((col.host != null && r[col.host]) || '').trim(); const ip = col.dstIp != null ? r[col.dstIp] : ''; const hk = host && !/^[\d.:a-f]+$/i.test(host) ? host.toLowerCase() : ip;
    const h = a.hosts.get(hk) || { host: host && hk === host.toLowerCase() ? hk : null, ip, port: col.dstPort != null ? +r[col.dstPort] : null, conns: 0, tx: 0, rx: 0, first: Infinity, last: 0, starts: [] };
    const tx = +(col.tx != null ? r[col.tx] : 0) || 0, rx = +(col.rx != null ? r[col.rx] : 0) || 0, f = toMs(col.first != null ? r[col.first] : null), l = toMs(col.last != null ? r[col.last] : null);
    h.conns++; h.tx += tx; h.rx += rx; if (f) { h.first = Math.min(h.first, f); h.starts.push(f); a.starts.push(f); minT = Math.min(minT, f); } if (l) { h.last = Math.max(h.last, l); maxT = Math.max(maxT, l); }
    a.hosts.set(hk, h); a.conns++; a.tx += tx; a.rx += rx; conns++;
  }
  const durH = isFinite(minT) && maxT > minT ? (maxT - minT) / 3600000 : 0;
  const median = arr => { if (arr.length < 2) return null; const s = [...arr].sort((x, y) => x - y); const gaps = s.slice(1).map((v, i) => (v - s[i]) / 1000).filter(g => g >= 0); gaps.sort((x, y) => x - y); return gaps.length ? Math.round(gaps[Math.floor(gaps.length / 2)]) : null; };
  const out = [];
  for (const a of Object.values(apps)) {
    const hosts = [...a.hosts.values()].sort((x, y) => y.tx - x.tx || y.conns - x.conns).slice(0, 30);
    if (geoLookup) await E.pool(hosts, 6, async h => { const g = h.ip ? await E.geo(h.ip) : null; if (g) Object.assign(h, { country: g.country, org: g.org, city: g.city }); h.kind = E.hostKind(h.host || ''); });
    else hosts.forEach(h => { h.kind = E.hostKind(h.host || ''); });
    out.push({
      key: a.key, label: a.label, pkg: a.pkg, connections: a.conns, txKB: Math.round(a.tx / 1024), rxKB: Math.round(a.rx / 1024), distinctHosts: a.hosts.size,
      connsPerHour: durH ? +(a.conns / durH).toFixed(1) : null, medianGapSec: median(a.starts),
      hosts: hosts.map(h => ({ host: h.host, ip: h.ip, port: h.port, conns: h.conns, txKB: Math.round(h.tx / 1024), rxKB: Math.round(h.rx / 1024), country: h.country || null, city: h.city || null, org: h.org || null, kind: h.kind || null, medianGapSec: median(h.starts), first: isFinite(h.first) ? new Date(h.first).toISOString() : null, last: h.last ? new Date(h.last).toISOString() : null })),
    });
  }
  E.saveCache();
  return { durationMin: Math.round(durH * 60), connections: conns, apps: out.sort((x, y) => y.txKB - x.txKB) };
}

// Attach capture evidence to report apps (match by package, else by display name).
function attachCapture(report, cap) {
  const byPkg = new Map(report.apps.map(a => [a.pkg.toLowerCase(), a])); const byName = new Map(report.apps.map(a => [String(a.name).toLowerCase(), a]));
  let matched = 0; const unmatched = [];
  for (const c of cap.apps) {
    const a = (c.pkg && byPkg.get(c.pkg.toLowerCase())) || byPkg.get(String(c.key).toLowerCase()) || byName.get(String(c.label).toLowerCase()) || report.apps.find(x => String(x.name).toLowerCase().startsWith(String(c.label).toLowerCase()) && String(c.label).length > 3);
    if (a) { a.capture = c; matched++; } else unmatched.push(c.label);
  }
  report.meta.capture = { durationMin: cap.durationMin, connections: cap.connections, appsSeen: cap.apps.length, matched, unmatched: unmatched.slice(0, 30) };
  return report;
}
module.exports = { summarizeCapture, attachCapture, parseCsv };
