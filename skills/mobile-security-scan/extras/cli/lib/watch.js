'use strict';
// Live, read-only, per-app network watch over USB debugging. Nothing is installed on the phone.
//  1) per-app byte deltas every ~2 s  : `dumpsys netstats --poll` (internal refresh) + latest 2-hour bucket per uid/set
//  2) device-wide recent socket peers  : `ss -tun` (Android hides the owning app, so peers are CORRELATED with app bursts, not proven)
// Output: rhythm per app ("every ~N s"), pattern class, and likely destinations with a confidence level.
const E = require('./enrich');

const AWK = String.raw`awk '/uid=[0-9]+ set=[A-Z]+ tag=0x0/{match($0,/uid=[0-9]+/);u=substr($0,RSTART+4,RLENGTH-4);match($0,/set=[A-Z]+/);s=substr($0,RSTART+4,RLENGTH-4);next} /^ *st=/&&u!=""{split($1,a,"=");if(a[2]>=LIM){split($2,r,"=");split($4,t,"=");rx[u" "s]+=r[2];tx[u" "s]+=t[2]}} END{for(k in tx)print k,tx[k],rx[k]}'`;
const RESOLVERS = new Set(['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9', '208.67.222.222']);
const PRIVATE = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|192\.0\.0\.|0\.|224\.|255\.)/;

function netSnapshot(adb) {
  adb.sh('dumpsys netstats --poll');
  const lim = Math.floor(Date.now() / 1000 / 7200) * 7200 - 7200;
  const out = adb.sh('dumpsys netstats detail 2>/dev/null | ' + AWK.replace('LIM', lim), { timeout: 60000 });
  const m = {};
  for (const l of out.split('\n')) { const [u, s, tx, rx] = l.trim().split(' '); if (!u) continue; (m[u] ||= { fgTx: 0, bgTx: 0, fgRx: 0, bgRx: 0 }); if (s === 'FOREGROUND') { m[u].fgTx += +tx; m[u].fgRx += +rx; } else { m[u].bgTx += +tx; m[u].bgRx += +rx; } }
  return m;
}
function peerSnapshot(adb) {
  const out = adb.sh('ss -tun 2>/dev/null'); const peers = [];
  for (const l of out.split('\n')) {
    const m = l.match(/^(tcp|udp)\s+(\S+)\s+\d+\s+\d+\s+\S+\s+(\d{1,3}(?:\.\d{1,3}){3}):(\d+)/); if (!m || PRIVATE.test(m[3]) || RESOLVERS.has(m[3])) continue;
    peers.push({ ip: m[3], port: +m[4], proto: m[1], state: m[2] });
  }
  return peers;
}
const median = a => { if (!a.length) return null; const s = [...a].sort((x, y) => x - y); return s[Math.floor(s.length / 2)]; };

async function liveWatch(adb, { seconds = 120, intervalMs = 2000, uidToPkg = {}, codeHosts = {}, log = () => {} } = {}) {
  const t0 = Date.now(); let prev = netSnapshot(adb); let prevT = Date.now(); const cycles = []; const peerFirst = new Map();
  while (Date.now() - t0 < seconds * 1000) {
    await new Promise(r => setTimeout(r, Math.max(100, intervalMs - 600)));
    const cur = netSnapshot(adb); const t = Date.now(); const peers = peerSnapshot(adb);
    const deltas = {};
    for (const [u, v] of Object.entries(cur)) { const p = prev[u] || { fgTx: 0, bgTx: 0, fgRx: 0, bgRx: 0 }; const d = { fgTx: v.fgTx - p.fgTx, bgTx: v.bgTx - p.bgTx, fgRx: v.fgRx - p.fgRx, bgRx: v.bgRx - p.bgRx }; if (d.fgTx + d.bgTx + d.fgRx + d.bgRx > 0) deltas[u] = d; }
    const fresh = []; for (const p of peers) { const k = p.ip + ':' + p.port; if (!peerFirst.has(k)) { peerFirst.set(k, t); fresh.push(p); } }
    cycles.push({ t: (t - t0) / 1000, dt: (t - prevT) / 1000, deltas, fresh }); prev = cur; prevT = t;
  }
  log(`  watched ${cycles.length} cycles over ${seconds}s`);

  // ---- per-app rhythm ----
  const uids = new Set(cycles.flatMap(c => Object.keys(c.deltas)));
  const apps = [];
  for (const uid of uids) {
    const ev = cycles.filter(c => c.deltas[uid]).map(c => { const d = c.deltas[uid]; return { t: c.t, tx: d.fgTx + d.bgTx, rx: d.fgRx + d.bgRx, bg: d.bgTx + d.bgRx > d.fgTx + d.fgRx }; });
    const bursts = []; for (const e of ev) { const last = bursts[bursts.length - 1]; if (last && e.t - last.end <= 2.6) { last.end = e.t; last.tx += e.tx; last.rx += e.rx; last.bg = last.bg && e.bg; } else bursts.push({ start: e.t, end: e.t, tx: e.tx, rx: e.rx, bg: e.bg }); }
    const gaps = bursts.slice(1).map((b, i) => b.start - bursts[i].start);
    const med = median(gaps); const mean = gaps.length ? gaps.reduce((a, b) => a + b, 0) / gaps.length : 0; const sd = gaps.length ? Math.sqrt(gaps.reduce((a, b) => a + (b - mean) ** 2, 0) / gaps.length) : 0; const cv = mean ? sd / mean : null;
    const activeShare = ev.length / cycles.length; const tx = ev.reduce((a, e) => a + e.tx, 0), rx = ev.reduce((a, e) => a + e.rx, 0); const bgShare = ev.length ? ev.filter(e => e.bg).length / ev.length : 0;
    let pattern = 'occasional';
    if (activeShare > 0.7) pattern = 'continuous'; else if (bursts.length >= 4 && cv !== null && cv < 0.4 && med >= 6) pattern = 'regular beacon'; else if (bursts.length >= 4 && bgShare < 0.5) pattern = 'user-driven bursts'; else if (bursts.length >= 3 && bgShare >= 0.5) pattern = 'background bursts'; else if (bursts.length <= 2) pattern = 'rare';
    apps.push({ uid: +uid, pkg: uidToPkg[uid] || null, bursts: bursts.length, activeShare: +activeShare.toFixed(2), medianGapSec: med != null ? Math.round(med) : null, regularity: cv != null ? +(1 - Math.min(1, cv)).toFixed(2) : null, txKB: Math.round(tx / 1024), rxKB: Math.round(rx / 1024), avgBurstTxKB: bursts.length ? +(tx / bursts.length / 1024).toFixed(1) : 0, bgShare: +bgShare.toFixed(2), pattern, burstTimes: bursts.map(b => +b.start.toFixed(1)), _bursts: bursts });
  }

  // ---- correlate bursts with newly seen peers (weighted by how many apps were active) ----
  const score = {}; // uid -> peerKey -> {w, n}
  for (const a of apps) for (const b of (a.uid >= 10000 ? a._bursts : [])) {
    const win = cycles.filter(c => c.t >= b.start - 1 && c.t <= b.end + 6); const fresh = win.flatMap(c => c.fresh); if (!fresh.length) continue;
    const active = new Set(cycles.filter(c => c.t >= b.start - 1 && c.t <= b.end + 6).flatMap(c => Object.keys(c.deltas))); const w = 1 / Math.max(1, active.size);
    for (const p of fresh) { const k = p.ip + ':' + p.port; const s = ((score[a.uid] ||= {})[k] ||= { ip: p.ip, port: p.port, w: 0, n: 0 }); s.w += w; s.n++; }
  }
  const allIps = [...new Set(Object.values(score).flatMap(o => Object.values(o).map(x => x.ip)))];
  const info = {}; await E.pool(allIps, 6, async ip => { const g = await E.geo(ip); let rdns = null; try { rdns = (await require('dns').promises.reverse(ip))[0] || null; } catch { /* none */ } info[ip] = { ...(g || {}), rdns }; });
  for (const a of apps) {
    const sc = Object.values(score[a.uid] || {}).sort((x, y) => y.w - x.w).slice(0, 6); const code = a.pkg && codeHosts[a.pkg] || { ips: new Set(), orgs: new Set() };
    a.likelyDestinations = sc.map(p => { const i = info[p.ip] || {}; const ipMatch = code.ips.has(p.ip); const orgMatch = i.org && [...code.orgs].some(o => o && i.org && o.toLowerCase() === i.org.toLowerCase());
      const confidence = ipMatch ? 'high' : (orgMatch && p.n >= 2) ? 'medium' : p.n >= 3 && p.w >= 1.5 ? 'medium' : 'low';
      return { ip: p.ip, port: p.port, seenWithBursts: p.n, country: i.country || null, org: i.org || null, host: i.rdns || null, kind: E.hostKind(i.rdns || ''), matchesAppCode: !!(ipMatch || orgMatch), confidence }; });
    delete a._bursts;
  }
  const peerIps = [...new Set([...peerFirst.keys()].map(k => k.split(':')[0]))]; await E.pool(peerIps.filter(ip => !info[ip]), 6, async ip => { const g = await E.geo(ip); let rdns = null; try { rdns = (await require('dns').promises.reverse(ip))[0] || null; } catch { /* none */ } info[ip] = { ...(g || {}), rdns }; });
  const peers = [...peerFirst.entries()].map(([k, t]) => { const [ip, port] = k.split(':'); const i = info[ip] || {}; return { ip, port: +port, firstSec: +((t - t0) / 1000).toFixed(0), country: i.country || null, org: i.org || null, rdns: i.rdns || null, kind: E.hostKind(i.rdns || '') }; });
  E.saveCache();
  const total = cycles.length;
  return { seconds, cycles: total, intervalSec: +(cycles.reduce((a, c) => a + c.dt, 0) / Math.max(1, total)).toFixed(1), apps: apps.filter(a => a.txKB + a.rxKB >= 1).sort((x, y) => (y.txKB + y.rxKB) - (x.txKB + x.rxKB)), peersSeen: peerFirst.size, peers, note: 'Per-app byte timing is exact (Android counters). Destinations are correlated with each app\'s bursts, not proven; Android hides which app owns a socket without root.' };
}
module.exports = { liveWatch };
