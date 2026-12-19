'use strict';
// Per-app behaviour over time, all read-only:
//  - traffic history (2-hour buckets, ~2 weeks, foreground vs background, cellular vs wifi) from `dumpsys netstats detail`
//  - scheduled background jobs from `dumpsys jobscheduler`
//  - wake-up alarms (counts since boot) from `dumpsys alarm`

const TELEMETRY_WORDS = /(upload|report|crash|analytic|telemetr|track|metric|log(ging)?|beacon|stat(s|istic)|usage|diagnos|feedback|ads?|attribution|install.?referrer|heartbeat|sync)/i;

function deviceOffsetMinutes(adb) {
  const z = adb.sh('date +%z'); const m = /^([+-])(\d\d)(\d\d)$/.exec(z.trim());
  return m ? (m[1] === '-' ? -1 : 1) * (+m[2] * 60 + +m[3]) : 0;
}

// -> Map uid -> summary
function parseTraffic(adb) {
  const out = adb.run(['shell', 'dumpsys netstats detail'], { timeout: 120000 }).out;
  const offMin = deviceOffsetMinutes(adb);
  const perUid = {}; let cur = null;
  for (const l of out.split('\n')) {
    const h = l.match(/ident=\[.*?transports=\{(\d+)\}.*?\]\s+uid=(\d+)\s+set=(\w+)\s+tag=(0x\w+)/);
    if (h) { cur = h[4] === '0x0' ? { uid: +h[2], fg: h[3] === 'FOREGROUND', cell: h[1] === '0' } : null; continue; }
    if (/ident=\[/.test(l)) { cur = null; continue; }
    const b = cur && l.match(/^\s*st=(\d+)\s+rb=(\d+)\s+rp=\d+\s+tb=(\d+)/);
    if (!b) continue;
    const u = perUid[cur.uid] ||= { buckets: new Map() };
    const t = +b[1]; const bk = u.buckets.get(t) || { t, fgTx: 0, bgTx: 0, fgRx: 0, bgRx: 0, cellTx: 0 };
    if (cur.fg) { bk.fgRx += +b[2]; bk.fgTx += +b[3]; } else { bk.bgRx += +b[2]; bk.bgTx += +b[3]; }
    if (cur.cell) bk.cellTx += +b[3];
    u.buckets.set(t, bk);
  }
  const res = {};
  for (const [uid, u] of Object.entries(perUid)) {
    const bs = [...u.buckets.values()].sort((a, b) => a.t - b.t); if (!bs.length) continue;
    const hour = new Array(24).fill(0), hourBg = new Array(24).fill(0), day = new Map();
    let fgTx = 0, bgTx = 0, fgRx = 0, bgRx = 0, cellTx = 0, active = 0, peak = { tx: 0, t: 0 };
    for (const b of bs) {
      const tx = b.fgTx + b.bgTx; fgTx += b.fgTx; bgTx += b.bgTx; fgRx += b.fgRx; bgRx += b.bgRx; cellTx += b.cellTx;
      if (tx > 2048) active++;
      if (tx > peak.tx) peak = { tx, t: b.t };
      const local = new Date((b.t + offMin * 60) * 1000); const hr = local.getUTCHours();
      hour[hr] += tx; hourBg[hr] += b.bgTx;
      const dk = local.toISOString().slice(0, 10); const d = day.get(dk) || { day: dk, tx: 0, rx: 0, bgTx: 0 };
      d.tx += tx; d.rx += b.fgRx + b.bgRx; d.bgTx += b.bgTx; day.set(dk, d);
    }
    const t0 = bs[0].t, t1 = bs[bs.length - 1].t + 7200; const totalBuckets = Math.max(1, Math.round((t1 - t0) / 7200));
    const tx = fgTx + bgTx; const night = hour.slice(0, 6).reduce((a, b) => a + b, 0);
    res[uid] = {
      windowDays: +((t1 - t0) / 86400).toFixed(1), activeBuckets: active, totalBuckets,
      activeShare: +(active / totalBuckets).toFixed(2),
      txMB: +(tx / 1048576).toFixed(1), rxMB: +((fgRx + bgRx) / 1048576).toFixed(1),
      fgTxMB: +(fgTx / 1048576).toFixed(1), bgTxMB: +(bgTx / 1048576).toFixed(1), bgShare: tx ? +(bgTx / tx).toFixed(2) : 0,
      cellTxMB: +(cellTx / 1048576).toFixed(1), nightShare: tx ? +(night / tx).toFixed(2) : 0,
      avgTxMBPerDay: +(tx / 1048576 / Math.max(1, (t1 - t0) / 86400)).toFixed(2),
      peak: { mb: +(peak.tx / 1048576).toFixed(1), at: new Date((peak.t + offMin * 60) * 1000).toISOString().slice(0, 16).replace('T', ' ') },
      hourTxKB: hour.map(v => Math.round(v / 1024)), hourBgTxKB: hourBg.map(v => Math.round(v / 1024)),
      daily: [...day.values()].sort((a, b) => a.day.localeCompare(b.day)).slice(-14).map(d => ({ day: d.day, txMB: +(d.tx / 1048576).toFixed(1), rxMB: +(d.rx / 1048576).toFixed(1), bgTxMB: +(d.bgTx / 1048576).toFixed(1) })),
    };
  }
  return res;
}

// -> { pkg: [{service, network, periodMs, persisted, telemetryLike}] }
function parseJobs(adb) {
  const out = adb.run(['shell', 'dumpsys jobscheduler'], { timeout: 120000 }).out;
  const jobs = {}; let cur = null;
  const flush = () => { if (cur && cur.pkg) (jobs[cur.pkg] ||= []).push(cur); cur = null; };
  for (const l of out.split('\n')) {
    const j = l.match(/^\s*JOB #\S+:\s+\S+\s+([\w.]+)\/(\S+)/);
    if (j) { flush(); cur = { pkg: j[1], service: j[2].replace(j[1], '').replace(/^\./, ''), network: false, periodMs: null, persisted: false }; cur.telemetryLike = TELEMETRY_WORDS.test(j[2]); continue; }
    if (!cur) continue;
    if (/^\s+Network type:/.test(l) && !/Network type: null/.test(l) && !/NetworkRequest \[ NONE/.test(l.replace(/Capabilities.*/, ''))) cur.network = true;
    else if (/^\s+Network type:/.test(l)) cur.network = !/null/.test(l);
    if (/^\s+PERSISTED/.test(l)) cur.persisted = true;
    const p = l.match(/periodMillis=(\d+)/); if (p) cur.periodMs = +p[1];
    const ml = l.match(/^\s+(?:Minimum latency|Period|Interval):\s*(.*)$/); if (ml && !cur.periodMs) cur.latency = ml[1].slice(0, 40);
  }
  flush(); return jobs;
}

function uptimeHours(adb) { const s = parseFloat((adb.sh('cat /proc/uptime') || '').split(' ')[0]); return s > 0 ? s / 3600 : 0; }

// -> { pkg: { wakeups, alarms, perHour, tags:[{tag, wakes, alarms}] } }
function parseAlarms(adb, upH) {
  const out = adb.run(['shell', 'dumpsys alarm'], { timeout: 120000 }).out; const i = out.indexOf('Alarm Stats:'); if (i < 0) return {};
  const res = {}; let cur = null; let last = null;
  for (const l of out.slice(i).split('\n')) {
    const h = l.match(/^\s{2}(?:u\d+a\d+|\d+):([\w.]+)\s+\+.*?running,\s+(\d+)\s+wakeups:/);
    if (h) { cur = res[h[1]] ||= { pkg: h[1], wakeups: 0, alarms: 0, tags: [] }; cur.wakeups += +h[2]; last = null; continue; }
    if (!cur) continue;
    const e = l.match(/^\s{4}\+\S+\s+(\d+)\s+wakes\s+(\d+)\s+alarms,/); if (e) { last = { wakes: +e[1], alarms: +e[2], tag: '' }; cur.alarms += +e[2]; continue; }
    const tg = l.match(/^\s{6}(\*?\w*\*?:?.+)$/); if (last && tg) { last.tag = tg[1].trim().slice(0, 90); cur.tags.push(last); last = null; continue; }
    if (/^\s{2}\S/.test(l) && !/running/.test(l) && !/^\s{2}(u\d|\d)/.test(l)) cur = null;
  }
  for (const r of Object.values(res)) { r.perHour = upH ? +(r.alarms / upH).toFixed(1) : null; r.tags.sort((a, b) => b.alarms - a.alarms); r.tags = r.tags.slice(0, 6); }
  return res;
}
module.exports = { parseTraffic, parseJobs, parseAlarms, uptimeHours, TELEMETRY_WORDS };
