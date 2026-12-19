'use strict';
// Optional online lookups. Only package names (Play check) or file hashes (VirusTotal) leave the machine.
async function pool(items, n, fn) {
  const it = items[Symbol.iterator](); const worker = async () => { for (let x = it.next(); !x.done; x = it.next()) await fn(x.value); };
  await Promise.all(Array.from({ length: n }, worker));
}

async function playCheck(apps, pkgs, log) {
  let done = 0;
  await pool(pkgs, 6, async p => {
    try {
      const r = await fetch(`https://play.google.com/store/apps/details?id=${encodeURIComponent(p)}&hl=en`, { signal: AbortSignal.timeout(12000), redirect: 'follow' });
      apps[p].playStore = r.status === 200 ? true : r.status === 404 ? false : null;
    } catch { apps[p].playStore = null; }
    if (++done % 10 === 0) log(`  Play Store check ${done}/${pkgs.length}`);
  });
}

async function vtLookup(apps, hashes, key, log) {
  const entries = Object.entries(hashes); let i = 0;
  for (const [p, h] of entries) {
    try {
      const r = await fetch(`https://www.virustotal.com/api/v3/files/${h}`, { headers: { 'x-apikey': key }, signal: AbortSignal.timeout(20000) });
      if (r.status === 200) { const st = (await r.json()).data.attributes.last_analysis_stats; apps[p].vt = { malicious: st.malicious, suspicious: st.suspicious, harmless: st.harmless, hash: h }; }
      else if (r.status === 404) apps[p].vt = { unknown: true, hash: h };
      else if (r.status === 429) { log('  VirusTotal rate limit reached; stopping lookups.'); break; }
    } catch { /* ignore */ }
    log(`  VirusTotal ${++i}/${entries.length}`);
    if (i < entries.length) await new Promise(r => setTimeout(r, 16000)); // free tier: 4 requests/min
  }
}
module.exports = { playCheck, vtLookup };
