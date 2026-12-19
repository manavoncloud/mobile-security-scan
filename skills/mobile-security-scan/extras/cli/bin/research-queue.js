'use strict';
// node research-queue.js <report.json> [--out research-queue.json] [--offline]
// Turns a scan's findings into a ranked list of research questions with ready-made searches and sources, and runs the deterministic
// lookups itself (internet registry records for servers). The AI agent then searches, reads and judges. No claims about any company live here.
const fs = require('fs'), path = require('path');
const SEV = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const q = s => `"${String(s).replace(/"/g, '')}"`;

const RIRS = ['https://rdap.apnic.net/ip/', 'https://rdap.arin.net/registry/ip/', 'https://rdap.db.ripe.net/ip/', 'https://rdap.lacnic.net/rdap/ip/', 'https://rdap.afrinic.net/rdap/ip/'];
async function rdap(ip) {
  for (const base of RIRS) {
    try {
      const r = await fetch(base + ip, { signal: AbortSignal.timeout(12000), redirect: 'follow', headers: { accept: 'application/rdap+json' } }); if (!r.ok) continue; const j = await r.json(); if (!j.startAddress) continue;
      const remark = ((j.remarks || [])[0] || {}).description; // organisation names only; individual contact names are deliberately not kept
      return { name: j.name || null, country: j.country || null, range: `${j.startAddress} - ${j.endAddress}`, note: remark ? remark.join(' ').slice(0, 160) : null, source: base + ip };
    } catch { /* try the next registry */ }
  }
  return null;
}

const KINDS = [['ioc', /^Known /], ['tailoring', /tailor prices|includes experiment tools|demand-based pricing/i], ['replay', /Records your screen/i], ['secret', /live-looking secret/i], ['tls', /certificate checks/i], ['applist', /list of apps installed/i], ['server', /raw public IP|fixed server/i], ['access', /read all (your )?notifications|Accessibility|Device admin|administrator|draw over|install apps/i], ['hidden', /no launcher icon|Hidden app|system-looking/i],
  ['sideload', /Sideloaded|Enterprise-signed|outside an app store/i], ['traffic', /NOT using it|continuously|every ~|beacon|Phones home|Uploads mostly at night/i], ['sdk', /advertising\/analytics|unencrypted|HTTP/i],
  ['preload', /Preloaded|pre-installed/i], ['sensor', /in the background|background \(/i], ['code', /packer|hidden executable|runtime/i]];
const kindsOf = f => { const k = KINDS.filter(([, re]) => re.test(f.title)).map(([n]) => n); return k.length ? k : ['other']; };
const kindOf = f => kindsOf(f)[0];

async function build(rep, { offline = false } = {}) {
  const items = []; const byPkg = new Map((rep.apps || []).map(a => [a.pkg, a]));
  const push = x => items.push({ id: `r${items.length + 1}`, ...x });
  const d = rep.meta.device || {}; const phoneName = String(d.model || '').toLowerCase().startsWith(String(d.manufacturer || '').toLowerCase()) ? d.model : `${d.manufacturer || ''} ${d.model || 'phone'}`.trim();
  const home = (rep.meta.playRegions || []).slice(0, 2);
  // 1. device level
  const month = new Date(d.today || Date.now()).toISOString().slice(0, 7);
  push({ priority: 3, about: 'device', kind: 'patch', question: `Is the security patch level (${d.patch || 'unknown'}) current for this ${phoneName}, and what does a missing patch expose?`,
    queries: [`Android Security Bulletin ${month}`, `${phoneName} security update ${month}`, `${d.manufacturer} security patch bulletin ${d.model}`], sources: ['https://source.android.com/docs/security/bulletin', 'https://nvd.nist.gov/', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'] });
  // 2. every finding at low or above, grouped per app + kind
  const groups = new Map();
  for (const f of rep.findings || []) { if (!f.pkg || (SEV[f.sev] || 0) < 2) continue; for (const kd of kindsOf(f)) { const k = `${f.pkg}|${kd}`; if (!groups.has(k)) groups.set(k, { pkg: f.pkg, kind: kd, sev: f.sev, titles: [] }); const g = groups.get(k); g.titles.push(f.title); if (SEV[f.sev] > SEV[g.sev]) g.sev = f.sev; } }
  for (const g of groups.values()) {
    const a = byPkg.get(g.pkg) || {}, name = a.name && a.name !== g.pkg ? a.name : g.pkg, maker = a.company && a.company.name && a.company.source !== 'package name only' ? a.company.name : null;
    const base = { priority: SEV[g.sev], about: g.pkg, name, kind: g.kind, titles: g.titles, severity: g.sev };
    if (g.kind === 'server') {
      const ips = (a.apk && a.apk.rawIpUrls || []).map(x => typeof x === 'string' ? { ip: x } : x);
      for (const x of ips) push({ ...base, question: `Who owns ${x.ip} (${x.country || 'unknown country'}) found in ${name}'s code, and is it the maker's own infrastructure?`, registry: offline ? null : await rdap(x.ip), seenAs: [x.country, x.org].filter(Boolean).join(', '),
        queries: [q(x.ip), `${q(name)} ${q(x.ip)}`, `${q(maker || name)} servers hosting ${x.country || ''}`.trim()], sources: [`https://rdap.org/ip/${x.ip}`, `https://bgp.he.net/ip/${x.ip}`], note: 'A cloud range proves hosting, not ownership. Also check what the app code does with this address (download, firmware check, test URL).' });
      for (const h of ((a.apk && a.apk.hosts) || []).filter(h => h.loc && h.loc.code && !home.includes(h.loc.code) && !/google|amazon|fastly|cloudflare|akamai|microsoft|facebook|shopify|apple/i.test(h.loc.org || '') && !(a.company && a.company.website && String(a.company.website).includes(h.host.replace(/^[^.]+\./, '')))).slice(0, 2))
        push({ ...base, kind: 'server', priority: 1, question: `Who operates ${h.host} (${(h.loc && h.loc.country) || '?'}), which ${name} contacts, and why?`, queries: [q(h.host), `${q(h.host)} ${q(maker || name)}`], sources: [`https://crt.sh/?q=${encodeURIComponent(h.host)}`] });
    } else if (g.kind === 'tailoring') push({ ...base, priority: Math.max(base.priority, 3), question: `Has ${name}${maker ? ' (' + maker + ')' : ''} been reported to use device, battery, network or location information to change prices or offers, and what did the company and regulators say?`, queries: [`${q(name)} surveillance pricing OR differential pricing OR dynamic pricing device`, `${q(maker || name)} price differs iPhone Android OR battery OR location investigation`, `${q(maker || name)} consumer protection authority pricing inquiry`, `${q(name)} app decompiled data collection privacy`], sources: [`https://reports.exodus-privacy.eu.org/en/reports/search/${g.pkg}/`], note: 'Capability in code is not proof. See references/manipulation.md for the price probe; record any controlled test as an experiment in research.json.' });
    else if (g.kind === 'replay' || g.kind === 'applist') push({ ...base, priority: 2, question: `Why does ${name} ${g.kind === 'replay' ? 'record sessions' : 'read the installed-app list'}, and has this been reported?`, queries: [`${q(maker || name)} ${g.kind === 'replay' ? 'session replay privacy policy' : 'installed apps list privacy policy'}`, `${q(name)} privacy concern ${g.kind === 'replay' ? 'screen recording' : 'installed apps'}`], sources: [`https://play.google.com/store/apps/details?id=${g.pkg}`] });
    else if (g.kind === 'secret' || g.kind === 'tls') push({ ...base, priority: 3, question: `Has ${maker || name} disclosed or been reported for an exposed key or weak TLS in ${name}? Who is the security contact?`, queries: [`${q(maker || name)} security vulnerability disclosure`, `${q(maker || name)} security.txt OR bug bounty`], sources: [] });
    else if (g.kind === 'access') push({ ...base, question: `Does ${name} need ${g.titles[0].replace(/^Can read all (your )?/i, '').replace(/,.*/, '')} for its stated purpose, and are there abuse reports for this app or this kind of app?`, queries: [`${q(name)} why does it need notification access`, `${q(g.pkg)} malware OR spyware OR privacy`, `${q(maker || name)} privacy policy data sharing`], sources: [`https://reports.exodus-privacy.eu.org/en/reports/search/${g.pkg}/`, `https://play.google.com/store/apps/details?id=${g.pkg}`] });
    else if (g.kind === 'hidden') push({ ...base, question: `Is ${name} (${g.pkg}) a legitimate background service, and who publishes it?`, queries: [q(g.pkg), `${q(name)} app no icon background service`], sources: [`https://play.google.com/store/apps/details?id=${g.pkg}`, `https://reports.exodus-privacy.eu.org/en/reports/search/${g.pkg}/`] });
    else if (g.kind === 'ioc') push({ ...base, priority: 5, question: `Which stalkerware family is ${name} (${g.pkg}), what does it collect, and how is it removed safely?`, queries: [q(g.pkg), `${q(g.titles[0].replace(/^Known [^:]+: /, ''))} stalkerware removal`], sources: ['https://stopstalkerware.org/', 'https://github.com/AssoEchap/stalkerware-indicators'] });
    else if (g.kind === 'sideload') push({ ...base, question: `Where does ${name} come from, and is its source a known sideloading store or a fake?`, queries: [q(g.pkg), `${q(name)} apk safe OR malware`], sources: [`https://www.virustotal.com/gui/search/${g.pkg}`] });
    else if (g.kind === 'traffic') push({ ...base, priority: Math.min(base.priority, 3), question: `Is the background data behaviour of ${name} documented (backup, sync, telemetry)?`, queries: [`${q(name)} background data usage`, `${q(maker || name)} privacy policy data collected`], sources: [`https://play.google.com/store/apps/details?id=${g.pkg}`] });
    else if (g.kind === 'sdk') push({ ...base, priority: 2, question: `Which companies receive ${name}'s data through its SDKs, and has the app had privacy problems?`, queries: [`${q(maker || name)} privacy fine OR regulator OR lawsuit`, `${q(name)} data sharing advertising`], sources: [`https://reports.exodus-privacy.eu.org/en/reports/search/${g.pkg}/`] });
    else if (g.kind === 'preload') push({ ...base, question: `Who operates the channel that preinstalled ${name}, and what do these apps collect?`, queries: [q(a.installer || g.pkg), `${q(a.installer || '')} preinstalled apps ${d.manufacturer || ''}`.trim()], sources: [] });
    else push({ ...base, priority: Math.min(base.priority, 2), question: `What is publicly known about ${name} regarding: ${g.titles[0]}?`, queries: [`${q(name)} ${q(g.titles[0].slice(0, 50))}`], sources: [] });
  }
  // 3. makers of the heaviest uploaders
  const heavy = (rep.apps || []).filter(a => a.company && a.company.source === 'Google Play listing' && a.txMB > 200 && !items.some(i => i.about === a.pkg)).sort((x, y) => y.txMB - x.txMB).slice(0, 3);
  for (const a of heavy) push({ priority: 1, about: a.pkg, name: a.name, kind: 'maker', question: `Any breach, fine or data-sharing history for ${a.company.name} (maker of ${a.name}, a heavy uploader)?`, queries: [`${q(a.company.name)} data breach`, `${q(a.company.name)} privacy fine OR regulator OR lawsuit`], sources: [] });
  items.sort((x, y) => y.priority - x.priority); items.forEach((x, i) => { x.id = `r${i + 1}`; });
  return { generated: new Date().toISOString(), scan: rep.meta.date, note: 'Work top to bottom within your budget. Answer each in research.json (see references/research.md); skip items that are routine and say so.', items };
}
module.exports = { build, kindOf, kindsOf };
if (require.main === module) (async () => {
  const a = process.argv.slice(2), src = a.find(x => !x.startsWith('--') && a[a.indexOf(x) - 1] !== '--out'); if (!src) { console.log('usage: node research-queue.js <report.json> [--out file] [--offline]'); process.exit(1); }
  const rep = JSON.parse(fs.readFileSync(src, 'utf8')), qd = await build(rep, { offline: a.includes('--offline') });
  const oi = a.indexOf('--out'), out = oi >= 0 ? a[oi + 1] : path.join(path.dirname(src), 'research-queue.json'); fs.writeFileSync(out, JSON.stringify(qd, null, 2));
  console.log(`${qd.items.length} research questions -> ${out}`); qd.items.slice(0, 12).forEach(i => console.log(`  [${i.id}] p${i.priority} ${i.about}: ${i.question.slice(0, 110)}`));
})();
