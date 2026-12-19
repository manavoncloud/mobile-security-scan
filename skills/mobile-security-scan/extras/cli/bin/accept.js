'use strict';
// node accept.js <scan-folder> <package> "<part of the finding title or empty>" "<why the user accepts it>"
// Records that the USER reviewed a finding and decided it is fine. Only run this after the user has said so.
const fs = require('fs'), path = require('path');
const [dir, pkg, finding, reason] = process.argv.slice(2);
if (!dir || !pkg || !reason) { console.log('usage: node accept.js <scan-folder> <package> "<finding title part>" "<reason>"'); process.exit(1); }
const rep = JSON.parse(fs.readFileSync(path.join(dir, 'report.json'), 'utf8'));
const hits = rep.findings.filter(f => f.pkg === pkg && (!finding || f.title.toLowerCase().includes(finding.toLowerCase())));
if (!hits.length) { console.error('No current finding matches that package/title.'); process.exit(1); }
if (hits.some(f => f.sev === 'critical')) { console.error('Critical findings (known stalkerware or similar) cannot be accepted. Deal with them.'); process.exit(1); }
const RANK = { info: 1, low: 2, medium: 3, high: 4 }, top = hits.reduce((m, f) => RANK[f.sev] > RANK[m] ? f.sev : m, 'info');
const file = path.join(dir, 'accepted.json'); let list = []; try { list = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { /* new file */ }
list.push({ pkg, finding: finding || '', reason, severity: top, date: new Date().toISOString().slice(0, 10) });
fs.writeFileSync(file, JSON.stringify(list, null, 2)); console.log(`Accepted ${hits.length} finding(s) for ${pkg} at level "${top}". They return if they get worse. Re-run the scan or re-render to apply.`);
