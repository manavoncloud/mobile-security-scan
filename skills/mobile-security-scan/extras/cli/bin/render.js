'use strict';
// node render.js <report.json> [--redact] [--out file.html]
const fs = require('fs'), path = require('path');
const { render } = require('../lib/render');
const a = process.argv.slice(2);
const src = a.find(x => !x.startsWith('--') && a[a.indexOf(x) - 1] !== '--out');
const redact = a.includes('--redact');
const oi = a.indexOf('--out');
const out = oi >= 0 ? a[oi + 1] : path.join(path.dirname(src), redact ? 'report-share-safe.html' : 'report.html');
const rep = JSON.parse(fs.readFileSync(src, 'utf8'));
fs.writeFileSync(out, render(rep, { redact }));
console.log('wrote', out, Math.round(fs.statSync(out).size / 1024) + ' KB');
