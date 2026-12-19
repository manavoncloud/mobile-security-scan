'use strict';
// node import-capture.js <connections.csv> <report.json>   -> adds real per-app destination logs to the report, then re-render
const fs = require('fs');
const { summarizeCapture, attachCapture } = require('../lib/capture');
const [csv, rep] = process.argv.slice(2);
if (!csv || !rep) { console.log('usage: node import-capture.js <connections.csv> <report.json>'); process.exit(1); }
(async () => {
  const cap = await summarizeCapture(fs.readFileSync(csv, 'utf8'));
  const r = attachCapture(JSON.parse(fs.readFileSync(rep, 'utf8')), cap);
  fs.writeFileSync(rep, JSON.stringify(r, null, 2));
  console.log(`Imported ${cap.connections} connections over ~${cap.durationMin} min from ${cap.apps.length} apps; matched ${r.meta.capture.matched} to scanned apps.`);
  if (r.meta.capture.unmatched.length) console.log('Unmatched:', r.meta.capture.unmatched.join(', '));
})().catch(e => { console.error('Error:', e.message); process.exit(1); });
