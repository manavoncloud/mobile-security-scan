'use strict';
// node add-vendors.js <report.json> <vendors.json>
// vendors.json is written by the AI agent AFTER it researched each maker live on the web. This script ships no research text.
// Shape: [{ "name": "...", "verdict": "Established, clean history | Mixed | Concerning | Unverified | No incidents found",
//           "apps": ["App name", ...], "summary": "plain-language synthesis in the agent's own words",
//           "incidents": [{ "text": "...", "date": "YYYY-MM or 'undated'", "source": "https://..." }] }]
const fs = require('fs');
const [rep, ven] = process.argv.slice(2);
if (!rep || !ven) { console.log('usage: node add-vendors.js <report.json> <vendors.json>'); process.exit(1); }
const r = JSON.parse(fs.readFileSync(rep, 'utf8')); const v = JSON.parse(fs.readFileSync(ven, 'utf8'));
if (!Array.isArray(v)) { console.error('vendors.json must be an array'); process.exit(1); }
const problems = [];
v.forEach((x, i) => { if (!x.name || !x.summary) problems.push(`entry ${i}: name and summary are required`); (x.incidents || []).forEach((n, j) => { if (!n.source || !/^https?:\/\//.test(n.source)) problems.push(`entry ${i} incident ${j}: a source URL is required (no source, no claim)`); }); });
if (problems.length) { console.error('Not added:\n- ' + problems.join('\n- ')); process.exit(1); }
r.vendors = v.map(x => ({ name: String(x.name), verdict: String(x.verdict || 'Unverified'), apps: x.apps || [], summary: String(x.summary), incidents: (x.incidents || []).map(n => ({ text: String(n.text), date: String(n.date || 'undated'), source: String(n.source) })) }));
fs.writeFileSync(rep, JSON.stringify(r, null, 2)); console.log(`Added ${r.vendors.length} maker entr${r.vendors.length === 1 ? 'y' : 'ies'}.`);
