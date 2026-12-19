'use strict';
// node add-research.js <report.json> <research.json>
// research.json is written by the AI agent AFTER it searched the web about a finding. This script ships no research text; it only validates and attaches it.
// [{ "about": "<package id> | device | any label",   // what was researched
//    "apps": ["optional extra package ids this answer also applies to"],
//    "finding": "optional substring of the finding title it answers",
//    "question": "what you set out to find out",
//    "answer": "plain-language result, in your own words, only what the sources support",
//    "verdict": "explained | concerning | unresolved | no-information",
//    "confidence": "high | medium | low",
//    "checked": "YYYY-MM-DD",                  // the day you searched
//    "queries": ["exact searches you ran"],
//    "sources": [{ "title": "...", "publisher": "...", "url": "https://...", "date": "YYYY-MM-DD or undated" }],
//    "experiment": { "design": "what was held fixed and what changed", "trials": [{ "condition": "...", "observed": "..." }], "limits": "what this test cannot show" },  // optional: a small controlled test by the user (references/manipulation.md)
//    "suggestedSeverity": "optional: info|low|medium|high|critical", "severityReason": "required with suggestedSeverity" }]
// Rules enforced: explained/concerning need at least one source URL OR an experiment with 2+ trials and stated limits; every entry lists the queries run; changing a severity needs a reason and keeps the original visible.
const fs = require('fs');
const SEV = { critical: 5, high: 4, medium: 3, low: 2, info: 1, ok: 0 };
const VERDICTS = ['explained', 'concerning', 'unresolved', 'no-information'];
function attach(r, list) {
  if (!Array.isArray(list)) throw new Error('research.json must be an array');
  const problems = [];
  list.forEach((x, i) => {
    const at = `entry ${i} (${x && x.about})`;
    if (!x || !x.about || !x.question || !x.answer) return problems.push(`${at}: about, question and answer are required`);
    if (!VERDICTS.includes(x.verdict)) problems.push(`${at}: verdict must be one of ${VERDICTS.join(', ')}`);
    if (!Array.isArray(x.queries) || !x.queries.length) problems.push(`${at}: list the searches you ran in "queries"`);
    const src = x.sources || [];
    const ex = x.experiment, exOk = ex && ex.design && Array.isArray(ex.trials) && ex.trials.length >= 2 && ex.trials.every(t => t.condition && t.observed) && ex.limits;
    if (ex && !exOk) problems.push(`${at}: an experiment needs a design, at least 2 trials (condition + observed each) and stated limits`);
    if ((x.verdict === 'explained' || x.verdict === 'concerning') && !src.length && !exOk) problems.push(`${at}: "${x.verdict}" needs at least one source or a valid experiment (no evidence, no conclusion)`);
    src.forEach((s, j) => { if (!s.url || !/^https?:\/\//.test(s.url)) problems.push(`${at} source ${j}: a http(s) URL is required`); });
    if (x.suggestedSeverity && (!(x.suggestedSeverity in SEV) || !x.severityReason)) problems.push(`${at}: suggestedSeverity needs a valid level and a severityReason`);
  });
  if (problems.length) throw new Error('Not added:\n- ' + problems.join('\n- '));
  rep(r, list); return r;
}
function rep(r, list) {
  r.research = list.map(x => ({ about: String(x.about), apps: (x.apps || []).map(String), finding: x.finding ? String(x.finding) : null, question: String(x.question), answer: String(x.answer), verdict: x.verdict, confidence: x.confidence || 'medium', checked: String(x.checked || new Date().toISOString().slice(0, 10)), queries: x.queries.map(String), sources: (x.sources || []).map(s => ({ title: String(s.title || s.url), publisher: String(s.publisher || ''), url: String(s.url), date: String(s.date || 'undated') })), experiment: x.experiment ? { design: String(x.experiment.design), trials: x.experiment.trials.map(t => ({ condition: String(t.condition), observed: String(t.observed) })), limits: String(x.experiment.limits) } : null, suggestedSeverity: x.suggestedSeverity || null, severityReason: x.severityReason || null }));
  // Attach to apps and to matching findings; apply severity changes without losing the original.
  for (const a of r.apps) a.research = r.research.filter(x => x.about === a.pkg || x.apps.includes(a.pkg));
  for (const x of r.research) {
    if (!x.suggestedSeverity) continue;
    const fs_ = r.findings.filter(f => (x.about === 'device' ? !f.pkg : f.pkg === x.about) && (!x.finding || f.title.toLowerCase().includes(x.finding.toLowerCase())));
    for (const f of fs_) { if (f.sevOriginal === undefined) f.sevOriginal = f.sev; f.sev = x.suggestedSeverity; f.sevReason = x.severityReason; const a = r.apps.find(z => z.pkg === f.pkg); const af = a && a.findings.find(g => g.title === f.title); if (af) { af.sev = x.suggestedSeverity; af.sevOriginal = f.sevOriginal; af.sevReason = x.severityReason; } }
  }
  const worst = fl => fl.reduce((m, f) => SEV[f.sev] > SEV[m] ? f.sev : m, 'ok');
  for (const a of r.apps) a.sev = worst(a.findings);
  r.findings.sort((p, q) => SEV[q.sev] - SEV[p.sev]);
  r.verdict = require('../lib/rules').verdict(r.findings);
}
module.exports = { attach };
if (require.main === module) {
  const [rp, sp] = process.argv.slice(2);
  if (!rp || !sp) { console.log('usage: node add-research.js <report.json> <research.json>'); process.exit(1); }
  try { const r = attach(JSON.parse(fs.readFileSync(rp, 'utf8')), JSON.parse(fs.readFileSync(sp, 'utf8'))); fs.writeFileSync(rp, JSON.stringify(r, null, 2)); console.log(`Attached ${r.research.length} research entr${r.research.length === 1 ? 'y' : 'ies'}. Verdict now ${r.verdict.level}.`); }
  catch (e) { console.error(e.message); process.exit(1); }
}
