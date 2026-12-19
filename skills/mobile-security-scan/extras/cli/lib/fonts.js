'use strict';
// Embeds the IBM Plex subset (SIL OFL 1.1) as base64 so the report is a single offline file.
const fs = require('fs'), path = require('path');
const DIR = path.join(__dirname, '..', 'assets', 'fonts');
const FACES = [
  ['IBMPlexSans-var.woff2', 'Plex Sans', '400 600', 'normal'],
  ['IBMPlexSansCondensed-500.woff2', 'Plex Condensed', '500', 'normal'],
  ['IBMPlexSansCondensed-600.woff2', 'Plex Condensed', '600', 'normal'],
  ['IBMPlexSerif-500.woff2', 'Plex Serif', '500', 'normal'],
  ['IBMPlexSerif-600.woff2', 'Plex Serif', '600', 'normal'],
  ['IBMPlexMono-400.woff2', 'Plex Mono', '400', 'normal'],
];
let cache = null;
function fontFaceCss() {
  if (cache !== null) return cache;
  cache = FACES.map(([file, fam, weight, style]) => {
    try { const b64 = fs.readFileSync(path.join(DIR, file)).toString('base64'); return `@font-face{font-family:"${fam}";font-weight:${weight};font-style:${style};font-display:swap;src:url(data:font/woff2;base64,${b64}) format("woff2")}`; } catch { return ''; }
  }).join('');
  return cache;
}
module.exports = { fontFaceCss };
