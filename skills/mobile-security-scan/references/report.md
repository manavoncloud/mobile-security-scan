# Report
Deliver two things: a short chat summary (verdict, top 3 actions, what you could not check) and a shareable **HTML report**.

## HTML report: "the result slip"
Add the agent's online findings with `extras/cli/bin/add-research.js` (see `research.md`); the renderer shows them in a **Research** section and inside each app. `extras/cli` ships a zero-dependency renderer: `node extras/cli/bin/render.js <report.json> [--redact]`. It produces one self-contained file (IBM Plex fonts embedded, no network needed) with a light/dark switch, print stylesheet and keyboard/screen-reader support.
**Design rules to keep when you change it** (the report previously looked like generic dashboard output; do not go back):
- It is a *lab result for a phone*: specimen header, then a plain-language **verdict sentence** (serif), 3 tick-box actions, *at a glance* facts, then the one bold element, the **ECG-style pulse strip** of per-app network activity on millimetre paper.
- Tests are tables with **Test / Result / Expected / Flag**. A green tick means normal; flags are **Note** (blue), **Review** (amber), **Act** (red). Colour only carries status or data (blue = while you use the app, amber = background); text stays ink.
- Plain words first, evidence one click deeper ("Technical detail"). Findings are grouped by kind ("18 apps share data with many ad companies"), each with its own *What to do*.
- No card grid, no all-caps labels, no middot meta strings, no arrow links. Add a new section only if it answers a reader's question.
- `--redact` writes the shareable copy: removes device model, every date/time, unflagged apps and the clean-up commands from the file itself (not just hidden by CSS).
- Printing opens the findings and maker sources only and drops unflagged apps and the system-app table (about 30 pages for a full scan).
- Without Node: write the same sections by hand as HTML/Markdown from your findings.

## report.json schema (what to fill when you build it yourself)
`meta{mode,date,device{manufacturer,model,android,sdk,patch,...}}`, `verdict{level,score}`, `findings[{sev,area,pkg,title,detail,action}]`, `apps[{pkg,name,sev,origin,originText,installer,version,firstInstall,collects[],special[],company{name,email,website,address,installs,source},txMB,rxMB,apk{hosts[{host,loc{ip,country,city,org}}],trackers[],apis[],rawIpUrls[],sha256},findings[]}]`, `network[]`, `liveDestinations[]`, `systemSensitive[]`, `vendors[{name,verdict,apps[],summary,incidents[{text,date,source}]}]`. After researching makers live on the web (protocol in `threat-intel.md`), write them to `vendors.json` and merge with `node extras/cli/bin/add-vendors.js <report.json> vendors.json`, then re-render. The importer rejects any incident without a source URL. Nothing about any company is shipped with this skill.

## Per-app wording
For every app say: what it is, who makes it (with contact), what it may collect (granted only), where it can send data (with the evidence level), and the verdict. Riskiest first; everything else grouped.

## Verdict rules
Critical = IOC match or sideloaded + accessibility/SMS/admin. Low-severity notes are capped so many minor items cannot inflate the rating. Never write "clean".
