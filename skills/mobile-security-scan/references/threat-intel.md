# Threat intel & reputation (free, no keys unless noted)
## Stalkerware IOC list (live, 600+ packages)
`https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml` (Coalition Against Stalkerware). Entries: `name`, `type`, `packages:`, `certificates:`. Download once, then grep each user-app package name (case-insensitive, exact). A hit = **critical**. Also compare signing-cert SHA-1s.

## Per-app / per-maker checks (WebSearch; cite source + date; confirmed vs. reported)
| Question | Where |
|---|---|
| Known malware? | `https://www.virustotal.com/gui/file/<sha256>` (hash lookup only, never upload the user's APK without consent); API: `x-apikey` header, free tier 4/min |
| Trackers/permissions | `https://reports.exodus-privacy.eu.org/en/reports/search/<package>/` |
| Is it on Google Play / who publishes / removals? | `https://play.google.com/store/apps/details?id=<package>` (404 = not listed) |
| Spyware/stalkerware reports | Citizen Lab, Amnesty Tech, Google TAG, Lookout, Zimperium, ESET, Kaspersky, Coalition Against Stalkerware |
| Vulnerabilities | NVD, CISA KEV, Android Security Bulletins, Apple security notes |
| Breaches/fines/data selling | search `"<maker>" data breach`, `"<maker>" FTC OR GDPR OR ICO OR DPDP fine`, Have I Been Pwned |
| Ownership & jurisdiction | company registry, privacy policy "share data with" |
| Phone-maker/carrier bloatware | search `"<OEM>" preinstalled apps telemetry`; for preload installer IDs, search the installer name itself to find who operates that channel |
Verdict wording per maker: *Established, clean history* · *Mixed (list incidents)* · *Concerning* · *Malicious (confirmed)*.

> Finding-level research (servers, permissions, odd apps, patch level) follows `research.md`. This file covers stalkerware indicators and **maker** profiles.

## Live maker research protocol (the agent does this at scan time; nothing is pre-written)
For every maker you decide to profile (always: the phone maker/carrier, any preload channel, makers of flagged apps, makers of the 5 heaviest uploaders or tracker-heavy apps; skip well-known platform vendors unless something is flagged):
1. **Search the web fresh** (use extended search for hard-to-find or very recent items). Queries to run, adapting names: `"<maker>" data breach`, `"<maker>" privacy fine OR regulator OR lawsuit`, `"<maker>" security vulnerability CVE`, `"<package or app name>" malware OR spyware OR stalkerware`, `"<maker>" data sharing OR sold OR leaked`, `"<app> removed from <store>"`. Add the user's country when regulators matter.
2. **Source rules.** Prefer regulators, court records, the company's own notices, established security researchers and major outlets over forums and review sites. A serious claim needs two independent sources or it is labelled "reported, unconfirmed". Record the date of every item; note when the newest result is old.
3. **Wording rules.** Say what the source says, not what it implies. Separate *finding* (regulator/court/company admission) from *allegation* from *company denial*. Never conclude wrongdoing yourself. "No incidents found in these searches" is a statement about your search, not about the company.
4. **Privacy.** Never put the device serial, IMEI, account names or other personal data in a query.
5. **Write the result** to `vendors.json` (shape in `extras/cli/bin/add-vendors.js`; every incident needs a source URL), then `node extras/cli/bin/add-vendors.js <report.json> vendors.json` and re-render. Tell the user which makers were researched, when, and which searches came back empty.
