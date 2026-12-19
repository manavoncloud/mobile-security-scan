# Apps that work against the user: manipulation, over-collection and dark patterns

Permissions are only the start. An app with ordinary permissions can still use what it learns (battery, phone model, network, location, installed apps, how you tap) to **tailor prices and offers**, push you to spend, or profile you. This guide says what the scan can show, what it cannot, and how to get from suspicion to evidence. Never claim more than the evidence supports.

## 1. The evidence ladder (strongest last; say which rung you are on)
1. **Capability in code** (the scan's *What apps can learn about you* table). The app can read battery, model, network type, Wi-Fi name, installed apps, ad ID, location, clipboard, or records your screen, and may contain experiment/remote-config tools or pricing terms. *Strong* = an API call plus a named data field; *Likely* = one of them; *Weak hint* = a lone word. **This proves ability, not use.** Large apps read these signals for ordinary reasons (tuning speed on weak phones, fraud checks, diagnostics). A device-performance-tier library in the same app is an innocent explanation worth stating.
2. **Data in transit.** Which fields are actually sent (`battery`, `network_type`, `device_model`, installed packages) and to whom. Only available if the user separately exports a capture (see `traffic-capture.md`); apps that pin certificates will hide payloads. Say what you could not see.
3. **A controlled price probe** (section 2): do prices or fees differ when only one factor changes?
4. **Public record:** regulator action, court filings, investigative reporting, the company's own response. Research live (`research.md`); cite and date everything; separate allegation, company denial and finding.

Capability + a probe result that survives the noise check + a credible public report is a strong case. Capability alone is a note.

## 2. Price probe (the user performs it; you guide, record and analyse)
Do not tap or operate the phone yourself (ground rules). Do not use anyone else's account. Do not automate or scrape the app (terms of service); a few manual observations are enough.
1. **Fix everything except one factor.** Same account, same delivery address, same items (pick 3 to 5 ordinary items and one basket), same 5-minute window. Take a screenshot of each price and the final total including every fee, each with the clock visible.
2. **Measure the noise first (A/A).** Repeat the identical condition 3 times, a few minutes apart. The spread you see is the natural variation (stock, time, rotating offers). A difference only counts if it is clearly larger than this and repeats.
3. **Change one factor at a time:** battery high (above 80%) vs low (below 20%, and charging vs not); Wi-Fi vs mobile data; one phone model/OS vs another; logged in vs logged out; location/pin code (only if the user genuinely moves).
4. **Swap, to separate cause from luck.** Apps assign users to experiment groups at random regardless of device. If phone B is dearer than phone A, swap the accounts or log the same account in on both. If the higher price follows the account, it is a group or profile, not the phone.
5. **Record** a table: condition, item prices, fees, total, time. Keep screenshots (they may contain personal data: share only what is needed).
6. **Interpret with limits:** surge/demand pricing, store assignment, delivery distance, time of day and coupons all move prices. State the observed difference, the noise range, how many trials, and that this is a small informal test.

Write the result into `research.json` using the `experiment` field (see `extras/cli/bin/add-research.js`): `design`, each trial's `condition` and `observed`, and `limits`. An `experiment` counts as evidence for an *explained* or *concerning* verdict only if it has at least two trials and states its limits.

## 3. Other things that work against the user (check, then research)
| Pattern | How to see it | Evidence level |
|---|---|---|
| Drip pricing, stacked fees (handling, small-cart, platform, rain, late-night) | Compare the price on the item page with the final total; screenshots | Observed by the user |
| Different price by device, battery, network, location | Price probe | Observed by the user |
| Reads installed-app list or Wi-Fi names with no clear need | Scan table; permission `QUERY_ALL_PACKAGES` | Capability |
| Session replay or screen capture | SDK names in the scan | Capability |
| Heavy tracker/attribution SDKs and sharing with ad networks | Scan trackers + privacy policy | Capability + document |
| Urgency/scarcity pressure, pre-ticked add-ons, hard-to-cancel subscriptions | Walk through with the user; screenshots | Observed |
| Battery or data drain | Per-app traffic, jobs and alarms in the scan; `dumpsys batterystats` (read-only) | Measured |
| Embedded secret keys, certificate checks turned off | Scan findings | Capability (security harm) |
Ask the user what feels wrong (prices, notifications, battery, ads that know too much). Their observation decides what to probe and research.

## 4. How to word it
- Capability: "The app's code can read battery level and the list of installed apps. That shows it is able to; it does not show what it does with them."
- Probe: "On our test, the same basket cost X on phone A and Y on phone B (noise range Z over three repeats). Swapping accounts [did / did not] move the difference."
- Public record: name the source, the date, who said it, and the company's reply.
- Never write "manipulates", "steals" or "illegal" on your own authority. Say what was measured and what remains unproven.
- Tell the user what they can do: turn off permissions that are not needed (location "only while using", no background data), test a web version, use a privacy DNS, file a complaint with the relevant consumer authority (look the right body up live for the user's country), or switch apps.
