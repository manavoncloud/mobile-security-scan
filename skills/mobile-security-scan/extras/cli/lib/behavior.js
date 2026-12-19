'use strict';
// Behaviour & manipulation analysis of an app's code. What can this app LEARN about you and your phone, and does it carry the machinery
// that lets a company act on it (experiments, pricing terms, screen recording)? This is CAPABILITY, never proof of misuse: large apps read
// these signals for ordinary reasons (tuning speed on weak phones, fraud checks, diagnostics).
// The tables below are generic Android API names, SDK class paths and data-field names. They make no claim about any company.
// Evidence: an API call that reads the signal AND a data field named for it in the same app = strong. An API alone, or the matching
// restricted permission, = likely. A data-field name alone = weak hint (analytics libraries carry many such names).
// Reviewed adversarially against real apps; see test/behavior.test.js.

const B = '(?<![A-Za-z])'; // word start that also works at the start of a dex string, where a length byte may precede it
const SIGNALS = [
  { id: 'battery', label: 'Battery level and charging state', group: 'device',
    api: ['Landroid/os/BatteryManager;', 'android.intent.action.BATTERY_CHANGED', 'android.intent.action.BATTERY_LOW', 'android.intent.action.BATTERY_OKAY', 'android.intent.action.ACTION_POWER_CONNECTED', 'isPowerSaveMode'],
    key: /battery[_-]?(level|percent|pct|status|state|saver|health)|is[_-]?charging|charging[_-]?(status|state)|power[_-]?save[_-]?mode|low[_-]?battery/i,
    why: 'Can be used to infer how time-pressed a user is; common uses are diagnostics and saving power.' },
  { id: 'model', label: 'Phone make and model', group: 'device', api: [],
    key: /device[_-]?(model|brand|make|manufacturer|tier|class|price)|phone[_-]?(model|brand)|mobile[_-]?(model|brand)|build[_-]?model|ro\.product\.(model|brand)/i,
    why: 'Can be used as a rough proxy for how much someone can afford; common uses are compatibility and crash reports.' },
  { id: 'hardware', label: 'Phone hardware class (memory, CPU, screen)', group: 'device',
    api: ['Landroid/app/ActivityManager$MemoryInfo;', 'getMemoryClass', 'getTotalMem'],
    key: /(total|device)[_-]?ram|ram[_-]?(size|gb|mb)|memory[_-]?class|cpu[_-]?(cores|abi|model|freq)|screen[_-]?(density|resolution|size|dpi)|gpu[_-]?(model|renderer)|device[_-]?age/i,
    why: 'Can separate budget from premium phones; common uses are tuning performance.' },
  { id: 'network', label: 'Network type and quality (Wi-Fi, 4G/5G, speed)', group: 'network',
    api: ['Landroid/net/NetworkCapabilities;', 'getLinkDownstreamBandwidthKbps', 'getLinkUpstreamBandwidthKbps', 'getNetworkType', 'getDataNetworkType'],
    key: /network[_-]?(type|quality|speed|class|generation|strength)|connection[_-]?(type|speed|quality)|(down|up)link[_-]?(speed|kbps|bandwidth)|signal[_-]?strength/i,
    why: 'Connection type can hint at location and circumstances; common uses are adapting video or image quality.' },
  { id: 'carrier', label: 'Mobile carrier / SIM operator', group: 'network',
    api: ['getSimOperatorName', 'getNetworkOperatorName', 'getSimOperator', 'getNetworkOperator'],
    key: /(sim|network)[_-]?operator|carrier[_-]?(name|id)|mcc[_-]?mnc|telecom[_-]?(operator|provider)/i,
    why: 'A carrier can reveal plan tier and region.' },
  { id: 'wifi', label: 'Wi-Fi name / router address', group: 'network', api: ['getBSSID', 'getSSID', 'getScanResults'],
    key: new RegExp(B + 'bssid|wifi[_-]?(name|ssid)|' + B + 'ssid(?![a-z])', 'i'),
    why: 'Wi-Fi names and router addresses can locate you precisely, even without location permission.' },
  { id: 'apps', label: 'List of apps installed on your phone', group: 'apps',
    api: ['getInstalledPackages', 'getInstalledApplications', 'getPackagesHoldingPermissions'],
    key: /installed[_-]?(apps|packages|applications)|app[_-]?inventory/i, perm: 'QUERY_ALL_PACKAGES', permStrong: true,
    why: 'Which apps you own can say a lot about you; stores, launchers and security apps legitimately need it.' },
  { id: 'adid', label: 'Advertising ID', group: 'identity', api: ['AdvertisingIdClient', 'getAdvertisingIdInfo'],
    key: new RegExp(B + 'advertising[_-]?id|' + B + 'gaid(?![a-z])|' + B + 'idfa(?![a-z])|google[_-]?ad[_-]?id', 'i'),
    why: 'A cross-app identifier that lets companies join what different apps know about you.' },
  { id: 'hwid', label: 'Hardware identifiers (IMEI, serial number)', group: 'identity', api: ['getImei', 'getSimSerialNumber', 'getSubscriberId'],
    key: new RegExp(B + 'imei(?![a-z])|serial[_-]?number|subscriber[_-]?id', 'i'),
    why: 'Permanent identifiers can follow a device across apps.' },
  { id: 'location', label: 'Precise location', group: 'location',
    api: ['Lcom/google/android/gms/location/FusedLocationProviderClient;', 'Landroid/location/LocationManager;', 'Landroid/location/Geocoder;'],
    key: new RegExp('geo[_-]?hash|' + B + 'pincode|postal[_-]?code|(last|current)[_-]?location', 'i'), perm: 'ACCESS_FINE_LOCATION',
    why: 'Where you are can determine local prices and stock.' },
  { id: 'usage', label: 'Which apps you use and for how long', group: 'behaviour', api: ['Landroid/app/usage/UsageStatsManager;', 'queryUsageStats'],
    key: /usage[_-]?stats|app[_-]?usage/i, perm: 'PACKAGE_USAGE_STATS', permStrong: true, why: 'Can reveal habits across all apps.' },
  { id: 'clipboard', label: 'Can read what you copied', group: 'behaviour', api: ['getPrimaryClip', 'addPrimaryClipChangedListener'], key: null,
    why: 'Copied text can include passwords, codes and addresses; reading it is also how paste works.' },
  { id: 'capture', label: 'Can capture your screen', group: 'behaviour', api: ['Landroid/media/projection/MediaProjection;', 'Landroid/media/projection/MediaProjectionManager;'], key: null,
    why: 'Screen capture can see everything shown on the phone; screen recorders and casting apps legitimately use it.' },
];

// SDK class-path prefixes grouped by what they enable. Matched on whole path segments (a trailing "/" is added).
const SDK_RAW = {
  replay: { label: 'Session replay (can record screens and taps)', sdk: { 'com/uxcam': 'UXCam', 'com/smartlook': 'Smartlook', 'com/fullstory': 'FullStory', 'com/logrocket': 'LogRocket', 'com/microsoft/clarity': 'Microsoft Clarity', 'com/contentsquare': 'Contentsquare', 'com/hotjar': 'Hotjar', 'com/appsee': 'Appsee', 'com/quantummetric': 'Quantum Metric', 'com/glassbox': 'Glassbox', 'io/sentry/android/replay': 'Sentry Session Replay', 'com/datadog/android/sessionreplay': 'Datadog Session Replay', 'io/openreplay': 'OpenReplay' } },
  experiment: { label: 'Experiments and remote switches (can show different users different prices or offers)', sdk: { 'com/google/firebase/remoteconfig': 'Firebase Remote Config', 'com/optimizely': 'Optimizely', 'com/launchdarkly': 'LaunchDarkly', 'io/split/android': 'Split', 'com/statsig': 'Statsig', 'com/growthbook': 'GrowthBook', 'com/apptimize': 'Apptimize', 'com/amplitude/experiment': 'Amplitude Experiment', 'com/vwo': 'VWO', 'io/flagsmith': 'Flagsmith', 'com/posthog': 'PostHog', 'com/taplytics': 'Taplytics', 'com/abtasty': 'AB Tasty' } },
  personalise: { label: 'Behavioural targeting and engagement', sdk: { 'com/clevertap': 'CleverTap', 'com/moengage': 'MoEngage', 'com/webengage': 'WebEngage', 'com/braze': 'Braze', 'com/appboy': 'Braze', 'com/leanplum': 'Leanplum', 'com/airship': 'Airship', 'com/netcore': 'Netcore', 'com/onesignal': 'OneSignal' } },
  attribution: { label: 'Install attribution and cross-app tracking', sdk: { 'com/appsflyer': 'AppsFlyer', 'com/adjust/sdk': 'Adjust', 'io/branch/referral': 'Branch', 'com/kochava': 'Kochava', 'com/singular/sdk': 'Singular', 'com/tenjin': 'Tenjin' } },
  fingerprint: { label: 'Device fingerprinting / risk scoring', sdk: { 'com/threatmetrix': 'ThreatMetrix', 'com/iovation': 'iovation', 'com/fingerprintjs': 'FingerprintJS', 'com/seon': 'SEON', 'com/sift': 'Sift', 'com/incognia': 'Incognia' } },
};
const SDKS = Object.fromEntries(Object.entries(SDK_RAW).map(([g, d]) => [g, { label: d.label, sdk: Object.fromEntries(Object.entries(d.sdk).map(([p, n]) => [p.endsWith('/') ? p : p + '/', n])) }]));

// Explicit language about pricing PERSONALISATION in the app's own strings. Ordinary product fields (price_variant, price_tier) and publicly
// disclosed fees (surge, small cart) are only weak hints, not evidence of personalisation.
// Demand-based ("dynamic"/"surge") pricing is the product itself for ride and delivery apps, so it is only a hint. Personalisation language is the explicit signal.
const PRICING_KEYS = /personali[sz]ed[_-]?(price|pricing|fee|discount)|price[_-]?(experiment|personali|discriminat|sensitiv|elasticity)|pric(e|ing)[_-]?(cohort|multiplier)|willingness[_-]?to[_-]?pay|(fee|price|offer|discount)[_-]?(ab|a_b)[_-]?(test|exp)|(handling|convenience|platform|delivery)[_-]?fee[_-]?(exp|variant|cohort)/i;
const PRICING_HINTS = /dynamic[_-]?(pric|fee|delivery[_-]?fee)|price[_-]?bid|price[_-]?(variant|tier|bucket|segment)|surge[_-]?(pric|fee|multiplier)|(small|low)[_-]?cart[_-]?(fee|charge)|user[_-]?segment[_-]?(id|tier)/i;

// A device-performance-tier library can explain battery/CPU/network signals innocently (the app tunes itself for weak phones).
const PERF_TIER = /year[_-]?class|device[_-]?(performance|perf)[_-]?(class|tier|level|rank)|performance[_-]?(class|tier)|device[_-]?rank/i;
const PERF_SDK = ['com/facebook/device/yearclass/', 'com/facebook/devicerank/', 'androidx/core/performance/'];

// Plain security harm visible in code. Values are masked and never stored or printed in full.
const SECRETS = [
  { type: 'AWS access key', re: /(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])/g, skip: /EXAMPLE/ }, { type: 'Stripe live secret key', re: /sk_live_[0-9a-zA-Z]{20,}/g },
  { type: 'Private key', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----\s*[A-Za-z0-9+\/]{60}/g }, // header alone is a constant inside every PEM parser; require key material
  { type: 'Slack token', re: /xox[baprs]-[0-9A-Za-z-]{20,}/g }, { type: 'GitHub token', re: /gh[pousr]_[A-Za-z0-9]{36,}/g },
];
const TLS_BAD = ['ALLOW_ALL_HOSTNAME_VERIFIER', 'AllowAllHostnameVerifier', 'TrustAllCerts', 'trustAllCerts', 'TrustAllHostnameVerifier'];

const mask = s => s.length <= 8 ? '****' : s.slice(0, 4) + '…' + `(${s.length} characters)`;
// A match that is really part of an API/class/method name (getInstalledPackages, Lfoo/Bar;) is not a "data field".
const tokenAt = (s, i, len) => { let a = i, b = i + len; while (a > 0 && /[\w$\/;.]/.test(s[a - 1])) a--; while (b < s.length && /[\w$\/;.]/.test(s[b])) b++; return s.slice(a, b); };
const looksLikeCode = (t, apis) => /[\/;$]/.test(t) || /^(get|set|is|has|query|on|native_?)[A-Z]/.test(t) || apis.some(x => x.includes(t) || t.includes(x));

function keyHits(strings, re, apis, cap = 4) {
  const seen = new Map();
  for (const s of strings) {
    const r = new RegExp(re.source, 'gi'); let m;
    while ((m = r.exec(s)) && seen.size < cap * 3) {
      if (looksLikeCode(tokenAt(s, m.index, m[0].length), apis)) continue;
      const tk = tokenAt(s, m.index, m[0].length), shown = (tk.length <= 40 ? tk : m[0]).toLowerCase(), norm = shown.replace(/[_-]/g, '');
      if (!seen.has(norm)) seen.set(norm, shown);
    }
  }
  return [...seen.values()].slice(0, cap);
}

// strings: array of dex text (latin1). requested: Set of short permission names the app declares. -> behaviour result
function analyze(strings, requested = new Set()) {
  const has = x => strings.some(s => s.includes(x));
  const signals = [];
  for (const sg of SIGNALS) {
    const api = sg.api.filter(has);
    const keys = sg.key ? keyHits(strings, sg.key, sg.api) : [];
    const perm = !!(sg.perm && requested.has(sg.perm));
    let conf = null;
    if (api.length && keys.length) conf = 'high';
    else if (api.length) conf = sg.id === 'network' && api.length < 2 ? 'low' : 'medium';
    else if (perm) conf = sg.permStrong ? 'medium' : 'low';
    else if (keys.length) conf = 'low'; // field names alone are hints: analytics libraries carry many such names
    if (conf) signals.push({ id: sg.id, label: sg.label, group: sg.group, confidence: conf, api: api.slice(0, 3), keys, permission: perm, why: sg.why });
  }
  const sdks = {};
  for (const [g, def] of Object.entries(SDKS)) { const found = [...new Set(Object.entries(def.sdk).filter(([p]) => has(p)).map(([, n]) => n))]; if (found.length) sdks[g] = found; }
  const pricingKeys = keyHits(strings, PRICING_KEYS, [], 5), pricingHints = keyHits(strings, PRICING_HINTS, [], 4);
  const secrets = []; for (const sc of SECRETS) { for (const s of strings) { const m = s.match(sc.re); const hit = m && m.find(x => !(sc.skip && sc.skip.test(x))); if (hit) { secrets.push({ type: sc.type, sample: mask(hit) }); break; } } }
  const tls = TLS_BAD.filter(has);
  const perfTier = PERF_SDK.some(has) || strings.some(s => PERF_TIER.test(s));
  const inputs = signals.filter(x => ['battery', 'model', 'hardware', 'network', 'carrier', 'apps', 'adid', 'location', 'wifi'].includes(x.id) && x.confidence !== 'low');
  return { signals, sdks, pricingKeys, pricingHints, secrets, tls, perfTier, tailoring: { inputs: inputs.map(x => x.id), machinery: !!(sdks.experiment || pricingKeys.length), explicitPricing: pricingKeys.length > 0, demandPricing: pricingHints.some(h => /dynamic|surge|bid/.test(h)) } };
}

// Findings for one app. origin: 'store' | 'sideloaded' | ... ; returns [{sev,title,detail,action,tag}]. Wording says what the code CAN do.
function findings(b, name, origin) {
  const F = [], side = origin === 'sideloaded'; if (!b) return F;
  const by = id => b.signals.find(x => x.id === id), strong = id => { const s = by(id); return s && s.confidence !== 'low'; };
  const nuance = b.perfTier ? ' It also contains a device-performance-tier library, so some of these signals may only be used to tune speed on weak phones; the code alone cannot show which.' : '';
  const t = b.tailoring, labels = t.inputs.map(id => by(id).label.split(' (')[0].toLowerCase());
  if (t.explicitPricing && t.inputs.length >= 3 && (strong('battery') || strong('apps'))) F.push({ sev: 'medium', tag: 'tailoring', title: `Could tailor prices or offers to your phone and situation: it can read ${labels.slice(0, 4).join(', ')}${labels.length > 4 ? ' and more' : ''}, and its code contains pricing-personalisation terms`, detail: `Terms in its code: ${b.pricingKeys.join(', ')}. This shows capability, not proof that prices differ.${nuance}`, action: 'To test it: compare the same item on this phone and another, on Wi-Fi vs mobile data, and at high vs low battery (price-probe steps are in references/manipulation.md). Research reports about this maker.' });
  else if ((t.machinery || t.demandPricing) && t.inputs.length >= 3 && (strong('battery') || strong('apps'))) F.push({ sev: 'low', tag: 'tailoring', title: `Can read ${labels.slice(0, 4).join(', ')}${t.demandPricing ? ', has demand-based pricing terms' : ''}${t.machinery ? ' and includes experiment tools' : ''}`, detail: `${(b.sdks.experiment || []).length ? 'Experiment tools: ' + b.sdks.experiment.join(', ') + '. ' : ''}${b.pricingHints.length ? 'Pricing terms: ' + b.pricingHints.slice(0, 3).join(', ') + '. Demand-based pricing is normal for ride and delivery apps and does not by itself involve your phone. ' : ''}Normal for large apps; experiments also mean different users can be shown different things.${nuance}`, action: 'No action needed unless prices or offers seem to differ between your devices.' });
  else if (strong('battery') && (strong('model') || strong('network'))) F.push({ sev: 'low', tag: 'device-signals', title: 'Can read battery level together with network type or phone model', detail: `Evidence: ${by('battery').api.concat(by('battery').keys).slice(0, 3).join(', ')}.${nuance}`, action: 'Common for diagnostics; it is also the combination used to tailor prices.' });
  if (strong('apps')) F.push({ sev: side ? 'medium' : 'low', tag: 'apps-list', title: 'Can read the list of apps installed on your phone', detail: by('apps').permission ? 'Holds the restricted "see all apps" permission.' : 'Uses the installed-apps API.', action: 'Expected for stores, launchers and security apps. For a shopping, food or utility app it can reveal what else you use.' });
  if (b.sdks.replay) F.push({ sev: 'low', tag: 'replay', title: `Includes a session-replay SDK (${b.sdks.replay.join(', ')})`, detail: 'These tools can rebuild what you saw and tapped. Whether it is switched on is not visible from the code; good setups mask passwords and card numbers.', action: 'Prefer apps without it for banking and health.' });
  if (strong('capture') && side) F.push({ sev: 'high', tag: 'capture', title: 'Sideloaded app can capture your screen', detail: 'Uses the screen-projection API.', action: 'Remove unless you trust the source.' });
  if (b.sdks.fingerprint) F.push({ sev: 'info', tag: 'fingerprint', title: `Includes device fingerprinting / risk scoring (${b.sdks.fingerprint.join(', ')})`, detail: 'Builds a lasting profile of your phone, mostly for fraud checks.', action: 'Normal for payment apps.' });
  for (const s of b.secrets) F.push({ sev: 'medium', tag: 'secret', title: `Code contains what looks like a secret: ${s.type}`, detail: `Sample ${s.sample}. A secret shipped inside an app can be extracted by anyone and used against the company's servers or your data. It may be a revoked or test value.`, action: 'Tell the maker (security contact). Nothing for you to do except avoid giving this app sensitive data.' });
  if (b.tls.length) F.push({ sev: 'low', tag: 'tls', title: 'Code mentions settings that disable certificate or hostname checks', detail: `Found: ${b.tls.join(', ')}. This can also be a constant in a bundled library that is never used, so it is a lead, not a finding.`, action: 'Avoid this app on public Wi-Fi if it handles sensitive data.' });
  return F;
}
module.exports = { analyze, findings, SIGNALS, SDKS, PRICING_KEYS };
