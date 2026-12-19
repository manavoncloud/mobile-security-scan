'use strict';
// Evidence enrichment: who made the app (Play), what is inside the APK (endpoints, SDKs), where those endpoints are (IP geo).
const fs = require('fs'), path = require('path'), zlib = require('zlib'), dns = require('dns').promises;
const { HOME } = require('./adb');
const CACHE_FILE = path.join(HOME, 'enrich-cache.json');
let cache = {}; try { cache = JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8')); } catch { /* new */ }
const save = () => { try { fs.mkdirSync(HOME, { recursive: true }); fs.writeFileSync(CACHE_FILE, JSON.stringify(cache)); } catch { /* ignore */ } };
const dec = s => String(s || '').replace(/&amp;/g, '&').replace(/&#39;|&apos;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/\s+/g, ' ').trim();
const strip = s => dec(String(s).replace(/<[^>]+>/g, ' '));

// ---------- Google Play listing: developer, email, website, address, description ----------
async function playInfo(pkg, regions = ['US']) {
  const k = 'play2:' + pkg + ':' + regions.join(','); if (cache[k] && Date.now() - cache[k].t < 14 * 864e5) return cache[k].v;
  let v = { listed: null, tried: regions };
  let all404 = true;
  for (const gl of regions) {
    try {
      const r = await fetch(`https://play.google.com/store/apps/details?id=${encodeURIComponent(pkg)}&hl=en&gl=${gl}`, { headers: { 'user-agent': 'Mozilla/5.0' }, signal: AbortSignal.timeout(15000) });
      if (r.status === 404) continue;
      all404 = false;
      if (!r.ok) continue;
      const h = await r.text();
      const title = (h.match(/<title[^>]*>([^<]+?)(?: - Apps on Google Play)?<\/title>/) || [])[1];
      const desc = (h.match(/<meta name="description" content="([^"]*)"/) || h.match(/itemprop="description" content="([^"]*)"/) || [])[1];
      const dev = h.match(/\/store\/apps\/developer\?id=([^"]+)"[^>]*>(?:<span>)?([^<]+)/);
      const block = (h.match(/About the developer<\/div>([\s\S]{0,900})/) || [])[1] || '';
      const parts = block.split(/<\/div>/).map(strip).filter(Boolean);
      const mails = [...h.matchAll(/href="mailto:([^"]+)"/g)].map(m => m[1]);
      const link = label => (h.match(new RegExp(`href="(https?://[^"]+)"[^>]*aria-label="${label}`)) || [])[1];
      const email = parts.find(p => /^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(p)) || mails[0] || null;
      const addrIdx = parts.findIndex(p => p === email); const addrParts = [];
      if (addrIdx >= 0) for (const x of parts.slice(addrIdx + 1)) { if (/[<>]|^Similar apps|^More by|jscontroller|VfPpkd/.test(x)) break; addrParts.push(x); }
      const installs = (h.match(/>(\d[\d.,]*[KMB]?\+)<\/div><div[^>]*>Downloads</) || [])[1];
      const rating = (h.match(/aria-label="Rated ([\d.]+) stars/) || h.match(/>([\d.]+)<i class="google-material-icons[^>]*>star/) || [])[1];
      v = { listed: true, region: gl, tried: regions, title: dec(title), description: dec(desc).slice(0, 220), developer: dec(dev && dev[2]) || parts[0] || null, email, supportEmail: mails[0] || null, website: link('Website') || null, address: addrParts.join(', ').slice(0, 200) || null, installs: installs || null, rating: rating || null };
      break;
    } catch { all404 = false; }
  }
  // "not listed" only when EVERY tried storefront said 404; apps can be region-restricted
  if (v.listed === null && all404) v = { listed: false, tried: regions };
  cache[k] = { t: Date.now(), v }; return v;
}

// ---------- What is this server for? (small, conservative table; unknown stays unknown) ----------
const HOST_KINDS = [
  ['Analytics', /(app-measurement\.com|google-analytics\.com|firebaselogging|firebase-settings|mixpanel\.com|amplitude\.com|segment\.(io|com)|clevertap|moengage|webengage|braze\.com|appboy|singular\.net|flurry\.com|branch\.io|bnc\.lt|appsflyer|adjust\.(com|io)|kochava|tenjin|yandex\.ru\/metrika|mc\.yandex)/i],
  ['Advertising', /(doubleclick\.net|googlesyndication|googleadservices|admob|applovin|unity3d\.com|unityads|ironsrc|is\.com|vungle|chartboost|inmobi|mintegral|mbridge|pangle|byteoversea|facebook\.com\/tr|an\.facebook|moloco|smaato|pubmatic|criteo|taboola|outbrain|fyber|digitalturbine|adcolony|startapp|tapjoy)/i],
  ['Crash reporting', /(crashlytics|sentry\.io|bugsnag|newrelic|datadoghq|appcenter\.ms|instabug|firebase-settings)/i],
  ['Push notifications', /(fcm\.googleapis|mtalk\.google|onesignal|pushwoosh|airship|urbanairship)/i],
  ['Cloud / CDN', /(amazonaws\.com|cloudfront\.net|cloudflare|akamai|fastly|azureedge|googleusercontent|gstatic\.com|ggpht)/i],
  ['Maps / location', /(maps\.googleapis|mapbox|here\.com|tomtom)/i],
  ['Payments', /(razorpay|payu\.in|paytm|phonepe|stripe\.com|paypal|cashfree|juspay|billdesk)/i],
  ['Social / login', /(facebook\.com|fbcdn|instagram\.com|twitter\.com|linkedin\.com|snapchat\.com|accounts\.google)/i],
];
const hostKind = h => { for (const [k, re] of HOST_KINDS) if (re.test(h)) return k; return null; };

// ---------- APK static insight (zip read with zlib; no external tools) ----------
function readZipEntries(file, want) {
  const buf = fs.readFileSync(file); const out = {};
  let e = buf.length - 22; while (e >= 0 && buf.readUInt32LE(e) !== 0x06054b50) e--; if (e < 0) return out;
  let n = buf.readUInt16LE(e + 10), p = buf.readUInt32LE(e + 16);
  for (let i = 0; i < n; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) break;
    const method = buf.readUInt16LE(p + 10), csize = buf.readUInt32LE(p + 20), nl = buf.readUInt16LE(p + 28), el = buf.readUInt16LE(p + 30), cl = buf.readUInt16LE(p + 32), off = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nl); p += 46 + nl + el + cl;
    if (!want(name)) continue;
    const lh = off + 30 + buf.readUInt16LE(off + 26) + buf.readUInt16LE(off + 28); const data = buf.subarray(lh, lh + csize);
    try { out[name] = method === 0 ? data : zlib.inflateRawSync(data); } catch { /* skip */ }
  }
  return out;
}
const TRACKERS = { 'com/google/firebase/analytics': 'Firebase Analytics', 'com/google/android/gms/measurement': 'Google Analytics', 'com/google/firebase/crashlytics': 'Crashlytics', 'com/facebook/appevents': 'Facebook App Events', 'com/facebook/ads': 'Facebook Audience Network', 'com/appsflyer': 'AppsFlyer', 'com/adjust/sdk': 'Adjust', 'io/branch': 'Branch', 'com/mixpanel': 'Mixpanel', 'com/amplitude': 'Amplitude', 'com/segment/analytics': 'Segment', 'com/clevertap': 'CleverTap', 'com/moengage': 'MoEngage', 'com/braze': 'Braze', 'com/appboy': 'Braze (Appboy)', 'com/onesignal': 'OneSignal', 'com/google/android/gms/ads': 'Google AdMob', 'com/unity3d/ads': 'Unity Ads', 'com/applovin': 'AppLovin', 'com/ironsource': 'ironSource', 'com/vungle': 'Vungle/Liftoff', 'com/chartboost': 'Chartboost', 'com/inmobi': 'InMobi', 'com/mbridge': 'Mintegral', 'com/bytedance/sdk/openadsdk': 'Pangle (ByteDance)', 'com/yandex/metrica': 'Yandex Metrica', 'com/flurry': 'Flurry', 'io/sentry': 'Sentry', 'com/bugsnag': 'Bugsnag', 'com/newrelic': 'New Relic', 'com/datadog': 'Datadog', 'com/microsoft/appcenter': 'MS AppCenter', 'com/smaato': 'Smaato', 'com/fyber': 'Fyber', 'com/digitalturbine': 'Digital Turbine', 'com/moloco': 'Moloco', 'com/pubmatic': 'PubMatic', 'com/criteo': 'Criteo', 'com/taboola': 'Taboola', 'com/outbrain': 'Outbrain', 'com/google/android/gms/tagmanager': 'Google Tag Manager', 'com/webengage': 'WebEngage', 'com/leanplum': 'Leanplum', 'com/singular': 'Singular', 'com/kochava': 'Kochava', 'com/tenjin': 'Tenjin' };
const APIS = { 'Landroid/telephony/SmsManager': 'sends SMS', 'Landroid/accessibilityservice/AccessibilityService': 'accessibility service', 'Landroid/media/AudioRecord': 'records audio', 'Landroid/media/MediaRecorder': 'records audio/video', 'Landroid/app/admin/DevicePolicyManager': 'device admin API', 'Ldalvik/system/DexClassLoader': 'loads code at runtime', 'Landroid/telephony/TelephonyManager': 'reads phone/SIM info', 'Landroid/provider/Telephony': 'reads SMS', 'Landroid/provider/CallLog': 'reads call log', 'Landroid/provider/ContactsContract': 'reads contacts', 'Landroid/location/LocationManager': 'location', 'Landroid/hardware/camera2': 'camera' };
const NOISE = /(^|\.)(w3\.org|android\.com|schemas\.android\.com|xmlpull\.org|apache\.org|ns\.adobe\.com|purl\.org|xml\.org|example\.com|localhost|googleapis\.com\/auth|schema\.org|developer\.android\.com|jquery\.com|github\.com|mozilla\.org|oracle\.com|openssl\.org|ietf\.org|unicode\.org|java\.com|sun\.com|eclipse\.org|slf4j\.org|jetbrains\.com|kotlinlang\.org|json\.org|gnu\.org|creativecommons\.org|google\.com\/policies)$/i;
function apkInsight(file, requested = new Set()) {
  const ents = readZipEntries(file, n => /^classes\d*\.dex$/.test(n));
  const hosts = new Map(), trackers = new Set(), apis = new Set(), dexText = [];
  for (const [, b] of Object.entries(ents)) {
    const s = b.toString('latin1'); dexText.push(s);
    for (const m of s.matchAll(/https?:\/\/([A-Za-z0-9][A-Za-z0-9.-]{3,80}\.[a-z]{2,24})(?::\d+)?/g)) { const h = m[1].toLowerCase(); if (!NOISE.test(h)) hosts.set(h, (hosts.get(h) || 0) + 1); }
    for (const [sig, name] of Object.entries(TRACKERS)) if (s.includes(sig)) trackers.add(name);
    for (const [sig, name] of Object.entries(APIS)) if (s.includes(sig)) apis.add(name);
  }
  const rawIps = new Set(); for (const b of Object.values(ents)) for (const m of b.toString('latin1').matchAll(/https?:\/\/(\d{1,3}(?:\.\d{1,3}){3})/g)) if (!/^(10\.|127\.|0\.|255\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|192\.0\.0\.)/.test(m[1])) rawIps.add(m[1]);
  return { dexFiles: Object.keys(ents).length, hosts: [...hosts].sort((a, b) => b[1] - a[1]).slice(0, 40).map(([host, n]) => ({ host, refs: n })), trackers: [...trackers].sort(), apis: [...apis].sort(), rawIpUrls: [...rawIps].slice(0, 10), behavior: require('./behavior').analyze(dexText, requested) };
}

// ---------- Destination location ----------
async function geo(ip) {
  const k = 'geo:' + ip; if (cache[k]) return cache[k].v;
  let v = null;
  try { const r = await fetch(`https://ipwho.is/${ip}`, { signal: AbortSignal.timeout(10000) }); const j = await r.json(); if (j.success) v = { country: j.country, code: j.country_code, city: j.city, org: (j.connection && (j.connection.org || j.connection.isp)) || null, asn: j.connection && j.connection.asn }; } catch { /* offline */ }
  if (v) { cache[k] = { v }; } return v;
}
async function locateHost(host) {
  const k = 'host:' + host; if (cache[k]) return cache[k].v;
  let v = null;
  try { const ips = await dns.resolve4(host); if (ips[0]) { const g = await geo(ips[0]); v = { ip: ips[0], ...(g || {}) }; } } catch { v = { unresolved: true }; }
  cache[k] = { v }; return v;
}
async function pool(items, n, fn) { const it = items[Symbol.iterator](); await Promise.all(Array.from({ length: n }, async () => { for (let x = it.next(); !x.done; x = it.next()) await fn(x.value); })); }

// ---------- Device-wide live destinations (read-only `ss` sampling; no per-app attribution without root) ----------
async function liveDestinations(adb, seconds = 30, log = () => {}) {
  const seen = new Map(); const end = Date.now() + seconds * 1000;
  while (Date.now() < end) {
    for (const l of adb.sh('ss -tun 2>/dev/null').split('\n')) {
      const m = l.match(/^(tcp|udp)\s+\S+\s+\d+\s+\d+\s+\S+\s+(\d{1,3}(?:\.\d{1,3}){3}):(\d+)/); if (!m) continue;
      const ip = m[2]; if (/^(10\.|192\.168\.|127\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|192\.0\.0\.)/.test(ip)) continue;
      const key = ip + ':' + m[3]; seen.set(key, { ip, port: +m[3], proto: m[1], hits: (seen.get(key)?.hits || 0) + 1 });
    }
    await new Promise(r => setTimeout(r, 2500));
  }
  const rows = [...seen.values()]; log(`  ${rows.length} distinct remote endpoints seen`);
  await pool(rows, 6, async r => { Object.assign(r, await geo(r.ip) || {}); try { r.rdns = (await dns.reverse(r.ip))[0] || null; } catch { r.rdns = null; } });
  return rows.sort((a, b) => b.hits - a.hits);
}

module.exports = { hostKind, playInfo, apkInsight, locateHost, geo, liveDestinations, pool, saveCache: save };
