'use strict';
const fs = require('fs'), path = require('path');
const { HOME } = require('./adb');
const IOC_URL = 'https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml';
const CACHE = path.join(HOME, 'ioc.yaml');

// Parse the stalkerware-indicators YAML without a YAML library (flat list-of-entries format).
function parseIoc(text) {
  const pk = new Map(); let name = null, type = null, section = null;
  for (const raw of text.split('\n')) {
    const l = raw.replace(/\r/g, '');
    let m;
    if ((m = l.match(/^- name: (.+)/))) { name = m[1].trim(); type = null; section = null; continue; }
    if ((m = l.match(/^  type: (.+)/))) { type = m[1].trim(); continue; }
    if ((m = l.match(/^  (\w+):\s*$/))) { section = m[1]; continue; }
    if (section === 'packages' && (m = l.match(/^  - (\S+)/))) pk.set(m[1].toLowerCase(), { family: name, type: type || 'stalkerware' });
  }
  return pk;
}

async function loadIoc({ online = true, log = () => {} } = {}) {
  let text = null, source = 'none';
  try {
    const fresh = fs.existsSync(CACHE) && Date.now() - fs.statSync(CACHE).mtimeMs < 7 * 864e5;
    if (fresh) { text = fs.readFileSync(CACHE, 'utf8'); source = 'cache'; }
    else if (online) {
      const r = await fetch(IOC_URL, { signal: AbortSignal.timeout(15000) });
      if (r.ok) { text = await r.text(); fs.mkdirSync(HOME, { recursive: true }); fs.writeFileSync(CACHE, text); source = 'downloaded'; }
    }
    if (!text && fs.existsSync(CACHE)) { text = fs.readFileSync(CACHE, 'utf8'); source = 'stale-cache'; }
  } catch (e) { log('Could not refresh stalkerware IOC list: ' + e.message); }
  const map = text ? parseIoc(text) : new Map();
  return { map, source, count: map.size };
}

// Offline heuristics (used even when the IOC list is unavailable). Dual-use, so only "verify".
const SPY_WORDS = /(spy|stalk|keylog|snoop|monitor(?!ing\.google)|hidden.?(app|cam|rec)|trackview|catchcheat|cheating|smsforward|callrecord|phone.?track|mobile.?track|remote.?(control|admin))/i;
// Names that legitimate third-party apps never use.
const SYSTEM_PREFIXES = ['com.android.', 'com.google.android.', 'android.', 'com.samsung.', 'com.sec.', 'com.motorola.', 'com.qualcomm.', 'com.mediatek.', 'com.miui.', 'com.xiaomi.', 'com.oppo.', 'com.vivo.', 'com.huawei.'];
const TRUSTED_INSTALLERS = new Set(['com.android.vending', 'com.sec.android.app.samsungapps', 'com.amazon.venezia', 'com.huawei.appmarket', 'com.xiaomi.mipicks', 'com.heytap.market', 'com.vivo.appstore', 'com.google.android.packageinstaller#store']);
// Installed by the phone maker/carrier at setup (bloatware channel): not malware, but worth knowing about.
const OEM_INSTALLERS = new Set(['com.dti.motorola', 'com.dti.samsung', 'com.dti.xiaomi', 'com.dti.oppo', 'com.dti.vivo', 'com.dti.realme', 'com.dti.honor', 'com.dti.oneplus', 'com.dti.nothing', 'com.dti.tecno', 'com.dti.infinix', 'com.dti.lenovo', 'com.motorola.ccc.ota', 'com.motorola.ccc.mainplm', 'com.lenovo.leos.appstore']);
const BROWSER_INSTALLERS = new Set(['com.android.chrome', 'com.sec.android.app.sbrowser', 'org.mozilla.firefox', 'com.microsoft.emmx', 'com.brave.browser']); // WebAPKs / PWAs
const SENSITIVE = ['RECORD_AUDIO', 'CAMERA', 'ACCESS_FINE_LOCATION', 'ACCESS_BACKGROUND_LOCATION', 'READ_SMS', 'RECEIVE_SMS', 'SEND_SMS', 'READ_CALL_LOG', 'PROCESS_OUTGOING_CALLS', 'READ_CONTACTS', 'READ_PHONE_STATE', 'SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES', 'MANAGE_EXTERNAL_STORAGE', 'BIND_ACCESSIBILITY_SERVICE', 'BIND_DEVICE_ADMIN', 'BIND_NOTIFICATION_LISTENER_SERVICE', 'READ_MEDIA_IMAGES', 'READ_EXTERNAL_STORAGE', 'GET_ACCOUNTS', 'USE_BIOMETRIC', 'BODY_SENSORS'];

module.exports = { __parseIoc: parseIoc, OEM_INSTALLERS, BROWSER_INSTALLERS, loadIoc, SPY_WORDS, SYSTEM_PREFIXES, TRUSTED_INSTALLERS, SENSITIVE };
