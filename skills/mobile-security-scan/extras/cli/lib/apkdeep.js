'use strict';
// Static APK inspection without external tools: zip directory, binary AndroidManifest (AXML) parser, packer/dropper hints.
const fs = require('fs'), zlib = require('zlib');

function zipIndex(buf) {
  let e = buf.length - 22; while (e >= 0 && buf.readUInt32LE(e) !== 0x06054b50) e--; if (e < 0) return [];
  const n = buf.readUInt16LE(e + 10); let p = buf.readUInt32LE(e + 16); const out = [];
  for (let i = 0; i < n; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) break;
    const method = buf.readUInt16LE(p + 10), csize = buf.readUInt32LE(p + 20), usize = buf.readUInt32LE(p + 24), nl = buf.readUInt16LE(p + 28), el = buf.readUInt16LE(p + 30), cl = buf.readUInt16LE(p + 32), off = buf.readUInt32LE(p + 42);
    out.push({ name: buf.toString('utf8', p + 46, p + 46 + nl), method, csize, usize, off }); p += 46 + nl + el + cl;
  }
  return out;
}
function zipRead(buf, ent) {
  const lh = ent.off + 30 + buf.readUInt16LE(ent.off + 26) + buf.readUInt16LE(ent.off + 28); const d = buf.subarray(lh, lh + ent.csize);
  return ent.method === 0 ? d : zlib.inflateRawSync(d);
}

// ---- Android binary XML ----
function parseAxml(buf) {
  const strings = []; let off = 8; const stack = []; let root = null;
  const str = i => (i >= 0 && i < strings.length ? strings[i] : null);
  while (off + 8 <= buf.length) {
    const type = buf.readUInt16LE(off), hdr = buf.readUInt16LE(off + 2), size = buf.readUInt32LE(off + 4); if (size < 8) break;
    if (type === 0x0001) {
      const n = buf.readUInt32LE(off + 8), flags = buf.readUInt32LE(off + 16), start = buf.readUInt32LE(off + 20), utf8 = !!(flags & 0x100);
      for (let i = 0; i < n; i++) {
        let p = off + start + buf.readUInt32LE(off + hdr + 4 * i);
        if (utf8) { let l = buf[p++]; if (l & 0x80) p++; let bl = buf[p++]; if (bl & 0x80) { bl = ((bl & 0x7f) << 8) | buf[p++]; } strings.push(buf.toString('utf8', p, p + bl)); }
        else { let l = buf.readUInt16LE(p); p += 2; if (l & 0x8000) { l = ((l & 0x7fff) << 16) | buf.readUInt16LE(p); p += 2; } strings.push(buf.toString('utf16le', p, p + l * 2)); }
      }
    } else if (type === 0x0102) {
      const name = str(buf.readInt32LE(off + 20)), aStart = buf.readUInt16LE(off + 24), aSize = buf.readUInt16LE(off + 26), aCount = buf.readUInt16LE(off + 28);
      const attrs = {};
      for (let i = 0; i < aCount; i++) {
        const a = off + 16 + aStart + i * aSize; const an = str(buf.readInt32LE(a + 4)); const raw = buf.readInt32LE(a + 8); const dt = buf[a + 15]; const data = buf.readUInt32LE(a + 16);
        attrs[an] = dt === 3 ? str(raw >= 0 ? raw : data) : dt === 0x12 ? data !== 0 : dt === 0x10 || dt === 0x11 ? data | 0 : dt === 0x01 ? '@' + data.toString(16) : raw >= 0 ? str(raw) : data;
      }
      const el = { tag: name, attrs, children: [] }; if (stack.length) stack[stack.length - 1].children.push(el); else root = el; stack.push(el);
    } else if (type === 0x0103) stack.pop();
    off += size;
  }
  return root;
}
const walk = (el, fn) => { if (!el) return; fn(el); el.children.forEach(c => walk(c, fn)); };

const PACKER_LIBS = /(libjiagu|libsecexe|libsecmain|libDexHelper|libprotectClass|libshella|libnqshield|libegis|libmobisec|libapkprotect|libbaiduprotect|libtup|libddog|libexecmain|libchaosvmp|libvdog|libdexjni|libsgmain|libsgsecuritybody|libcmvmp)/i;

function inspectApk(file) {
  const buf = fs.readFileSync(file); const idx = zipIndex(buf); const names = idx.map(e => e.name);
  const libs = [...new Set(idx.filter(e => /^lib\/[^/]+\/[^/]+\.so$/.test(e.name)).map(e => e.name.split('/').pop()))];
  const magicOf = b => !b || b.length < 4 ? 'data' : b.toString('latin1', 0, 4) === 'dex\n' ? 'dex' : b.toString('latin1', 0, 2) === 'PK' ? 'zip/apk' : b[0] === 0x7f && b.toString('latin1', 1, 4) === 'ELF' ? 'native' : 'data';
  const KNOWN_SDK_DIR = /(audience_network|facebook|firebase|unity|mapbox|flutter|react|hermes|tensorflow|mlkit|onnx|lottie)/i;
  const embedded = idx.filter(e => /^(assets|res\/raw)\/.*\.(apk|dex|jar|zip|bin|dat|so|jsc|enc)$/i.test(e.name) && e.usize > 30000).slice(0, 25).map(e => {
    let magic = 'data';
    try {
      if (e.usize <= 8 * 1048576) {
        const data = zipRead(buf, e); magic = magicOf(data.subarray(0, 8));
        if (magic === 'zip/apk') { // peek inside: only a nested APK/DEX is "hidden code"; animations, shaders, Python stdlib etc. are ordinary archives
          const inner = zipIndex(data).map(x => x.name);
          magic = inner.some(n => /^classes\d*\.dex$|^AndroidManifest\.xml$/.test(n)) ? 'nested-apk' : inner.some(n => /\.so$/.test(n)) ? 'archive+native' : 'archive';
        }
      }
    } catch { /* ignore */ }
    return { name: e.name, kb: Math.round(e.usize / 1024), magic, knownSdk: KNOWN_SDK_DIR.test(e.name) };
  });
  const res = { dexCount: names.filter(n => /^classes\d*\.dex$/.test(n)).length, nativeLibs: libs.slice(0, 40), nativeLibCount: libs.length, packers: libs.filter(l => PACKER_LIBS.test(l)), embeddedBinaries: embedded.map(x => `${x.name} (${x.kb} KB${x.magic !== 'data' && x.magic !== 'archive' ? ', ' + x.magic : ''})`).slice(0, 10), hiddenCode: embedded.filter(x => ['dex', 'native', 'nested-apk'].includes(x.magic) && !x.knownSdk).map(x => `${x.name} [${x.magic}]`), v1Signed: names.some(n => /^META-INF\/.*\.(RSA|DSA|EC)$/i.test(n)), manifest: null };
  const mEnt = idx.find(e => e.name === 'AndroidManifest.xml');
  if (mEnt) {
    try {
      const root = parseAxml(zipRead(buf, mEnt)); const app = root && root.children.find(c => c.tag === 'application');
      const m = { package: root && root.attrs.package, versionName: root && root.attrs.versionName, permissions: [], components: [], flags: {}, minSdk: null, targetSdk: null };
      walk(root, el => {
        if (el.tag === 'uses-permission' || el.tag === 'uses-permission-sdk-23') m.permissions.push((el.attrs.name || '').replace(/^android\.permission\./, ''));
        if (el.tag === 'uses-sdk') { m.minSdk = el.attrs.minSdkVersion; m.targetSdk = el.attrs.targetSdkVersion; }
      });
      if (app) {
        m.flags = { debuggable: !!app.attrs.debuggable, allowBackup: app.attrs.allowBackup !== false, cleartext: app.attrs.usesCleartextTraffic === true, hasNetworkSecurityConfig: !!app.attrs.networkSecurityConfig, largeHeap: !!app.attrs.largeHeap };
        for (const c of app.children) if (['activity', 'activity-alias', 'service', 'receiver', 'provider'].includes(c.tag)) {
          const actions = [], cats = [], meta = []; walk(c, el => { if (el.tag === 'action') actions.push(el.attrs.name); if (el.tag === 'category') cats.push(el.attrs.name); if (el.tag === 'meta-data') meta.push(el.attrs.name); });
          const hasFilter = c.children.some(x => x.tag === 'intent-filter');
          m.components.push({ kind: c.tag, name: (c.attrs.name || '').replace(m.package || '', ''), exported: c.attrs.exported === undefined ? hasFilter : c.attrs.exported, permission: c.attrs.permission || null, actions, cats, meta });
        }
      }
      const has = (re, kinds) => m.components.filter(c => (!kinds || kinds.includes(c.kind)) && c.actions.some(a => re.test(a)));
      m.capabilities = {
        accessibilityService: has(/accessibilityservice\.AccessibilityService/).length > 0,
        notificationListener: has(/NotificationListenerService/).length > 0,
        deviceAdmin: m.components.some(c => c.actions.some(a => /DEVICE_ADMIN_ENABLED/.test(a)) || c.meta.some(x => /device_admin/.test(x || ''))),
        vpnService: has(/net\.VpnService/).length > 0,
        bootReceiver: has(/BOOT_COMPLETED|QUICKBOOT_POWERON/, ['receiver']).length > 0,
        smsReceiver: has(/SMS_RECEIVED|SMS_DELIVER|WAP_PUSH/, ['receiver']).length > 0,
        callReceiver: has(/NEW_OUTGOING_CALL|PHONE_STATE/, ['receiver']).length > 0,
        inputMethod: has(/InputMethod/).length > 0,
        overlay: m.permissions.includes('SYSTEM_ALERT_WINDOW'),
        installsPackages: m.permissions.includes('REQUEST_INSTALL_PACKAGES'),
        readsAllApps: m.permissions.includes('QUERY_ALL_PACKAGES'),
        foregroundService: m.permissions.some(p => /FOREGROUND_SERVICE/.test(p)),
        runsAtBoot: m.permissions.includes('RECEIVE_BOOT_COMPLETED'),
      };
      m.exportedNoPerm = m.components.filter(c => c.exported && !c.permission && c.kind !== 'activity' && c.kind !== 'activity-alias').length;
      m.permissionCount = m.permissions.length; m.permissions = [...new Set(m.permissions)]; m.components = m.components.length;
      res.manifest = m;
    } catch (e) { res.manifestError = e.message; }
  }
  return res;
}
module.exports = { inspectApk, parseAxml, zipIndex };
