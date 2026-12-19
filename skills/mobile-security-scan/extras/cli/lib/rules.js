'use strict';
const { SPY_WORDS, SYSTEM_PREFIXES, TRUSTED_INSTALLERS, OEM_INSTALLERS, BROWSER_INSTALLERS } = require('./intel');
const W = { critical: 40, high: 15, medium: 5, low: 1, info: 0 };
const has = (a, p) => a.granted.includes(p); // only permissions actually granted count

function deviceFindings(d, s) {
  const f = []; const add = (sev, title, detail, action) => f.push({ sev, area: 'device', title, detail, action });
  if (d.patch) {
    const months = (new Date(d.today || Date.now()) - new Date(d.patch)) / (30.4 * 864e5);
    if (months > 12) add('high', `Security patch is ${Math.round(months)} months old (${d.patch})`, 'Known, publicly-exploited vulnerabilities are unpatched.', 'Settings → System → Software update. If no update exists, the phone is end-of-life: replace it or avoid sensitive use.');
    else if (months > 6) add('medium', `Security patch is ${Math.round(months)} months old (${d.patch})`, 'Several monthly security fixes are missing.', 'Install pending system updates.');
  }
  if (d.sdk && d.sdk <= 30) add('high', `Android ${d.android} no longer gets security updates`, 'Google and most vendors stopped patching it.', 'Upgrade the phone or OS.');
  else if (d.sdk && d.sdk <= 32) add('medium', `Android ${d.android} is nearing/at end of vendor support`, '', 'Check your maker\'s update policy.');
  if (d.su) add('high', 'Root (su/Magisk) files present', d.su, 'Rooting disables Android\'s protections; any malware can take full control. Unroot unless you did this deliberately.');
  if (d.debuggable === '1' || /test-keys/.test(d.buildTags)) add('high', 'Non-production / debuggable firmware', `ro.debuggable=${d.debuggable} tags=${d.buildTags}`, 'Reflash official firmware.');
  if (d.bootloaderLocked === '0' || d.verifiedBoot === 'orange') add('medium', 'Bootloader is unlocked', 'Verified boot is off: modified system images would not be detected.', 'Re-lock the bootloader if you did not unlock it yourself.');
  if (d.verifiedBoot === 'red') add('high', 'Verified boot state RED', 'System image failed integrity verification.', 'Reflash official firmware.');
  if (s.httpProxy && s.httpProxy !== ':0') add('high', `Global HTTP proxy configured (${s.httpProxy})`, 'All web traffic may be routed through a third party.', 'Remove it: Settings → Wi-Fi → network → Proxy: None. Unless you set it, treat as hostile.');
  if (s.unknownSourcesLegacy === '1') { if (d.sdk >= 26) add('info', 'Legacy "install unknown apps" switch is set', 'Android 8 and newer ignore this global switch; permission is granted per app instead.', 'Check Settings → Apps → Special access → Install unknown apps for apps that can install others.'); else add('medium', 'Legacy "install unknown apps" switch is ON', '', 'Turn it off.'); }
  if (s.verifier === '0') add('medium', 'Google Play Protect scanning is disabled', '', 'Play Store → profile → Play Protect → enable scanning.');
  if (s.vpn && /VPN.*(CONNECTED|connected|type: VPN)/i.test(s.vpn)) add('info', 'A VPN appears to be active', s.vpn.split('\n')[0], 'Confirm it is a VPN you installed.');
  if (!/^(hostname|strict|opportunistic)/i.test(s.privateDns.trim())) add('info', 'Private DNS is off', '', 'Optional hardening: Settings → Network → Private DNS → dns.adguard-dns.com or one.one.one.one.');
  if (s.adbEnabled === '1') add('info', 'USB debugging is ON (needed for this scan)', '', 'Turn it OFF after scanning: Developer options → USB debugging.');
  if (s.devOptions === '1') add('low', 'Developer options are enabled', '', 'Disable Developer options when not needed.');
  return f;
}

function appFindings(apps, s, ioc, opts = {}) {
  const f = []; const add = (sev, a, title, detail, action) => f.push({ sev, area: 'app', pkg: a.pkg, title, detail, action });
  const acc = new Set(s.accessibility), nl = new Set(s.notificationListeners), adm = new Set(s.deviceAdmins);
  const inst = new Set(s.canInstallApps), ovl = new Set(s.canOverlay);
  for (const a of Object.values(apps)) {
    const user = !a.system; const noInstaller = !a.installer || a.installer === 'null'; const dataPreload = user && noInstaller && a.preloadPath;
    const preload = OEM_INSTALLERS.has(a.installer) || BROWSER_INSTALLERS.has(a.installer) || dataPreload;
    const trusted = TRUSTED_INSTALLERS.has(a.installer) || preload;
    const sideloaded = user && !trusted;
    const hit = ioc.map.get(a.pkg.toLowerCase());
    if (hit) add('critical', a, `Known ${hit.type}: ${hit.family}`, 'Package name matches the Coalition Against Stalkerware indicator list.', 'Treat the phone as compromised. Save evidence, then remove (needs device-admin/accessibility revoked first). Consider the person who installed it.');
    if (!user) continue; // system / Play-updated system apps: trusted origin, only the IOC match above applies
    if (a.debuggable && user) add('medium', a, 'Debuggable app build', 'Debug builds can be inspected/hijacked.', 'Remove unless you are the developer.');
    if (user && SYSTEM_PREFIXES.some(p => a.pkg.startsWith(p)) && !a.updatedSystem) {
      const ns = a.pkg.split('.').slice(0, 2).join('.');
      if (a.signerNsPeers >= 1) add('info', a, `Same signing key as ${a.signerNsPeers} other ${ns}.* system apps on this phone`, 'An impostor cannot be signed with the real maker\'s key, so this is genuine software from the same maker.', 'Nothing to do.');
      else if (!trusted) add('high', a, 'Non-system app using a system-looking package name', `${a.pkg} installed via ${a.installer}${a.cert ? `; its signing key matches none of the ${a.nsSystemApps} ${ns}.* system apps` : ''}`, 'Classic disguise for malware/spyware. Verify, then remove.');
    }
    // Independent of the system-looking list: a maker preload signed with a different key than every other app under the same maker name.
    if (dataPreload && a.cert && a.signerNsPeers === 0 && a.nsSystemApps >= 3) add('low', a, `Pre-installed, but signed with a different key than the other ${a.pkg.split('.').slice(0, 2).join('.')}.* apps on this phone`, `${a.pkg}; ${a.nsSystemApps} system apps share that name and none uses this key.`, 'Makers sometimes use separate keys per product. Worth a quick web check of this package and key.');
    if (user && SPY_WORDS.test(a.pkg) && !hit) add('medium', a, 'Package name suggests monitoring/spy functionality', a.pkg, 'Dual-use. If you did not install it on purpose, investigate/remove.');
    if (dataPreload) add('info', a, 'Pre-installed by the phone maker (copied to the data partition)', `Folder ${a.codePath}; no store installed it.`, 'Part of the phone\'s software image; not installed by you.');
    if (user && OEM_INSTALLERS.has(a.installer)) add('info', a, `Preloaded by the phone maker/carrier (${a.installer})`, 'Vendor-pushed app; often collects telemetry/ads.', 'Remove if you do not use it (reversible: --restore).');
    if (sideloaded) {
      add('low', a, `Installed outside an app store (${noInstaller ? 'no installer recorded' : a.installer})`, `Installed ${a.firstInstall || ''}`, 'Only keep sideloaded apps you fully trust.');
      if (a.targetSdk && a.targetSdk < 26) add('low', a, `Very old app build (targetSdk ${a.targetSdk})`, 'Bypasses modern Android protections.', 'Remove or replace with a maintained app.');
    }
    if (acc.has(a.pkg)) add(sideloaded ? 'critical' : 'medium', a, 'Has an enabled Accessibility service', 'Can read the screen, capture passwords/OTPs and tap on your behalf.', sideloaded ? 'Sideloaded + Accessibility is the #1 banking-trojan pattern. Disable and remove now.' : 'Confirm you need it (password managers, screen readers, automation).');
    if (nl.has(a.pkg)) add(sideloaded ? 'high' : 'low', a, 'Can read all notifications', 'Can read OTP/2FA codes and messages.', 'Settings → Notifications → Device & app notifications → revoke if unneeded.');
    if (adm.has(a.pkg)) add(sideloaded ? 'high' : 'medium', a, 'Active Device Administrator', 'Can resist uninstall, lock or wipe the device.', 'Settings → Security → Device admin apps → deactivate, then uninstall.');
    if (inst.has(a.pkg) && sideloaded) add('medium', a, 'Allowed to install other apps', 'Can drop additional payloads.', 'Revoke "Install unknown apps" for it.');
    if (ovl.has(a.pkg) && sideloaded) add('medium', a, 'Can draw over other apps (overlay)', 'Used for fake login screens/tapjacking.', 'Revoke "Display over other apps".');
    const sms = has(a, 'READ_SMS') || has(a, 'RECEIVE_SMS'); const mic = has(a, 'RECORD_AUDIO'), cam = has(a, 'CAMERA');
    const loc = has(a, 'ACCESS_BACKGROUND_LOCATION'), calls = has(a, 'READ_CALL_LOG') || has(a, 'PROCESS_OUTGOING_CALLS');
    if (sideloaded && sms) add('high', a, 'Sideloaded app can read SMS', 'OTP theft / message spying.', 'Remove unless you know why it needs SMS.');
    if (sideloaded && calls) add('high', a, 'Sideloaded app can read call logs', '', 'Remove unless essential.');
    if (sideloaded && mic && cam && loc) add('high', a, 'Sideloaded app combines mic + camera + background location', 'Matches spyware capability set.', 'Remove unless you trust the source.');
    if (user && a.launcher === false && (acc.has(a.pkg) || adm.has(a.pkg) || nl.has(a.pkg) || sms || mic || cam || loc))
      add(sideloaded ? 'high' : 'low', a, (sideloaded ? 'Hidden app: privileged but has no launcher icon' : 'Store app with sensitive access and no launcher icon (usually a background service)'), 'Stalkerware commonly hides its icon; store apps with this pattern are usually legitimate services.', 'Find it under Settings → Apps → Show all apps, then investigate.');
    if (a.playStore === false && sideloaded) add('low', a, 'Not listed on Google Play', 'No store vetting, no public reviews.', 'Research the developer before trusting.');
    if (a.vt && a.vt.malicious > 0) add(a.vt.malicious >= 5 ? 'critical' : 'high', a, `VirusTotal: ${a.vt.malicious} engines flag this file`, `suspicious=${a.vt.suspicious}`, 'Remove and see the VirusTotal report.');
    if (opts.privacy && user && [mic, cam, loc].filter(Boolean).length >= 2 && !sideloaded) add('info', a, 'Store app holds multiple sensors (mic/camera/location)', `Installed via ${a.installer}`, 'Review: Settings → Privacy → Permission manager. Set to "Only while using".');
  }
  return f;
}

function networkFindings(net, apps) {
  const f = []; const MB = 1024 * 1024;
  for (const n of net.slice(0, 40)) {
    const as = n.pkgs.map(p => apps[p]).filter(Boolean); if (!as.length) continue;
    const user = as.some(a => !a.system); if (!user) continue;
    const side = as.some(a => !TRUSTED_INSTALLERS.has(a.installer));
    if (n.tx > 100 * MB && n.tx > n.rx * 1.5) f.push({ sev: side ? 'high' : 'low', area: 'network', pkg: n.pkgs[0], title: `Uploads far more than it downloads (${(n.tx / MB).toFixed(0)} MB up / ${(n.rx / MB).toFixed(0)} MB down)`, detail: 'Backup/cloud/chat apps do this legitimately; unknown apps may be exfiltrating data.', action: 'Verify the app\'s purpose. Restrict background data: Settings → Apps → app → Mobile data & Wi-Fi.' });
    else if (side && n.tx > 20 * MB) f.push({ sev: 'medium', area: 'network', pkg: n.pkgs[0], title: `Sideloaded app uploaded ${(n.tx / MB).toFixed(0)} MB`, detail: '', action: 'Verify purpose or remove.' });
  }
  return f;
}

function verdict(findings) {
  const n = sv => findings.filter(x => x.sev === sv).length;
  // low-severity notes are capped so many minor items cannot masquerade as real risk
  const score = n('critical') * W.critical + n('high') * W.high + n('medium') * W.medium + Math.min(n('low'), 5) * W.low;
  const level = n('critical') ? 'CRITICAL' : (n('high') && score >= 15) || score >= 30 ? 'HIGH' : score >= 10 ? 'MEDIUM' : 'LOW';
  return { level, score };
}

const ORDER = ['critical', 'high', 'medium', 'low', 'info'];
module.exports = { deviceFindings, appFindings, networkFindings, verdict, ORDER };
