'use strict';
const BUILD = {
  motorola: 'Settings → About phone → tap "Build number" 7 times',
  samsung: 'Settings → About phone → Software information → tap "Build number" 7 times',
  xiaomi: 'Settings → About phone → tap "OS version" (or MIUI/HyperOS version) 7 times',
  oneplus: 'Settings → About device → tap "Build number" 7 times',
  google: 'Settings → About phone → tap "Build number" 7 times',
  generic: 'Settings → About phone → tap "Build number" 7 times (some brands: Software information first)',
};
function steps(brand = '') {
  const b = /moto|lenovo/i.test(brand) ? 'motorola' : /samsung/i.test(brand) ? 'samsung' : /xiaomi|redmi|poco/i.test(brand) ? 'xiaomi' : /oneplus|oppo|realme/i.test(brand) ? 'oneplus' : /google/i.test(brand) ? 'google' : 'generic';
  return `
  Let's connect your phone (one-time, takes ~1 minute):
   1. ${BUILD[b]}  -> "You are now a developer"
   2. Settings → System → Developer options → turn ON "USB debugging"
   3. Plug the phone in with a data-capable USB cable (some cables only charge).
   4. Pull down the notification shade → tap "USB" → choose "File transfer".
   5. On the phone, tap ALLOW on "Allow USB debugging?" (tick "Always allow from this computer").
  Waiting for your phone... (Ctrl+C to cancel)`;
}
module.exports = { steps };
