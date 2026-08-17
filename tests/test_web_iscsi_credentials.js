const fs = require('fs');
const vm = require('vm');
const assert = require('node:assert/strict');

const source = fs.readFileSync('web/static/app.js', 'utf8');
const elements = {
  'chap-username': { value: '' },
  'chap-password': { value: '', addEventListener() {} }
};
const tableBody = { innerHTML: '', querySelectorAll() { return []; } };
const context = {
  document: {
    getElementById(id) { return elements[id] || null; },
    querySelector(selector) { return selector === '#iscsi-table tbody' ? tableBody : null; },
    createElement() {
      return { textContent: '', get innerHTML() { return this.textContent; } };
    },
    addEventListener() {}
  },
  window: {},
  console,
  fetch() {},
  setTimeout,
  clearTimeout
};
vm.createContext(context);
vm.runInContext(`${source}\nthis.testCaesarEncode = caesarEncode;\nthis.testSync = syncChapPasswordForTarget;\nthis.testUpdateStatus = updateIscsiTargetStatus;`, context);

const iqn1 = 'iqn.2019-03.com.logicube.iscsi-live:sdb';
const iqn2 = 'iqn.2019-03.com.logicube.iscsi-live:sda';
assert.strictEqual(context.testCaesarEncode(iqn1), 'murgsqpskmgyfimwgwmpmziwhf');
assert.notStrictEqual(context.testCaesarEncode(iqn1), context.testCaesarEncode(iqn2));

elements['chap-username'].value = 'logicube';
context.testSync({ iqn: iqn1 });
const password1 = elements['chap-password'].value;
context.testSync({ iqn: iqn2 });
const password2 = elements['chap-password'].value;
assert.notStrictEqual(password1, password2);
assert.strictEqual(elements['chap-password'].value, context.testCaesarEncode(iqn2));

context.window._iscsiTargets = [{ iqn: iqn1, is_logged_in: false, block_device: '' }];
context.testUpdateStatus(iqn1, true, '/dev/sdb');
assert.strictEqual(context.window._iscsiTargets[0].is_logged_in, true);
assert.strictEqual(context.window._iscsiTargets[0].block_device, '/dev/sdb');
context.testUpdateStatus(iqn1, false);
assert.strictEqual(context.window._iscsiTargets[0].is_logged_in, false);
assert.strictEqual(context.window._iscsiTargets[0].block_device, '');

console.log('web iSCSI credential regression tests passed');
