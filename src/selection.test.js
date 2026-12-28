import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { zipSync } from 'fflate';
import { bindSelection } from './selection.js';
import { inspectApk } from './core/apk.js';

const apk = readFileSync(new URL('../test/fixtures/minimal.apk', import.meta.url));

test('rejects bundletool archives during inspection even with a base APK', async () => {
  const bundle = zipSync({ 'base.apk': apk, 'toc.pb': new Uint8Array() });
  await assert.rejects(inspectApk(new File([bundle], 'app.apks')), /Bundletool/);
});

test('a late inspection cannot inherit the permission granted to another file', async (t) => {
  const elements = new Map();
  function element(selector) {
    if (!elements.has(selector)) {
      elements.set(selector, {
        classList: { add() {}, remove() {}, toggle() {} },
        addEventListener(name, handler) {
          this[name] = handler;
        },
      });
    }
    return elements.get(selector);
  }
  globalThis.document = { querySelector: element };
  t.after(() => delete globalThis.document);
  const state = {};
  bindSelection(state);
  const select = (file) => element('#apk-input').change({ target: { files: [file] } });
  const slow = Promise.withResolvers();
  const first = select({ name: 'first.apk', size: apk.length, arrayBuffer: () => slow.promise });
  const second = new File([apk], 'second.apk');
  await select(second);
  const checkbox = element('#permission-confirmed');
  checkbox.checked = true;
  checkbox.change({ target: checkbox });
  slow.resolve(apk);
  await first;
  assert.equal(state.file, second);
  assert.equal(state.permissionConfirmed, true);
  await select(new File([apk], 'third.apk'));
  assert.equal(checkbox.checked, false);
  assert.equal(element('#download').disabled, true);
});
