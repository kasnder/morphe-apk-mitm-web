import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { zipSync } from 'fflate';
import {
  patchUnsignedApk,
  patchAndSignBundle,
  generateSigningIdentity,
} from 'morphe-apk-mitm-web/core';
import { readZip, extractEntry } from './zip-editor.js';

const original = readFileSync(new URL('../../test/fixtures/minimal.apk', import.meta.url));
const customPatch = {
  async patchBase(editor) {
    editor.replace('assets/base-marker.txt', new TextEncoder().encode('base'));
    return { changed: 'base' };
  },
  async patchSplit(editor) {
    editor.replace('assets/split-marker.txt', new TextEncoder().encode('split'));
    return { changed: 'split' };
  },
};

test('core applies an independent patch to the base and split without MITM changes', async () => {
  const base = await patchUnsignedApk(original, customPatch, {});
  assert.equal(base.metadata.packageName, 'test.browser.noxml');
  assert.equal(base.report.changed, 'base');
  assert.equal(
    new TextDecoder().decode(
      extractEntry(readZip(base.unsignedApk).find((e) => e.name === 'assets/base-marker.txt'))
    ),
    'base'
  );
  assert.equal(
    readZip(base.unsignedApk).some((e) => e.name.startsWith('res/xml/morphe_')),
    false
  );

  const bundle = zipSync({ 'base.apk': original, 'config.en.apk': original });
  const signed = await patchAndSignBundle(bundle, customPatch, {}, generateSigningIdentity());
  assert.equal(signed.splitCount, 2);
  assert.deepEqual(
    signed.reports.map((item) => item.report.changed),
    ['base', 'split']
  );
  for (const name of ['base.apk', 'config.en.apk']) {
    const apk = extractEntry(readZip(signed.signedBundle).find((e) => e.name === name));
    assert.ok(Buffer.from(apk).includes(Buffer.from('APK Sig Block 42')));
  }
});
