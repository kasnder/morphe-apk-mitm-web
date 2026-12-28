import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { zipSync } from 'fflate';
import {
  parseManifest,
  generateSigningIdentity,
  parseSigningIdentity,
  signPatchedApk,
} from '../../core/index.js';
import { patchUnsignedApk, patchAndSignBundle } from './index.js';
import { findResourcePath } from '../../core/resources.js';
import { readZip, extractEntry } from '../../core/zip-editor.js';

const original = readFileSync(new URL('../../../test/fixtures/minimal.apk', import.meta.url));
const networkConfig = readFileSync(new URL('./assets/nsc_mitm.bin', import.meta.url));
const networkConfigWithCa = readFileSync(new URL('./assets/nsc_mitm_ca.bin', import.meta.url));
const options = { networkConfig, networkConfigWithCa };
const find = (entries, name) => extractEntry(entries.find((entry) => entry.name === name));

test('patches a real binary manifest, adds a resource, and rewrites DEX methods', async () => {
  const result = await patchUnsignedApk(original, { ...options, debuggable: true });
  const entries = readZip(result.unsignedApk);
  const manifest = parseManifest(find(entries, 'AndroidManifest.xml'));
  assert.equal(manifest.packageName, 'test.browser.noxml');
  assert.equal(manifest.debuggable, 'true');
  assert.equal(result.methodOverrides, 7);
  assert.equal(result.skippedMethods.length, 0);
  const path = findResourcePath(find(entries, 'resources.arsc'), manifest.networkSecurityConfigId);
  assert.match(path, /^res\/xml\/morphe_nsc_mitm\.xml$/);
  assert.deepEqual(find(entries, path), new Uint8Array(networkConfig));
});

test('embeds a valid custom CA and rejects a malformed one', async () => {
  const certificate = new TextEncoder().encode(generateSigningIdentity().certificatePem);
  const result = await patchUnsignedApk(original, {
    ...options,
    certificate,
    certificateExtension: 'pem',
  });
  const names = readZip(result.unsignedApk).map((entry) => entry.name);
  assert.ok(names.includes('res/raw/morphe_custom_ca.pem'));
  await assert.rejects(
    () =>
      patchUnsignedApk(original, {
        ...options,
        certificate: new TextEncoder().encode('bad'),
        certificateExtension: 'pem',
      }),
    /valid X.509/
  );
});

test('signs the patched APK and every flat bundle split', async () => {
  const identity = generateSigningIdentity();
  const patched = await patchUnsignedApk(original, options);
  const signed = await signPatchedApk(patched.unsignedApk, identity);
  assert.ok(Buffer.from(signed).includes(Buffer.from('APK Sig Block 42')));
  const bundle = zipSync({ 'base.apk': original, 'config.en.apk': original });
  const result = await patchAndSignBundle(bundle, options, identity);
  assert.equal(result.splitCount, 2);
  const entries = readZip(result.signedBundle);
  for (const name of ['base.apk', 'config.en.apk']) {
    assert.ok(Buffer.from(find(entries, name)).includes(Buffer.from('APK Sig Block 42')));
  }
});

test('accepts a saved signing identity and rejects a mismatched certificate', () => {
  const first = generateSigningIdentity();
  const second = generateSigningIdentity();
  assert.deepEqual(parseSigningIdentity(first.privateKeyPem, first.certificatePem), first);
  assert.throws(
    () => parseSigningIdentity(first.privateKeyPem, second.certificatePem),
    /do not match/
  );
});

test('keeps stored native libraries on 16 KiB boundaries after signing', async () => {
  const { unzipSync } = await import('fflate');
  const files = unzipSync(original);
  files['lib/arm64-v8a/libtest.so'] = new Uint8Array([
    0x7f,
    0x45,
    0x4c,
    0x46,
    ...new Uint8Array(64),
  ]);
  const signed = await signPatchedApk(zipSync(files, { level: 0 }), generateSigningIdentity());
  const view = new DataView(signed.buffer, signed.byteOffset, signed.byteLength);
  let at = 0;
  let found = false;
  while (at + 30 < signed.length && view.getUint32(at, true) === 0x04034b50) {
    const nameLength = view.getUint16(at + 26, true);
    const extraLength = view.getUint16(at + 28, true);
    const size = view.getUint32(at + 18, true);
    const name = new TextDecoder().decode(signed.subarray(at + 30, at + 30 + nameLength));
    const dataAt = at + 30 + nameLength + extraLength;
    if (name === 'lib/arm64-v8a/libtest.so') {
      found = true;
      assert.equal(view.getUint16(at + 8, true), 0);
      assert.equal(dataAt % 16384, 0);
    }
    if (view.getUint16(at + 8, true) === 0) assert.equal(dataAt % 4, 0, name);
    at = dataAt + size;
  }
  assert.ok(found);
});
