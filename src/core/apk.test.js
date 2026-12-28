import test from 'node:test';
import assert from 'node:assert/strict';
import { parseManifest } from './apk.js';

function binaryManifest() {
  const strings = [
    'manifest',
    'package',
    'test.browser',
    'uses-sdk',
    'minSdkVersion',
    '24',
    'application',
    'debuggable',
    'true',
  ];
  const encoded = strings.map((text) => {
    const data = Buffer.from(text);
    return Buffer.concat([Buffer.from([text.length, data.length]), data, Buffer.from([0])]);
  });
  const offsets = [];
  let cursor = 0;
  for (const data of encoded) {
    offsets.push(cursor);
    cursor += data.length;
  }
  const pool = Buffer.alloc(28 + strings.length * 4 + cursor);
  pool.writeUInt16LE(1, 0);
  pool.writeUInt16LE(28, 2);
  pool.writeUInt32LE(pool.length, 4);
  pool.writeUInt32LE(strings.length, 8);
  pool.writeUInt32LE(0x100, 16);
  pool.writeUInt32LE(28 + strings.length * 4, 20);
  offsets.forEach((value, i) => pool.writeUInt32LE(value, 28 + i * 4));
  Buffer.concat(encoded).copy(pool, 28 + strings.length * 4);

  function element(name, key, value) {
    const chunk = Buffer.alloc(56);
    chunk.writeUInt16LE(0x0102, 0);
    chunk.writeUInt16LE(16, 2);
    chunk.writeUInt32LE(chunk.length, 4);
    chunk.writeUInt32LE(strings.indexOf(name), 20);
    chunk.writeUInt16LE(20, 24);
    chunk.writeUInt16LE(20, 26);
    chunk.writeUInt16LE(1, 28);
    chunk.writeUInt32LE(strings.indexOf(key), 40);
    chunk.writeUInt32LE(strings.indexOf(value), 44);
    chunk.writeUInt16LE(8, 48);
    chunk.writeUInt8(3, 51);
    chunk.writeUInt32LE(strings.indexOf(value), 52);
    return chunk;
  }
  const chunks = [
    pool,
    element('manifest', 'package', 'test.browser'),
    element('uses-sdk', 'minSdkVersion', '24'),
    element('application', 'debuggable', 'true'),
  ];
  const header = Buffer.alloc(8);
  header.writeUInt16LE(3, 0);
  header.writeUInt16LE(8, 2);
  header.writeUInt32LE(8 + chunks.reduce((sum, chunk) => sum + chunk.length, 0), 4);
  return Buffer.concat([header, ...chunks]);
}

test('reads package and options from Android binary XML', () => {
  const info = parseManifest(binaryManifest());
  assert.equal(info.packageName, 'test.browser');
  assert.equal(info.minSdk, '24');
  assert.equal(info.debuggable, 'true');
  assert.equal(info.format, 'binary XML');
});

test('rejects truncated binary XML', () => {
  assert.throws(
    () => parseManifest(binaryManifest().subarray(0, 40)),
    /Invalid Android manifest size/
  );
});
