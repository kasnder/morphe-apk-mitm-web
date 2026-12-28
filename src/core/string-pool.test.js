import test from 'node:test';
import assert from 'node:assert/strict';
import { appendPoolString, readStringPool } from './string-pool.js';

for (const utf8 of [true, false]) {
  test(`round-trips ${utf8 ? 'UTF-8' : 'UTF-16'} strings in an offset Android string pool`, () => {
    const empty = new Uint8Array(28);
    const header = new DataView(empty.buffer);
    header.setUint16(0, 1, true);
    header.setUint16(2, 28, true);
    header.setUint32(4, empty.length, true);
    header.setUint32(16, utf8 ? 0x100 : 0, true);
    header.setUint32(20, empty.length, true);

    const values = ['example', 'café 🌍'.repeat(32)];
    let pool = empty;
    for (const value of values) pool = appendPoolString(pool, value).bytes;
    assert.equal(appendPoolString(pool, values[0]).index, 0);

    const file = new Uint8Array(pool.length + 8);
    file.set(pool, 8);
    const view = new DataView(file.buffer);
    for (const context of ['manifest', 'resource']) {
      assert.deepEqual(readStringPool(view, file, 8, file.length, context), values);
    }
  });
}
