import { read16, read32, write16, write32, concatBytes } from './binary.js';

const utf8Decoder = new TextDecoder();
const utf16Decoder = new TextDecoder('utf-16le');

export function readStringPool(view, bytes, start, end, context = 'resource') {
  const maxCount = context === 'manifest' ? 100_000 : 1_000_000;
  function checkRange(offset, length) {
    if (offset + length > view.byteLength) {
      throw new Error(
        context === 'manifest'
          ? 'The Android manifest is truncated or malformed.'
          : 'Malformed Android resource table.'
      );
    }
  }
  checkRange(start, 28);
  const count = read32(view, start + 8);
  const flags = read32(view, start + 16);
  const dataStart = start + read32(view, start + 20);
  if (count > maxCount || dataStart > end) throw new Error(`Invalid ${context} string pool.`);
  const result = [];
  for (let i = 0; i < count; i++) {
    checkRange(start + 28 + i * 4, 4);
    let cursor = dataStart + read32(view, start + 28 + i * 4);
    if (cursor >= end) throw new Error(`Invalid ${context} string offset.`);
    if (flags & 0x100) {
      let length = bytes[cursor++];
      if (length & 0x80) cursor++;
      length = bytes[cursor++];
      if (length & 0x80) length = ((length & 0x7f) << 8) | bytes[cursor++];
      if (cursor + length > end) throw new Error(`Invalid ${context} string length.`);
      result.push(utf8Decoder.decode(bytes.subarray(cursor, cursor + length)));
    } else {
      let length = read16(view, cursor);
      cursor += 2;
      if (length & 0x8000) {
        length = ((length & 0x7fff) << 16) | read16(view, cursor);
        cursor += 2;
      }
      if (cursor + length * 2 > end) throw new Error(`Invalid ${context} string length.`);
      result.push(utf16Decoder.decode(bytes.subarray(cursor, cursor + length * 2)));
    }
  }
  return result;
}

function length8(value) {
  return value < 128 ? Uint8Array.of(value) : Uint8Array.of((value >>> 8) | 0x80, value & 0xff);
}

function length16(value) {
  if (value < 0x8000) {
    const result = new Uint8Array(2);
    write16(result, 0, value);
    return result;
  }
  const result = new Uint8Array(4);
  write16(result, 0, (value >>> 16) | 0x8000);
  write16(result, 2, value & 0xffff);
  return result;
}

export function appendPoolString(pool, value) {
  const view = new DataView(pool.buffer, pool.byteOffset, pool.byteLength);
  const strings = readStringPool(view, pool, 0, pool.length);
  const found = strings.indexOf(value);
  if (found >= 0) return { bytes: pool, index: found };
  const count = read32(view, 8);
  const styleCount = read32(view, 12);
  const stringsStart = read32(view, 20);
  const stylesStart = read32(view, 24);
  const utf8 = Boolean(read32(view, 16) & 0x100);
  const text = new TextEncoder().encode(value);
  const utf16 = new Uint8Array(value.length * 2);
  for (let i = 0; i < value.length; i++) write16(utf16, i * 2, value.charCodeAt(i));
  const encoded = utf8
    ? concatBytes([length8(value.length), length8(text.length), text, Uint8Array.of(0)])
    : concatBytes([length16(value.length), utf16, Uint8Array.of(0, 0)]);
  const oldStringsEnd = stylesStart || pool.length;
  const oldData = pool.subarray(stringsStart, oldStringsEnd);
  const extraPadding = new Uint8Array((4 - (encoded.length % 4)) % 4);
  const header = pool.slice(0, 28);
  write32(header, 8, count + 1);
  write32(header, 16, read32(view, 16) & ~1); // Appending invalidates the sorted flag.
  write32(header, 20, stringsStart + 4);
  if (stylesStart) write32(header, 24, stylesStart + 4 + encoded.length + extraPadding.length);
  const newOffset = new Uint8Array(4);
  write32(newOffset, 0, oldData.length);
  const result = concatBytes([
    header,
    pool.subarray(28, 28 + count * 4),
    newOffset,
    pool.subarray(28 + count * 4, 28 + count * 4 + styleCount * 4),
    oldData,
    encoded,
    extraPadding,
    stylesStart ? pool.subarray(stylesStart) : new Uint8Array(),
  ]);
  write32(result, 4, result.length);
  return { bytes: result, index: count };
}
