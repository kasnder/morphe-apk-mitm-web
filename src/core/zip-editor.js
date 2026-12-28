import { read16, read32, write16, write32, concatBytes } from './binary.js';
import { deflateSync, inflateSync } from 'fflate';

const decoder = new TextDecoder();
const encoder = new TextEncoder();
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  CRC_TABLE[n] = c >>> 0;
}

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

export function readZip(input) {
  // Node Buffer.slice() is a view, while Uint8Array.slice() copies. Normalize
  // so edits never mutate the original ZIP through a Buffer view.
  const bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let eocd = -1;
  for (let p = bytes.length - 22; p >= Math.max(0, bytes.length - 65557); p--) {
    if (read32(view, p) === 0x06054b50 && p + 22 + read16(view, p + 20) === bytes.length) {
      eocd = p;
      break;
    }
  }
  if (eocd < 0) throw new Error('Invalid APK ZIP directory.');
  if (read16(view, eocd + 4) || read16(view, eocd + 6))
    throw new Error('Multi-disk ZIP files are unsupported.');
  const count = read16(view, eocd + 10);
  const cdAt = read32(view, eocd + 16);
  const cdSize = read32(view, eocd + 12);
  if (count === 0xffff || cdAt === 0xffffffff || cdSize === 0xffffffff)
    throw new Error('ZIP64 APKs are unsupported.');
  if (cdAt + cdSize > eocd) throw new Error('Invalid APK ZIP offsets.');
  const entries = [];
  let at = cdAt;
  for (let i = 0; i < count; i++) {
    if (at + 46 > bytes.length || read32(view, at) !== 0x02014b50)
      throw new Error('Invalid APK ZIP entry.');
    const nameLen = read16(view, at + 28);
    const extraLen = read16(view, at + 30);
    const commentLen = read16(view, at + 32);
    const end = at + 46 + nameLen + extraLen + commentLen;
    if (end > eocd) throw new Error('Truncated APK ZIP entry.');
    const nameBytes = bytes.slice(at + 46, at + 46 + nameLen);
    const name = decoder.decode(nameBytes);
    const localAt = read32(view, at + 42);
    if (localAt + 30 > cdAt || read32(view, localAt) !== 0x04034b50)
      throw new Error('Invalid APK local ZIP entry.');
    const dataAt = localAt + 30 + read16(view, localAt + 26) + read16(view, localAt + 28);
    const compressedSize = read32(view, at + 20);
    const uncompressedSize = read32(view, at + 24);
    if ([compressedSize, uncompressedSize, localAt].includes(0xffffffff))
      throw new Error('ZIP64 APK entries are unsupported.');
    if (dataAt + compressedSize > cdAt) throw new Error('Invalid APK ZIP payload.');
    const flags = read16(view, at + 8);
    if (flags & 1) throw new Error('Encrypted APK entries are unsupported.');
    const method = read16(view, at + 10);
    if (method !== 0 && method !== 8)
      throw new Error(`Unsupported APK compression method: ${method}.`);
    entries.push({
      name,
      nameBytes,
      flags,
      method,
      time: read16(view, at + 12),
      date: read16(view, at + 14),
      crc: read32(view, at + 16),
      compressedSize,
      uncompressedSize,
      compressed: bytes.subarray(dataAt, dataAt + compressedSize),
      externalAttributes: read32(view, at + 38),
    });
    at = end;
  }
  return entries;
}

export function extractEntry(entry) {
  const data = entry.method === 0 ? entry.compressed.slice() : inflateSync(entry.compressed);
  if (data.length !== entry.uncompressedSize || crc32(data) !== entry.crc)
    throw new Error(`Corrupt APK entry: ${entry.name}`);
  return data;
}

export function writeZip(entries, replacements = new Map(), { stripMetaInf = true } = {}) {
  const selected = entries.filter((entry) => !stripMetaInf || !/^META-INF\//i.test(entry.name));
  const seen = new Set(selected.map((entry) => entry.name));
  for (const [name, data] of replacements) {
    if (!seen.has(name)) {
      selected.push({
        name,
        nameBytes: encoder.encode(name),
        flags: 0x800,
        method: 8,
        time: 0,
        date: 0,
        externalAttributes: 0,
        compressed: new Uint8Array(),
        compressedSize: 0,
        uncompressedSize: 0,
        crc: 0,
      });
      seen.add(name);
    }
    if (!(data instanceof Uint8Array)) throw new Error(`Invalid replacement for ${name}.`);
  }
  if (selected.length > 65535) throw new Error('This APK has too many ZIP entries.');
  const localParts = [];
  const cdParts = [];
  let localAt = 0;
  for (const entry of selected) {
    const replacement = replacements.get(entry.name);
    const method = entry.method;
    const compressed =
      replacement === undefined
        ? entry.compressed
        : method === 0
          ? replacement
          : deflateSync(replacement, { level: 6 });
    const size = replacement === undefined ? entry.uncompressedSize : replacement.length;
    const crc = replacement === undefined ? entry.crc : crc32(replacement);
    const name = entry.nameBytes;
    const alignment = method === 0 ? (/\.so$/i.test(entry.name) ? 16384 : 4) : 1;
    let extraLen = (alignment - ((localAt + 30 + name.length) % alignment)) % alignment;
    if (extraLen > 0 && extraLen < 4) extraLen += alignment;
    const extra = new Uint8Array(extraLen);
    if (extraLen) {
      const extraView = new DataView(extra.buffer);
      write16(extraView, 0, 0xd935);
      write16(extraView, 2, extraLen - 4);
    }
    const local = new Uint8Array(30);
    const lv = new DataView(local.buffer);
    write32(lv, 0, 0x04034b50);
    write16(lv, 4, 20);
    write16(lv, 6, entry.flags & ~8);
    write16(lv, 8, method);
    write16(lv, 10, entry.time);
    write16(lv, 12, entry.date);
    write32(lv, 14, crc);
    write32(lv, 18, compressed.length);
    write32(lv, 22, size);
    write16(lv, 26, name.length);
    write16(lv, 28, extra.length);
    localParts.push(local, name, extra, compressed);
    const central = new Uint8Array(46);
    const cv = new DataView(central.buffer);
    write32(cv, 0, 0x02014b50);
    write16(cv, 4, 20);
    write16(cv, 6, 20);
    write16(cv, 8, entry.flags & ~8);
    write16(cv, 10, method);
    write16(cv, 12, entry.time);
    write16(cv, 14, entry.date);
    write32(cv, 16, crc);
    write32(cv, 20, compressed.length);
    write32(cv, 24, size);
    write16(cv, 28, name.length);
    write32(cv, 38, entry.externalAttributes);
    write32(cv, 42, localAt);
    cdParts.push(central, name);
    localAt += local.length + name.length + extra.length + compressed.length;
    if (localAt >= 0xffffffff) throw new Error('This APK exceeds the ZIP32 size limit.');
  }
  const cd = concatBytes(cdParts);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  write32(ev, 0, 0x06054b50);
  write16(ev, 8, selected.length);
  write16(ev, 10, selected.length);
  write32(ev, 12, cd.length);
  write32(ev, 16, localAt);
  return concatBytes([...localParts, cd, eocd]);
}
