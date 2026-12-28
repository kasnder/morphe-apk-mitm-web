import { read16, read32, write16, write32, concatBytes } from './binary.js';
import { readStringPool, appendPoolString } from './string-pool.js';

export { readStringPool, appendPoolString };

function check(view, offset, length) {
  if (offset < 0 || offset + length > view.byteLength)
    throw new Error('Malformed Android resource table.');
}

function chunks(view, start, end) {
  const result = [];
  let at = start;
  while (at + 8 <= end) {
    const type = read16(view, at);
    const headerSize = read16(view, at + 2);
    const size = read32(view, at + 4);
    if (headerSize < 8 || size < headerSize || at + size > end)
      throw new Error('Malformed Android resource chunk.');
    result.push({ type, at, size, headerSize });
    at += size;
  }
  if (at !== end) throw new Error('Truncated Android resource chunk.');
  return result;
}

function entry(keyIndex, pathIndex) {
  const result = new Uint8Array(16);
  write16(result, 0, 8);
  write32(result, 4, keyIndex);
  write16(result, 8, 8);
  result[11] = 3;
  write32(result, 12, pathIndex);
  return result;
}

function addToTypeSpec(bytes) {
  const result = concatBytes([bytes, new Uint8Array(4)]);
  write32(result, 4, result.length);
  write32(
    result,
    12,
    read32(new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength), 12) + 1
  );
  return result;
}

function addToType(bytes, newEntryId, keyIndex, pathIndex, selected) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const headerSize = read16(view, 2);
  const flags = bytes[9];
  const oldCount = read32(view, 12);
  const dataStart = read32(view, 16);
  const data = bytes.subarray(dataStart);
  const pad = selected ? new Uint8Array((4 - (data.length % 4)) % 4) : new Uint8Array();
  if (flags & 1) {
    if (!selected) return bytes;
    const newOffset = data.length + pad.length;
    if (newOffset / 4 > 0xffff) throw new Error('Sparse Android XML type is too large to extend.');
    const header = bytes.slice(0, headerSize);
    write32(header, 12, oldCount + 1);
    write32(header, 16, dataStart + 4);
    const pair = new Uint8Array(4);
    write16(pair, 0, newEntryId);
    write16(pair, 2, newOffset / 4);
    const result = concatBytes([
      header,
      bytes.subarray(headerSize, dataStart),
      pair,
      data,
      pad,
      entry(keyIndex, pathIndex),
    ]);
    write32(result, 4, result.length);
    return result;
  }
  const newCount = Math.max(oldCount, newEntryId + 1);
  const offsets = new Uint8Array(newCount * 4);
  offsets.fill(0xff);
  offsets.set(bytes.subarray(headerSize, headerSize + oldCount * 4));
  if (selected) write32(offsets, newEntryId * 4, data.length + pad.length);
  const header = bytes.slice(0, headerSize);
  write32(header, 12, newCount);
  write32(header, 16, headerSize + offsets.length);
  const result = concatBytes([
    header,
    offsets,
    data,
    pad,
    selected ? entry(keyIndex, pathIndex) : new Uint8Array(),
  ]);
  write32(result, 4, result.length);
  return result;
}

function newTypeSpec(typeId) {
  const result = new Uint8Array(20);
  write16(result, 0, 0x0202);
  write16(result, 2, 16);
  write32(result, 4, 20);
  result[8] = typeId;
  write32(result, 12, 1);
  return result;
}

function newType(typeId, keyIndex, pathIndex) {
  const result = new Uint8Array(104);
  write16(result, 0, 0x0201);
  write16(result, 2, 84);
  write32(result, 4, result.length);
  result[8] = typeId;
  write32(result, 12, 1);
  write32(result, 16, 88);
  write32(result, 20, 64); // Default ResTable_config.
  result.set(entry(keyIndex, pathIndex), 88);
  return result;
}

export function addFileResource(bytes, typeName, resourceName, path) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (read16(view, 0) !== 0x0002 || read32(view, 4) > bytes.length)
    throw new Error('Invalid resources.arsc table.');
  const rootHeader = bytes.slice(0, read16(view, 2));
  const rootChunks = chunks(view, rootHeader.length, read32(view, 4));
  const global = rootChunks.find((chunk) => chunk.type === 0x0001);
  const pkg = rootChunks.find(
    (chunk) => chunk.type === 0x0200 && read32(view, chunk.at + 8) === 0x7f
  );
  if (!global || !pkg) throw new Error('The APK does not have a standard app resource package.');
  const globalPool = appendPoolString(bytes.subarray(global.at, global.at + global.size), path);
  const packageHeader = bytes.slice(pkg.at, pkg.at + pkg.headerSize);
  const packageView = new DataView(packageHeader.buffer);
  const packageChildren = chunks(view, pkg.at + pkg.headerSize, pkg.at + pkg.size);
  const typeStringsAt = pkg.at + read32(view, pkg.at + 268);
  const keyStringsAt = pkg.at + read32(view, pkg.at + 276);
  const typeChunk = packageChildren.find((chunk) => chunk.at === typeStringsAt);
  const keyChunk = packageChildren.find((chunk) => chunk.at === keyStringsAt);
  if (!typeChunk || !keyChunk) throw new Error('Invalid app resource string pools.');
  const typePool = appendPoolString(
    bytes.subarray(typeChunk.at, typeChunk.at + typeChunk.size),
    typeName
  );
  const keyPool = appendPoolString(
    bytes.subarray(keyChunk.at, keyChunk.at + keyChunk.size),
    resourceName
  );
  const typeIdOffset = pkg.headerSize >= 288 ? read32(view, pkg.at + 284) : 0;
  const typeId = typePool.index + 1;
  const resourceTypeId = typeId + typeIdOffset;
  if (resourceTypeId > 255) throw new Error('No Android resource type ID is available.');
  const spec = packageChildren.find(
    (chunk) => chunk.type === 0x0202 && bytes[chunk.at + 8] === typeId
  );
  const newEntryId = spec ? read32(view, spec.at + 12) : 0;
  if (newEntryId > 65535) throw new Error('No Android resource entry ID is available.');
  const typeChunks = packageChildren.filter(
    (chunk) => chunk.type === 0x0201 && bytes[chunk.at + 8] === typeId
  );
  const selectedType =
    typeChunks.find((chunk) => {
      const configSize = read32(view, chunk.at + 20);
      return bytes.subarray(chunk.at + 24, chunk.at + 20 + configSize).every((byte) => byte === 0);
    }) || typeChunks[0];
  const childParts = [];
  let cursor = packageHeader.length;
  for (const chunk of packageChildren) {
    let data = bytes.subarray(chunk.at, chunk.at + chunk.size);
    if (chunk.at === typeChunk.at) {
      data = typePool.bytes;
      write32(packageHeader, 268, cursor);
    }
    if (chunk.at === keyChunk.at) {
      data = keyPool.bytes;
      write32(packageHeader, 276, cursor);
    }
    if (chunk.at === spec?.at) data = addToTypeSpec(data);
    if (chunk.type === 0x0201 && bytes[chunk.at + 8] === typeId)
      data = addToType(
        data,
        newEntryId,
        keyPool.index,
        globalPool.index,
        chunk.at === selectedType?.at
      );
    childParts.push(data);
    cursor += data.length;
  }
  if (!spec) childParts.push(newTypeSpec(typeId), newType(typeId, keyPool.index, globalPool.index));
  packageView.setUint32(272, Math.max(read32(view, pkg.at + 272), typeId), true);
  packageView.setUint32(280, Math.max(read32(view, pkg.at + 280), keyPool.index + 1), true);
  const rebuiltPackage = concatBytes([packageHeader, ...childParts]);
  write32(rebuiltPackage, 4, rebuiltPackage.length);
  const rootParts = rootChunks.map((chunk) =>
    chunk.at === global.at
      ? globalPool.bytes
      : chunk.at === pkg.at
        ? rebuiltPackage
        : bytes.subarray(chunk.at, chunk.at + chunk.size)
  );
  const result = concatBytes([rootHeader, ...rootParts]);
  write32(result, 4, result.length);
  const id = (0x7f << 24) | (resourceTypeId << 16) | newEntryId;
  return { bytes: result, id: id >>> 0 };
}

export function findResourcePath(bytes, resourceId) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  check(view, 0, 12);
  if (read16(view, 0) !== 0x0002) throw new Error('The APK has no valid resources.arsc table.');
  const rootSize = read32(view, 4);
  if (rootSize > bytes.length) throw new Error('Truncated resources.arsc table.');
  const rootChunks = chunks(view, read16(view, 2), rootSize);
  const global = rootChunks.find((chunk) => chunk.type === 0x0001);
  if (!global) throw new Error('Missing resource path strings.');
  const globalStrings = readStringPool(view, bytes, global.at, global.at + global.size);
  const packageId = resourceId >>> 24;
  const typeId = (resourceId >>> 16) & 0xff;
  const entryId = resourceId & 0xffff;
  for (const pkg of rootChunks.filter((chunk) => chunk.type === 0x0200)) {
    if (read32(view, pkg.at + 8) !== packageId) continue;
    const typeIdOffset = pkg.headerSize >= 288 ? read32(view, pkg.at + 284) : 0;
    for (const chunk of chunks(view, pkg.at + pkg.headerSize, pkg.at + pkg.size)) {
      if (chunk.type !== 0x0201 || bytes[chunk.at + 8] + typeIdOffset !== typeId) continue;
      const flags = bytes[chunk.at + 9];
      const count = read32(view, chunk.at + 12);
      const entriesStart = read32(view, chunk.at + 16);
      let entryOffset = 0xffffffff;
      if (flags & 1) {
        for (let i = 0; i < count; i++) {
          const p = chunk.at + chunk.headerSize + i * 4;
          check(view, p, 4);
          if (read16(view, p) === entryId) {
            entryOffset = read16(view, p + 2) * 4;
            break;
          }
        }
      } else if (entryId < count) {
        const p = chunk.at + chunk.headerSize + entryId * 4;
        check(view, p, 4);
        entryOffset = read32(view, p);
      }
      if (entryOffset === 0xffffffff) continue;
      const p = chunk.at + entriesStart + entryOffset;
      if (p + 16 > chunk.at + chunk.size) throw new Error('Invalid resource entry offset.');
      if (read16(view, p + 2) & 1) continue;
      const value = p + read16(view, p);
      if (value + 8 > chunk.at + chunk.size) throw new Error('Invalid resource value.');
      if (bytes[value + 3] !== 3) continue;
      const path = globalStrings[read32(view, value + 4)];
      if (path) return path;
    }
  }
  return null;
}

export function uniqueResourcePath(existingPaths, prefix, extension) {
  const names = new Set(existingPaths);
  for (let n = 0; n < 1000; n++) {
    const name = n ? `${prefix}_${n}` : prefix;
    const path = `res/${extension === 'xml' ? 'xml' : 'raw'}/${name}.${extension}`;
    if (!names.has(path)) return { name, path };
  }
  throw new Error('Could not allocate a unique Android resource path.');
}
