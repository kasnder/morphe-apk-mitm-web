import { appendPoolString, readStringPool } from '../../core/resources.js';

const ANDROID_URI = 'http://schemas.android.com/apk/res/android';
const NO_STRING = 0xffffffff;
const ATTR_IDS = { networkSecurityConfig: 0x01010527, debuggable: 0x0101000f, value: 0x01010024 };

function u16(view, at) {
  return view.getUint16(at, true);
}
function u32(view, at) {
  return view.getUint32(at, true);
}
function set16(bytes, at, n) {
  new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).setUint16(at, n, true);
}
function set32(bytes, at, n) {
  new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).setUint32(at, n, true);
}
function join(parts) {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}
function listChunks(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (u16(view, 0) !== 3 || u32(view, 4) !== bytes.length)
    throw new Error('Invalid binary Android manifest.');
  const result = [];
  let at = u16(view, 2);
  while (at + 8 <= bytes.length) {
    const size = u32(view, at + 4);
    if (size < u16(view, at + 2) || at + size > bytes.length)
      throw new Error('Malformed Android manifest chunk.');
    result.push(bytes.subarray(at, at + size));
    at += size;
  }
  if (at !== bytes.length) throw new Error('Truncated Android manifest.');
  return result;
}
function attrsOf(chunk) {
  const view = new DataView(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  const start = 16 + u16(view, 24);
  const width = u16(view, 26);
  const count = u16(view, 28);
  if (width !== 20 || start + count * width > chunk.length)
    throw new Error('Invalid manifest attribute layout.');
  return { view, start, width, count };
}
function attrValue(chunk, name, strings) {
  const { view, start, width, count } = attrsOf(chunk);
  for (let i = 0; i < count; i++) {
    const at = start + i * width;
    if (strings[u32(view, at + 4)] !== name) continue;
    const raw = u32(view, at + 8);
    return raw !== NO_STRING
      ? strings[raw]
      : view.getUint8(at + 15) === 3
        ? strings[u32(view, at + 16)]
        : null;
  }
  return null;
}
function setAttr(chunk, name, strings, namespaceIndex, type, data, rawValue = NO_STRING) {
  const { view, start, width, count } = attrsOf(chunk);
  for (let i = 0; i < count; i++) {
    const at = start + i * width;
    if (strings[u32(view, at + 4)] !== name) continue;
    const result = chunk.slice();
    set32(result, at + 8, rawValue);
    result[at + 15] = type;
    set32(result, at + 16, data);
    return result;
  }
  const nameIndex = strings.indexOf(name);
  if (nameIndex < 0) throw new Error(`Missing manifest attribute name: ${name}`);
  const attr = new Uint8Array(20);
  set32(attr, 0, namespaceIndex);
  set32(attr, 4, nameIndex);
  set32(attr, 8, rawValue);
  set16(attr, 12, 8);
  attr[15] = type;
  set32(attr, 16, data);
  const result = join([
    chunk.subarray(0, start + count * width),
    attr,
    chunk.subarray(start + count * width),
  ]);
  set16(result, 28, count + 1);
  set32(result, 4, result.length);
  return result;
}

export function editManifest(
  bytes,
  { networkSecurityConfigId, debuggable = false, mapsApiKey = '' }
) {
  const chunks = listChunks(bytes);
  const poolAt = chunks.findIndex(
    (chunk) => u16(new DataView(chunk.buffer, chunk.byteOffset, chunk.byteLength), 0) === 1
  );
  if (poolAt < 0) throw new Error('Missing manifest string pool.');
  let pool = chunks[poolAt];
  let strings = readStringPool(
    new DataView(pool.buffer, pool.byteOffset, pool.byteLength),
    pool,
    0,
    pool.length
  );
  const namespaceIndex = strings.indexOf(ANDROID_URI);
  if (namespaceIndex < 0) throw new Error('Manifest has no Android namespace.');
  const needed = ['networkSecurityConfig'];
  if (debuggable) needed.push('debuggable');
  if (mapsApiKey) needed.push('value', mapsApiKey);
  for (const value of needed) {
    if (strings.includes(value)) continue;
    pool = appendPoolString(pool, value).bytes;
    strings.push(value);
  }
  chunks[poolAt] = pool;
  let mapAt = chunks.findIndex(
    (chunk) => u16(new DataView(chunk.buffer, chunk.byteOffset, chunk.byteLength), 0) === 0x0180
  );
  let resourceMap = mapAt >= 0 ? chunks[mapAt] : new Uint8Array(8);
  if (mapAt < 0) {
    set16(resourceMap, 0, 0x0180);
    set16(resourceMap, 2, 8);
  }
  const oldMap = new DataView(resourceMap.buffer, resourceMap.byteOffset, resourceMap.byteLength);
  const mapLength = (resourceMap.length - 8) / 4;
  const maxIndex = Math.max(
    ...Object.keys(ATTR_IDS)
      .filter((name) => needed.includes(name))
      .map((name) => strings.indexOf(name))
  );
  const newMap = new Uint8Array(8 + 4 * Math.max(mapLength, maxIndex + 1));
  newMap.set(resourceMap);
  set32(newMap, 4, newMap.length);
  for (const name of Object.keys(ATTR_IDS)) {
    if (needed.includes(name)) set32(newMap, 8 + strings.indexOf(name) * 4, ATTR_IDS[name]);
  }
  if (mapAt >= 0) chunks[mapAt] = newMap;
  else {
    chunks.splice(poolAt + 1, 0, newMap);
    mapAt = poolAt + 1;
  }
  let applicationFound = false;
  let mapsReplaced = 0;
  for (let i = 0; i < chunks.length; i++) {
    const chunk = chunks[i];
    const view = new DataView(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    if (u16(view, 0) !== 0x0102) continue;
    const tag = strings[u32(view, 20)];
    if (tag === 'application') {
      let updated = setAttr(
        chunk,
        'networkSecurityConfig',
        strings,
        namespaceIndex,
        1,
        networkSecurityConfigId
      );
      if (debuggable) updated = setAttr(updated, 'debuggable', strings, namespaceIndex, 18, 1);
      chunks[i] = updated;
      applicationFound = true;
    }
    if (
      tag === 'meta-data' &&
      mapsApiKey &&
      ['com.google.android.maps.v2.API_KEY', 'com.google.android.geo.API_KEY'].includes(
        attrValue(chunk, 'name', strings)
      )
    ) {
      chunks[i] = setAttr(
        chunk,
        'value',
        strings,
        namespaceIndex,
        3,
        strings.indexOf(mapsApiKey),
        strings.indexOf(mapsApiKey)
      );
      mapsReplaced++;
    }
  }
  if (!applicationFound) throw new Error('Manifest has no application element.');
  const result = join([
    bytes.subarray(0, u16(new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength), 2)),
    ...chunks,
  ]);
  set32(result, 4, result.length);
  return { bytes: result, mapsReplaced };
}
