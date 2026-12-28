import { readStringPool } from './string-pool.js';
import { read16, read32 } from './binary.js';

const decoder = new TextDecoder();
const NO_STRING = 0xffffffff;

const XML_DOCUMENT = 3;
const STRING_POOL = 1;
const START_ELEMENT = 0x0102;
const TYPE_REFERENCE = 1;
const TYPE_STRING = 3;
const TYPE_BOOLEAN = 18;
const TYPE_INTEGER = 16;

function ensure(view, offset, length) {
  if (offset < 0 || length < 0 || offset + length > view.byteLength) {
    throw new Error('The Android manifest is truncated or malformed.');
  }
}

function typedValue(type, data, strings) {
  if (type === TYPE_STRING) return strings[data] ?? '';
  if (type === TYPE_BOOLEAN) return data === 0 ? 'false' : 'true';
  if (type === TYPE_INTEGER) return String(data | 0);
  if (type === TYPE_REFERENCE) return `@0x${data.toString(16)}`;
  return `0x${data.toString(16)}`;
}

function parseTextManifest(bytes) {
  const xml = new DOMParser().parseFromString(decoder.decode(bytes), 'application/xml');
  if (xml.querySelector('parsererror')) throw new Error('Invalid text Android manifest.');
  const root = xml.documentElement;
  const app = root.querySelector('application');
  const usesSdk = root.querySelector('uses-sdk');
  return {
    packageName: root.getAttribute('package') || 'Unknown package',
    minSdk: usesSdk?.getAttribute('android:minSdkVersion') || '—',
    targetSdk: usesSdk?.getAttribute('android:targetSdkVersion') || '—',
    networkSecurityConfig: app?.getAttribute('android:networkSecurityConfig') || null,
    networkSecurityConfigId: null,
    debuggable: app?.getAttribute('android:debuggable') || null,
    format: 'text XML',
  };
}

function readElement(view, strings, offset, size) {
  ensure(view, offset, 36);
  const name = strings[read32(view, offset + 20)];
  const attributesStart = read16(view, offset + 24);
  const attributeSize = read16(view, offset + 26);
  const attributeCount = read16(view, offset + 28);
  if (attributeSize < 20 || attributeCount > 2000)
    throw new Error('Invalid Android manifest attributes.');
  const attributes = Object.create(null);
  for (let i = 0; i < attributeCount; i++) {
    const attributeOffset = offset + 16 + attributesStart + i * attributeSize;
    if (attributeOffset + 20 > offset + size)
      throw new Error('Truncated Android manifest attribute.');
    const key = strings[read32(view, attributeOffset + 4)];
    const raw = read32(view, attributeOffset + 8);
    const typeId = view.getUint8(attributeOffset + 15);
    const data = read32(view, attributeOffset + 16);
    const value = raw !== NO_STRING ? strings[raw] : typedValue(typeId, data, strings);
    attributes[key] = { value, type: typeId, data };
  }

  return { name, attributes };
}

function collectMetadata(result, { name, attributes }) {
  switch (name) {
    case 'manifest':
      result.packageName = attributes.package?.value || result.packageName;
      break;
    case 'uses-sdk':
      result.minSdk = attributes.minSdkVersion?.value || result.minSdk;
      result.targetSdk = attributes.targetSdkVersion?.value || result.targetSdk;
      break;
    case 'application': {
      const config = attributes.networkSecurityConfig;
      result.networkSecurityConfig = config?.value || null;
      result.networkSecurityConfigId = config?.type === TYPE_REFERENCE ? config.data : null;
      result.debuggable = attributes.debuggable?.value || null;
      break;
    }
  }
}

export function parseManifest(bytes) {
  if (bytes[0] === 0x3c) return parseTextManifest(bytes);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  ensure(view, 0, 8);
  if (read16(view, 0) !== XML_DOCUMENT)
    throw new Error('AndroidManifest.xml is not Android binary XML.');
  const declaredSize = read32(view, 4);
  if (declaredSize > bytes.length || declaredSize < 8)
    throw new Error('Invalid Android manifest size.');
  let strings = [];
  let offset = 8;
  const result = {
    packageName: 'Unknown package',
    minSdk: '—',
    targetSdk: '—',
    networkSecurityConfig: null,
    networkSecurityConfigId: null,
    debuggable: null,
    format: 'binary XML',
  };
  while (offset + 8 <= declaredSize) {
    const type = read16(view, offset);
    const headerSize = read16(view, offset + 2);
    const size = read32(view, offset + 4);
    if (size < headerSize || headerSize < 8 || offset + size > declaredSize)
      throw new Error('Invalid Android manifest chunk.');
    if (type === STRING_POOL) {
      strings = readStringPool(view, bytes, offset, offset + size, 'manifest');
    } else if (type === START_ELEMENT) {
      collectMetadata(result, readElement(view, strings, offset, size));
    }
    offset += size;
  }
  return result;
}
