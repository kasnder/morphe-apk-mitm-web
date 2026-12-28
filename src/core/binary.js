export function read16(view, at) {
  return view.getUint16(at, true);
}

export function read32(view, at) {
  return view.getUint32(at, true);
}

function viewOf(target) {
  return target instanceof DataView
    ? target
    : new DataView(target.buffer, target.byteOffset, target.byteLength);
}

export function write16(target, offset, value) {
  viewOf(target).setUint16(offset, value, true);
}

export function write32(target, offset, value) {
  viewOf(target).setUint32(offset, value, true);
}

export function concatBytes(parts) {
  const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let at = 0;
  for (const part of parts) {
    result.set(part, at);
    at += part.length;
  }
  return result;
}
