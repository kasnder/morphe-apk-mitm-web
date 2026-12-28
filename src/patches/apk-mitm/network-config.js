export function setCustomCaReference(template, resourceId) {
  const bytes = template.slice();
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint16(0, true) !== 3 || view.getUint32(4, true) !== bytes.length)
    throw new Error('Invalid compiled network config template.');
  let at = view.getUint16(2, true);
  let replaced = 0;
  while (at + 8 <= bytes.length) {
    const type = view.getUint16(at, true);
    const size = view.getUint32(at + 4, true);
    if (size < view.getUint16(at + 2, true) || at + size > bytes.length)
      throw new Error('Invalid network config chunk.');
    if (type === 0x0102) {
      const start = at + 16 + view.getUint16(at + 24, true);
      const width = view.getUint16(at + 26, true);
      const count = view.getUint16(at + 28, true);
      if (width !== 20 || start + count * width > at + size)
        throw new Error('Invalid network config attributes.');
      for (let i = 0; i < count; i++) {
        const attr = start + i * width;
        if (view.getUint8(attr + 15) === 1 && view.getUint32(attr + 16, true) === 0x7f010000) {
          view.setUint32(attr + 16, resourceId, true);
          replaced++;
        }
      }
    }
    at += size;
  }
  if (replaced !== 1) throw new Error('Compiled network config has no custom CA placeholder.');
  return bytes;
}
