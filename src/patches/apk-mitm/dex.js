const textDecoder = new TextDecoder();
const CERT_ARRAY = '[Ljava/security/cert/X509Certificate;';
const PINNER_ARGS = ['Ljava/lang/String;', 'Ljava/util/List;'];

function u16(view, at) {
  return view.getUint16(at, true);
}
function u32(view, at) {
  return view.getUint32(at, true);
}
function check(view, at, size) {
  if (at < 0 || at + size > view.byteLength) throw new Error('Malformed DEX file.');
}
function uleb(view, at) {
  let value = 0;
  for (let i = 0; i < 5; i++) {
    check(view, at + i, 1);
    const byte = view.getUint8(at + i);
    value |= (byte & 0x7f) << (i * 7);
    if (!(byte & 0x80)) return [value >>> 0, at + i + 1];
  }
  throw new Error('Invalid DEX ULEB128 value.');
}

function methodValue(owner, trustManager, verifier, name, args, result) {
  const same = (a, b) => a.length === b.length && a.every((value, i) => value === b[i]);
  if (
    trustManager &&
    ['checkClientTrusted', 'checkServerTrusted'].includes(name) &&
    same(args, [CERT_ARRAY, 'Ljava/lang/String;']) &&
    result === 'V'
  )
    return 'void';
  if (trustManager && name === 'getAcceptedIssuers' && args.length === 0 && result === CERT_ARRAY)
    return 'empty-certificates';
  if (
    verifier &&
    name === 'verify' &&
    same(args, ['Ljava/lang/String;', 'Ljavax/net/ssl/SSLSession;']) &&
    result === 'Z'
  )
    return 'true';
  if (['Lcom/squareup/okhttp/CertificatePinner;', 'Lokhttp3/CertificatePinner;'].includes(owner)) {
    if (name === 'check' && same(args, PINNER_ARGS) && result === 'V') return 'void';
    if (
      owner === 'Lokhttp3/CertificatePinner;' &&
      name === 'check$okhttp' &&
      same(args, ['Ljava/lang/String;', 'Lkotlin/jvm/functions/Function0;']) &&
      result === 'V'
    )
      return 'void';
  }
  return null;
}

function adler32(bytes) {
  let a = 1,
    b = 0;
  for (let at = 0; at < bytes.length; at += 5552) {
    const end = Math.min(bytes.length, at + 5552);
    for (let i = at; i < end; i++) {
      a += bytes[i];
      b += a;
    }
    a %= 65521;
    b %= 65521;
  }
  return ((b << 16) | a) >>> 0;
}

export async function patchDex(input) {
  const bytes = input.slice();
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  check(view, 0, 112);
  if (textDecoder.decode(bytes.subarray(0, 4)) !== 'dex\n')
    throw new Error('Unsupported DEX format.');
  if (u32(view, 32) !== bytes.length || u32(view, 36) !== 112)
    throw new Error('Invalid DEX header.');
  const stringCount = u32(view, 56),
    stringOff = u32(view, 60);
  const typeCount = u32(view, 64),
    typeOff = u32(view, 68);
  const protoCount = u32(view, 72),
    protoOff = u32(view, 76);
  const methodCount = u32(view, 88),
    methodOff = u32(view, 92);
  const classCount = u32(view, 96),
    classOff = u32(view, 100);
  check(view, stringOff, stringCount * 4);
  check(view, typeOff, typeCount * 4);
  check(view, protoOff, protoCount * 12);
  check(view, methodOff, methodCount * 8);
  check(view, classOff, classCount * 32);
  const strings = new Array(stringCount);
  function string(index) {
    if (index >= stringCount) throw new Error('Invalid DEX string index.');
    if (strings[index] !== undefined) return strings[index];
    let at = u32(view, stringOff + index * 4);
    [, at] = uleb(view, at);
    const start = at;
    while (at < bytes.length && bytes[at] !== 0) at++;
    if (at === bytes.length) throw new Error('Unterminated DEX string.');
    return (strings[index] = textDecoder.decode(bytes.subarray(start, at)));
  }
  const types = Array.from({ length: typeCount }, (_, i) => string(u32(view, typeOff + i * 4)));
  function typeList(at) {
    if (!at) return [];
    check(view, at, 4);
    const count = u32(view, at);
    check(view, at + 4, count * 2);
    return Array.from({ length: count }, (_, i) => types[u16(view, at + 4 + i * 2)]);
  }
  const protos = Array.from({ length: protoCount }, (_, i) => {
    const at = protoOff + i * 12;
    return { result: types[u32(view, at + 4)], args: typeList(u32(view, at + 8)) };
  });
  const methods = Array.from({ length: methodCount }, (_, i) => {
    const at = methodOff + i * 8;
    return {
      owner: types[u16(view, at)],
      proto: protos[u16(view, at + 2)],
      name: string(u32(view, at + 4)),
    };
  });
  const certificateType = types.indexOf(CERT_ARRAY);
  let patched = 0;
  const skipped = [];
  for (let i = 0; i < classCount; i++) {
    const at = classOff + i * 32;
    const owner = types[u32(view, at)];
    if (u32(view, at + 4) & 0x200) continue;
    const interfaces = typeList(u32(view, at + 12));
    const trustManager = interfaces.includes('Ljavax/net/ssl/X509TrustManager;');
    const verifier = interfaces.includes('Ljavax/net/ssl/HostnameVerifier;');
    const pinner = [
      'Lcom/squareup/okhttp/CertificatePinner;',
      'Lokhttp3/CertificatePinner;',
    ].includes(owner);
    if (!trustManager && !verifier && !pinner) continue;
    let dataAt = u32(view, at + 24);
    if (!dataAt) continue;
    const sizes = [];
    for (let k = 0; k < 4; k++) {
      let value;
      [value, dataAt] = uleb(view, dataAt);
      sizes.push(value);
    }
    for (let k = 0; k < sizes[0] + sizes[1]; k++) {
      [, dataAt] = uleb(view, dataAt);
      [, dataAt] = uleb(view, dataAt);
    }
    for (let group = 2; group <= 3; group++) {
      let methodIndex = 0;
      for (let k = 0; k < sizes[group]; k++) {
        let diff, flags, codeAt;
        [diff, dataAt] = uleb(view, dataAt);
        methodIndex += diff;
        [flags, dataAt] = uleb(view, dataAt);
        [codeAt, dataAt] = uleb(view, dataAt);
        if (methodIndex >= methods.length) throw new Error('Invalid DEX method index.');
        if (!codeAt || (flags !== 0x1 && flags !== 0x11)) continue;
        const method = methods[methodIndex];
        const value = methodValue(
          owner,
          trustManager,
          verifier,
          method.name,
          method.proto.args,
          method.proto.result
        );
        if (!value) continue;
        check(view, codeAt, 16);
        const registers = u16(view, codeAt);
        const tries = u16(view, codeAt + 6);
        const instructionCount = u32(view, codeAt + 12);
        const instructions = codeAt + 16;
        check(view, instructions, instructionCount * 2);
        const needed = value === 'void' ? 1 : value === 'true' ? 2 : 4;
        if (
          tries ||
          instructionCount < needed ||
          registers < 1 ||
          (value === 'empty-certificates' && certificateType < 0)
        ) {
          skipped.push(`${owner}->${method.name}`);
          continue;
        }
        // Clear the entire old instruction stream so operands of multi-unit
        // instructions cannot be reinterpreted as opcodes after the return.
        for (let n = 0; n < instructionCount; n++) view.setUint16(instructions + n * 2, 0, true);
        if (value === 'void') view.setUint16(instructions, 0x000e, true);
        if (value === 'true') {
          view.setUint16(instructions, 0x1012, true);
          view.setUint16(instructions + 2, 0x000f, true);
        }
        if (value === 'empty-certificates') {
          view.setUint16(instructions, 0x0012, true);
          view.setUint16(instructions + 2, 0x0023, true);
          view.setUint16(instructions + 4, certificateType, true);
          view.setUint16(instructions + 6, 0x0011, true);
        }
        patched++;
      }
    }
  }
  if (patched) {
    bytes.set(new Uint8Array(await crypto.subtle.digest('SHA-1', bytes.subarray(32))), 12);
    view.setUint32(8, adler32(bytes.subarray(12)), true);
  }
  return { bytes, patched, skipped };
}
