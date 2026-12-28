import { concatBytes } from './binary.js';
import { SigningKey, V1Signer, V2Signer, V3Signer } from 'apk_sign_ts/browser';
import { readZip, writeZip } from './zip-editor.js';

const encoder = new TextEncoder();
const magic = encoder.encode('APK Sig Block 42');

function signingBlock(v2, v3) {
  const pairs = [
    [0x7109871a, v2],
    [0xf05368c0, v3],
  ].map(([id, value]) => {
    const bytes = new Uint8Array(12 + value.length);
    const view = new DataView(bytes.buffer);
    view.setBigUint64(0, BigInt(4 + value.length), true);
    view.setUint32(8, id, true);
    bytes.set(value, 12);
    return bytes;
  });
  const size = pairs.reduce((n, pair) => n + pair.length, 0) + 8 + magic.length;
  const block = new Uint8Array(size + 8);
  const view = new DataView(block.buffer);
  view.setBigUint64(0, BigInt(size), true);
  let at = 8;
  for (const pair of pairs) {
    block.set(pair, at);
    at += pair.length;
  }
  view.setBigUint64(at, BigInt(size), true);
  block.set(magic, at + 8);
  return block;
}

export async function signPageAlignedApk(unsignedApk, identity) {
  const signingKey = SigningKey.fromPEM(identity.privateKeyPem, identity.certificatePem);
  // apk_sign_ts 1.0.1 realigns libraries to 4 KiB inside ApkSigner.sign().
  // Android's 16 KiB-page devices require 16 KiB alignment before signing.
  const aligned = writeZip(readZip(unsignedApk));
  const withJarFiles = await new V1Signer({ signingKey, schemes: [2, 3], keyName: 'CERT' }).sign(
    aligned
  );
  const withJarSignature = writeZip(readZip(withJarFiles), new Map(), { stripMetaInf: false });
  const eocdAt = withJarSignature.length - 22;
  const view = new DataView(withJarSignature.buffer, withJarSignature.byteOffset + eocdAt, 22);
  if (view.getUint32(0, true) !== 0x06054b50 || view.getUint16(20, true) !== 0) {
    throw new Error('Invalid APK ZIP directory after signing.');
  }
  const cdAt = view.getUint32(16, true);
  const cdSize = view.getUint32(12, true);
  if (cdAt + cdSize !== eocdAt) throw new Error('Invalid APK ZIP offsets after signing.');
  const digestAlgorithm = 'SHA-256';
  const { v2Value } = await new V2Signer({ signingKey, digestAlgorithm }).sign(
    withJarSignature,
    cdAt,
    eocdAt
  );
  const { v3Value } = await new V3Signer({ signingKey, digestAlgorithm }).sign(
    withJarSignature,
    cdAt,
    eocdAt
  );
  const block = signingBlock(v2Value, v3Value);
  const eocd = withJarSignature.subarray(eocdAt).slice();
  new DataView(eocd.buffer).setUint32(16, cdAt + block.length, true);
  return concatBytes([
    withJarSignature.subarray(0, cdAt),
    block,
    withJarSignature.subarray(cdAt, eocdAt),
    eocd,
  ]);
}
