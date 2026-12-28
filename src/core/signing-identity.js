import forge from 'node-forge';

export function generateSigningIdentity(commonName = 'Browser APK Patch') {
  const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  const serial = crypto.getRandomValues(new Uint8Array(16));
  serial[0] &= 0x7f;
  serial[15] ||= 1;
  cert.serialNumber = Array.from(serial, (byte) => byte.toString(16).padStart(2, '0')).join('');
  cert.validity.notBefore = new Date(Date.now() - 86400000);
  cert.validity.notAfter = new Date(Date.now() + 20 * 365 * 86400000);
  cert.setSubject([{ name: 'commonName', value: commonName }]);
  cert.setIssuer(cert.subject.attributes);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  return {
    privateKeyPem: forge.pki.privateKeyInfoToPem(
      forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(keys.privateKey))
    ),
    certificatePem: forge.pki.certificateToPem(cert),
  };
}

export function parseSigningIdentity(privateKeyPem, certificatePem) {
  try {
    const key = forge.pki.privateKeyFromPem(privateKeyPem);
    const cert = forge.pki.certificateFromPem(certificatePem);
    if (key.n.compareTo(cert.publicKey.n) !== 0 || key.e.compareTo(cert.publicKey.e) !== 0) {
      throw new Error('The key and certificate do not match.');
    }
    return { privateKeyPem, certificatePem };
  } catch (error) {
    if (error.message === 'The key and certificate do not match.') throw error;
    throw new Error(
      'The signing identity must contain a valid RSA private key and matching X.509 certificate.'
    );
  }
}
