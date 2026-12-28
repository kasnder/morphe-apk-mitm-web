import forge from 'node-forge';
import { parseManifest } from '../../core/apk.js';
import {
  patchUnsignedApk as applyPatchToApk,
  patchAndSignBundle as applyPatchToBundle,
} from '../../core/patcher.js';
import { addFileResource, uniqueResourcePath } from '../../core/resources.js';
import { patchDex } from './dex.js';
import { editManifest } from './manifest-edit.js';
import { setCustomCaReference } from './network-config.js';

async function patchDexEntries(editor) {
  let methodOverrides = 0;
  const skippedMethods = [];
  for (const name of editor.names()) {
    if (!/^classes\d*\.dex$/.test(name)) continue;
    const result = await patchDex(editor.read(name));
    if (result.patched) editor.replace(name, result.bytes);
    methodOverrides += result.patched;
    skippedMethods.push(...result.skipped.map((method) => `${name}: ${method}`));
  }
  return { methodOverrides, skippedMethods };
}

/** Only this module knows the network configuration and certificate-check replacements. */
export const apkMitmPatch = {
  async patchBase(
    editor,
    {
      networkConfig,
      networkConfigWithCa,
      certificate = null,
      certificateExtension = null,
      debuggable = false,
      mapsApiKey = '',
    }
  ) {
    const manifest = editor.read('AndroidManifest.xml');
    const originalTable = editor.read('resources.arsc');
    if (!manifest || !originalTable)
      throw new Error('APK must contain AndroidManifest.xml and resources.arsc.');
    const info = parseManifest(manifest);
    if (info.format !== 'binary XML')
      throw new Error('The APK manifest must use Android binary XML.');
    const xmlResource = uniqueResourcePath(editor.names(), 'morphe_nsc_mitm', 'xml');
    let table = addFileResource(originalTable, 'xml', xmlResource.name, xmlResource.path);
    const configId = table.id;
    let config = networkConfig;
    if (certificate) {
      if (!['pem', 'der'].includes(certificateExtension))
        throw new Error('Certificate must be PEM or DER.');
      if (certificate.length === 0 || certificate.length > 1024 * 1024)
        throw new Error('Certificate must be between 1 byte and 1 MB.');
      try {
        if (certificateExtension === 'pem')
          forge.pki.certificateFromPem(new TextDecoder().decode(certificate));
        else
          forge.pki.certificateFromAsn1(
            forge.asn1.fromDer(
              Array.from(certificate, (byte) => String.fromCharCode(byte)).join('')
            )
          );
      } catch {
        throw new Error('The selected CA file is not a valid X.509 certificate.');
      }
      const caResource = uniqueResourcePath(
        editor.names(),
        'morphe_custom_ca',
        certificateExtension
      );
      table = addFileResource(table.bytes, 'raw', caResource.name, caResource.path);
      config = setCustomCaReference(networkConfigWithCa, table.id);
      editor.replace(caResource.path, certificate);
    }
    editor.replace('resources.arsc', table.bytes);
    editor.replace(xmlResource.path, config);
    const modifiedManifest = editManifest(manifest, {
      networkSecurityConfigId: configId,
      debuggable,
      mapsApiKey,
    });
    editor.replace('AndroidManifest.xml', modifiedManifest.bytes);
    return { ...(await patchDexEntries(editor)), mapsReplaced: modifiedManifest.mapsReplaced };
  },
  async patchSplit(editor) {
    return patchDexEntries(editor);
  },
};

export async function patchUnsignedApk(input, options) {
  const result = await applyPatchToApk(input, apkMitmPatch, options);
  return {
    unsignedApk: result.unsignedApk,
    packageName: result.metadata.packageName,
    minSdk: result.metadata.minSdk,
    ...result.report,
  };
}

export async function patchAndSignBundle(input, options, identity, onProgress = () => {}) {
  const result = await applyPatchToBundle(input, apkMitmPatch, options, identity, onProgress);
  const methodOverrides = result.reports.reduce(
    (total, item) => total + item.report.methodOverrides,
    0
  );
  const skippedMethods = result.reports.flatMap((item) =>
    item.report.skippedMethods.map((method) => `${item.name}: ${method}`)
  );
  const mapsReplaced =
    result.reports.find((item) => /(^|\/)base(?:\.apk|[-_][^/]*\.apk)$/i.test(item.name))?.report
      .mapsReplaced || 0;
  return {
    signedBundle: result.signedBundle,
    packageName: result.packageName,
    splitCount: result.splitCount,
    methodOverrides,
    skippedMethods,
    mapsReplaced,
  };
}
