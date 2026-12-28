import { ApkEditor } from './apk-editor.js';
import { parseManifest } from './apk.js';
import { readZip, extractEntry, writeZip } from './zip-editor.js';
import { signPageAlignedApk } from './sign-apk.js';

/** Patch contract: patchBase(editor, options) and optional patchSplit(editor, options). */
export async function patchUnsignedApk(input, patch, options = {}, { role = 'base' } = {}) {
  if (!patch || typeof patch.patchBase !== 'function')
    throw new Error('Patch must provide patchBase.');
  if (role !== 'base' && role !== 'split') throw new Error('Unknown APK role.');
  const editor = new ApkEditor(input);
  const apply = role === 'base' ? patch.patchBase : patch.patchSplit;
  const report = typeof apply === 'function' ? (await apply(editor, options)) || {} : {};
  const metadata = role === 'base' ? parseManifest(editor.read('AndroidManifest.xml')) : null;
  return { unsignedApk: editor.build(), metadata, report };
}

export async function patchAndSignBundle(input, patch, options, identity, onProgress = () => {}) {
  const entries = readZip(input);
  if (entries.some((entry) => entry.name === 'toc.pb')) {
    throw new Error('Bundletool .apks archives are unsupported. Export a flat SAI .apks bundle.');
  }
  const apks = entries.filter((entry) => /\.apk$/i.test(entry.name));
  const base =
    apks.find((entry) => /(^|\/)base\.apk$/i.test(entry.name)) ||
    apks.find((entry) => /(^|\/)base[-_][^/]*\.apk$/i.test(entry.name));
  if (!base) throw new Error('No base APK was found in the split bundle.');
  const replacements = new Map();
  const reports = [];
  let packageName = '';
  for (let i = 0; i < apks.length; i++) {
    const apk = apks[i];
    onProgress('Patching and signing split ' + (i + 1) + ' of ' + apks.length + '…');
    const result = await patchUnsignedApk(extractEntry(apk), patch, options, {
      role: apk === base ? 'base' : 'split',
    });
    if (apk === base) packageName = result.metadata.packageName;
    reports.push({ name: apk.name, report: result.report });
    replacements.set(apk.name, await signPageAlignedApk(result.unsignedApk, identity));
  }
  return {
    signedBundle: writeZip(entries, replacements, { stripMetaInf: false }),
    packageName,
    splitCount: apks.length,
    reports,
  };
}
