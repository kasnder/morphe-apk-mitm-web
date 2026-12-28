import { unzipSync } from 'fflate';
import { parseManifest } from './manifest.js';

export { parseManifest };

export async function inspectApk(file) {
  if (!/\.(apk|apks)$/i.test(file.name)) throw new Error('Choose an .apk or .apks file.');
  if (file.size > 512 * 1024 * 1024)
    throw new Error('This browser workspace accepts files up to 512 MB.');
  let bytes = new Uint8Array(await file.arrayBuffer());
  let splitCount = 0;
  let source = file.name;
  if (/\.apks$/i.test(file.name)) {
    const bundle = unzipSync(bytes, {
      filter: (entry) => {
        if (entry.name === 'toc.pb') {
          throw new Error(
            'Bundletool .apks archives are unsupported. Export a flat SAI .apks bundle.'
          );
        }
        if (!/\.apk$/i.test(entry.name)) return false;
        splitCount++;
        return /(^|\/)base(?:\.apk|[-_][^/]*\.apk)$/i.test(entry.name);
      },
    });
    const names = Object.keys(bundle);
    const base = names.find((name) => /(^|\/)base\.apk$/i.test(name)) || names[0];
    if (!base) throw new Error('No base APK was found in the .apks bundle.');
    bytes = bundle[base];
    source = base;
  }
  let dexCount = 0;
  let hasResourceTable = false;
  const files = unzipSync(bytes, {
    filter: (entry) => {
      if (/^classes\d*\.dex$/.test(entry.name)) dexCount++;
      if (entry.name === 'resources.arsc') hasResourceTable = true;
      return entry.name === 'AndroidManifest.xml';
    },
  });
  if (!files['AndroidManifest.xml'])
    throw new Error('The APK does not contain AndroidManifest.xml.');
  return {
    ...parseManifest(files['AndroidManifest.xml']),
    fileName: file.name,
    source,
    fileSize: file.size,
    dexCount,
    hasResourceTable,
    splitCount,
  };
}
