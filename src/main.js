import { strToU8, zipSync } from 'fflate';
import { generateSigningIdentity, parseSigningIdentity, signPatchedApk } from './core/index.js';
import { patchUnsignedApk, patchAndSignBundle } from './patches/apk-mitm/index.js';
import networkConfigUrl from './patches/apk-mitm/assets/nsc_mitm.bin?url';
import networkConfigWithCaUrl from './patches/apk-mitm/assets/nsc_mitm_ca.bin?url';
import '@fontsource/dm-sans/400.css';
import '@fontsource/dm-sans/700.css';
import '@fontsource/dm-mono/400.css';
import '@fontsource/dm-mono/500.css';
import '@fontsource/space-grotesk/400.css';
import '@fontsource/space-grotesk/600.css';
import '@fontsource/space-grotesk/700.css';
import './style.css';
import { bindSelection } from './selection.js';
import { render, showReport, setStatus, setError, formatBytes } from './view.js';

const $ = (selector) => document.querySelector(selector);
const state = {
  file: null,
  info: null,
  certificate: null,
  savedKey: null,
  savedCert: null,
  permissionConfirmed: false,
  busy: false,
  result: null,
  identity: null,
};

const safeName = (name) => name.replace(/[^a-zA-Z0-9._-]/g, '_');

function downloadBytes(bytes, name, mime) {
  const blob = new Blob([bytes], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

const nextFrame = () => new Promise((resolve) => setTimeout(resolve, 0));

bindSelection(state);

$('#ca-input').addEventListener('change', (event) => {
  const file = event.target.files[0] || null;
  if (file && !/\.(pem|der)$/i.test(file.name)) {
    setError('Certificate must be a .pem or .der file.');
    event.target.value = '';
    state.certificate = null;
  } else {
    state.certificate = file;
    setError('');
  }
  render(state);
});
$('#key-input').addEventListener('change', (event) => {
  state.savedKey = event.target.files[0] || null;
});
$('#cert-input').addEventListener('change', (event) => {
  state.savedCert = event.target.files[0] || null;
});
$('#download').addEventListener('click', async () => {
  if (!state.file || !state.permissionConfirmed || state.busy) return;
  state.busy = true;
  state.result = null;
  state.identity = null;
  $('#build-report').classList.add('hidden');
  render(state);
  try {
    setStatus('Reading APK and rewriting resources…');
    await nextFrame();
    const [normalResponse, caResponse] = await Promise.all([
      fetch(networkConfigUrl),
      fetch(networkConfigWithCaUrl),
    ]);
    if (!normalResponse.ok || !caResponse.ok)
      throw new Error('Could not load compiled network security templates.');
    const certificate = state.certificate
      ? new Uint8Array(await state.certificate.arrayBuffer())
      : null;
    const options = {
      networkConfig: new Uint8Array(await normalResponse.arrayBuffer()),
      networkConfigWithCa: new Uint8Array(await caResponse.arrayBuffer()),
      certificate,
      certificateExtension: state.certificate?.name.split('.').pop().toLowerCase() || null,
      debuggable: $('#debuggable').checked,
      mapsApiKey: $('#maps-key').value.trim(),
    };
    const input = new Uint8Array(await state.file.arrayBuffer());
    setStatus('Generating a new signing key…');
    await nextFrame();
    if (Boolean(state.savedKey) !== Boolean(state.savedCert))
      throw new Error('Select both the saved private key and signing certificate.');
    const identity = state.savedKey
      ? parseSigningIdentity(await state.savedKey.text(), await state.savedCert.text())
      : generateSigningIdentity('Morphe Browser Patch');
    let result, output, extension, mime;
    if (state.info.splitCount) {
      result = await patchAndSignBundle(input, options, identity, (message) => setStatus(message));
      output = result.signedBundle;
      extension = 'apks';
      mime = 'application/zip';
    } else {
      setStatus('Rewriting resources and DEX methods…');
      await nextFrame();
      result = await patchUnsignedApk(input, options);
      setStatus('Signing patched APK…');
      await nextFrame();
      output = await signPatchedApk(result.unsignedApk, identity);
      extension = 'apk';
      mime = 'application/vnd.android.package-archive';
    }
    state.result = result;
    state.identity = identity;
    downloadBytes(output, safeName(result.packageName) + '-mitm-patched.' + extension, mime);
    setStatus(
      'Done. Downloaded ' + formatBytes(output.length) + ' patched ' + extension.toUpperCase() + '.'
    );
    showReport(result);
  } catch (error) {
    setStatus(error.message || 'Could not patch this APK.', true);
  } finally {
    state.busy = false;
    render(state);
  }
});
$('#download-key').addEventListener('click', () => {
  if (!state.identity || !state.result) return;
  const files = {
    'signing-key.pem': strToU8(state.identity.privateKeyPem),
    'signing-certificate.pem': strToU8(state.identity.certificatePem),
    'README.txt': strToU8(
      'Keep the private key secret. This key and certificate can sign later builds of this patched app. They cannot reproduce the original developer signature.\n'
    ),
  };
  downloadBytes(
    zipSync(files),
    safeName(state.result.packageName) + '-signing-identity.zip',
    'application/zip'
  );
});
render(state);
