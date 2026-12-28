import { inspectApk } from './core/apk.js';
import { render, setStatus, setError } from './view.js';

export function bindSelection(state) {
  const $ = (selector) => document.querySelector(selector);
  let selection = 0;

  async function setApk(file) {
    if (!file || (state.busy && state.info)) return;
    const current = ++selection;
    state.file = null;
    state.busy = true;
    state.info = null;
    state.permissionConfirmed = false;
    $('#permission-confirmed').checked = false;
    state.result = null;
    state.identity = null;
    $('#build-report').classList.add('hidden');
    setError('');
    $('#dropzone strong').textContent = 'Inspecting package…';
    render(state);
    try {
      const info = await inspectApk(file);
      if (current !== selection) return;
      state.info = info;
      state.file = file;
      setStatus('Confirm permission to patch this app.');
    } catch (error) {
      if (current !== selection) return;
      setError(error.message || 'Could not inspect this package.');
      setStatus('Load an APK to begin.');
    }
    if (current === selection) {
      state.busy = false;
      $('#dropzone strong').textContent = 'Drop an APK here';
      render(state);
    }
  }

  $('#apk-input').addEventListener('change', (event) => setApk(event.target.files[0]));
  $('#dropzone').addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      $('#apk-input').click();
    }
  });
  for (const name of ['dragenter', 'dragover'])
    $('#dropzone').addEventListener(name, (event) => {
      event.preventDefault();
      $('#dropzone').classList.add('dragging');
    });
  for (const name of ['dragleave', 'drop'])
    $('#dropzone').addEventListener(name, (event) => {
      event.preventDefault();
      $('#dropzone').classList.remove('dragging');
    });
  $('#dropzone').addEventListener('drop', (event) => setApk(event.dataTransfer.files[0]));
  $('#permission-confirmed').addEventListener('change', (event) => {
    if (!state.info || state.busy) return;
    state.permissionConfirmed = event.target.checked;
    setStatus(
      state.permissionConfirmed
        ? 'Ready to patch locally.'
        : 'Confirm permission to patch this app.'
    );
    render(state);
  });
}
