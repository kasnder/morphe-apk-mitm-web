const $ = (selector) => document.querySelector(selector);
export const formatBytes = (bytes) =>
  bytes >= 1024 * 1024
    ? `${(bytes / 1024 / 1024).toFixed(1)} MB`
    : `${Math.round(bytes / 1024)} KB`;

export function render(state) {
  const { info, busy, permissionConfirmed, identity, certificate } = state;
  $('#permission-confirmed').disabled = busy || !info;
  $('#apk-input').disabled = busy && Boolean(info);
  $('#download').disabled = !info || !permissionConfirmed || busy;
  const format = info?.splitCount ? 'bundle' : 'APK';
  $('#download-label').textContent = busy ? 'Working…' : 'Patch & download ' + format;
  $('#download-arrow').hidden = busy;
  $('#file-summary').classList.toggle('hidden', !info);
  if (info) showFile(info);
  $('#ca-name').textContent = certificate
    ? certificate.name + ' · ' + formatBytes(certificate.size)
    : 'No certificate selected';
  $('#download-key').classList.toggle('hidden', !identity);
}

function showFile(info) {
  $('#file-name').textContent = info.fileName;
  $('#file-details').textContent = formatBytes(info.fileSize) + ' · ' + info.format;
  $('#package-name').textContent = info.packageName;
  $('#dex-count').textContent = info.dexCount;
  $('#min-sdk').textContent = info.minSdk;
  $('#resource-table').textContent = info.hasResourceTable ? 'Present' : 'Missing';
  $('#split-fact').classList.toggle('hidden', !info.splitCount);
  $('#split-count').textContent = info.splitCount;
}

export function showReport(result) {
  const report = $('#build-report');
  report.replaceChildren();
  const title = document.createElement('strong');
  title.textContent = 'Patch report';
  report.append(title);
  for (const line of [
    result.methodOverrides + ' Java method overrides',
    result.mapsReplaced + ' Maps key replacements',
    ...(result.splitCount ? [result.splitCount + ' signed APK splits'] : []),
  ]) {
    const row = document.createElement('span');
    row.textContent = line;
    report.append(row);
  }
  if (result.skippedMethods.length) {
    const warning = document.createElement('p');
    warning.textContent =
      result.skippedMethods.length +
      ' methods could not be safely replaced: ' +
      result.skippedMethods.join(', ');
    report.append(warning);
  }
  report.classList.remove('hidden');
}

export function setStatus(message, failed = false) {
  const el = $('#build-status');
  el.textContent = message;
  el.classList.toggle('status-error', failed);
}
export function setError(message) {
  const el = $('#upload-error');
  el.textContent = message || '';
  el.classList.toggle('hidden', !message);
}
