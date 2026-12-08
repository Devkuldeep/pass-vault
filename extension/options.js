// Options page: the one setting is the port the Pass Vault app listens on.
const api = globalThis.browser ?? globalThis.chrome;
const DEFAULT_PORT = 8787;
const $ = (selector) => document.querySelector(selector);

function setError(message) {
  $('#port-error').textContent = message;
  $('#port-error').hidden = !message;
  if (message) $('#port').setAttribute('aria-invalid', 'true');
  else $('#port').removeAttribute('aria-invalid');
}

async function onSubmit(event) {
  event.preventDefault();
  const status = $('#status');
  status.hidden = true;
  const port = Number($('#port').value.trim());
  if (!Number.isInteger(port) || port < 1 || port > 65535) return setError('Enter a port number between 1 and 65535.');
  setError('');
  await api.storage.local.set({ port });
  status.textContent = `Saved. The extension now looks for Pass Vault at http://127.0.0.1:${port}.`;
  status.hidden = false;
}

const stored = await api.storage.local.get({ port: DEFAULT_PORT });
$('#port').value = String(Number.isInteger(stored.port) ? stored.port : DEFAULT_PORT);
$('#port-form').addEventListener('submit', onSubmit);
