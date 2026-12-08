// Pass Vault extension popup.
//
// Reads the encrypted sync file from the Pass Vault server on this computer, decrypts it
// here with the master password, and fills a login into the active tab when asked.
// Nothing is filled without a click, and only into a page whose address matches the login.

import { unlockVault, openWithSession, sameKdf, parseEnvelope, bytesToBase64, base64ToBytes, VaultError } from './lib/crypto.js';
import { pageInfo, matchKind, usableEntries, splitEntries, searchEntries } from './match.js';
import { fillLogin } from './fill.js';

const api = globalThis.browser ?? globalThis.chrome;
const DEFAULT_PORT = 8787;
const KEEP_MINUTES = 5;
const LOCK_ALARM = 'pass-vault-lock';

const $ = (selector) => document.querySelector(selector);

const state = {
  port: DEFAULT_PORT,
  tab: null,
  page: null, // pageInfo of the active tab, or null when it is not a web page
  envelope: null,
  entries: [],
  statusTimer: null,
  confirmId: null, // a parent domain login waiting for its second click
};

/** Build an element. Text is always set as text, never parsed as HTML. */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs ?? {})) {
    if (value !== null && value !== undefined && value !== false) el.setAttribute(name, value === true ? '' : value);
  }
  el.append(...children.flat().filter((child) => child !== null && child !== undefined));
  return el;
}

function icon(name, className = 'icon') {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', className);
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', `#i-${name}`);
  svg.append(use);
  return svg;
}

const baseUrl = () => `http://127.0.0.1:${state.port}`;

function show(view) {
  for (const name of ['loading', 'message', 'unlock', 'list']) $(`#view-${name}`).hidden = name !== view;
  $('#lock').hidden = view !== 'list';
}

function setStatus(text, tone = 'info') {
  const el = $('#status');
  clearTimeout(state.statusTimer);
  el.textContent = text;
  el.dataset.tone = tone;
  el.hidden = !text;
  if (text) state.statusTimer = setTimeout(() => (el.hidden = true), 6000);
}

function showMessage({ title, body, action = 'Try again', onAction = load, port = false }) {
  $('#message-title').textContent = title;
  $('#message-body').textContent = body;
  const button = $('#message-action');
  button.textContent = action;
  button.onclick = onAction;
  $('#port-form').hidden = !port;
  $('#port').value = String(state.port);
  show('message');
}

/* ------------------------------------------------------------------ session */

async function forgetSession() {
  await api.storage.session.remove('session');
  await api.alarms.clear(LOCK_ALARM);
}

/** Keep the raw key in memory only storage for a few minutes. It is never written to disk. */
async function rememberSession(session) {
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', session.key));
  const expiresAt = Date.now() + KEEP_MINUTES * 60_000;
  await api.storage.session.set({ session: { key: bytesToBase64(raw), kdf: session.kdf, expiresAt } });
  raw.fill(0);
  await api.alarms.create(LOCK_ALARM, { when: expiresAt });
}

async function restoreSession(envelope) {
  const { session } = await api.storage.session.get('session');
  if (!session) return null;
  if (!(session.expiresAt > Date.now()) || !sameKdf(session, envelope)) {
    await forgetSession();
    return null;
  }
  try {
    const key = await crypto.subtle.importKey('raw', base64ToBytes(session.key), 'AES-GCM', false, ['decrypt']);
    return await openWithSession({ key, kdf: session.kdf }, envelope);
  } catch {
    await forgetSession();
    return null;
  }
}

/* --------------------------------------------------------------------- load */

async function hasHostAccess() {
  try {
    return await api.permissions.contains({ origins: ['http://127.0.0.1/*'] });
  } catch {
    return true;
  }
}

async function load() {
  show('loading');
  setStatus('');
  if (!(await hasHostAccess())) {
    return showMessage({
      title: 'Allow access to Pass Vault',
      body: 'The extension needs permission to read the encrypted vault from the Pass Vault app on this computer.',
      action: 'Allow access',
      onAction: async () => {
        await api.permissions.request({ origins: ['http://127.0.0.1/*'] }).catch(() => false);
        load();
      },
    });
  }

  let response;
  try {
    response = await fetch(`${baseUrl()}/api/vault`, { cache: 'no-store', credentials: 'omit', redirect: 'error' });
  } catch {
    return showMessage({
      title: 'Pass Vault is not running',
      body: 'Start the app with npm start in the Pass Vault folder, then try again. If it runs on another port, set it below.',
      port: true,
    });
  }
  if (response.status === 204) {
    return showMessage({
      title: 'Turn on sync in Pass Vault',
      body: 'The extension reads the encrypted sync file. Open Pass Vault, go to Settings, and turn on the sync file.',
      action: 'Open Pass Vault',
      onAction: openApp,
    });
  }
  try {
    if (!response.ok) throw new Error(`status ${response.status}`);
    state.envelope = parseEnvelope(await response.json());
  } catch (err) {
    return showMessage({
      title: 'The sync file could not be read',
      body:
        err instanceof VaultError && err.code === 'UNSUPPORTED'
          ? `${err.message} Update this extension to match.`
          : 'The address answered, but not with a Pass Vault sync file. Check that Pass Vault is the app running on this port, then open it and sync again.',
      port: true,
    });
  }

  const data = await restoreSession(state.envelope);
  if (data) return showList(data);
  show('unlock');
  $('#password').focus();
}

/* ------------------------------------------------------------------- unlock */

function setFieldError(id, message) {
  const input = $(`#${id}`);
  const error = $(`#${id}-error`);
  error.textContent = message;
  error.hidden = !message;
  if (message) input.setAttribute('aria-invalid', 'true');
  else input.removeAttribute('aria-invalid');
}

async function onUnlock(event) {
  event.preventDefault();
  const input = $('#password');
  const password = input.value;
  setFieldError('password', '');
  if (!password) {
    setFieldError('password', 'Enter your master password.');
    return input.focus();
  }
  const keep = $('#keep').checked;
  const button = $('#unlock-submit');
  button.disabled = true;
  button.textContent = 'Unlocking';
  try {
    const { data, session } = await unlockVault(state.envelope, password, { extractable: keep });
    input.value = '';
    await api.storage.local.set({ keep });
    if (keep) await rememberSession(session);
    else await forgetSession();
    showList(data);
  } catch (err) {
    setFieldError(
      'password',
      err instanceof VaultError && err.code === 'BAD_PASSWORD' ? 'That password did not unlock the vault. Check caps lock and try again.' : 'The vault could not be opened. Open Pass Vault and sync again.',
    );
    input.select();
  } finally {
    button.disabled = false;
    button.textContent = 'Unlock';
  }
}

async function lock() {
  state.entries = [];
  $('#groups').replaceChildren();
  $('#search').value = '';
  await forgetSession();
  setStatus('');
  show('unlock');
  $('#password').focus();
}

/* --------------------------------------------------------------------- list */

function showList(data) {
  state.entries = usableEntries(data);
  show('list');
  renderList();
  $('#search').focus();
}

/** @param {false|'exact'|'subdomain'} canFill */
function row(entry, canFill) {
  const letter = ([...entry.title.trim()][0] ?? '?').toUpperCase();
  const actions = [];
  if (canFill === 'exact') {
    actions.push(h('button', { type: 'button', class: 'btn btn-primary button-xsm', 'data-action': 'fill', 'data-id': entry.id }, 'Fill'));
  } else if (canFill === 'subdomain') {
    actions.push(h('button', { type: 'button', class: 'btn btn-secondary button-xsm', 'data-action': 'fill', 'data-id': entry.id }, 'Fill'));
  }
  if (entry.username) {
    actions.push(
      h('button', { type: 'button', class: 'btn btn-secondary button-xsm', 'data-action': 'copy-username', 'data-id': entry.id, 'aria-label': `Copy username for ${entry.title}`, title: 'Copy username' }, 'User'),
    );
  }
  if (entry.password) {
    actions.push(
      h(
        'button',
        { type: 'button', class: 'icon-btn', 'data-action': 'copy-password', 'data-id': entry.id, 'aria-label': `Copy password for ${entry.title}`, title: 'Copy password' },
        icon('copy'),
      ),
    );
  }
  return h(
    'li',
    { class: 'row' },
    h('span', { class: 'avatar body-4', 'aria-hidden': 'true' }, letter),
    h(
      'span',
      { class: 'row-text' },
      h('span', { class: 'title-4' }, entry.title),
      h(
        'span',
        { class: 'caption-5 muted' },
        canFill === 'subdomain' ? `Saved for ${pageInfo(entry.url).host}` : entry.username || pageInfo(entry.url)?.host || 'No username',
      ),
    ),
    h('span', { class: 'row-actions' }, actions),
  );
}

const group = (title, entries, canFill) =>
  h('section', { class: 'group' }, h('h2', { class: 'caption-3 group-title' }, title), h('ul', { class: 'rows', role: 'list' }, entries.map((entry) => row(entry, canFill))));

function renderList() {
  state.confirmId = null;
  const query = $('#search').value.trim();
  const { matches, parents, others } = state.page ? splitEntries(state.entries, state.page) : { matches: [], parents: [], others: [...state.entries] };
  const kindOf = (entry) => (matches.includes(entry) ? 'exact' : parents.includes(entry) ? 'subdomain' : false);
  const groups = [];

  if (query) {
    const found = searchEntries(state.entries, query);
    groups.push(
      found.length
        ? h('section', { class: 'group' }, h('h2', { class: 'caption-3 group-title' }, 'Search results'), h('ul', { class: 'rows', role: 'list' }, found.map((entry) => row(entry, kindOf(entry)))))
        : h('p', { class: 'empty body-6' }, `No logins match “${query}”.`),
    );
  } else {
    if (state.page) {
      groups.push(
        matches.length
          ? group(`For ${state.page.host}`, matches, 'exact')
          : h('p', { class: 'empty body-6' }, `No saved login for ${state.page.host}. Search below to copy one from another site.`),
      );
      if (parents.length) groups.push(group('Saved for a parent domain', parents, 'subdomain'));
    } else {
      groups.push(h('p', { class: 'empty body-6' }, 'This tab is not a web page, so nothing can be filled here. You can still copy a login.'));
    }
    if (others.length) groups.push(group(matches.length || state.page ? 'Other logins' : 'All logins', others, false));
    if (!state.entries.length) groups.splice(0, groups.length, h('p', { class: 'empty body-6' }, 'Your vault has no logins yet. Add one in Pass Vault.'));
  }
  $('#groups').replaceChildren(...groups);
}

async function copy(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    setStatus(`${label} copied. It stays on the clipboard until you copy something else.`, 'ok');
  } catch {
    setStatus('Could not copy. Click inside this popup and try again.', 'error');
  }
}

async function fill(entry, button) {
  if (!state.tab?.id || !state.page) return;
  // Checked again here against the tab's current address, not only when the list was drawn.
  let current = null;
  try {
    current = pageInfo((await api.tabs.get(state.tab.id)).url ?? '');
  } catch {
    // the tab was closed
  }
  if (!current || current.origin !== state.page.origin) return setStatus('The tab moved to another site. Open the popup again to fill.', 'error');
  const kind = matchKind(entry.url, current);
  if (!kind) return setStatus('This login is saved for a different site.', 'error');
  if (kind === 'subdomain' && state.confirmId !== entry.id) {
    state.confirmId = entry.id;
    button.textContent = 'Confirm';
    return setStatus(`Saved for ${pageInfo(entry.url).host}, not ${current.host}. Fill only if you trust this subdomain. Click Confirm to fill.`, 'error');
  }
  let result;
  try {
    [{ result }] = await api.scripting.executeScript({
      target: { tabId: state.tab.id }, // top frame only: never into embedded frames
      func: fillLogin,
      args: [{ username: entry.username, password: entry.password, origin: current.origin }],
    });
  } catch {
    // Browser pages, the extension store and tabs that moved to another site all end up here.
    return setStatus('Could not fill this page. If the tab moved to another site, open the popup again.', 'error');
  }
  if (result?.ok) return window.close();
  setStatus(
    result?.reason === 'moved' ? 'The tab moved to another site. Open the popup again to fill.' : 'No login fields were found on this page. You can copy the username and password instead.',
    'error',
  );
}

function onGroupsClick(event) {
  const button = event.target.closest('[data-action]');
  if (!button) return;
  const entry = state.entries.find((item) => item.id === button.dataset.id);
  if (!entry) return;
  if (button.dataset.action === 'fill') fill(entry, button);
  else if (button.dataset.action === 'copy-username') copy(entry.username, 'Username');
  else if (button.dataset.action === 'copy-password') copy(entry.password, 'Password');
}

/* --------------------------------------------------------------------- misc */

function openApp() {
  api.tabs.create({ url: `${baseUrl()}/` });
  window.close();
}

async function onPortSubmit(event) {
  event.preventDefault();
  const port = Number($('#port').value.trim());
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return setFieldError('port', 'Enter a port number between 1 and 65535.');
  }
  setFieldError('port', '');
  state.port = port;
  await api.storage.local.set({ port });
  load();
}

async function init() {
  $('#unlock-form').addEventListener('submit', onUnlock);
  $('#port-form').addEventListener('submit', onPortSubmit);
  $('#lock').addEventListener('click', lock);
  $('#open-app').addEventListener('click', openApp);
  $('#search').addEventListener('input', renderList);
  $('#groups').addEventListener('click', onGroupsClick);

  const stored = await api.storage.local.get({ port: DEFAULT_PORT, keep: false });
  state.port = Number.isInteger(stored.port) && stored.port > 0 && stored.port <= 65535 ? stored.port : DEFAULT_PORT;
  $('#keep').checked = stored.keep === true;

  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  state.tab = tab ?? null;
  state.page = pageInfo(tab?.url ?? '');
  $('#site').textContent = state.page ? state.page.host : 'No web page in this tab';
  await load();
}

init().catch((err) => {
  console.error(err);
  showMessage({ title: 'Something went wrong', body: 'The popup could not start. Close it and open it again.' });
});
