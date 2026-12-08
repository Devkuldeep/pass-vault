// UI controller. Owns the unlocked session and wires the DOM to the vault model.

import { $, $$, h, icon, setIcon, srOnly } from './dom.js';
import { createVault, unlockVault, openWithSession, sameKdf, seal, parseEnvelope, isSupported, VaultError, DEFAULT_ITERATIONS } from './crypto.js';
import { entriesFromCsv, withoutDuplicates } from './csv.js';
import * as remote from './sync.js';
import { generatePassword, estimateStrength, generatorEntropy, normalizeGeneratorOptions } from './generator.js';
import * as V from './vault.js';
import * as store from './storage.js';

const MIN_MASTER_LENGTH = 12;
const MASK = '••••••••••••';
const TAB_ID = crypto.randomUUID();
const channel = typeof BroadcastChannel === 'function' ? new BroadcastChannel('pass-vault') : null;
const wide = matchMedia('(min-width: 720px)');

const FILTERS = [
  { id: 'all', label: 'All logins', icon: 'list-bullets' },
  { id: 'favorites', label: 'Favorites', icon: 'star' },
  { id: 'weak', label: 'Weak passwords', icon: 'shield-warning' },
  { id: 'reused', label: 'Reused passwords', icon: 'repeat' },
];

const state = {
  session: null, // { key: CryptoKey (non-extractable), kdf }
  data: null, // decrypted vault data, only while unlocked
  audit: new Map(),
  selectedId: null,
  renderedDetailId: undefined,
  filter: 'all',
  query: '',
  revealed: false,
  editingId: null,
  generated: '',
  generatorForEntry: false,
  pendingBackup: null,
  joinEnvelope: null,
  fileMode: 'merge',
  lastActivity: Date.now(),
};

/* ------------------------------------------------------------------ helpers */

const plural = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
const dateTimeFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const relFmt = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
const UNITS = [
  ['year', 31_536e6],
  ['month', 2_592e6],
  ['week', 604_8e5],
  ['day', 864e5],
  ['hour', 36e5],
  ['minute', 6e4],
];

function relativeTime(iso) {
  const diff = Date.parse(iso) - Date.now();
  for (const [unit, ms] of UNITS) {
    if (Math.abs(diff) >= ms) return relFmt.format(Math.round(diff / ms), unit);
  }
  return 'just now';
}

const isoDate = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;

function setError(id, message) {
  const input = document.getElementById(id);
  const error = document.getElementById(`${id}-error`);
  if (error) {
    error.textContent = message || '';
    error.hidden = !message;
  }
  if (input) {
    if (message) input.setAttribute('aria-invalid', 'true');
    else input.removeAttribute('aria-invalid');
  }
  return !message;
}

function clearErrors(root) {
  for (const el of $$('.field-error', root)) {
    el.hidden = true;
    el.textContent = '';
  }
  for (const el of $$('[aria-invalid]', root)) el.removeAttribute('aria-invalid');
}

const focusFirstInvalid = (root) => $('[aria-invalid="true"]', root)?.focus();

function setBusy(button, busy, label) {
  if (!button) return;
  if (busy) {
    button.dataset.label = button.textContent;
    button.textContent = label;
    button.disabled = true;
    button.setAttribute('aria-busy', 'true');
    button.classList.add('is-loading');
  } else {
    if (button.dataset.label !== undefined) button.textContent = button.dataset.label;
    delete button.dataset.label;
    button.disabled = false;
    button.removeAttribute('aria-busy');
    button.classList.remove('is-loading');
  }
}

function toast(message, tone = 'info') {
  const region = $('#toasts');
  const icons = { info: 'info', success: 'check-circle', error: 'warning-circle' };
  const el = h(
    'div',
    { class: `toast toast-${tone}`, role: tone === 'error' ? 'alert' : null },
    icon(icons[tone], 'icon icon-sm'),
    h('span', { class: 'body-6' }, message),
  );
  while (region.children.length >= 3) region.firstElementChild.remove();
  region.append(el);
  // The region is a popover so it sits in the top layer, above any open modal dialog.
  // Re-showing it moves it above a dialog that was opened after it.
  if (region.matches(':popover-open')) region.hidePopover();
  region.showPopover();
  requestAnimationFrame(() => requestAnimationFrame(() => el.classList.add('is-visible')));
  setTimeout(() => {
    el.classList.remove('is-visible');
    setTimeout(() => {
      el.remove();
      if (!region.children.length && region.matches(':popover-open')) region.hidePopover();
    }, 600);
  }, tone === 'error' ? 7000 : 4000);
}

function clearToasts() {
  const region = $('#toasts');
  region.replaceChildren();
  if (region.matches(':popover-open')) region.hidePopover();
}

function masterPasswordIssue(password) {
  if (password.length < MIN_MASTER_LENGTH) return `Use at least ${MIN_MASTER_LENGTH} characters.`;
  if (estimateStrength(password).score < 2) return 'This password is easy to guess. Add more words or characters.';
  return '';
}

function renderStrength(container, password) {
  const label = $('.strength-label', container);
  if (!password) {
    container.dataset.score = 'none';
    label.textContent = label.dataset.empty;
    return;
  }
  const strength = estimateStrength(password);
  container.dataset.score = String(strength.score);
  label.textContent = strength.hint ? `${strength.label}. ${strength.hint}` : strength.label;
}

/** Render a password with digits and symbols tinted so look alike characters are easy to tell apart. */
function passwordChars(password) {
  return [...password].map((c) => {
    if (/[0-9]/.test(c)) return h('span', { class: 'pw-digit' }, c);
    if (/[A-Za-z]/.test(c)) return c;
    return h('span', { class: 'pw-symbol' }, c);
  });
}

function setPasswordVisible(button, visible) {
  const input = document.getElementById(button.getAttribute('aria-controls'));
  if (input) input.type = visible ? 'text' : 'password';
  button.setAttribute('aria-pressed', String(visible));
  button.setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
  setIcon(button, visible ? 'eye-slash' : 'eye');
}

const toggleVisibility = (button) => setPasswordVisible(button, button.getAttribute('aria-pressed') !== 'true');

function resetVisibility(root) {
  for (const button of $$('[data-action="toggle-visibility"]', root)) setPasswordVisible(button, false);
}

function avatar(title, extraClass = '') {
  const letter = ([...title.trim()][0] ?? '?').toUpperCase();
  let hash = 0;
  for (const ch of title) hash = (hash * 31 + ch.codePointAt(0)) >>> 0;
  return h('span', { class: `avatar avatar-c${hash % 6} ${extraClass}`.trim(), 'aria-hidden': 'true' }, letter);
}

function download(text, filename) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  const link = h('a', { href: url, download: filename, hidden: true });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/* ---------------------------------------------------------------- clipboard */

const clip = { timer: null, pending: false };

async function copyToClipboard(text, { label, secret }) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    toast('Could not copy. Allow clipboard access for this page, then try again.', 'error');
    return false;
  }
  if (secret) {
    const seconds = state.data?.settings.clipboardSeconds ?? 20;
    clearTimeout(clip.timer);
    clip.pending = true;
    clip.timer = setTimeout(clearClipboard, seconds * 1000);
    // Browsers only let a page write the clipboard while it is in front, so a clear that
    // falls due while you are elsewhere happens when you come back.
    toast(`${label} copied. Pass Vault clears it after ${seconds} seconds, or when you return to this tab.`, 'success');
  } else {
    toast(`${label} copied.`, 'success');
  }
  return true;
}

async function clearClipboard() {
  clearTimeout(clip.timer);
  clip.timer = null;
  if (!clip.pending) return;
  try {
    await navigator.clipboard.writeText('');
    clip.pending = false;
  } catch {
    // Browsers refuse clipboard writes while the page is unfocused. Retried on focus.
  }
}

/* -------------------------------------------------------------- persistence */

let saveQueue = Promise.resolve();
let persistTimer = null;

/** Run storage work strictly in order so an older save can never land after a newer one. */
function enqueue(task) {
  const run = saveQueue.then(task);
  saveQueue = run.catch(() => {});
  return run;
}

function persist() {
  clearTimeout(persistTimer);
  persistTimer = null;
  const session = state.session;
  const data = state.data;
  if (!session || !data) return Promise.resolve(false);
  return enqueue(async () => {
    // Prefer the live session: the master password may have changed while this waited.
    const envelope = await seal(state.session ?? session, state.data ?? data);
    await store.saveEnvelope(envelope);
    sync.dirty = true;
    if (syncOn()) scheduleSync();
    return true;
  }).catch((err) => {
    console.error(err);
    toast('Could not save your change. Export a backup from Settings, then reload the page.', 'error');
    return false;
  });
}

function schedulePersist() {
  clearTimeout(persistTimer);
  persistTimer = setTimeout(persist, 600);
}

async function commit(message, focusSelector) {
  state.audit = V.auditEntries(state.data.entries);
  renderVault();
  if (focusSelector) $(focusSelector)?.focus();
  else if (document.activeElement === document.body && state.selectedId) {
    (wide.matches ? $('.entry-row[aria-current="true"]') : $('#detail-title'))?.focus();
  }
  const saved = await persist();
  if (saved && message) toast(message, 'success');
  return saved;
}

/* --------------------------------------------------------------------- sync */

// Optional: mirror the encrypted vault to a file through the local server, and merge
// changes other devices wrote to that file. Only ciphertext is sent.
const sync = {
  status: 'off', // off | idle | needs-password | error
  message: '',
  lastAt: null,
  etag: null, // version of the sync file this browser last read or wrote
  dirty: true, // this browser has changes the sync file may not have
  timer: null,
  queued: 0,
  pending: null, // { envelope, etag }: a sync file that needs its own master password
  previous: null, // the session replaced by a master password change, until the file is rewritten
  file: '',
};

const syncOn = () => Boolean(state.session && state.data?.settings.syncEnabled);

function resetSync() {
  clearTimeout(sync.timer);
  Object.assign(sync, { status: 'off', message: '', lastAt: null, etag: null, dirty: true, timer: null, pending: null, previous: null });
}

function setSyncStatus(status, message = '') {
  const changed = sync.status !== status || sync.message !== message;
  const wasWorking = sync.status === 'idle' || sync.status === 'off';
  if (wasWorking && status === 'damaged') toast('Sync is paused. The sync file is damaged or is not a Pass Vault file. Open Settings to decide what to do.', 'error');
  sync.status = status;
  sync.message = message;
  if (!state.session) return;
  renderSyncStatus();
  if (changed && !state.selectedId) renderDetail();
  // Say so once when sync stops working, wherever the user is in the app.
  if (wasWorking && status === 'needs-password') toast('Sync is paused. Open Settings to enter the sync file password.', 'error');
  else if (wasWorking && status === 'error') toast(`Sync is not working. ${message}`, 'error');
}

function scheduleSync(delay = 1200) {
  clearTimeout(sync.timer);
  sync.timer = setTimeout(syncNow, delay);
}

/** Queue a sync behind any pending saves. Resolves true when the file and this browser agree. */
function syncNow({ overwrite = false } = {}) {
  clearTimeout(sync.timer);
  sync.timer = null;
  if (!syncOn()) return Promise.resolve(false);
  sync.queued++;
  return enqueue(() => runSync(overwrite))
    .catch((err) => {
      if (!(err instanceof remote.SyncError)) console.error(err);
      sync.dirty = true;
      setSyncStatus('error', err instanceof remote.SyncError ? err.message : 'Sync failed in this browser. Your logins are still saved here.');
      return false;
    })
    .finally(() => {
      sync.queued--;
    });
}

async function runSync(overwrite) {
  const session = state.session;
  const alive = () => state.session === session && syncOn();
  if (!alive()) return false;

  for (let attempt = 0; attempt < 4; attempt++) {
    const found = await remote.fetchRemote(sync.dirty || overwrite ? null : sync.etag);
    if (!alive()) return false;
    let etag = found.etag ?? null;
    let rewrite = true;

    if (found.status === 'unchanged') {
      rewrite = false;
      etag = sync.etag;
    } else if (found.status === 'damaged' && !overwrite) {
      sync.pending = { damaged: true, etag };
      setSyncStatus('damaged');
      return false;
    } else if (found.status === 'ok' && !overwrite) {
      let envelope = null;
      try {
        envelope = parseEnvelope(found.envelope);
      } catch (err) {
        if (err instanceof VaultError && err.code === 'UNSUPPORTED') {
          setSyncStatus('error', `${err.message} Update Pass Vault on this device to sync.`);
          return false;
        }
        sync.pending = { damaged: true, etag };
        setSyncStatus('damaged');
        return false;
      }
      if (envelope) {
        const opener = sameKdf(session, envelope) ? session : sync.previous && sameKdf(sync.previous, envelope) ? sync.previous : null;
        let data = null;
        let readable = Boolean(opener);
        if (opener) {
          try {
            data = await openWithSession(opener, envelope);
          } catch (err) {
            readable = err instanceof VaultError && err.code === 'CORRUPT';
          }
          if (!alive()) return false;
        }
        if (!readable) {
          // A file under a password this vault has replaced is merged, never adopted.
          sync.pending = { envelope, etag, retired: state.data.retiredSalts.includes(envelope.kdf.salt) };
          setSyncStatus('needs-password');
          return false;
        }
        if (data) {
          sync.dirty = false;
          const merged = V.mergeVaults(state.data, V.migrateData(data));
          if (merged.localChanged) {
            applyMerge(merged);
            await store.saveEnvelope(await seal(session, state.data));
            if (!alive()) return false;
            applyRemoteChanges(merged);
          }
          rewrite = merged.remoteChanged || opener !== session;
        }
      }
    }

    if (rewrite) {
      sync.dirty = false;
      const pushed = await remote.pushRemote(await seal(session, state.data), etag);
      if (!alive()) return false;
      if (!pushed.ok) {
        sync.dirty = true;
        continue; // another device wrote first: read again and merge
      }
      etag = pushed.etag;
    }
    sync.etag = etag;
    sync.previous = null;
    sync.pending = null;
    sync.lastAt = Date.now();
    setSyncStatus('idle');
    return true;
  }
  throw new remote.SyncError('SERVER', 'The sync file kept changing while this browser was saving. It will try again shortly.');
}

function applyMerge(merged) {
  state.data.entries = merged.entries;
  state.data.deleted = merged.deleted;
  state.data.retiredSalts = merged.retiredSalts;
}

/** Show logins that arrived from another device. */
function applyRemoteChanges(merged) {
  state.audit = V.auditEntries(state.data.entries);
  renderVault();
  const parts = [];
  if (merged.added) parts.push(`added ${plural(merged.added, 'login')}`);
  if (merged.updated) parts.push(`updated ${plural(merged.updated, 'login')}`);
  if (merged.removed) parts.push(`removed ${plural(merged.removed, 'login')}`);
  if (parts.length) toast(`Sync ${parts.join(', ')}.`, 'info');
}

function syncSummary() {
  if (sync.status === 'needs-password') {
    return {
      tone: 'warn',
      icon: 'warning',
      text: sync.pending?.retired
        ? 'The sync file is still locked with a master password this vault has replaced. Syncing is paused until you merge or overwrite it.'
        : 'The sync file is locked with a different master password. Syncing is paused until you enter it.',
    };
  }
  if (sync.status === 'damaged') {
    return {
      tone: 'warn',
      icon: 'warning',
      text: 'The sync file is damaged or is not a Pass Vault file, so syncing is paused. If a sync tool is still copying it, wait and select Sync now. Otherwise overwrite it with the vault in this browser.',
    };
  }
  if (sync.status === 'error') return { tone: 'warn', icon: 'warning', text: sync.message };
  if (!sync.lastAt) return { tone: 'ok', icon: 'arrows-clockwise', text: 'Waiting for the first sync.' };
  return { tone: 'ok', icon: 'check-circle', text: `In sync with the sync file. Last checked ${relativeTime(new Date(sync.lastAt).toISOString())}.` };
}

function renderSyncStatus() {
  const on = syncOn();
  $('#sync-panel').hidden = !on;
  if (!on) return;
  const summary = syncSummary();
  const el = $('#sync-status');
  el.dataset.tone = summary.tone;
  el.replaceChildren(icon(summary.icon, 'icon icon-sm'), h('span', null, summary.text));
  $('#sync-file').textContent = sync.file || 'Looking it up';
  const paused = sync.status === 'needs-password';
  $('#sync-unlock').hidden = !paused;
  $('#sync-overwrite').hidden = !paused && sync.status !== 'damaged';
  $('#sync-unlock').textContent = sync.pending?.retired ? 'Enter previous password' : 'Enter sync file password';
}

async function loadSyncInfo() {
  try {
    sync.file = (await remote.fetchInfo()).syncFile;
  } catch {
    sync.file = '';
  }
  if (state.session && $('#dlg-settings').open) renderSyncStatus();
}

async function syncFromButton(button) {
  setBusy(button, true, 'Syncing');
  sync.dirty = true; // a manual sync always reads the whole file again
  const ok = await syncNow();
  setBusy(button, false);
  button.prepend(icon('arrows-clockwise', 'icon icon-sm'));
  if (ok) toast('This browser and the sync file match.', 'success');
}

function openSyncPassword() {
  if (!sync.pending) return;
  openFilePassword({ envelope: sync.pending.envelope, fileName: 'the sync file', mode: sync.pending.retired ? 'sync-old' : 'sync' });
}

async function overwriteSyncFile() {
  const confirmed = await confirmDialog({
    title: 'Overwrite the sync file?',
    message:
      'The sync file will be replaced with the vault in this browser, encrypted with this browser\'s master password. Logins that exist only in the sync file will be lost. Other devices will ask for this master password at their next sync. The server keeps the current file as vault.json.bak if it is a Pass Vault file.',
    confirmLabel: 'Overwrite sync file',
    danger: true,
  });
  if (!confirmed || !state.session) return;
  if (await syncNow({ overwrite: true })) toast('Sync file replaced with the vault from this browser.', 'success');
}

/** On the setup screen: offer to open a sync file that is already on this computer. */
async function checkSyncFile() {
  const notice = $('#setup-sync');
  notice.hidden = true;
  state.joinEnvelope = null;
  try {
    const found = await remote.fetchRemote();
    if (found.status !== 'ok') return;
    state.joinEnvelope = parseEnvelope(found.envelope);
  } catch {
    return; // no server answer or not a readable vault: plain setup
  }
  if (document.body.dataset.screen === 'setup') notice.hidden = false;
}

function joinSync() {
  if (!state.joinEnvelope) return;
  openFilePassword({ envelope: state.joinEnvelope, fileName: 'the sync file', mode: 'join' });
}

/* ------------------------------------------------------------------ screens */

const SCREENS = ['boot', 'setup', 'unlock', 'vault'];

function showScreen(name) {
  for (const screen of SCREENS) $(`#screen-${screen}`).hidden = screen !== name;
  document.body.dataset.screen = name;
}

function fatal(message) {
  showScreen('boot');
  $('#screen-boot').classList.add('has-error');
  $('#screen-boot').removeAttribute('aria-busy');
  const el = $('#boot-error');
  el.textContent = message;
  el.hidden = false;
}

function showSetup() {
  showScreen('setup');
  const form = $('#setup-form');
  form.reset();
  clearErrors(form);
  resetVisibility(form);
  renderStrength($('#setup-strength'), '');
  $('#setup-password').focus();
  checkSyncFile();
}

function showUnlock(reason = '') {
  showScreen('unlock');
  const notice = $('#unlock-notice');
  notice.hidden = !reason;
  $('span', notice).textContent = reason;
  const form = $('#unlock-form');
  form.reset();
  clearErrors(form);
  resetVisibility(form);
  $('#unlock-caps').hidden = true;
  $('#unlock-password').focus();
}

function enterVault(session, data, { previous = null } = {}) {
  resetSync();
  sync.previous = previous;
  state.session = session;
  state.data = data;
  state.joinEnvelope = null;
  state.audit = V.auditEntries(data.entries);
  state.selectedId = null;
  state.renderedDetailId = undefined;
  state.filter = 'all';
  state.query = '';
  state.revealed = false;
  $('#search').value = '';
  state.lastActivity = Date.now();
  showScreen('vault');
  renderVault();
  if (wide.matches) $('#search').focus();
  // Only one tab holds the decrypted vault at a time.
  channel?.postMessage({ type: 'unlocked', tab: TAB_ID });
  if (data.settings.syncEnabled) {
    sync.status = 'idle';
    syncNow();
  }
}

/** Drop every reference to decrypted data and the key, and clear rendered secrets. */
function wipeSession() {
  if (persistTimer) persist(); // flush a pending settings save with the session it belongs to
  for (const dialog of $$('dialog[open]')) dialog.close();
  state.session = null;
  state.data = null;
  state.audit = new Map();
  state.selectedId = null;
  state.renderedDetailId = undefined;
  state.revealed = false;
  state.editingId = null;
  state.generated = '';
  state.pendingBackup = null;
  state.joinEnvelope = null;
  resetSync();
  for (const form of $$('form')) form.reset();
  $('#entry-list').replaceChildren();
  $('#list-empty').replaceChildren();
  $('#detail').replaceChildren();
  $('#filters').replaceChildren();
  $('#gen-output').replaceChildren();
  $('#search').value = '';
  for (const id of ['#confirm-title', '#confirm-message', '#backup-description']) $(id).textContent = '';
  clearToasts(); // a toast such as "Saved <name>" must not outlive the session
  if (clip.pending) clearClipboard();
}

function lock(reason = '') {
  if (!state.session) return;
  wipeSession();
  showUnlock(reason);
}

/* ------------------------------------------------------------ setup/unlock */

async function onSetupSubmit(event) {
  event.preventDefault();
  const form = event.currentTarget;
  clearErrors(form);
  const password = $('#setup-password').value;
  const confirm = $('#setup-confirm').value;

  let ok = setError('setup-password', masterPasswordIssue(password));
  if (confirm !== password) ok = setError('setup-confirm', confirm ? 'The passwords do not match.' : 'Type the password again to confirm it.') && ok;
  if (!$('#setup-ack').checked) ok = setError('setup-ack', 'Confirm that you understand the password cannot be recovered.') && ok;
  if (!ok) return focusFirstInvalid(form);

  const button = $('[type="submit"]', form);
  setBusy(button, true, 'Creating vault');
  try {
    const data = V.createVaultData();
    const { envelope, session } = await createVault(password, data);
    await enqueue(() => store.saveEnvelope(envelope));
    store.requestPersistence();
    channel?.postMessage({ type: 'created', tab: TAB_ID });
    form.reset();
    enterVault(session, data);
    toast('Vault created. Add your first login to get started.', 'success');
  } catch (err) {
    console.error(err);
    setError('setup-password', 'Could not save the vault in this browser. Check that site data is allowed, then try again.');
  } finally {
    setBusy(button, false);
  }
}

async function onUnlockSubmit(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const input = $('#unlock-password');
  const password = input.value;
  clearErrors(form);
  if (!password) {
    setError('unlock-password', 'Enter your master password.');
    return input.focus();
  }

  const button = $('[type="submit"]', form);
  setBusy(button, true, 'Unlocking');
  try {
    const envelope = await store.loadEnvelope();
    if (!envelope) return showSetup();
    let { data, session } = await unlockVault(envelope, password);
    data = V.migrateData(data);
    let previous = null;
    if (session.kdf.iterations < DEFAULT_ITERATIONS) {
      // Older vaults are upgraded to the current work factor on unlock.
      data.retiredSalts = V.withRetiredSalt(data.retiredSalts, session.kdf.salt);
      const upgraded = await createVault(password, data);
      await enqueue(() => store.saveEnvelope(upgraded.envelope));
      previous = session; // lets sync read a file that still uses the old key
      session = upgraded.session;
    }
    form.reset();
    enterVault(session, data, { previous });
  } catch (err) {
    if (err instanceof VaultError && err.code === 'BAD_PASSWORD') {
      setError('unlock-password', 'That password did not unlock this vault. Check caps lock and try again.');
    } else {
      console.error(err);
      setError('unlock-password', err instanceof VaultError ? err.message : 'Could not read the vault from browser storage.');
    }
    input.select();
  } finally {
    setBusy(button, false);
  }
}

/* ---------------------------------------------------------------- rendering */

function renderVault() {
  renderFilters();
  renderList();
  renderDetail();
}

function renderFilters() {
  const counts = V.countByFilter(state.data.entries, state.audit);
  $('#filters').replaceChildren(
    ...FILTERS.map((filter) =>
      h(
        'button',
        {
          type: 'button',
          class: 'filter',
          'data-action': 'set-filter',
          'data-filter': filter.id,
          'aria-current': state.filter === filter.id ? 'true' : null,
        },
        icon(filter.icon, 'icon icon-sm'),
        h('span', { class: 'body-5 filter-label' }, filter.label),
        h('span', { class: 'caption-4 filter-count' }, counts[filter.id].toLocaleString()),
      ),
    ),
  );
}

function renderList() {
  const items = V.queryEntries(state.data.entries, { query: state.query, filter: state.filter, audit: state.audit });
  const current = FILTERS.find((f) => f.id === state.filter);
  $('#list-title').textContent = state.query ? 'Search results' : current.label;
  $('#list-count').textContent = plural(items.length, 'login');
  const list = $('#entry-list');
  list.replaceChildren(...items.map(entryRow));
  list.hidden = items.length === 0;
  const empty = $('#list-empty');
  empty.hidden = items.length > 0;
  empty.replaceChildren(...(items.length ? [] : emptyState()));
}

function entryRow(entry) {
  const health = state.audit.get(entry.id);
  const flags = [];
  if (health?.weak || health?.reused) {
    const text = health.weak ? 'Weak password' : 'Reused password';
    flags.push(h('span', { class: 'flag flag-warn', title: text }, icon('shield-warning', 'icon icon-sm'), srOnly(text)));
  }
  if (entry.favorite) flags.push(h('span', { class: 'flag flag-star' }, icon('star-fill', 'icon icon-sm'), srOnly('Favorite')));
  return h(
    'li',
    null,
    h(
      'button',
      {
        type: 'button',
        class: 'entry-row',
        'data-action': 'select-entry',
        'data-id': entry.id,
        'aria-current': entry.id === state.selectedId ? 'true' : null,
      },
      avatar(entry.title, 'body-4'),
      h(
        'span',
        { class: 'entry-text' },
        h('span', { class: 'title-4 entry-title' }, entry.title),
        h('span', { class: 'caption-5 entry-sub' }, entry.username || V.hostOf(entry.url) || 'No username'),
      ),
      flags.length ? h('span', { class: 'entry-flags' }, flags) : null,
    ),
  );
}

function composeEmpty(iconName, title, body, actions = []) {
  return [
    h('div', { class: 'empty-icon' }, icon(iconName, 'icon icon-lg')),
    h('h3', { class: 'title-2' }, title),
    h('p', { class: 'body-6 muted' }, body),
    actions.length ? h('div', { class: 'button-row' }, actions) : null,
  ].filter(Boolean);
}

function emptyState() {
  if (state.data.entries.length === 0) {
    return composeEmpty('vault', 'Your vault is empty', 'Add the logins you use most. Each one is encrypted before it is saved.', [
      h('button', { type: 'button', class: 'btn btn-primary button-sm', 'data-action': 'new-entry' }, icon('plus', 'icon icon-sm'), 'Add a login'),
      h('button', { type: 'button', class: 'btn btn-secondary button-sm', 'data-action': 'import-backup' }, icon('upload-simple', 'icon icon-sm'), 'Import a backup'),
      h('button', { type: 'button', class: 'btn btn-secondary button-sm', 'data-action': 'import-csv' }, 'Import a CSV'),
    ]);
  }
  if (state.query) {
    return composeEmpty('magnifying-glass', `No logins match “${state.query}”`, 'Try a site name, a username, or part of the web address.', [
      h('button', { type: 'button', class: 'btn btn-secondary button-sm', 'data-action': 'clear-search' }, 'Clear search'),
    ]);
  }
  const copy = {
    favorites: ['star', 'No favorites yet', 'Open a login and select the star to pin it here.'],
    weak: ['shield-check', 'No weak passwords', 'Every saved password passes the strength check.'],
    reused: ['shield-check', 'No reused passwords', 'Each login has its own password.'],
  };
  return composeEmpty(...(copy[state.filter] ?? copy.favorites));
}

function renderDetail() {
  const entry = state.selectedId ? V.findEntry(state.data, state.selectedId) : null;
  if (!entry) state.selectedId = null;
  $('#screen-vault').dataset.view = entry ? 'detail' : 'list';
  const id = entry?.id ?? null;
  const content = entry ? detailView(entry) : overviewView();
  if (state.renderedDetailId !== id) content.classList.add('enter');
  state.renderedDetailId = id;
  $('#detail').replaceChildren(content);
}

const badge = (tone, iconName, text) => h('span', { class: `badge badge-${tone} caption-4` }, icon(iconName, 'icon icon-sm'), text);

const copyButton = (field, label) =>
  h('button', { type: 'button', class: 'icon-btn', 'data-action': 'copy-field', 'data-field': field, 'aria-label': label, title: label }, icon('copy'));

function fieldRow(label, value, actions = [], extra = null) {
  return h(
    'div',
    { class: 'field-row' },
    h('div', { class: 'field-main' }, h('div', { class: 'field-label' }, h('span', { class: 'caption-4 muted' }, label), extra), value),
    actions.length ? h('div', { class: 'field-actions' }, actions) : null,
  );
}

const notSet = () => h('span', { class: 'body-3 faint' }, 'Not set');

function passwordRow(entry, health) {
  if (!entry.password) return fieldRow('Password', notSet());
  const strength = health?.strength
    ? h('span', { class: `caption-4 strength-text score-${health.strength.score}` }, health.strength.label)
    : null;
  return fieldRow(
    'Password',
    h('span', { class: 'body-3 mono value-text password-value', id: 'detail-password' }, state.revealed ? passwordChars(entry.password) : MASK),
    [
      h(
        'button',
        {
          type: 'button',
          class: 'icon-btn',
          'data-action': 'reveal-password',
          'aria-pressed': String(state.revealed),
          'aria-label': state.revealed ? 'Hide password' : 'Show password',
          title: state.revealed ? 'Hide password' : 'Show password',
        },
        icon(state.revealed ? 'eye-slash' : 'eye'),
      ),
      copyButton('password', 'Copy password'),
    ],
    strength,
  );
}

function detailView(entry) {
  const health = state.audit.get(entry.id);
  const href = V.safeHref(entry.url);
  const host = V.hostOf(entry.url);

  const head = h(
    'div',
    { class: 'detail-head' },
    h('button', { type: 'button', class: 'icon-btn back-btn', 'data-action': 'back', 'aria-label': 'Back to logins' }, icon('caret-left')),
    avatar(entry.title, 'avatar-lg heading-6'),
    h(
      'div',
      { class: 'detail-title' },
      h('h2', { class: 'heading-5', id: 'detail-title', tabindex: '-1' }, entry.title),
      host ? h('span', { class: 'caption-5 muted' }, host) : null,
    ),
    h(
      'div',
      { class: 'detail-actions' },
      h(
        'button',
        {
          type: 'button',
          class: `icon-btn${entry.favorite ? ' is-on' : ''}`,
          'data-action': 'toggle-favorite',
          'aria-pressed': String(entry.favorite),
          'aria-label': 'Favorite',
          title: entry.favorite ? 'Remove from favorites' : 'Add to favorites',
        },
        icon(entry.favorite ? 'star-fill' : 'star'),
      ),
      h('button', { type: 'button', class: 'icon-btn', 'data-action': 'edit-entry', 'aria-label': 'Edit login', title: 'Edit' }, icon('pencil-simple')),
      h('button', { type: 'button', class: 'icon-btn icon-btn-danger', 'data-action': 'delete-entry', 'aria-label': 'Delete login', title: 'Delete' }, icon('trash')),
    ),
  );

  const badges = [];
  if (health?.weak) badges.push(badge('warn', 'shield-warning', 'Weak password'));
  if (health?.reused) badges.push(badge('warn', 'repeat', `Same password as ${plural(health.reuseCount - 1, 'other login')}`));
  if (health?.stale) badges.push(badge('muted', 'clock', 'Not changed in over a year'));

  const rows = [
    fieldRow(
      'Username',
      entry.username ? h('span', { class: 'body-3 value-text' }, entry.username) : notSet(),
      entry.username ? [copyButton('username', 'Copy username')] : [],
    ),
    passwordRow(entry, health),
    fieldRow(
      'Website',
      href ? h('a', { class: 'body-3 value-link', href, target: '_blank', rel: 'noopener noreferrer' }, host || href) : notSet(),
      href
        ? [
            h(
              'a',
              { class: 'icon-btn', href, target: '_blank', rel: 'noopener noreferrer', 'aria-label': `Open ${host} in a new tab`, title: 'Open website' },
              icon('arrow-square-out'),
            ),
            copyButton('url', 'Copy web address'),
          ]
        : [],
    ),
  ];
  if (entry.notes) rows.push(fieldRow('Notes', h('p', { class: 'body-6 notes' }, entry.notes), [copyButton('notes', 'Copy notes')]));

  const meta = [`Created ${dateFmt.format(new Date(entry.createdAt))}`, `Updated ${relativeTime(entry.updatedAt)}`];
  if (entry.passwordChangedAt) meta.push(`Password changed ${relativeTime(entry.passwordChangedAt)}`);

  return h(
    'article',
    { class: 'detail', 'aria-labelledby': 'detail-title' },
    head,
    badges.length ? h('div', { class: 'badges' }, badges) : null,
    h('div', { class: 'fields' }, rows),
    h('p', { class: 'caption-5 faint' }, meta.join(' · ')),
  );
}

function healthItem(tone, iconName, text, action = null) {
  return h(
    'li',
    { class: `health-item health-${tone}` },
    h('span', { class: 'health-icon' }, icon(iconName)),
    h('span', { class: 'body-6 health-text' }, text),
    action,
  );
}

function overviewView() {
  const entries = state.data.entries;
  const settings = state.data.settings;
  const lastBackup = settings.lastBackupAt;
  const backupStale = !lastBackup || Date.now() - Date.parse(lastBackup) > 30 * 864e5;
  const exportButton = h('button', { type: 'button', class: 'btn btn-secondary button-sm', 'data-action': 'export-backup' }, 'Export');
  const backupItem = lastBackup
    ? healthItem(backupStale ? 'warn' : 'ok', backupStale ? 'warning' : 'check-circle', `Last backup ${relativeTime(lastBackup)}.`, backupStale ? exportButton : null)
    : healthItem('warn', 'warning', 'No backup yet. Clearing browser data would delete this vault.', exportButton);

  const fixSync = () => h('button', { type: 'button', class: 'btn btn-secondary button-sm', 'data-action': 'open-settings' }, 'Open settings');
  const syncItem = !settings.syncEnabled
    ? null
    : sync.status === 'needs-password'
      ? healthItem('warn', 'warning', 'Sync is paused. The sync file needs its master password.', fixSync())
      : sync.status === 'damaged'
        ? healthItem('warn', 'warning', 'Sync is paused. The sync file is damaged or is not a Pass Vault file.', fixSync())
        : sync.status === 'error'
        ? healthItem('warn', 'warning', `Sync is not working. ${sync.message}`, fixSync())
        : healthItem('ok', 'arrows-clockwise', 'Sync is on. An encrypted copy is kept in the sync file on this computer.');

  if (entries.length === 0) {
    return h(
      'div',
      { class: 'overview' },
      h(
        'div',
        { class: 'overview-head' },
        h('h2', { class: 'heading-6' }, 'How Pass Vault keeps logins safe'),
        h(
          'p',
          { class: 'body-6 muted' },
          settings.syncEnabled
            ? 'Everything is encrypted in this browser. There is no account, and the sync file only ever holds ciphertext.'
            : 'Everything stays in this browser. There is no account and no server copy.',
        ),
      ),
      h(
        'ul',
        { class: 'health-list', role: 'list' },
        healthItem('ok', 'lock-key', 'Each save is encrypted with a key derived from your master password.'),
        healthItem('ok', 'clock', `The vault locks itself after ${plural(settings.autoLockMinutes, 'minute')} without activity.`),
        healthItem('ok', 'copy', `Copied passwords are cleared from the clipboard after ${settings.clipboardSeconds} seconds.`),
        backupItem,
        syncItem,
      ),
    );
  }

  const counts = V.countByFilter(entries, state.audit);
  const review = (filter) =>
    h('button', { type: 'button', class: 'btn btn-secondary button-sm', 'data-action': 'set-filter', 'data-filter': filter }, 'Review');

  return h(
    'div',
    { class: 'overview' },
    h(
      'div',
      { class: 'overview-head' },
      h('h2', { class: 'heading-6' }, 'Vault health'),
      h('p', { class: 'body-6 muted' }, `${plural(entries.length, 'login')} encrypted in this browser. Select one to see its details.`),
    ),
    h(
      'ul',
      { class: 'health-list', role: 'list' },
      counts.weak
        ? healthItem('warn', 'shield-warning', `${plural(counts.weak, 'login')} ${counts.weak === 1 ? 'has' : 'have'} a weak password.`, review('weak'))
        : healthItem('ok', 'shield-check', 'Every password passes the strength check.'),
      counts.reused
        ? healthItem('warn', 'repeat', `${plural(counts.reused, 'login')} share a password with another login.`, review('reused'))
        : healthItem('ok', 'shield-check', 'No password is used twice.'),
      backupItem,
      syncItem,
    ),
  );
}

/* ------------------------------------------------------------------ actions */

function setFilter(filter) {
  if (!FILTERS.some((f) => f.id === filter)) return;
  state.filter = filter;
  for (const button of $$('#filters .filter')) {
    if (button.dataset.filter === filter) button.setAttribute('aria-current', 'true');
    else button.removeAttribute('aria-current');
  }
  renderList();
}

function clearSearch() {
  state.query = '';
  $('#search').value = '';
  renderList();
  $('#search').focus();
}

function selectEntry(id) {
  state.selectedId = id;
  state.revealed = false;
  for (const row of $$('.entry-row')) {
    if (row.dataset.id === id) row.setAttribute('aria-current', 'true');
    else row.removeAttribute('aria-current');
  }
  renderDetail();
  if (!wide.matches) $('#detail .back-btn')?.focus();
}

function back() {
  const id = state.selectedId;
  state.selectedId = null;
  state.revealed = false;
  for (const row of $$('.entry-row[aria-current]')) row.removeAttribute('aria-current');
  renderDetail();
  if (id) $(`.entry-row[data-id="${CSS.escape(id)}"]`)?.focus();
}

function toggleReveal(button) {
  const entry = V.findEntry(state.data, state.selectedId);
  if (!entry) return;
  state.revealed = !state.revealed;
  $('#detail-password').replaceChildren(...(state.revealed ? passwordChars(entry.password) : [MASK]));
  const label = state.revealed ? 'Hide password' : 'Show password';
  button.setAttribute('aria-pressed', String(state.revealed));
  button.setAttribute('aria-label', label);
  button.title = label;
  setIcon(button, state.revealed ? 'eye-slash' : 'eye');
}

async function copyField(button) {
  const entry = V.findEntry(state.data, state.selectedId);
  const field = button.dataset.field;
  if (!entry || !entry[field]) return;
  const labels = { username: 'Username', password: 'Password', url: 'Web address', notes: 'Notes' };
  const copied = await copyToClipboard(entry[field], { label: labels[field], secret: field === 'password' || field === 'notes' });
  if (copied) {
    setIcon(button, 'check');
    button.classList.add('is-done');
    setTimeout(() => {
      setIcon(button, 'copy');
      button.classList.remove('is-done');
    }, 1500);
  }
}

async function toggleFavorite() {
  const entry = V.findEntry(state.data, state.selectedId);
  if (!entry) return;
  V.updateEntry(state.data, entry.id, { favorite: !entry.favorite });
  await commit(null, '#detail [data-action="toggle-favorite"]');
}

async function deleteSelected() {
  const entry = V.findEntry(state.data, state.selectedId);
  if (!entry) return;
  const confirmed = await confirmDialog({
    title: `Delete “${entry.title}”?`,
    message: 'This removes the login from your vault. Backups you exported earlier still contain it.',
    confirmLabel: 'Delete login',
    danger: true,
  });
  if (!confirmed || !state.session) return;
  V.deleteEntry(state.data, entry.id);
  state.selectedId = null;
  await commit(`Deleted “${entry.title}”.`, wide.matches ? '#search' : null);
}

/* ------------------------------------------------------------------- editor */

function openEditor(id = null) {
  const entry = id ? V.findEntry(state.data, id) : null;
  state.editingId = entry?.id ?? null;
  const form = $('#entry-form');
  form.reset();
  clearErrors(form);
  resetVisibility(form);
  $('#entry-dialog-title').textContent = entry ? 'Edit login' : 'New login';
  $('#entry-title').value = entry?.title ?? '';
  $('#entry-username').value = entry?.username ?? '';
  $('#entry-password').value = entry?.password ?? '';
  $('#entry-url').value = entry?.url ?? '';
  $('#entry-notes').value = entry?.notes ?? '';
  $('#entry-favorite').checked = entry?.favorite ?? false;
  renderStrength($('#entry-strength'), $('#entry-password').value);
  $('#dlg-entry').showModal();
  $('#entry-title').focus();
}

async function onEntrySubmit(event) {
  event.preventDefault();
  const form = event.currentTarget;
  clearErrors(form);
  const { value, errors } = V.validateEntryInput({
    title: $('#entry-title').value,
    username: $('#entry-username').value,
    password: $('#entry-password').value,
    url: $('#entry-url').value,
    notes: $('#entry-notes').value,
    favorite: $('#entry-favorite').checked,
  });
  for (const [field, message] of Object.entries(errors)) setError(`entry-${field}`, message);
  if (Object.keys(errors).length) return focusFirstInvalid(form);

  let entry = state.editingId ? V.updateEntry(state.data, state.editingId, value) : null;
  if (!entry) {
    entry = V.createEntry(value);
    state.data.entries.push(entry);
  }
  state.selectedId = entry.id;
  state.revealed = false;

  // Make sure the saved login is visible rather than hidden by the current filter or search.
  const audit = V.auditEntries(state.data.entries);
  if (!V.queryEntries([entry], { query: state.query, filter: state.filter, audit }).length) {
    state.query = '';
    $('#search').value = '';
    state.filter = 'all';
  }
  $('#dlg-entry').close();
  await commit(`Saved “${entry.title}”.`);
}

function quickGenerate() {
  const input = $('#entry-password');
  input.value = generatePassword(state.data.settings.generator);
  setPasswordVisible($('#entry-form [data-action="toggle-visibility"]'), true);
  renderStrength($('#entry-strength'), input.value);
  input.focus();
}

/* ---------------------------------------------------------------- generator */

function openGenerator(forEntry) {
  state.generatorForEntry = forEntry;
  const options = state.data.settings.generator;
  $('#gen-length').value = String(Math.min(Number($('#gen-length').max), options.length));
  $('#gen-lower').checked = options.lower;
  $('#gen-upper').checked = options.upper;
  $('#gen-digits').checked = options.digits;
  $('#gen-symbols').checked = options.symbols;
  $('#gen-ambiguous').checked = options.avoidAmbiguous;
  $('#gen-use').hidden = !forEntry;
  regenerate();
  $('#dlg-generator').showModal();
}

function readGenerator() {
  return normalizeGeneratorOptions({
    length: Number($('#gen-length').value),
    lower: $('#gen-lower').checked,
    upper: $('#gen-upper').checked,
    digits: $('#gen-digits').checked,
    symbols: $('#gen-symbols').checked,
    avoidAmbiguous: $('#gen-ambiguous').checked,
  });
}

function regenerate() {
  const options = readGenerator();
  $('#gen-length-value').textContent = String(options.length);
  const none = !options.lower && !options.upper && !options.digits && !options.symbols;
  const error = $('#gen-error');
  error.textContent = none ? 'Choose at least one character type.' : '';
  error.hidden = !none;
  for (const button of $$('[data-action="gen-copy"], #gen-use')) button.disabled = none;
  if (none) {
    state.generated = '';
    $('#gen-output').replaceChildren();
    $('#gen-meta').textContent = '';
    return;
  }
  state.generated = generatePassword(options);
  $('#gen-output').replaceChildren(...passwordChars(state.generated));
  $('#gen-meta').textContent = `${estimateStrength(state.generated).label} · about ${Math.round(generatorEntropy(options))} bits of entropy`;
}

function onGeneratorInput() {
  regenerate();
  if (!state.session) return;
  state.data.settings.generator = readGenerator();
  schedulePersist();
}

function useGenerated() {
  if (!state.generated) return;
  const input = $('#entry-password');
  input.value = state.generated;
  setPasswordVisible($('#entry-form [data-action="toggle-visibility"]'), true);
  renderStrength($('#entry-strength'), input.value);
  $('#dlg-generator').close();
  input.focus();
}

/* ----------------------------------------------------------------- settings */

function renderBackupStatus() {
  const last = state.data.settings.lastBackupAt;
  const stale = !last || Date.now() - Date.parse(last) > 30 * 864e5;
  const el = $('#backup-status');
  el.dataset.tone = stale ? 'warn' : 'ok';
  el.replaceChildren(
    icon(stale ? 'warning' : 'check-circle', 'icon icon-sm'),
    h('span', null, last ? `Last backup ${relativeTime(last)}, on ${dateTimeFmt.format(new Date(last))}.` : 'No backup yet. If browser data is cleared, this vault is gone.'),
  );
}

function renderCryptoInfo() {
  $('#settings-crypto').textContent = `AES GCM with a 256 bit key, derived from your master password with PBKDF2 at ${state.session.kdf.iterations.toLocaleString()} iterations.`;
}

function openSettings() {
  const settings = state.data.settings;
  $('#set-autolock').value = String(settings.autoLockMinutes);
  $('#set-lockhide').checked = settings.lockOnHide;
  $('#set-clipboard').value = String(settings.clipboardSeconds);
  $('#set-sync').checked = settings.syncEnabled;
  $('#settings-origin').textContent = location.origin;
  renderSyncStatus();
  loadSyncInfo();
  renderBackupStatus();
  renderCryptoInfo();
  $('#dlg-settings').showModal();
}

function onSettingsChange() {
  if (!state.session) return;
  const wasSyncing = state.data.settings.syncEnabled;
  state.data.settings = V.sanitizeSettings({
    ...state.data.settings,
    autoLockMinutes: Number($('#set-autolock').value),
    lockOnHide: $('#set-lockhide').checked,
    clipboardSeconds: Number($('#set-clipboard').value),
    syncEnabled: $('#set-sync').checked,
  });
  state.lastActivity = Date.now();
  if (state.data.settings.syncEnabled !== wasSyncing) {
    const previous = sync.previous;
    resetSync();
    if (state.data.settings.syncEnabled) {
      sync.previous = previous;
      sync.status = 'idle';
    }
    renderSyncStatus();
  }
  persist(); // also starts a sync when it is turned on
  if (!state.selectedId) renderDetail();
}

async function exportBackup(button) {
  if (!state.session) return;
  button.disabled = true;
  try {
    const now = new Date();
    state.data.settings.lastBackupAt = now.toISOString();
    const envelope = await seal(state.session, state.data);
    download(`${JSON.stringify({ ...envelope, exportedAt: now.toISOString() }, null, 2)}\n`, `pass-vault-backup-${isoDate(now)}.json`);
    await persist();
    if ($('#dlg-settings').open) renderBackupStatus();
    if (!state.selectedId) renderDetail();
    toast('Encrypted backup downloaded. It opens with your current master password.', 'success');
  } catch (err) {
    console.error(err);
    toast('Could not create the backup. Try again.', 'error');
  } finally {
    button.disabled = false;
  }
}

function chooseBackupFile(mode) {
  state.fileMode = mode;
  const input = $('#file-input');
  input.value = '';
  input.click();
}

async function onFileChosen(event) {
  const input = event.currentTarget;
  const file = input.files?.[0];
  input.value = '';
  if (!file) return;
  if (file.size > 20 * 1024 * 1024) return toast('That file is over 20 MB, which is too large to be a Pass Vault backup.', 'error');
  let envelope;
  try {
    envelope = parseEnvelope(JSON.parse(await file.text()));
  } catch (err) {
    return toast(
      err instanceof VaultError && err.code === 'UNSUPPORTED'
        ? err.message
        : 'That file is not a Pass Vault backup. Choose a .json file exported from Pass Vault.',
      'error',
    );
  }
  openFilePassword({ envelope, fileName: file.name, mode: state.fileMode });
}

const FILE_PASSWORD_COPY = {
  merge: { title: 'Import from backup', submit: 'Import logins', label: 'Backup password' },
  restore: { title: 'Restore from backup', submit: 'Restore vault', label: 'Backup password' },
  join: {
    title: 'Unlock the synced vault',
    submit: 'Unlock vault',
    label: 'Master password',
    description: 'Enter the master password of the synced vault. This browser will keep its own encrypted copy and stay in sync with the file.',
  },
  'sync-old': {
    title: 'Previous master password',
    submit: 'Merge sync file',
    label: 'Previous master password',
    description:
      'The sync file is still encrypted with a master password that this vault has replaced. Enter that previous password to merge the changes in the file. This browser keeps its current master password and rewrites the file with it.',
  },
  sync: {
    title: 'Sync file password',
    submit: 'Use this password',
    label: 'Sync file master password',
    description:
      'The sync file is encrypted with a different master password than this browser. That happens when the password was changed on another device, or when the two vaults were created separately. Enter the sync file\'s master password to merge it. This browser will use that password from then on.',
  },
};

/** Ask for the password of an encrypted file (backup or sync file) before using it. */
function openFilePassword(pending) {
  state.pendingBackup = pending;
  const copy = FILE_PASSWORD_COPY[pending.mode];
  const form = $('#backup-form');
  form.reset();
  clearErrors(form);
  $('#backup-title').textContent = copy.title;
  $('#backup-description').textContent =
    copy.description ?? `Enter the master password that was in use when ${pending.fileName} was exported.`;
  $('label[for="backup-password"]').textContent = copy.label;
  $('#backup-submit').textContent = copy.submit;
  $('#dlg-backup').showModal();
  $('#backup-password').focus();
}

async function onBackupSubmit(event) {
  event.preventDefault();
  const pending = state.pendingBackup;
  if (!pending) return $('#dlg-backup').close();
  const input = $('#backup-password');
  const password = input.value;
  if (!password) {
    setError('backup-password', 'Enter the password for this file.');
    return input.focus();
  }

  const button = $('#backup-submit');
  setBusy(button, true, 'Checking');
  let opened;
  try {
    opened = await unlockVault(pending.envelope, password);
  } catch (err) {
    setBusy(button, false);
    setError('backup-password', err.code === 'BAD_PASSWORD' ? `That password did not open ${pending.mode === 'merge' || pending.mode === 'restore' ? 'this backup' : 'the sync file'}.` : err.message);
    return input.select();
  }
  setBusy(button, false);
  $('#dlg-backup').close();
  const data = V.migrateData(opened.data);

  if (pending.mode === 'merge') {
    if (!state.session) return;
    const result = V.mergeEntries(state.data.entries, data.entries);
    state.data.entries = result.entries;
    V.reviveEntries(state.data); // a login deleted earlier and imported again is wanted back
    const parts = [];
    if (result.added) parts.push(`added ${plural(result.added, 'login')}`);
    if (result.updated) parts.push(`updated ${plural(result.updated, 'login')}`);
    const summary = parts.length
      ? `${parts.join(' and ').replace(/^./, (c) => c.toUpperCase())} from ${pending.fileName}.`
      : `Nothing new in ${pending.fileName}. Every login is already in your vault.`;
    await commit(summary);
    return;
  }

  // The file's own record says it has retired this browser's key: each side has replaced
  // the other's password. Switching to the file's key is the only way out of that loop.
  const fileRetiredOurs = state.session && V.sanitizeRetiredSalts(opened.data?.retiredSalts).includes(state.session.kdf.salt);
  if (pending.mode === 'sync-old' && fileRetiredOurs) pending.mode = 'sync';

  if (pending.mode === 'sync' || pending.mode === 'join') {
    if (opened.session.kdf.iterations < DEFAULT_ITERATIONS) {
      toast(
        `The sync file uses a weaker key setting (${opened.session.kdf.iterations.toLocaleString()} iterations) than Pass Vault allows for a vault it switches to. ${pending.mode === 'join' ? 'Create a vault here and use Overwrite sync file, or update the device that wrote it.' : 'Use Overwrite sync file instead.'}`,
        'error',
      );
      return;
    }
  }

  if (pending.mode === 'sync') {
    const stats = V.mergeVaults(state.data ?? { entries: [] }, data);
    const changes = [];
    if (stats.added) changes.push(`add ${plural(stats.added, 'login')}`);
    if (stats.updated) changes.push(`update ${plural(stats.updated, 'login')}`);
    if (stats.removed) changes.push(`remove ${plural(stats.removed, 'login')}`);
    const confirmed = await confirmDialog({
      title: 'Switch to the sync file\'s master password?',
      message:
        `From now on this browser will unlock with the password you just entered, not its current one. ` +
        `Merging the file will ${changes.length ? changes.join(', ') : 'change no logins'}. ` +
        'Only continue if you changed the master password on another device. If someone else could have written the sync file, cancel and choose Overwrite sync file.',
      confirmLabel: 'Switch password',
    });
    if (!confirmed) return;
  }

  if (pending.mode === 'sync-old') {
    // The file uses a key this vault retired. Let sync read it with that old key once,
    // merge, and rewrite the file with the current key. The current key is kept.
    if (!state.session) return;
    sync.previous = opened.session;
    sync.pending = null;
    sync.dirty = true;
    if (await syncNow()) toast('Merged the sync file and rewrote it with your current master password.', 'success');
    return;
  }

  if (pending.mode === 'sync') {
    // Merge the sync file in, then switch this browser to the sync file's key so every
    // device ends up on the same one.
    if (!state.session) return;
    try {
      await enqueue(async () => {
        if (!state.session) return;
        const merged = V.mergeVaults(state.data, data);
        applyMerge(merged);
        state.data.retiredSalts = V.withRetiredSalt(state.data.retiredSalts, state.session.kdf.salt);
        state.session = opened.session;
        await store.saveEnvelope(await seal(opened.session, state.data));
        sync.pending = null;
        sync.previous = null;
        sync.dirty = true;
        if (merged.localChanged) applyRemoteChanges(merged);
      });
    } catch (err) {
      console.error(err);
      return toast('Could not save the merged vault in this browser. Nothing was changed in the sync file.', 'error');
    }
    if (!state.session) return;
    if ($('#dlg-settings').open) renderCryptoInfo();
    toast('Merged the sync file. This browser now uses its master password.', 'success');
    await syncNow();
    return;
  }

  // Restore or join: replace whatever is stored in this browser.
  const joining = pending.mode === 'join';
  if (joining) data.settings.syncEnabled = true;
  try {
    if (await store.loadEnvelope()) {
      const confirmed = await confirmDialog({
        title: 'Replace the vault in this browser?',
        message: 'The vault stored here will be replaced by this backup. Logins that exist only in the current vault will be lost.',
        confirmLabel: 'Replace vault',
        danger: true,
      });
      if (!confirmed) return;
    }
    let session = opened.session;
    let envelope;
    if (session.kdf.iterations < DEFAULT_ITERATIONS && !joining) {
      data.retiredSalts = V.withRetiredSalt(data.retiredSalts, session.kdf.salt);
      ({ session, envelope } = await createVault(password, data));
    } else {
      envelope = await seal(session, data);
    }
    await enqueue(() => store.saveEnvelope(envelope));
    store.requestPersistence();
    channel?.postMessage({ type: 'replaced', tab: TAB_ID });
    enterVault(session, data);
    toast(
      joining
        ? `Unlocked the synced vault with ${plural(data.entries.length, 'login')}. Changes now sync through the file.`
        : `Restored ${plural(data.entries.length, 'login')} from ${pending.fileName}.`,
      'success',
    );
  } catch (err) {
    console.error(err);
    toast('Could not save the restored vault in this browser. Check that site data is allowed.', 'error');
  }
}

async function onCsvChosen(event) {
  const input = event.currentTarget;
  const file = input.files?.[0];
  input.value = '';
  if (!file || !state.session) return;
  if (file.size > 10 * 1024 * 1024) return toast('That file is over 10 MB, which is too large for a password export.', 'error');
  let parsed;
  try {
    parsed = entriesFromCsv(await file.text());
  } catch (err) {
    return toast(err.message, 'error');
  }
  if (!state.session) return;
  const { fresh, duplicates } = withoutDuplicates(state.data.entries, parsed.entries);
  if (fresh.length === 0) {
    return toast(
      duplicates
        ? `Nothing new in ${file.name}. Every login in it is already in your vault.`
        : parsed.tooLong
          ? `No logins imported. ${plural(parsed.tooLong, 'row')} in ${file.name} ${parsed.tooLong === 1 ? 'has' : 'have'} a password or note that is too long to store.`
          : `No logins could be read from ${file.name}.`,
      'info',
    );
  }
  const left = [];
  if (duplicates) left.push(`${plural(duplicates, 'row')} already in your vault`);
  if (parsed.skipped) left.push(`${plural(parsed.skipped, 'row')} without login details`);
  if (parsed.tooLong) left.push(`${plural(parsed.tooLong, 'row')} whose password or note is too long to store`);
  const confirmed = await confirmDialog({
    title: `Import ${plural(fresh.length, 'login')}?`,
    message: `${file.name} has ${plural(fresh.length, 'login')} to add.${left.length ? ` Leaving out ${left.join(' and ')}.` : ''} The CSV file is not encrypted, so delete it once the import is done.`,
    confirmLabel: 'Import logins',
  });
  if (!confirmed || !state.session) return;
  const now = new Date().toISOString();
  for (const value of fresh) state.data.entries.push(V.createEntry(value, now));
  state.query = '';
  $('#search').value = '';
  state.filter = 'all';
  await commit(`Imported ${plural(fresh.length, 'login')} from ${file.name}. Delete that file now, it is not encrypted.`);
}

function chooseCsvFile() {
  const input = $('#csv-input');
  input.value = '';
  input.click();
}

function openChangePassword() {
  const form = $('#password-form');
  form.reset();
  clearErrors(form);
  resetVisibility(form);
  renderStrength($('#pw-strength'), '');
  $('#dlg-password').showModal();
  $('#pw-current').focus();
}

async function onChangePasswordSubmit(event) {
  event.preventDefault();
  const form = event.currentTarget;
  clearErrors(form);
  const current = $('#pw-current').value;
  const next = $('#pw-new').value;
  const confirm = $('#pw-confirm').value;

  let ok = setError('pw-current', current ? '' : 'Enter your current master password.');
  const issue = masterPasswordIssue(next) || (next === current ? 'Choose a password that is different from the current one.' : '');
  ok = setError('pw-new', issue) && ok;
  if (confirm !== next) ok = setError('pw-confirm', 'The passwords do not match.') && ok;
  if (!ok) return focusFirstInvalid(form);

  const button = $('[type="submit"]', form);
  setBusy(button, true, 'Changing password');
  try {
    await unlockVault(await store.loadEnvelope(), current); // proves the current password
    await enqueue(async () => {
      if (!state.data) throw new Error('The vault was locked before the password could be changed.');
      // The old key is recorded as retired inside the new vault, so no device adopts it again.
      const retiredSalts = V.withRetiredSalt(state.data.retiredSalts, state.session.kdf.salt);
      const fresh = await createVault(next, { ...state.data, retiredSalts });
      await store.saveEnvelope(fresh.envelope);
      state.data.retiredSalts = retiredSalts;
      // Sync needs the old key once more, to read a file other devices wrote before the change.
      if (state.data.settings.syncEnabled) sync.previous ??= state.session;
      state.session = fresh.session;
      sync.dirty = true;
    });
    if (syncOn()) syncNow();
    $('#dlg-password').close();
    if ($('#dlg-settings').open) renderCryptoInfo();
    toast('Master password changed. Backups you exported earlier still open with the old password.', 'success');
  } catch (err) {
    if (err instanceof VaultError && err.code === 'BAD_PASSWORD') {
      setError('pw-current', 'That is not your current master password.');
      $('#pw-current').select();
    } else {
      console.error(err);
      setError('pw-new', 'Could not change the password. Your vault still uses the old one.');
    }
  } finally {
    setBusy(button, false);
  }
}

async function eraseVault(fromUnlock) {
  const confirmed = await confirmDialog(
    fromUnlock
      ? {
          title: 'Start over with a new vault?',
          message:
            'A master password cannot be recovered, so the logins in this vault cannot be decrypted without it. Erasing deletes them from this browser. If you have a backup file, restore it instead.',
          confirmLabel: 'Erase and start over',
          danger: true,
          typeToConfirm: 'erase',
        }
      : {
          title: 'Erase this vault?',
          message: `Every login stored in this browser will be deleted. Backup files you exported${state.data?.settings.syncEnabled ? ' and the sync file' : ''} are not affected.`,
          confirmLabel: 'Erase vault',
          danger: true,
          typeToConfirm: 'erase',
        },
  );
  if (!confirmed) return;
  try {
    clearTimeout(persistTimer);
    persistTimer = null;
    await enqueue(() => store.clearEnvelope());
  } catch (err) {
    console.error(err);
    return toast('Could not erase the vault from browser storage. Try again.', 'error');
  }
  wipeSession();
  channel?.postMessage({ type: 'erased', tab: TAB_ID });
  showSetup();
  toast('Vault erased. Create a new one or restore a backup.', 'success');
}

/* ------------------------------------------------------------------ dialogs */

/** Promise based confirmation built on <dialog>. Resolves false on cancel, Escape or backdrop click. */
function confirmDialog({ title, message, confirmLabel, danger = false, typeToConfirm = null }) {
  const dialog = $('#dlg-confirm');
  const form = $('#confirm-form');
  const input = $('#confirm-input');
  const submit = $('#confirm-submit');
  form.reset();
  clearErrors(form);
  $('#confirm-title').textContent = title;
  $('#confirm-message').textContent = message;
  submit.textContent = confirmLabel;
  submit.className = `btn ${danger ? 'btn-danger-solid' : 'btn-primary'} button-md`;
  $('#confirm-field').hidden = !typeToConfirm;
  $('#confirm-input-label').textContent = typeToConfirm ? `Type ${typeToConfirm} to confirm` : '';

  return new Promise((resolve) => {
    const onSubmit = (event) => {
      event.preventDefault();
      if (typeToConfirm && input.value.trim().toLowerCase() !== typeToConfirm) {
        setError('confirm-input', `Type ${typeToConfirm} exactly to continue.`);
        return input.focus();
      }
      finish(true);
    };
    const onClose = () => finish(false);
    function finish(result) {
      form.removeEventListener('submit', onSubmit);
      dialog.removeEventListener('close', onClose);
      if (dialog.open) dialog.close();
      resolve(result);
    }
    form.addEventListener('submit', onSubmit);
    dialog.addEventListener('close', onClose);
    dialog.showModal();
    (typeToConfirm ? input : $('[data-action="close-dialog"]', form)).focus();
  });
}

function bindDialog(dialog) {
  // Close on a click that both starts and ends on the backdrop (not on a text selection drag).
  let downOnBackdrop = false;
  dialog.addEventListener('pointerdown', (event) => {
    downOnBackdrop = event.target === dialog;
  });
  dialog.addEventListener('click', (event) => {
    if (downOnBackdrop && event.target === dialog) dialog.close();
    downOnBackdrop = false;
  });
  dialog.addEventListener('close', () => {
    // Wipe anything typed (passwords included) once a dialog is dismissed.
    const form = $('form', dialog);
    if (form && dialog.id !== 'dlg-settings') form.reset();
    if (dialog.id === 'dlg-backup') state.pendingBackup = null;
    if (dialog.id === 'dlg-generator') {
      state.generated = '';
      $('#gen-output').replaceChildren();
    }
    if (dialog.id === 'dlg-entry') state.editingId = null;
  });
}

/* ------------------------------------------------------------------- events */

const VAULT_ACTIONS = new Set([
  'new-entry', 'open-generator', 'open-generator-for-entry', 'open-settings', 'set-filter', 'select-entry', 'back',
  'toggle-favorite', 'edit-entry', 'delete-entry', 'reveal-password', 'copy-field', 'quick-generate', 'gen-use',
  'export-backup', 'import-backup', 'change-password', 'erase-vault', 'clear-search',
  'import-csv', 'sync-now', 'sync-password', 'sync-overwrite',
]);

const actions = {
  'toggle-visibility': toggleVisibility,
  'restore-backup': () => chooseBackupFile('restore'),
  'forgot-password': () => eraseVault(true),
  'new-entry': () => openEditor(),
  'open-generator': () => openGenerator(false),
  'open-generator-for-entry': () => openGenerator(true),
  'open-settings': openSettings,
  lock: () => lock(),
  'set-filter': (button) => setFilter(button.dataset.filter),
  'select-entry': (button) => selectEntry(button.dataset.id),
  back,
  'toggle-favorite': toggleFavorite,
  'edit-entry': () => openEditor(state.selectedId),
  'delete-entry': deleteSelected,
  'reveal-password': toggleReveal,
  'copy-field': copyField,
  'quick-generate': quickGenerate,
  'gen-regenerate': regenerate,
  'gen-copy': () => state.generated && copyToClipboard(state.generated, { label: 'Password', secret: true }),
  'gen-use': useGenerated,
  'export-backup': exportBackup,
  'import-backup': () => chooseBackupFile('merge'),
  'import-csv': chooseCsvFile,
  'join-sync': joinSync,
  'sync-now': syncFromButton,
  'sync-password': openSyncPassword,
  'sync-overwrite': overwriteSyncFile,
  'change-password': openChangePassword,
  'erase-vault': () => eraseVault(false),
  'close-dialog': (button) => button.closest('dialog')?.close(),
  'clear-search': clearSearch,
};

function onClick(event) {
  const button = event.target.closest('[data-action]');
  if (!button || button.disabled) return;
  const name = button.dataset.action;
  const action = actions[name];
  if (!action || (VAULT_ACTIONS.has(name) && !state.session)) return;
  event.preventDefault();
  action(button, event);
}

function onGlobalKeydown(event) {
  if (event.defaultPrevented || !state.session || $('dialog[open]')) return;
  const inField = event.target.closest?.('input, textarea, select, [contenteditable="true"]');
  if (event.key === '/' && !inField && !event.ctrlKey && !event.metaKey && !event.altKey) {
    event.preventDefault();
    $('#search').focus();
    $('#search').select();
  } else if (event.key === 'Escape' && !inField && state.selectedId && !wide.matches) {
    back();
  }
}

function onListKeydown(event) {
  if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
  const rows = $$('.entry-row');
  const index = rows.indexOf(document.activeElement);
  if (index < 0) return;
  event.preventDefault();
  if (event.key === 'ArrowUp' && index === 0) return $('#search').focus();
  rows[event.key === 'ArrowDown' ? Math.min(rows.length - 1, index + 1) : index - 1].focus();
}

function checkIdle() {
  if (!state.session) return;
  const minutes = state.data.settings.autoLockMinutes;
  if (Date.now() - state.lastActivity >= minutes * 60_000) {
    lock(`Locked after ${plural(minutes, 'minute')} without activity.`);
  }
}

function onCapsLock(event) {
  if (typeof event.getModifierState === 'function') $('#unlock-caps').hidden = !event.getModifierState('CapsLock');
}

function bindEvents() {
  document.addEventListener('click', onClick);
  document.addEventListener('keydown', onGlobalKeydown);

  $('#setup-form').addEventListener('submit', onSetupSubmit);
  $('#unlock-form').addEventListener('submit', onUnlockSubmit);
  $('#entry-form').addEventListener('submit', onEntrySubmit);
  $('#password-form').addEventListener('submit', onChangePasswordSubmit);
  $('#backup-form').addEventListener('submit', onBackupSubmit);
  $('#gen-form').addEventListener('submit', (event) => event.preventDefault());
  $('#gen-form').addEventListener('input', onGeneratorInput);
  $('#settings-form').addEventListener('submit', (event) => event.preventDefault());
  $('#settings-form').addEventListener('change', onSettingsChange);

  $('#setup-password').addEventListener('input', (event) => renderStrength($('#setup-strength'), event.target.value));
  $('#entry-password').addEventListener('input', (event) => renderStrength($('#entry-strength'), event.target.value));
  $('#pw-new').addEventListener('input', (event) => renderStrength($('#pw-strength'), event.target.value));
  $('#unlock-password').addEventListener('keydown', onCapsLock);
  $('#unlock-password').addEventListener('keyup', onCapsLock);

  const search = $('#search');
  search.addEventListener('input', () => {
    state.query = search.value.trim();
    renderList();
  });
  search.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && search.value) {
      event.preventDefault();
      clearSearch();
    } else if (event.key === 'ArrowDown') {
      event.preventDefault();
      $('.entry-row')?.focus();
    }
  });
  $('#entry-list').addEventListener('keydown', onListKeydown);
  $('#file-input').addEventListener('change', onFileChosen);
  $('#csv-input').addEventListener('change', onCsvChosen);
  for (const dialog of $$('dialog')) bindDialog(dialog);

  // Auto lock: any interaction counts as activity.
  const touch = () => {
    state.lastActivity = Date.now();
  };
  for (const type of ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart']) {
    window.addEventListener(type, touch, { capture: true, passive: true });
  }
  setInterval(checkIdle, 5000);
  // Pick up changes other devices wrote to the sync file. An unchanged file costs one tiny request.
  setInterval(() => {
    if (syncOn() && !document.hidden && !sync.queued) syncNow();
  }, 20_000);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      if (state.session && state.data.settings.lockOnHide) lock('Locked because the tab was hidden.');
    } else {
      checkIdle();
      if (clip.pending && !clip.timer) clearClipboard();
    }
  });
  window.addEventListener('focus', () => {
    checkIdle();
    if (syncOn() && !sync.queued) syncNow();
    if (clip.pending && !clip.timer) clearClipboard();
  });
  window.addEventListener('pagehide', () => {
    if (persistTimer) persist();
  });
  // A page restored from the back/forward cache must not come back unlocked.
  window.addEventListener('pageshow', (event) => {
    if (event.persisted) lock('Locked because you left the page.');
  });

  channel?.addEventListener('message', (event) => {
    const message = event.data;
    if (!message || message.tab === TAB_ID) return;
    if (message.type === 'unlocked' && state.session) lock('Locked because the vault was opened in another tab.');
    else if (message.type === 'erased' && !state.session) showSetup();
    else if ((message.type === 'created' || message.type === 'replaced') && !state.session) showUnlock();
  });
}

/* --------------------------------------------------------------------- boot */

async function boot() {
  bindEvents();
  if (!window.isSecureContext || !isSupported()) {
    return fatal('This page needs a secure context for browser encryption. Start it with npm start, then open http://127.0.0.1:8787.');
  }
  if (!store.isAvailable()) {
    return fatal('Browser storage is turned off, so the vault cannot be saved. Allow site data for this page and reload.');
  }
  let envelope;
  try {
    envelope = await store.loadEnvelope();
  } catch (err) {
    console.error(err);
    return fatal('Could not open browser storage. Private windows and some privacy settings block it. Try a regular window.');
  }
  $('#screen-boot').removeAttribute('aria-busy');
  if (envelope) showUnlock();
  else showSetup();
}

boot();
