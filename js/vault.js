// The decrypted vault model: entries, settings, validation, search and audit. No DOM access.

import { estimateStrength, normalizeGeneratorOptions, GENERATOR_DEFAULTS } from './generator.js';

export const DATA_VERSION = 1;
export const LIMITS = Object.freeze({ title: 200, username: 500, password: 1000, url: 2000, notes: 20000 });
export const AUTO_LOCK_CHOICES = Object.freeze([1, 5, 15, 30, 60]);
export const CLIPBOARD_CHOICES = Object.freeze([10, 20, 30, 60]);
// Deletions are remembered as tombstones so that sync can tell "deleted here" from "new there".
export const MAX_TOMBSTONES = 10_000;
// Salts of keys this vault no longer uses (after a master password change). Sync uses the
// list to recognise a file that is still encrypted with a replaced password.
export const MAX_RETIRED_SALTS = 100;
export const SETTINGS_DEFAULTS = Object.freeze({
  autoLockMinutes: 5,
  lockOnHide: false,
  clipboardSeconds: 20,
  lastBackupAt: null,
  syncEnabled: false,
  generator: GENERATOR_DEFAULTS,
});

const STALE_PASSWORD_DAYS = 365;

const ID_PATTERN = /^[A-Za-z0-9_-]{8,64}$/;

const str = (value) => (typeof value === 'string' ? value : value == null ? '' : String(value));

function isoOrNull(value) {
  if (typeof value !== 'string') return null;
  const time = Date.parse(value);
  return Number.isNaN(time) ? null : new Date(time).toISOString();
}

export function sanitizeSettings(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  return {
    autoLockMinutes: AUTO_LOCK_CHOICES.includes(src.autoLockMinutes) ? src.autoLockMinutes : SETTINGS_DEFAULTS.autoLockMinutes,
    lockOnHide: typeof src.lockOnHide === 'boolean' ? src.lockOnHide : SETTINGS_DEFAULTS.lockOnHide,
    clipboardSeconds: CLIPBOARD_CHOICES.includes(src.clipboardSeconds) ? src.clipboardSeconds : SETTINGS_DEFAULTS.clipboardSeconds,
    lastBackupAt: isoOrNull(src.lastBackupAt),
    syncEnabled: src.syncEnabled === true,
    generator: normalizeGeneratorOptions(src.generator),
  };
}

/** Coerce an untrusted entry (from storage or an imported backup) into a valid one, or null. */
export function sanitizeEntry(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const id = str(raw.id);
  if (!ID_PATTERN.test(id)) return null;
  const title = str(raw.title).trim().slice(0, LIMITS.title);
  const url = normalizeUrl(str(raw.url).slice(0, LIMITS.url)) ?? '';
  if (!title && !url) return null;
  const now = new Date().toISOString();
  const createdAt = isoOrNull(raw.createdAt) ?? now;
  return {
    id,
    title: title || hostOf(url),
    username: str(raw.username).slice(0, LIMITS.username),
    password: str(raw.password).slice(0, LIMITS.password),
    url,
    notes: str(raw.notes).slice(0, LIMITS.notes),
    favorite: raw.favorite === true,
    createdAt,
    updatedAt: isoOrNull(raw.updatedAt) ?? createdAt,
    passwordChangedAt: isoOrNull(raw.passwordChangedAt),
  };
}

/** Clean a list of tombstones: valid ids, valid dates, one per id (latest wins), newest kept. */
export function sanitizeTombstones(raw) {
  const latest = new Map();
  for (const item of Array.isArray(raw) ? raw : []) {
    if (!item || typeof item !== 'object') continue;
    const id = str(item.id);
    const deletedAt = isoOrNull(item.deletedAt);
    if (!ID_PATTERN.test(id) || !deletedAt) continue;
    if (!latest.has(id) || deletedAt > latest.get(id)) latest.set(id, deletedAt);
  }
  return [...latest]
    .map(([id, deletedAt]) => ({ id, deletedAt }))
    .sort((a, b) => (a.deletedAt < b.deletedAt ? 1 : a.deletedAt > b.deletedAt ? -1 : a.id < b.id ? -1 : 1))
    .slice(0, MAX_TOMBSTONES);
}

/** Clean a list of retired key salts: 16 byte base64 strings, no repeats, newest kept. */
export function sanitizeRetiredSalts(raw) {
  const salts = (Array.isArray(raw) ? raw : []).filter((salt) => typeof salt === 'string' && /^[A-Za-z0-9+/]{22}==$/.test(salt));
  return [...new Set(salts)].slice(-MAX_RETIRED_SALTS);
}

/** Record that the key with this salt has been replaced. Returns the new list. */
export function withRetiredSalt(list, salt) {
  return sanitizeRetiredSalts([...(list ?? []).filter((item) => item !== salt), salt]);
}

export function createVaultData(now = new Date().toISOString()) {
  return { version: DATA_VERSION, createdAt: now, entries: [], deleted: [], retiredSalts: [], settings: sanitizeSettings({}) };
}

/** Bring decrypted data (possibly from an older version or a backup) into the current shape. */
export function migrateData(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const seen = new Set();
  const entries = [];
  for (const item of Array.isArray(src.entries) ? src.entries : []) {
    const entry = sanitizeEntry(item);
    if (entry && !seen.has(entry.id)) {
      seen.add(entry.id);
      entries.push(entry);
    }
  }
  return {
    version: DATA_VERSION,
    createdAt: isoOrNull(src.createdAt) ?? new Date().toISOString(),
    entries,
    // An entry that is present always beats a tombstone for the same id inside one vault.
    deleted: sanitizeTombstones(src.deleted).filter((stone) => !seen.has(stone.id)),
    retiredSalts: sanitizeRetiredSalts(src.retiredSalts),
    settings: sanitizeSettings(src.settings),
  };
}

/**
 * Turn user input into a stored URL. Returns '' for empty input and null when the value
 * is not an http(s) address. Bare hosts such as "example.com" get https:// added.
 */
export function normalizeUrl(input) {
  const value = str(input).trim();
  if (!value) return '';
  let candidate = value;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
    if (/^[a-z][a-z0-9+.-]*:(?!\d)/i.test(value)) return null; // javascript:, data:, mailto: and friends
    candidate = `https://${value}`;
  }
  let url;
  try {
    url = new URL(candidate);
  } catch {
    return null;
  }
  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || !url.hostname || /\s/.test(value)) return null;
  return url.href;
}

/** Only ever hand http(s) URLs to an anchor. */
export function safeHref(url) {
  const normalized = normalizeUrl(url);
  return normalized || null;
}

export function hostOf(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return '';
  }
}

/** Validate editor input. Returns the cleaned value and a map of field errors. */
export function validateEntryInput(fields) {
  const errors = {};
  let title = str(fields.title).trim();
  const username = str(fields.username).trim();
  const password = str(fields.password);
  const notes = str(fields.notes);
  const url = normalizeUrl(fields.url);

  if (url === null) errors.url = 'Enter a web address like example.com.';
  else if (url.length > LIMITS.url) errors.url = 'This address is too long.';
  if (!title && url) title = hostOf(url);
  if (!title) errors.title = 'Add a name for this login, or a website address.';
  else if (title.length > LIMITS.title) errors.title = `Keep the name under ${LIMITS.title} characters.`;
  if (username.length > LIMITS.username) errors.username = `Keep the username under ${LIMITS.username} characters.`;
  if (password.length > LIMITS.password) errors.password = `Keep the password under ${LIMITS.password} characters.`;
  if (notes.length > LIMITS.notes) errors.notes = `Keep notes under ${LIMITS.notes.toLocaleString('en')} characters.`;

  return {
    value: { title, username, password, url: url ?? '', notes, favorite: Boolean(fields.favorite) },
    errors,
  };
}

export function createEntry(value, now = new Date().toISOString(), id = globalThis.crypto.randomUUID()) {
  return { id, ...value, createdAt: now, updatedAt: now, passwordChangedAt: value.password ? now : null };
}

export function findEntry(data, id) {
  return data.entries.find((entry) => entry.id === id) ?? null;
}

export function updateEntry(data, id, value, now = new Date().toISOString()) {
  const entry = findEntry(data, id);
  if (!entry) return null;
  if (value.password !== undefined && value.password !== entry.password) entry.passwordChangedAt = value.password ? now : null;
  Object.assign(entry, value, { updatedAt: now });
  return entry;
}

export function deleteEntry(data, id, now = new Date().toISOString()) {
  const before = data.entries.length;
  data.entries = data.entries.filter((entry) => entry.id !== id);
  if (data.entries.length === before) return false;
  data.deleted = sanitizeTombstones([...(data.deleted ?? []), { id, deletedAt: now }]);
  return true;
}

/**
 * After a backup import: an imported login that was deleted earlier is wanted again.
 * Drop its tombstone and mark it as just changed so the deletion does not win at the next sync.
 */
export function reviveEntries(data, now = new Date().toISOString()) {
  const present = new Map(data.entries.map((entry) => [entry.id, entry]));
  let revived = 0;
  data.deleted = (data.deleted ?? []).filter((stone) => {
    const entry = present.get(stone.id);
    if (!entry) return true;
    entry.updatedAt = now;
    revived++;
    return false;
  });
  return revived;
}

/** Per-entry health: weak, reused (and how many share it), stale. */
export function auditEntries(entries, now = Date.now()) {
  const counts = new Map();
  for (const entry of entries) {
    if (entry.password) counts.set(entry.password, (counts.get(entry.password) ?? 0) + 1);
  }
  const strengthCache = new Map();
  const audit = new Map();
  for (const entry of entries) {
    if (!entry.password) {
      audit.set(entry.id, { strength: null, weak: false, reused: false, reuseCount: 0, stale: false });
      continue;
    }
    if (!strengthCache.has(entry.password)) strengthCache.set(entry.password, estimateStrength(entry.password));
    const strength = strengthCache.get(entry.password);
    const reuseCount = counts.get(entry.password);
    const changed = Date.parse(entry.passwordChangedAt ?? entry.createdAt);
    audit.set(entry.id, {
      strength,
      weak: strength.score < 2,
      reused: reuseCount > 1,
      reuseCount,
      stale: Number.isFinite(changed) && now - changed > STALE_PASSWORD_DAYS * 86_400_000,
    });
  }
  return audit;
}

export function countByFilter(entries, audit) {
  const counts = { all: entries.length, favorites: 0, weak: 0, reused: 0 };
  for (const entry of entries) {
    const health = audit.get(entry.id);
    if (entry.favorite) counts.favorites++;
    if (health?.weak) counts.weak++;
    if (health?.reused) counts.reused++;
  }
  return counts;
}

const collator = new Intl.Collator(undefined, { sensitivity: 'base', numeric: true });

/** Filter by tab and search text (every word must match), sorted by name. */
export function queryEntries(entries, { query = '', filter = 'all', audit = new Map() } = {}) {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  return entries
    .filter((entry) => {
      const health = audit.get(entry.id);
      if (filter === 'favorites' && !entry.favorite) return false;
      if (filter === 'weak' && !health?.weak) return false;
      if (filter === 'reused' && !health?.reused) return false;
      if (terms.length === 0) return true;
      const haystack = `${entry.title}\n${entry.username}\n${hostOf(entry.url)}\n${entry.notes}`.toLowerCase();
      return terms.every((term) => haystack.includes(term));
    })
    .sort((a, b) => collator.compare(a.title, b.title) || collator.compare(a.username, b.username));
}

/** Merge entries from a backup. Same id: the more recently updated copy wins. */
export function mergeEntries(current, incoming) {
  const byId = new Map(current.map((entry) => [entry.id, entry]));
  let added = 0;
  let updated = 0;
  let skipped = 0;
  for (const raw of incoming) {
    const entry = sanitizeEntry(raw);
    if (!entry) {
      skipped++;
      continue;
    }
    const existing = byId.get(entry.id);
    if (!existing) {
      byId.set(entry.id, entry);
      added++;
    } else if (Date.parse(entry.updatedAt) > Date.parse(existing.updatedAt)) {
      byId.set(entry.id, entry);
      updated++;
    } else {
      skipped++;
    }
  }
  return { entries: [...byId.values()], added, updated, skipped };
}

const vaultSignature = (entries, deleted, retiredSalts) =>
  JSON.stringify([
    entries.map((entry) => `${entry.id} ${entry.updatedAt}`).sort(),
    deleted.map((stone) => `${stone.id} ${stone.deletedAt}`).sort(),
    [...retiredSalts].sort(),
  ]);

/**
 * Two way merge for sync. For each login the most recent change wins, and a deletion counts
 * as a change. Settings are per device and are not merged.
 * @returns {{ entries, deleted, retiredSalts, localChanged: boolean, remoteChanged: boolean, added: number, updated: number, removed: number }}
 *   localChanged: the merge differs from `local`, so this device must save it.
 *   remoteChanged: the merge differs from `remote`, so the sync file must be rewritten.
 *   added, updated, removed: what changed on this device.
 */
export function mergeVaults(local, remote) {
  const localEntries = local.entries ?? [];
  const remoteEntries = remote.entries ?? [];
  const localDeleted = sanitizeTombstones(local.deleted);
  const remoteDeleted = sanitizeTombstones(remote.deleted);
  const localRetired = sanitizeRetiredSalts(local.retiredSalts);
  const remoteRetired = sanitizeRetiredSalts(remote.retiredSalts);
  const retiredSalts = sanitizeRetiredSalts([...remoteRetired, ...localRetired]);

  const before = new Map(localEntries.map((entry) => [entry.id, entry]));
  const byId = new Map(before);
  for (const entry of remoteEntries) {
    const existing = byId.get(entry.id);
    // Ties keep the local copy, so two devices with identical data settle without rewriting.
    if (!existing || Date.parse(entry.updatedAt) > Date.parse(existing.updatedAt)) byId.set(entry.id, entry);
  }

  const deleted = [];
  for (const stone of sanitizeTombstones([...localDeleted, ...remoteDeleted])) {
    const entry = byId.get(stone.id);
    if (entry && Date.parse(entry.updatedAt) > Date.parse(stone.deletedAt)) continue; // edited after the deletion
    byId.delete(stone.id);
    deleted.push(stone);
  }

  const entries = [...byId.values()];
  let added = 0;
  let updated = 0;
  for (const entry of entries) {
    const previous = before.get(entry.id);
    if (!previous) added++;
    else if (previous !== entry) updated++;
  }
  const removed = localEntries.filter((entry) => !byId.has(entry.id)).length;

  const merged = vaultSignature(entries, deleted, retiredSalts);
  return {
    entries,
    deleted,
    retiredSalts,
    localChanged: merged !== vaultSignature(localEntries, localDeleted, localRetired),
    remoteChanged: merged !== vaultSignature(remoteEntries, remoteDeleted, remoteRetired),
    added,
    updated,
    removed,
  };
}
