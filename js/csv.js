// Import of plaintext CSV exports from browsers and other password managers. No DOM access.
//
// Recognised column names cover Chrome, Edge, Firefox, Safari, Bitwarden, 1Password,
// LastPass, KeePass, KeePassXC and Dashlane. Columns are matched by header name, so the
// column order does not matter.

import { LIMITS, hostOf, validateEntryInput } from './vault.js';

export const MAX_CSV_ROWS = 20_000;

const COLUMNS = {
  title: ['name', 'title', 'account', 'entry', 'site name'],
  username: ['username', 'login_username', 'user name', 'user', 'login', 'login name', 'email', 'e-mail', 'email address'],
  password: ['password', 'login_password', 'pass'],
  url: ['url', 'login_uri', 'uri', 'website', 'web site', 'site', 'address', 'web address'],
  notes: ['notes', 'note', 'extra', 'comments', 'comment'],
  favorite: ['favorite', 'favourite', 'fav'],
  type: ['type'],
};

/**
 * RFC 4180 parser: quoted fields, doubled quotes, and line breaks inside quotes.
 * Returns an array of rows, each an array of strings. Fully empty rows are dropped.
 */
export function parseCsv(text) {
  const input = String(text).replace(/^﻿/, '');
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  let i = 0;

  const endRow = () => {
    row.push(field);
    field = '';
    if (row.length > 1 || row[0] !== '') rows.push(row);
    row = [];
  };

  while (i < input.length) {
    const ch = input[i];
    if (quoted) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i += 2;
        } else {
          quoted = false;
          i++;
        }
      } else {
        field += ch;
        i++;
      }
    } else if (ch === '"' && field === '') {
      quoted = true;
      i++;
    } else if (ch === ',') {
      row.push(field);
      field = '';
      i++;
    } else if (ch === '\n' || ch === '\r') {
      endRow();
      i += ch === '\r' && input[i + 1] === '\n' ? 2 : 1;
    } else {
      field += ch;
      i++;
    }
  }
  if (field !== '' || row.length) endRow();
  return rows;
}

function mapHeader(header) {
  const names = header.map((cell) => cell.trim().toLowerCase());
  const map = {};
  for (const [field, aliases] of Object.entries(COLUMNS)) {
    // Earlier aliases win, so "username" beats "email" when a file has both.
    for (const alias of aliases) {
      const index = names.indexOf(alias);
      if (index !== -1) {
        map[field] = index;
        break;
      }
    }
  }
  return map;
}

const truthy = (value) => /^(1|true|yes|y)$/i.test(String(value ?? '').trim());

/**
 * Turn CSV text into validated entry values (no ids or timestamps yet).
 * Throws an Error with a user facing message when the file cannot be understood.
 * @returns {{ entries: object[], skipped: number, tooLong: number, total: number }}
 *   tooLong: rows left out because the password or note exceeds the vault's limits. They
 *   are never shortened, since a shortened password is a wrong password.
 */
export function entriesFromCsv(text) {
  const rows = parseCsv(text);
  if (rows.length < 2) throw new Error('That file has no logins in it.');
  if (rows.length - 1 > MAX_CSV_ROWS) {
    throw new Error(`That file has more than ${MAX_CSV_ROWS.toLocaleString('en')} rows, which is too many to import at once.`);
  }
  const map = mapHeader(rows[0]);
  if (map.password === undefined || (map.url === undefined && map.title === undefined)) {
    throw new Error('That file does not look like a password export. It needs a header row with a password column and a name or url column.');
  }

  const raw = (row, field) => (map[field] === undefined ? '' : (row[map[field]] ?? ''));
  const cell = (row, field, limit) => raw(row, field).slice(0, limit);
  const entries = [];
  let skipped = 0;
  let tooLong = 0;

  for (const row of rows.slice(1)) {
    // Bitwarden exports notes, cards and identities in the same file as logins.
    const type = cell(row, 'type', 40).trim().toLowerCase();
    if (type && type !== 'login') {
      skipped++;
      continue;
    }
    if (raw(row, 'password').length > LIMITS.password || raw(row, 'notes').length > LIMITS.notes) {
      tooLong++;
      continue;
    }
    const fields = {
      title: cell(row, 'title', LIMITS.title),
      username: cell(row, 'username', LIMITS.username),
      password: cell(row, 'password', LIMITS.password),
      url: cell(row, 'url', LIMITS.url).trim().split(/[\s,]+/)[0] ?? '',
      notes: cell(row, 'notes', LIMITS.notes),
      favorite: truthy(map.favorite === undefined ? '' : row[map.favorite]),
    };
    if (/^https?:\/\/sn\/?$/i.test(fields.url)) fields.url = ''; // LastPass marks secure notes this way
    if (!fields.username.trim() && !fields.password && !fields.notes.trim()) {
      skipped++;
      continue;
    }
    let { value, errors } = validateEntryInput(fields);
    if (errors.url) {
      // App links such as android://… are not web addresses. Keep the login, drop the address.
      ({ value, errors } = validateEntryInput({ ...fields, url: '' }));
    }
    if (Object.keys(errors).length) {
      skipped++;
      continue;
    }
    entries.push(value);
  }
  return { entries, skipped, tooLong, total: rows.length - 1 };
}

const fingerprint = (entry) => [hostOf(entry.url) || entry.title.toLowerCase(), entry.username, entry.password].join('\u0000');

/** Drop imported values that are already in the vault (same site, username and password). */
export function withoutDuplicates(existing, incoming) {
  const seen = new Set(existing.map(fingerprint));
  const fresh = [];
  let duplicates = 0;
  for (const value of incoming) {
    const key = fingerprint(value);
    if (seen.has(key)) {
      duplicates++;
    } else {
      seen.add(key);
      fresh.push(value);
    }
  }
  return { fresh, duplicates };
}
